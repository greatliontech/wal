//go:build dst && race

package wal

// The DPOR schedule-exploration sweeps: the complementary leg to the
// forced-seam pins (append_test.go, reclaim_test.go). The
// seam tests drive each hardened window deterministically; these sweeps
// run DPOR over the UNFORCED store and verify the windows' guards
// across every interleaving a fixed-seed budget reaches. Build of
// record is -tags dst -race: the race build's access instrumentation
// is the dependency view, and the norace build's mutex-blind
// exploration downgrades its own exhaustion claim (the sweeps do not
// exist there — this file is race-gated).
//
// Presence-class oracles: beyond per-schedule invariants (an acked
// append is never lost, a straddle is loud ErrClosed, the store never
// poisons itself with a self-inflicted fault), each sweep asserts that
// the outcome classes its windows produce ALL appear within budget. A
// silently narrowed space — a regression foreclosing an interleaving
// class, an over-eager filter upstream in the explorer — fails the
// sweep rather than shrinking it. Coverage caps (schedule budget,
// trace overflow) report loudly through the test log.
//
// Scope: the Close-straddle windows and the cell-pin refresh race are
// the windows the public API drives unforced; the floor- and
// install-pin refresh variants need a directly injected pinReport (the
// pin record cannot be stranded in a dead segment through public calls
// alone) and remain the forced-seam tests' ground. Budgets are sized
// from measured class-first-appearance with margin: the Close sweep's
// sync-straddle class is a two-switch window (~gen-2 of the explorer's
// shallowest-first walk) and appeared by 2000 schedules with 37
// occurrences; the cell sweep's classes both appear well inside 250.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/simulation"
	"time"
)

// sweepReport logs an ExploreResult's coverage facts loudly and reports
// every failure as a replayable artifact, then enforces the sweep's
// presence classes: every expected class must have appeared.
func sweepReport(t *testing.T, seed uint64, res simulation.ExploreResult, classes map[string]int, expected []string) {
	t.Helper()
	for i, f := range res.Failures {
		kind := "assertion: " + f.Err
		switch {
		case f.Race:
			kind = "data race"
		case f.Panic != "":
			kind = "panic: " + f.Panic
		case f.Deadlock != "":
			kind = "deadlock: " + f.Deadlock
		}
		t.Errorf("explore seed %d failure %d/%d (%s): replay with simulation.Replay(%d, %#v, sut)",
			seed, i+1, len(res.Failures), kind, seed, f)
	}
	cov := fmt.Sprintf("explore seed %d: %d schedules", seed, res.Schedules)
	if res.Exhausted {
		cov += ", exhausted"
	} else {
		cov += ", coverage NOT exhausted"
	}
	if res.BudgetHit {
		cov += " (schedule budget hit)"
	}
	if res.Overflow {
		cov += " (per-run trace budget overflow)"
	}
	if res.ForeignSched {
		cov += " (foreign goroutines scheduled)"
	}
	t.Log(cov)
	t.Logf("explore seed %d classes: %v", seed, classes)
	if res.Uninstrumented {
		t.Errorf("explore seed %d: DPOR reports Uninstrumented under the race build — the dependency view is broken", seed)
	}
	for _, c := range expected {
		if classes[c] == 0 {
			t.Errorf("explore seed %d: class %q never appeared in %d schedules — the interleaving space is narrower than the windows demand", seed, c, res.Schedules)
		}
	}
}

// TestDSTExploreCloseSweep: the Close-straddling append
// (docs/specs/wal.md §7 Close clause), unforced. Two racers from one
// barrier — a Durable append and Close — under DPOR. Per-schedule
// invariants: Close itself succeeds; the append either acks cleanly
// (and the record survives reopen), fails loudly with ErrClosed at the
// sync stage (record written — durable on reopen — ack withheld), or
// is refused at the write stage (record never written); anything else
// — an acked-but-lost record, a poison latch from a self-inflicted
// fd fault (the fence regression class), an unexpected error — fails
// the schedule. Presence: all three classes must appear.
func TestDSTExploreCloseSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			const seed = 2
			classes := map[string]int{}
			sut := func() error {
				var failErr error
				simulation.Host("db", func() {
					simulation.Process("wal", func() {
						// Real FS, real flushes: the fd-fence axis (a flush meeting
						// a closed descriptor poisons as a fake device fault) is
						// unobservable under an elided sync.
						st, err := Open(context.Background(), "/wal", Options{SegmentSize: 4 << 10, Pipe: mode.pipe})
						if err != nil {
							failErr = fmt.Errorf("open: %w", err)
							return
						}
						if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
							failErr = fmt.Errorf("seed append: %w", err)
							return
						}
						var appendErr, closeErr error
						start := make(chan struct{})
						done := make(chan struct{}, 2)
						go func() {
							<-start
							closeErr = st.Close()
							done <- struct{}{}
						}()
						go func() {
							<-start
							appendErr = st.Append(9, []Entry{ent(2, 1, []byte{2})}, nil, Durable)
							done <- struct{}{}
						}()
						close(start)
						<-done
						<-done
						if closeErr != nil {
							failErr = fmt.Errorf("close: %w", closeErr)
							return
						}
						if st.Poisoned() {
							failErr = errors.New("Close-straddled store poisoned itself")
							return
						}
						st2, err := Open(context.Background(), "/wal", Options{SegmentSize: 4 << 10, Pipe: mode.pipe})
						if err != nil {
							failErr = fmt.Errorf("reopen: %w", err)
							return
						}
						last, lastErr := st2.Last(9)
						if err := st2.Close(); err != nil && failErr == nil {
							failErr = fmt.Errorf("reopen close: %w", err)
						}
						// Classify only clean schedules: a failing schedule is
						// reported through its replayable Failure, and presence
						// counts must witness HEALTHY coverage of each window.
						if failErr != nil {
							return
						}
						if lastErr != nil {
							failErr = fmt.Errorf("last: %w", lastErr)
							return
						}
						switch {
						case appendErr == nil && last == 2:
							classes["clean-ack"]++
						case errors.Is(appendErr, ErrClosed) && last == 2:
							classes["sync-straddle"]++
						case errors.Is(appendErr, ErrClosed) && last == 1:
							classes["write-refusal"]++
						default:
							// Acked-but-lost, a non-ErrClosed failure (a poison
							// latch from a self-inflicted fault), or an impossible
							// last index.
							failErr = fmt.Errorf("unexpected appendErr=%v last=%d", appendErr, last)
						}
					})
				})
				return failErr
			}
			res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 2000}, sut)
			sweepReport(t, seed, res, classes, []string{"clean-ack", "sync-straddle", "write-refusal"})
		})
	}
}

// TestDSTExploreCellRefreshSweep: the stale pin-refresh relocation
// race (docs/specs/wal.md §6.1-6.2, REQ-wal-revision-order over
// REQ-wal-acked-durable), unforced, on the cell-pin shape — the one
// whose refresh the public path triggers without seams: segment A
// holds stream 7's cell rev-1 record and the filler stream's entries;
// the racing squeeze's floor raise makes A dead-except-cell-pin
// inside its own removeDeletable pass, which then re-emits 7's cell
// pin — racing the cell's real advance to rev 2. The refreshGate seam
// OBSERVES the read-done/write-pending window (never parks): a gate
// hit before the advance completes is the stale-snapshot-read class
// the forced tests (reclaim_test.go) drive deterministically; the
// advance-first order fires no refresh at all (the live pin already
// points past A); a third order — the gate firing only after the
// advance landed — is tracked (refresh-after-advance) but not
// presence-asserted. Per-schedule invariants: both verbs succeed; after
// a deterministic tail squeeze and a reopen the stream's cell is the
// acked rev 2 — a stolen pin frees the authoritative record's segment
// and the reopen convicts it (an acked durable cell lost across
// restart). Presence: both classes must appear.
func TestDSTExploreCellRefreshSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	const seed = 3
	const segSize = 4 << 10
	classes := map[string]int{}
	fill := func(st *Store, stream, from uint64) (uint64, error) {
		payload := make([]byte, 700)
		n := uint64(segSize/700 + 2)
		for i := uint64(0); i < n; i++ {
			if err := st.Append(stream, []Entry{ent(from+1+i, 1, payload)}, nil, Durable); err != nil {
				return 0, err
			}
		}
		return from + n, nil
	}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				// Elided device flushes: the oracle is pin/revision
				// integrity, not fd validity, and the smaller access
				// footprint keeps the run inside the trace budgets.
				opts := Options{SegmentSize: segSize, FS: NoSyncFS(OSFS())}
				st, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				// Cell rev 1: the state a stale refresh snapshot would
				// carry. The filler rotation seals its segment behind it.
				if err := st.Append(7, nil, cellOf(1, 7, 1), Durable); err != nil {
					failErr = fmt.Errorf("seed cell: %w", err)
					return
				}
				last8, err := fill(st, 8, 0)
				if err != nil {
					failErr = fmt.Errorf("fill: %w", err)
					return
				}
				var advanceDone atomic.Bool
				var staleWindow, refreshed atomic.Bool
				st.refreshGate = func() {
					refreshed.Store(true)
					if !advanceDone.Load() {
						staleWindow.Store(true)
					}
				}
				acked := cellOf(2, 7, 2)
				var advErr, squeezeErr error
				start := make(chan struct{})
				done := make(chan struct{}, 2)
				go func() {
					<-start
					squeezeErr = st.SetFloor(8, last8, nil)
					done <- struct{}{}
				}()
				go func() {
					<-start
					advErr = st.Append(7, nil, acked, Durable)
					advanceDone.Store(true)
					done <- struct{}{}
				}()
				close(start)
				<-done
				<-done
				stale, sawRefresh := staleWindow.Load(), refreshed.Load()
				st.refreshGate = nil
				if advErr != nil || squeezeErr != nil {
					failErr = fmt.Errorf("advErr=%v squeezeErr=%v", advErr, squeezeErr)
					return
				}
				// Deterministic tail: rotate and squeeze again after both
				// racers completed — a stolen pin lets THIS pass free the
				// authoritative rev-2 segment, and the checks convict it.
				last8b, err := fill(st, 8, last8)
				if err != nil {
					failErr = fmt.Errorf("fill2: %w", err)
					return
				}
				if err := st.SetFloor(8, last8b, nil); err != nil {
					failErr = fmt.Errorf("setfloor2: %w", err)
					return
				}
				check := func(s *Store) bool {
					got, ok, err := s.CellOf(7)
					return err == nil && ok && got == *acked
				}
				if !check(st) {
					failErr = errors.New("live cell mismatch")
				}
				if err := st.Close(); err != nil {
					failErr = fmt.Errorf("close: %w", err)
					return
				}
				st2, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("reopen: %w", err)
					return
				}
				if !check(st2) && failErr == nil {
					failErr = errors.New("reopened cell mismatch")
				}
				if err := st2.Close(); err != nil && failErr == nil {
					failErr = fmt.Errorf("reopen close: %w", err)
				}
				// Classify only clean schedules (see the Close sweep).
				if failErr != nil {
					return
				}
				switch {
				case stale:
					classes["stale-snapshot-read"]++
				case sawRefresh:
					classes["refresh-after-advance"]++
				default:
					classes["advance-first-no-refresh"]++
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 250}, sut)
	sweepReport(t, seed, res, classes, []string{"stale-snapshot-read", "advance-first-no-refresh"})
}

// TestDSTExploreSameStreamRewindReadSweep explores unforced schedules between
// a hybrid cold+cached same-stream Entries read and an epoch-bumping rewind
// Append (REQ-wal-concurrency, REQ-wal-rewind-authority). Every schedule must
// observe either the pure pre-rewind slice or the pure post-rewind slice —
// never an epoch-chimera splice — and both outcome classes must appear.
func TestDSTExploreSameStreamRewindReadSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	const seed = 5
	classes := map[string]int{}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				// CacheBytes sized under retained-capacity accounting to hold the
				// trailing 3 entries ([3, 4, 5]: 128B base (96+24+8) + 256B 4-slot
				// ring + 3 * (32 + 180) = 1020 <= 1100; 4 entries = 1232 > 1100)
				// AND admit the 3-entry rewind batch ([2, 3, 4]: 1020 <=
				// cacheAdmitLimit(1100)) into entryCache, forcing Entries(1, 1, 5)
				// across the cold [1, 2] -> hot [3, 4] serveRange seam.
				opts := Options{
					SegmentSize: 16 << 10,
					CacheBytes:  1100,
					FS:          NoSyncFS(OSFS()),
				}
				st, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				pay := func(ep, idx byte) []byte {
					b := make([]byte, 180)
					b[0], b[1] = ep, idx
					return b
				}
				for i := uint64(1); i <= 5; i++ {
					if err := st.Append(1, []Entry{ent(i, 1, pay(1, byte(i)))}, cellOf(1, 1, i), Durable); err != nil {
						failErr = fmt.Errorf("seed %d: %w", i, err)
						return
					}
				}
				var (
					readEnts []Entry
					readErr  error
					rwErr    error
				)
				start := make(chan struct{})
				done := make(chan struct{}, 2)
				go func() {
					<-start
					readEnts, readErr = st.Entries(1, 1, 5, 1<<20)
					done <- struct{}{}
				}()
				go func() {
					<-start
					rwErr = st.Append(1, []Entry{
						ent(2, 2, pay(2, 2)),
						ent(3, 2, pay(2, 3)),
						ent(4, 2, pay(2, 4)),
					}, cellOf(2, 1, 4), Durable)
					done <- struct{}{}
				}()
				close(start)
				<-done
				<-done
				if cerr := st.Close(); cerr != nil && failErr == nil {
					failErr = fmt.Errorf("close: %w", cerr)
					return
				}
				if rwErr != nil {
					failErr = fmt.Errorf("rewind: %w", rwErr)
					return
				}
				if readErr != nil {
					failErr = fmt.Errorf("readErr: %w", readErr)
					return
				}
				if len(readEnts) != 4 {
					failErr = fmt.Errorf("len(readEnts)=%d, want 4", len(readEnts))
					return
				}
				e2, e3, e4 := readEnts[1].Epoch, readEnts[2].Epoch, readEnts[3].Epoch
				switch {
				case e2 == 1 && e3 == 1 && e4 == 1 &&
					readEnts[1].Payload[0] == 1 && readEnts[3].Payload[0] == 1:
					classes["pre-rewind"]++
				case e2 == 2 && e3 == 2 && e4 == 2 &&
					readEnts[1].Payload[0] == 2 && readEnts[3].Payload[0] == 2:
					classes["post-rewind"]++
				default:
					failErr = fmt.Errorf("chimera slice epochs=[%d,%d,%d,%d]",
						readEnts[0].Epoch, e2, e3, e4)
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 500}, sut)
	sweepReport(t, seed, res, classes, []string{"pre-rewind", "post-rewind"})
}

// TestDSTExploreSameStreamReclaimReadSweep explores unforced schedules between
// a cold same-stream Entries read and a concurrent SetFloor reclaiming the
// segment into the recycle pool (REQ-wal-concurrency, REQ-wal-reads). Every
// schedule must yield either the intact pre-compaction entries or ErrCompacted
// — never ENOENT, missing-provider, or chain-break errors — and both classes
// must appear.
func TestDSTExploreSameStreamReclaimReadSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	const seed = 7
	classes := map[string]int{}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				opts := Options{
					SegmentSize: 512,
					CacheBytes:  -1,
					FS:          NoSyncFS(OSFS()),
				}
				st, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				for i := uint64(1); i <= 2; i++ {
					if err := st.Append(1, []Entry{ent(i, 1, []byte{byte(i), 0xaa})}, nil, Durable); err != nil {
						failErr = fmt.Errorf("seed s1: %w", err)
						return
					}
				}
				// Rotate past segment 1 and place entry 3 in segment 2 so
				// SetFloor(1, 2) makes segment 1 immediately reclaimable.
				for i := uint64(1); i <= 5; i++ {
					if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
						failErr = fmt.Errorf("seed s2: %w", err)
						return
					}
				}
				if err := st.Append(1, []Entry{ent(3, 1, []byte{3, 0xaa})}, nil, Durable); err != nil {
					failErr = fmt.Errorf("seed s1/3: %w", err)
					return
				}
				if err := st.SetFloor(2, 5, nil); err != nil {
					failErr = fmt.Errorf("floor s2: %w", err)
					return
				}

				var (
					readEnts []Entry
					readErr  error
					flrErr   error
				)
				start := make(chan struct{})
				done := make(chan struct{}, 2)
				go func() {
					<-start
					readEnts, readErr = st.Entries(1, 1, 3, 1<<20)
					done <- struct{}{}
				}()
				go func() {
					<-start
					flrErr = st.SetFloor(1, 2, []byte("f2"))
					done <- struct{}{}
				}()
				close(start)
				<-done
				<-done
				if cerr := st.Close(); cerr != nil && failErr == nil {
					failErr = fmt.Errorf("close: %w", cerr)
					return
				}
				if flrErr != nil {
					failErr = fmt.Errorf("SetFloor: %w", flrErr)
					return
				}
				switch {
				case readErr == nil && len(readEnts) == 2 &&
					readEnts[0].Index == 1 && readEnts[1].Index == 2:
					classes["served-pre-floor"]++
				case errors.Is(readErr, ErrCompacted):
					classes["compacted"]++
				default:
					failErr = fmt.Errorf("unexpected Entries outcome: len=%d err=%v", len(readEnts), readErr)
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 500}, sut)
	sweepReport(t, seed, res, classes, []string{"served-pre-floor", "compacted"})
}

// TestDSTExploreScanLiveReclaimSweep explores unforced schedules between
// ScanLive and a concurrent SetFloor reclaiming the oldest segment into the
// recycle pool (REQ-wal-reads, REQ-wal-concurrency). Every schedule must
// observe either the pre-compaction live set [1, 2, 3] or the post-compaction
// live set [3] — never a torn gap, ENOENT, or chain-break error — and both
// outcome classes must appear.
func TestDSTExploreScanLiveReclaimSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	const seed = 11
	classes := map[string]int{}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				opts := Options{
					SegmentSize: 512,
					CacheBytes:  -1,
					FS:          NoSyncFS(OSFS()),
				}
				st, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				for i := uint64(1); i <= 2; i++ {
					if err := st.Append(1, []Entry{ent(i, 1, []byte{byte(i), 0xbb})}, nil, Durable); err != nil {
						failErr = fmt.Errorf("seed s1: %w", err)
						return
					}
				}
				for i := uint64(1); i <= 5; i++ {
					if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
						failErr = fmt.Errorf("seed s2: %w", err)
						return
					}
				}
				if err := st.Append(1, []Entry{ent(3, 1, []byte{3, 0xbb})}, nil, Durable); err != nil {
					failErr = fmt.Errorf("seed s1/3: %w", err)
					return
				}
				if err := st.SetFloor(2, 5, nil); err != nil {
					failErr = fmt.Errorf("floor s2: %w", err)
					return
				}

				var (
					got1    []Entry
					scanErr error
					flrErr  error
				)
				start := make(chan struct{})
				done := make(chan struct{}, 2)
				go func() {
					<-start
					scanErr = st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
						if stream == 1 {
							got1 = append(got1, ents...)
						}
						return nil
					})
					done <- struct{}{}
				}()
				go func() {
					<-start
					flrErr = st.SetFloor(1, 2, []byte("f2"))
					done <- struct{}{}
				}()
				close(start)
				<-done
				<-done
				if cerr := st.Close(); cerr != nil && failErr == nil {
					failErr = fmt.Errorf("close: %w", cerr)
					return
				}
				if flrErr != nil {
					failErr = fmt.Errorf("SetFloor: %w", flrErr)
					return
				}
				if scanErr != nil {
					failErr = fmt.Errorf("ScanLive: %w", scanErr)
					return
				}
				switch {
				case len(got1) == 3 && got1[0].Index == 1 && got1[1].Index == 2 && got1[2].Index == 3:
					classes["pre-floor"]++
				case len(got1) == 1 && got1[0].Index == 3:
					classes["post-floor"]++
				default:
					failErr = fmt.Errorf("unexpected ScanLive(1) indices: %+v", got1)
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 500}, sut)
	sweepReport(t, seed, res, classes, []string{"pre-floor", "post-floor"})
}

// TestDSTExploreRotationAndFlushFaultSweep explores unforced interleavings
// between a durable wave/pipe append on segment 1 and a concurrent rotating
// append under a single-report writeback EIO on segment 1's Nth Datasync
// (REQ-wal-poison-latch, REQ-wal-concurrency). Subsequent Datasync calls on
// segment 1 return nil (modeling Linux errseq_t single consumption). Across
// every DPOR schedule, a failed wave must block rotation before stampSeal
// can observe a clean retry, while a successful wave followed by a failed
// seal must preserve the wave's receipt and DurableSeq without advancing
// past the failed seal.
func TestDSTExploreRotationAndFlushFaultSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		for _, faultCall := range []int32{1, 2} {
			t.Run(fmt.Sprintf("%s/fault-datasync-%d", mode.name, faultCall), func(t *testing.T) {
				const seed = 13
				classes := map[string]int{}
				sut := func() error {
					var failErr error
					simulation.Host("db", func() {
						simulation.Process("wal", func() {
							faults := newFaultFS()
							faults.FS = OSFS()
							opts := Options{
								SegmentSize: MinSegmentSize,
								Pipe:        mode.pipe,
								SyncWindow:  -1,
								FS:          faults,
							}
							st, err := Open(context.Background(), "/wal", opts)
							if err != nil {
								failErr = fmt.Errorf("open: %w", err)
								return
							}
							// Seed one Lazy cell (seq=1) so s.size > headerLen:
							// Racer 1's empty entry fits in seg 1 when Racer 1 lands
							// first (leaving Racer 2's 120B entry to rotate seg 1 -> seg 2),
							// while if Racer 2 lands first it rotates seg 1 -> seg 2 immediately
							// (and Racer 1 then rotates seg 2 -> seg 3).
							if err := st.Append(9, nil, cellOf(9, 1, 1), Lazy); err != nil {
								_ = st.Close()
								failErr = fmt.Errorf("seed lazy: %w", err)
								return
							}
							seg1 := filepath.Clean("/wal/0000000000000001.seg")
							var seg1Syncs atomic.Int32
							faults.arm("datasync", func(name string) error {
								if filepath.Clean(name) == seg1 {
									if seg1Syncs.Add(1) == faultCall {
										return syscall.EIO
									}
								}
								return nil
							})

							rotEnt := ent(1, 1, make([]byte, 120))
							var errA, errC error
							start := make(chan struct{})
							done := make(chan struct{}, 2)
							go func() {
								<-start
								errA = st.Append(1, []Entry{ent(1, 1, nil)}, nil, Durable)
								done <- struct{}{}
							}()
							go func() {
								<-start
								errC = st.Append(2, []Entry{rotEnt}, nil, Durable)
								done <- struct{}{}
							}()
							close(start)
							<-done
							<-done

							watermark := st.DurableSeq()
							poisoned := st.Poisoned()
							syncs := seg1Syncs.Load()
							closeErr := st.Close()
							if failErr != nil {
								return
							}

							if faultCall == 1 {
								// First Datasync on seg1 fails: neither A nor C may ack,
								// store must poison, and rotation must never issue a 2nd
								// Datasync on seg1 that would consume a clean nil.
								if !errors.Is(errA, syscall.EIO) || !errors.Is(errC, syscall.EIO) ||
									!errors.Is(closeErr, syscall.EIO) || !poisoned || watermark != 0 || syncs != 1 {
									failErr = fmt.Errorf("fault-1 invariant broken: errA=%v errC=%v close=%v poisoned=%v seq=%d seg1Syncs=%d",
										errA, errC, closeErr, poisoned, watermark, syncs)
									return
								}
								if st.Metrics().Appends == 2 {
									classes["both-submitted-before-fault"]++
								} else {
									classes["single-submit-before-fault"]++
								}
								return
							}

							// faultCall == 2:
							switch {
							case errA == nil && errors.Is(errC, syscall.EIO):
								// Wave flushed seg1 first (#1 ok, DurableSeq==2), then
								// rotation's stampSeal hit #2 (EIO).
								if !poisoned || !errors.Is(closeErr, syscall.EIO) || watermark != 2 || syncs != 2 {
									failErr = fmt.Errorf("wave-acked-seal-failed invariant: close=%v poisoned=%v seq=%d syncs=%d",
										closeErr, poisoned, watermark, syncs)
									return
								}
								classes["wave-acked-seal-failed"]++
							case errA == nil && errC == nil:
								// Rotation sealed seg1 on Datasync #1 (no 2nd Datasync on
								// seg1 ever occurred!), and seg2 flushed cleanly.
								if poisoned || closeErr != nil || watermark != 3 || syncs != 1 {
									failErr = fmt.Errorf("seal-first-clean invariant: close=%v poisoned=%v seq=%d syncs=%d",
										closeErr, poisoned, watermark, syncs)
									return
								}
								classes["seal-first-no-second-seg1-sync"]++
							default:
								failErr = fmt.Errorf("unexpected fault-2 outcome: errA=%v errC=%v close=%v poisoned=%v seq=%d syncs=%d",
									errA, errC, closeErr, poisoned, watermark, syncs)
							}
						})
					})
					return failErr
				}
				var expected []string
				if faultCall == 1 {
					expected = []string{"both-submitted-before-fault", "single-submit-before-fault"}
				} else {
					expected = []string{"wave-acked-seal-failed", "seal-first-no-second-seg1-sync"}
				}
				res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 500}, sut)
				sweepReport(t, seed, res, classes, expected)
			})
		}
	}
}

// TestDSTExploreMetricsAndFlushAgeSweep explores unforced schedules across a
// rotating writer, an overlapping flush completion, and concurrent Metrics /
// FlushSignal observers (REQ-wal-metrics). Every schedule must preserve the
// rotation identity (Rotations == Recycles + PrewarmServed + WarmStalls) and
// leave FlushInFlightAge strictly 0 once all flushes finish.
func TestDSTExploreMetricsAndFlushAgeSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	const seed = 17
	classes := map[string]int{}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				opts := Options{
					SegmentSize: MinSegmentSize,
					CacheBytes:  -1,
					FS:          NoSyncFS(OSFS()),
				}
				st, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				if err := st.Append(1, nil, cellOf(1, 1, 1), Durable); err != nil {
					_ = st.Close()
					failErr = fmt.Errorf("seed: %w", err)
					return
				}
				openRot := st.Metrics().Rotations
				time.Sleep(time.Millisecond)
				rotEnt := ent(1, 1, make([]byte, 120))

				var (
					rotErr error
					snap   Metrics
					sigAge time.Duration
				)
				start := make(chan struct{})
				done := make(chan struct{}, 3)
				go func() {
					<-start
					rotErr = st.Append(2, []Entry{rotEnt}, nil, Durable)
					done <- struct{}{}
				}()
				go func() {
					<-start
					st.seg.flushBegin()
					st.seg.flushEnd()
					done <- struct{}{}
				}()
				go func() {
					<-start
					snap = st.Metrics()
					_, _, sigAge = st.FlushSignal()
					done <- struct{}{}
				}()
				close(start)
				<-done
				<-done
				<-done

				_, _, idleSigAge := st.FlushSignal()
				idleMetrics := st.Metrics()
				closeErr := st.Close()
				if failErr != nil {
					return
				}
				if rotErr != nil || closeErr != nil {
					failErr = fmt.Errorf("rotErr=%v closeErr=%v", rotErr, closeErr)
					return
				}
				if snap.Rotations != snap.Recycles+snap.PrewarmServed+snap.WarmStalls {
					failErr = fmt.Errorf("torn rotation snapshot: %+v", snap)
					return
				}
				if snap.FlushInFlightAge < 0 || sigAge < 0 {
					failErr = fmt.Errorf("negative flush age: metrics=%v sig=%v", snap.FlushInFlightAge, sigAge)
					return
				}
				if idleSigAge != 0 || idleMetrics.FlushInFlightAge != 0 || st.seg.flushState.Load() != 0 {
					failErr = fmt.Errorf("idle flush age leaked after overlap: sig=%v metrics=%v state=%#x",
						idleSigAge, idleMetrics.FlushInFlightAge, st.seg.flushState.Load())
					return
				}
				if snap.Rotations == openRot {
					classes["snapshot-pre-rotation"]++
				} else {
					classes["snapshot-post-rotation"]++
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 400}, sut)
	sweepReport(t, seed, res, classes, []string{"snapshot-pre-rotation", "snapshot-post-rotation"})
}

// TestDSTExploreScrubReclaimRaceSweep explores concurrent Scrub(ctx) and
// Remove(stream) prefix reclamation under DPOR: every schedule must either
// verify the sealed segment before reclamation renames it away or skip the
// retired segment cleanly without spurious fs.ErrNotExist errors or latches.
func TestDSTExploreScrubReclaimRaceSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	const seed = 23
	classes := map[string]int{}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				opts := Options{
					SegmentSize: MinSegmentSize,
					PoolDepth:   2,
					FS:          NoSyncFS(OSFS()),
				}
				st, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				for i := uint64(1); i <= 3; i++ {
					if err := st.Append(7, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
						_ = st.Close()
						failErr = fmt.Errorf("seed %d: %w", i, err)
						return
					}
				}
				var (
					rep      ScrubReport
					scrubErr error
					remErr   error
				)
				start := make(chan struct{})
				done := make(chan struct{}, 2)
				go func() {
					<-start
					rep, scrubErr = st.Scrub(context.Background())
					done <- struct{}{}
				}()
				go func() {
					<-start
					remErr = st.Remove(7)
					done <- struct{}{}
				}()
				close(start)
				<-done
				<-done

				poisoned := st.Poisoned()
				closeErr := st.Close()
				if scrubErr != nil || remErr != nil || closeErr != nil || poisoned {
					failErr = fmt.Errorf("scrubErr=%v remErr=%v closeErr=%v poisoned=%v rep=%+v",
						scrubErr, remErr, closeErr, poisoned, rep)
					return
				}
				if len(rep.Findings) != 0 || len(rep.Errors) != 0 {
					failErr = fmt.Errorf("unexpected scrub report on healthy/retired race: %+v", rep)
					return
				}
				if rep.Segments >= 3 {
					classes["scrubbed-before-reclaim"]++
				} else {
					classes["skipped-retired-segment"]++
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 400}, sut)
	sweepReport(t, seed, res, classes, []string{"scrubbed-before-reclaim", "skipped-retired-segment"})
}

// TestDSTExploreAsyncCloseDrainSweep explores an accepted AppendAsync
// submission followed immediately (without awaiting its done channel) by Close,
// racing the wave/pipe flush drivers against Close's shutdown and final-flush
// drainage over real device flushes (REQ-wal-close, REQ-wal-concurrency).
// Every schedule must resolve the accepted completion with nil before Close
// returns, advance DurableSeq to cover it, and persist the record across
// reopen — witnessing both pre-shutdown wave drainage and Close final-flush
// drainage across DPOR schedules.
func TestDSTExploreAsyncCloseDrainSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			const seed = 31
			classes := map[string]int{}
			sut := func() error {
				var failErr error
				simulation.Host("db", func() {
					simulation.Process("wal", func() {
						opts := Options{
							SegmentSize: 4 << 10,
							Pipe:        mode.pipe,
						}
						st, err := Open(context.Background(), "/wal", opts)
						if err != nil {
							failErr = fmt.Errorf("open: %w", err)
							return
						}
						// Warm the async completion driver so wave and pipe modes
						// both start with an idle driver parked on sy.work.
						if _, d0, err := st.AppendAsync(1, []Entry{ent(1, 1, []byte("seed"))}, nil); err != nil {
							_ = st.Close()
							failErr = fmt.Errorf("seed async: %w", err)
							return
						} else if cerr := <-d0; cerr != nil {
							_ = st.Close()
							failErr = fmt.Errorf("seed async done: %w", cerr)
							return
						}

						seq, done, err := st.AppendAsync(9, []Entry{ent(1, 2, []byte("s9"))}, cellOf(2, 9, 1))
						if err != nil {
							_ = st.Close()
							failErr = fmt.Errorf("AppendAsync: %w", err)
							return
						}

						closeErr := st.Close()
						if closeErr != nil {
							failErr = fmt.Errorf("close: %w", closeErr)
							return
						}
						if st.Poisoned() {
							failErr = errors.New("Close-drained store poisoned itself")
							return
						}
						if got := st.DurableSeq(); got < seq {
							failErr = fmt.Errorf("DurableSeq=%d < seq=%d", got, seq)
							return
						}
						if len(done) != 1 {
							failErr = fmt.Errorf("done not resolved before Close returned (len=%d)", len(done))
							return
						}
						if cerr := <-done; cerr != nil {
							failErr = fmt.Errorf("done resolved %v, want nil", cerr)
							return
						}

						st.seg.sy.mu.Lock()
						preClose := st.seg.sy.ackedBeforeClose
						st.seg.sy.mu.Unlock()

						st2, err := Open(context.Background(), "/wal", opts)
						if err != nil {
							failErr = fmt.Errorf("reopen: %w", err)
							return
						}
						last9, lerr9 := st2.Last(9)
						if cerr := st2.Close(); cerr != nil && failErr == nil {
							failErr = fmt.Errorf("reopen close: %w", cerr)
							return
						}
						if lerr9 != nil || last9 != 1 {
							failErr = fmt.Errorf("reopen bounds s9=(%d,%v), want 1", last9, lerr9)
							return
						}

						if preClose >= seq {
							classes["drained-by-wave"]++
						} else {
							classes["drained-by-final-flush"]++
						}
					})
				})
				return failErr
			}
			res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 400}, sut)
			sweepReport(t, seed, res, classes, []string{"drained-by-wave", "drained-by-final-flush"})
		})
	}
}

// TestDSTExploreReclaimBlockersFloorSweep explores concurrent SetFloor /
// Remove against a reader probing ReclaimBlockers followed immediately by
// First / Streams (REQ-wal-reclaim-blockers, REQ-wal-reads). Under DPOR,
// ReclaimBlockers must never omit stream 1 while segment 1 remains sealed if
// a subsequent First(1) or Streams() still observes the pre-update state.
func TestDSTExploreReclaimBlockersFloorSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	for _, op := range []string{"setfloor", "remove"} {
		t.Run(op, func(t *testing.T) {
			const seed = 37
			classes := map[string]int{}
			sut := func() error {
				var failErr error
				simulation.Host("db", func() {
					simulation.Process("wal", func() {
						st, err := Open(context.Background(), "/wal", Options{
							SegmentSize: 512,
							FS:          NoSyncFS(OSFS()),
						})
						if err != nil {
							failErr = fmt.Errorf("open: %w", err)
							return
						}
						for i := uint64(1); i <= 2; i++ {
							if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
								_ = st.Close()
								failErr = fmt.Errorf("seed s1/%d: %w", i, err)
								return
							}
						}
						// Stream 2 forces rotation so segment 1 stays sealed even
						// after stream 1's floor advances or stream 1 is removed.
						for i := uint64(1); i <= 4; i++ {
							if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
								_ = st.Close()
								failErr = fmt.Errorf("seed s2/%d: %w", i, err)
								return
							}
						}

						var (
							writeErr    error
							blockers    []uint64
							sealedN     int
							bErr        error
							postFirst   uint64
							postStreams []uint64
						)
						start := make(chan struct{})
						wg := make(chan struct{}, 2)
						go func() {
							<-start
							if op == "setfloor" {
								writeErr = st.SetFloor(1, 2, []byte("f2"))
							} else {
								writeErr = st.Remove(1)
							}
							wg <- struct{}{}
						}()
						go func() {
							<-start
							blockers, sealedN, bErr = st.ReclaimBlockers(nil)
							if op == "setfloor" {
								postFirst, _ = st.First(1)
							} else {
								postStreams, _ = st.Streams()
							}
							wg <- struct{}{}
						}()
						close(start)
						<-wg
						<-wg

						closeErr := st.Close()
						if writeErr != nil || bErr != nil || closeErr != nil {
							failErr = fmt.Errorf("writeErr=%v bErr=%v closeErr=%v", writeErr, bErr, closeErr)
							return
						}
						if sealedN < 1 {
							failErr = fmt.Errorf("expected segment 1 to remain sealed by stream 2, got sealedN=%d", sealedN)
							return
						}
						has1 := false
						for _, g := range blockers {
							if g == 1 {
								has1 = true
								break
							}
						}
						if has1 {
							classes["observed-blocking"]++
							return
						}
						if op == "setfloor" && postFirst != 3 {
							failErr = fmt.Errorf("ReclaimBlockers omitted stream 1 before First(1) observed floor=2 (got First=%d)", postFirst)
							return
						}
						if op == "remove" {
							for _, g := range postStreams {
								if g == 1 {
									failErr = fmt.Errorf("ReclaimBlockers omitted stream 1 before Streams() omitted 1 (got %v)", postStreams)
									return
								}
							}
						}
						classes["observed-cleared"]++
					})
				})
				return failErr
			}
			res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 800}, sut)
			sweepReport(t, seed, res, classes, []string{"observed-blocking", "observed-cleared"})
		})
	}
}

// TestDSTExploreScanLiveCallbackWriteAndDeferredReclaimSweep explores unforced
// concurrent schedules between ScanLive — whose callback directly invokes
// SetFloor on the scanned stream while pinning sealed segments — and a
// concurrent cross-stream SetFloor, verifying non-blocking callback progress,
// point-in-time snapshot isolation, and automatic background reclamation once
// ScanLive releases its pins with zero subsequent writes (REQ-wal-reads,
// REQ-wal-reclaim-safety, REQ-wal-concurrency).
func TestDSTExploreScanLiveCallbackWriteAndDeferredReclaimSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("exploration sweep: off the -short path")
	}
	const seed = 73
	classes := map[string]int{}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				opts := Options{
					SegmentSize: 512,
					CacheBytes:  -1,
					PoolDepth:   4,
					FS:          NoSyncFS(OSFS()),
				}
				st, err := Open(context.Background(), "/wal", opts)
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				// Seg 1 (sealed): stream 1 entries 1..2 (2 * 140B -> 454B).
				for i := uint64(1); i <= 2; i++ {
					if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 140))}, nil, Durable); err != nil {
						failErr = fmt.Errorf("seed s1/%d: %w", i, err)
						return
					}
				}
				// Seg 2 (active): stream 2 entry 1 (180B) + stream 1 entry 3 (8B),
				// leaving room in Seg 2 for both SetFloor records without rotating
				// Seg 2 so Seg 1 is the sole sealed segment and must drain to 0.
				if err := st.Append(2, []Entry{ent(1, 1, bytes.Repeat([]byte{0x22}, 180))}, nil, Durable); err != nil {
					failErr = fmt.Errorf("seed s2/1: %w", err)
					return
				}
				if err := st.Append(1, []Entry{ent(3, 1, []byte("tail-1-3"))}, nil, Durable); err != nil {
					failErr = fmt.Errorf("seed s1/3: %w", err)
					return
				}

				reclaimedDone := make(chan struct{}, 1)
				st.seg.deferReclaimHook = func() {
					if _, sn, berr := st.ReclaimBlockers(nil); berr == nil && sn == 0 {
						select {
						case reclaimedDone <- struct{}{}:
						default:
						}
					}
				}

				var (
					got1, got2 []Entry
					scanErr    error
					flr2Err    error
				)
				start := make(chan struct{})
				done := make(chan struct{}, 2)
				go func() {
					<-start
					cbRan := false
					scanErr = st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
						switch stream {
						case 1:
							got1 = append(got1, ents...)
							if !cbRan && got1[len(got1)-1].Index >= 2 {
								cbRan = true
								if ferr := st.SetFloor(1, 2, []byte("cb-f2")); ferr != nil {
									return ferr
								}
							}
						case 2:
							got2 = append(got2, ents...)
						}
						return nil
					})
					done <- struct{}{}
				}()
				go func() {
					<-start
					flr2Err = st.SetFloor(2, 1, []byte("s2-f1"))
					done <- struct{}{}
				}()
				close(start)
				<-done
				<-done

				if scanErr != nil || flr2Err != nil {
					_ = st.Close()
					failErr = fmt.Errorf("scanErr=%v flr2Err=%v", scanErr, flr2Err)
					return
				}

				// Zero subsequent writes: if foreground SetFloor(2, 1) did not
				// already sweep Seg 1 after release(1), block on the background
				// deferred-reclaim worker completing the sweep.
				if _, sealedN, berr := st.ReclaimBlockers(nil); berr != nil || sealedN != 0 {
					<-reclaimedDone
				}
				_, finalSealed, bErr := st.ReclaimBlockers(nil)
				m := st.Metrics()
				f1, f1Err := st.First(1)
				f2, f2Err := st.First(2)
				tail1, t1Err := st.Entries(1, 3, 4, math.MaxInt64)
				closeErr := st.Close()
				if closeErr != nil || bErr != nil || f1Err != nil || f2Err != nil || t1Err != nil {
					failErr = fmt.Errorf("close=%v bErr=%v f1Err=%v f2Err=%v t1Err=%v", closeErr, bErr, f1Err, f2Err, t1Err)
					return
				}
				if finalSealed != 0 || m.PoolDepth < 1 || m.ReclaimFailures != 0 || m.ReclaimErrorActive {
					failErr = fmt.Errorf("deferred reclaim did not drain cleanly: sealed=%d metrics=%+v", finalSealed, m)
					return
				}
				if f1 != 3 || f2 != 2 || len(tail1) != 1 || string(tail1[0].Payload) != "tail-1-3" {
					failErr = fmt.Errorf("post-reclaim state mismatch: f1=%d f2=%d tail1=%+v", f1, f2, tail1)
					return
				}
				if len(got1) != 3 || got1[0].Index != 1 || got1[1].Index != 2 || got1[2].Index != 3 {
					failErr = fmt.Errorf("unexpected stream 1 ScanLive snapshot: %+v", got1)
					return
				}
				switch len(got2) {
				case 1:
					if got2[0].Index != 1 || len(got2[0].Payload) != 180 {
						failErr = fmt.Errorf("corrupted stream 2 ScanLive entry: %+v", got2)
						return
					}
					classes["scan-saw-s2-pre-floor"]++
				case 0:
					classes["scan-saw-s2-post-floor"]++
				default:
					failErr = fmt.Errorf("unexpected stream 2 ScanLive count: %d", len(got2))
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 500}, sut)
	sweepReport(t, seed, res, classes, []string{"scan-saw-s2-pre-floor", "scan-saw-s2-post-floor"})
}

// REQ-wal-reads, REQ-wal-concurrency & REQ-wal-metrics: DPOR exploration of
// bounded cached read-file eviction (maxFiles == 2 across 5 segments) +
// ephemeral fallback + cold maxBytes planning clamp + SetFloor reclamation
// takeFilesBeforeLocked + retained-capacity entryCache under concurrent
// index.mu.RLock readers and index.mu.Lock writers.
func TestDSTExploreBoundedReadFDAndCacheSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("DPOR schedule exploration skipped under -short")
	}
	const seed = 79
	classes := map[string]int{}
	sut := func() error {
		var failErr error
		simulation.Host("db", func() {
			simulation.Process("wal", func() {
				lfs := &fdLimitReadFS{FS: NoSyncFS(OSFS())}
				st, err := Open(context.Background(), "/wal", Options{
					SegmentSize: 384,
					CacheBytes:  1100, // trailing 3 x 180B entries hot; leading entries cold
					PoolDepth:   2,
					FS:          lfs,
				})
				if err != nil {
					failErr = fmt.Errorf("open: %w", err)
					return
				}
				st.seg.readPins.mu.Lock()
				st.seg.readPins.maxFiles = 2
				st.seg.readPins.mu.Unlock()

				mkPay := func(idx byte) []byte {
					b := make([]byte, 180)
					b[0], b[len(b)-1] = idx, idx^0x5a
					return b
				}
				for i := uint64(1); i <= 5; i++ {
					if err := st.Append(1, []Entry{ent(i, 1, mkPay(byte(i)))}, nil, Durable); err != nil {
						_ = st.Close()
						failErr = fmt.Errorf("seed %d: %w", i, err)
						return
					}
				}

				start := make(chan struct{})
				done := make(chan struct{}, 3)
				var (
					scanCnt  int
					scanErr  error
					readEnts []Entry
					readErr  error
					writeErr error
				)
				go func() {
					<-start
					scanErr = st.ScanLive(context.Background(), func(_ uint64, ents []Entry) error {
						scanCnt += len(ents)
						return nil
					})
					done <- struct{}{}
				}()
				go func() {
					<-start
					// Clamped cold+hot read (maxBytes=410 accepts at most 2 x 201B entries).
					readEnts, readErr = st.Entries(1, 1, 6, 410)
					done <- struct{}{}
				}()
				go func() {
					<-start
					if ferr := st.SetFloor(1, 2, nil); ferr != nil {
						writeErr = ferr
					} else {
						writeErr = st.Append(1, []Entry{ent(6, 2, mkPay(6))}, nil, Durable)
					}
					done <- struct{}{}
				}()

				close(start)
				<-done
				<-done
				<-done

				m := st.Metrics()
				idleFDs := lfs.liveOpen.Load()
				closeErr := st.Close()
				postCloseFDs := lfs.liveOpen.Load()
				if scanErr != nil || writeErr != nil || closeErr != nil {
					failErr = fmt.Errorf("scanErr=%v writeErr=%v closeErr=%v", scanErr, writeErr, closeErr)
					return
				}
				if idleFDs > 2 || postCloseFDs != 0 {
					failErr = fmt.Errorf("read FD bound violated: idle=%d (want <=2) postClose=%d (want 0)", idleFDs, postCloseFDs)
					return
				}
				if m.CacheBytes < 0 || m.CacheBytes > m.CacheBudget {
					failErr = fmt.Errorf("cache budget violated: %d > %d", m.CacheBytes, m.CacheBudget)
					return
				}
				if scanCnt < 3 || scanCnt > 6 {
					failErr = fmt.Errorf("unexpected ScanLive count %d", scanCnt)
					return
				}
				switch {
				case errors.Is(readErr, ErrCompacted):
					classes["floor-before-read"]++
				case readErr == nil:
					if len(readEnts) != 2 || readEnts[0].Index != 1 || readEnts[1].Index != 2 {
						failErr = fmt.Errorf("unexpected clamped Entries: %+v", readEnts)
						return
					}
					classes["read-before-floor"]++
				default:
					failErr = fmt.Errorf("unexpected Entries err: %v", readErr)
				}
			})
		})
		return failErr
	}
	res := simulation.ExploreWith(seed, simulation.ExploreOptions{Mode: simulation.DPOR, MaxSchedules: 400}, sut)
	sweepReport(t, seed, res, classes, []string{"floor-before-read", "read-before-floor"})
}
