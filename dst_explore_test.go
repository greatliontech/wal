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
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/simulation"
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
				// CacheBytes sized to hold the trailing 3 entries ([3, 4, 5]:
				// 3 * (21 + 180 + 96) = 891 <= 900) AND admit the 3-entry rewind
				// batch ([2, 3, 4]: 891 <= cacheAdmitLimit(900) == 900) into
				// entryCache, forcing Entries(1, 1, 5) across the cold [1, 2] ->
				// hot [3, 4] serveRange seam.
				opts := Options{
					SegmentSize: 16 << 10,
					CacheBytes:  900,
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
