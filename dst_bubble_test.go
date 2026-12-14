//go:build dst

package wal

// The DST bubble tier: the REAL store — real osFS through the FS seam,
// real wave/pipe flusher goroutines, real preallocation (fallocate),
// real fdatasync barriers — runs inside a godst simulation bubble, where
// goroutine scheduling is a deterministic function of the seed and
// CrashHost tears the filesystem to its fsync'd durable image
// (optionally page-torn under CrashTear). This explores what the
// seam-level crash harness (crash_test.go) cannot: the product
// space of GOROUTINE SCHEDULES × crash points — a crash landing inside a
// specific interleaving of wave leaders, the pipe flusher, the spare
// creator, rotation, and cross-stream reclamation.
//
// The oracle is crashsched's ackedState, adapted to concurrency: each
// stream's worker publishes, via atomics (never a lock a dying goroutine
// could hold), the acked oracle AFTER each store call returns and the
// candidate BEFORE it starts — so at any crash instant the recovered
// store must match, per stream, either everything acked or acked plus
// the one in-flight call (the same two-candidate rule the seam harness
// uses, applied per stream because cross-stream order is not part of the
// store contract).
//
// Requires the godst toolchain:
//
//	GOROOT=<godst> <godst>/bin/go test -tags dst -run TestDSTBubble ./wal/
//
// Sensitivity is pinned in-suite: the UnsafeNoFsync arm runs the same
// leg over a store that elides every flush and REQUIRES the oracle
// check to fail — the missing-fsync class, detected against the real
// flushers rather than a seam model.

import (
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/simulation"
	"time"
)

const bubbleStreams = 3

// bubbleOracle is one stream's published oracle state.
type bubbleOracle struct {
	acked    atomic.Pointer[ackedState]
	inflight atomic.Pointer[ackedState]
	done     atomic.Bool
}

// bubbleWorkload spawns one worker per stream inside the current
// process, each driving its stream through appends with cell churn
// (word-0 bumps, lazy word-2 advances), a rewind at a higher epoch,
// floor raises, and — for stream 2 — removal and same-ID recreation.
// Publication protocol per op: inflight ← candidate, call, acked ←
// candidate, inflight ← nil.
func bubbleWorkload(t *testing.T, st *Store, oracles *[bubbleStreams + 1]bubbleOracle, opsPerStream int) {
	t.Helper()
	for g := uint64(1); g <= bubbleStreams; g++ {
		go func(g uint64) {
			ora := newAckedState()
			bo := &oracles[g]
			step := func(f func() error, apply func(*ackedState)) {
				cand := ora.clone()
				apply(cand)
				bo.inflight.Store(cand)
				if err := f(); err != nil {
					t.Errorf("s%d op: %v", g, err)
					bo.done.Store(true)
					return
				}
				ora = cand
				bo.acked.Store(cand)
				bo.inflight.Store(nil)
			}
			next, w0, w1 := uint64(0), uint64(2), uint64(1)
			sealed := false
			for i := 0; i < opsPerStream; i++ {
				// Arrival jitter between ops (rand is seed-deterministic
				// in-bubble); the LATENCY pressure lives in the disk itself
				// (SlowDisk, set in bubbleRun) — the store fsyncs under its
				// own mutex, as real databases do, and peers parked on that
				// mutex do not freeze virtual time (in-bubble mutex waits
				// are durable). Waves form the way they do on hardware:
				// appenders pile onto a leader mid-fsync.
				time.Sleep(time.Duration(50+rand.IntN(400)) * time.Microsecond)
				if sealed {
					continue // fenced: drained, nothing more to do
				}
				switch {
				case g == 3 && i == opsPerStream*3/4:
					// Seal late in the run: the fence's record, flush, and
					// the other streams' post-seal churn cross crash points.
					step(func() error { return st.Seal(g) },
						func(a *ackedState) { a.applySeal(g) })
					sealed = true
				case g == 2 && i == opsPerStream/2:
					step(func() error { return st.Remove(g) },
						func(a *ackedState) { a.applyRemove(g) })
					next, w0, w1 = 0, 1, 0
				case i%6 == 5:
					// Lazy word-2 advance: rides unsynced, legally lossy.
					cell := cellOf(w0, w1, next)
					step(func() error { return st.Append(g, nil, cell, Lazy) },
						func(a *ackedState) { a.applyAppend(g, nil, cell, Lazy) })
				case i%9 == 8 && next > 3:
					idx := next - 2
					fm := []byte{0xFB, byte(g), byte(idx)}
					step(func() error { return st.SetFloor(g, idx, fm) },
						func(a *ackedState) { a.applyFloor(g, idx, fm) })
				case i%7 == 6 && next > 2:
					// Rewind at a higher epoch.
					w0++
					ents := []Entry{
						ent(next-1, w0, []byte{9, byte(g)}),
						ent(next, w0, []byte{8, byte(g)}),
					}
					cell := cellOf(w0, w1, next-2)
					step(func() error { return st.Append(g, ents, cell, Durable) },
						func(a *ackedState) { a.applyAppend(g, ents, cell, Durable) })
				default:
					if i%5 == 4 {
						w0++
					}
					next++
					ents := []Entry{
						ent(next, w0, []byte{byte(g), byte(next), byte(next >> 8), byte(w0)}),
					}
					cell := cellOf(w0, w1, next-1)
					step(func() error { return st.Append(g, ents, cell, Durable) },
						func(a *ackedState) { a.applyAppend(g, ents, cell, Durable) })
				}
			}
			bo.done.Store(true)
		}(g)
	}
}

// bubbleVerify checks the recovered store per stream against the
// two-candidate rule and returns a determinism digest of the recovered
// state. A nil acked snapshot means the crash beat the stream's first
// completed op: the empty oracle, with the first op as the in-flight
// candidate, covers it.
func bubbleVerify(st *Store, oracles *[bubbleStreams + 1]bubbleOracle) (string, error) {
	digest := ""
	for g := uint64(1); g <= bubbleStreams; g++ {
		acked := oracles[g].acked.Load()
		if acked == nil {
			acked = newAckedState()
		}
		errA := acked.matches(st, []uint64{g})
		if errA != nil {
			inflight := oracles[g].inflight.Load()
			if inflight == nil {
				return "", fmt.Errorf("s%d diverges from acked (no in-flight op): %v", g, errA)
			}
			errB := inflight.matches(st, []uint64{g})
			if errB != nil {
				// Third candidate — the durability model's split-cell
				// clause (§4.3): the in-flight op's CELL without its
				// entries. The op's own record carries both indivisibly,
				// but the store allocates the cell revision BEFORE the
				// record is written, and a concurrent cross-stream
				// pin-refresh (floor-raise-triggered) may read and durably
				// re-emit exactly that in-flight cell — the racing pair
				// the revision scheme exists to make replay-safe.
				// Entries-without-cell stays unrepresentable (one record,
				// one digest).
				if igr, ok := inflight.streams[g]; ok && igr.hasCell {
					candC := acked.clone()
					cgr := candC.stream(g)
					cgr.cell.Words[0], cgr.cell.Words[1] = igr.cell.Words[0], igr.cell.Words[1]
					cgr.hasCell = true
					cgr.removed = false // a re-emitted cell implies the stream lives
					if igr.cell.Words[2] > cgr.cell.Words[2] {
						cgr.cell.Words[2] = igr.cell.Words[2]
					}
					if igr.cell.Words[2] < cgr.durW2 {
						// The refresh copy carries the in-flight word 2,
						// which a rewind may set BELOW the acked durable
						// one — and as the highest revision it wins replay.
						cgr.durW2 = igr.cell.Words[2]
					}
					// Residue, accepted: a semantic replay bug that applied
					// the LAST record's cell while dropping that same
					// record's entries would also land inside this
					// candidate, as would a torn cell mixing in-flight
					// words 0/1 with an in-corridor word 2. Framing-level
					// splits cannot (one payload, one digest).
					if errC := candC.matches(st, []uint64{g}); errC == nil {
						errB = nil
					}
				}
			}
			if errB != nil {
				return "", fmt.Errorf("s%d matches neither candidate (nor the split-cell third):\n acked: %v\n +inflight: %v", g, errA, errB)
			}
		}
		first, _ := st.First(g)
		last, _ := st.Last(g)
		cell, hasCell, _ := st.CellOf(g)
		digest += fmt.Sprintf("s%d:%d-%d,cell=%v:%d.%d.%d;", g, first, last, hasCell, cell.Words[0], cell.Words[1], cell.Words[2])
		if last >= first {
			ents, err := st.Entries(g, first, last+1, 1<<30)
			if err != nil {
				return "", fmt.Errorf("s%d entries for digest: %v", g, err)
			}
			for _, e := range ents {
				digest += fmt.Sprintf("%d.%d.%x,", e.Index, e.Epoch, e.Payload)
			}
		}
	}
	return digest, nil
}

// bubbleRun executes one schedule×crash experiment. Schedule pressure
// comes from real disk latency (SlowDisk on the store's fsync-under-
// mutex paths) plus the workload's arrival jitter: without SOME
// virtual-time stagger the cooperative scheduler lets each worker run
// its whole loop unblocked — the workload serializes, no wave ever
// forms, and every crash lands after completion (the vacuous sweep the
// diversity guard in TestDSTBubbleCrashSchedules exists to catch). With
// both, workers' store calls overlap inside the flush windows, and the
// crash — after crashDelay of VIRTUAL time — lands inside those
// interleavings; seed × crashDelay spans the schedule × crash-point
// product.
//
// Returns the recovered state's digest. A verification failure fails t;
// under expectLoss (the UnsafeNoFsync sensitivity arm) a PASSING
// verification fails t instead.
func bubbleRun(t *testing.T, seed uint64, o Options, tear bool, crashDelay time.Duration, expectLoss bool) string {
	t.Helper()
	var oracles [bubbleStreams + 1]bubbleOracle
	var digest string
	simulation.RunWith(seed, simulation.Options{CrashTear: tear}, func() {
		simulation.Host("db", func() {
			go simulation.Process("wal", func() {
				st, err := Open(context.Background(), "/wal", o)
				if err != nil {
					t.Errorf("open: %v", err)
					return
				}
				bubbleWorkload(t, st, &oracles, 40)
				select {}
			})
			for range 30 {
				runtime.Gosched()
			}
		})
		// Real disk latency on the store's own fsync-under-mutex paths.
		// Set after the spawn heuristic, so how much of open's tail runs
		// slow varies by seed — deterministic, and absorbed by the
		// first-ack anchor below.
		simulation.SlowDisk("db", 200*time.Microsecond)

		// Anchor the crash delay at the FIRST published ack (polling on
		// the virtual clock — a busy yield loop would freeze the very time
		// the workers' jitter sleeps wait on): open cost then never eats
		// the sweep's earliest crash points, so the diversity guard's
		// schedule leg measures schedules, not open latency. Bail when
		// every worker is done without an ack (open failure, first-op
		// errors) — the t.Errorf is already on record and the recovery
		// phase fails loudly; hanging until the test timeout would not.
		for {
			anyAcked, allDone := false, true
			for g := uint64(1); g <= bubbleStreams; g++ {
				anyAcked = anyAcked || oracles[g].acked.Load() != nil
				allDone = allDone && oracles[g].done.Load()
			}
			if anyAcked || allDone {
				break
			}
			time.Sleep(100 * time.Microsecond)
		}
		if expectLoss {
			// The sensitivity arm additionally needs enough acked state
			// that its loss is observable.
			for {
				a := oracles[1].acked.Load()
				if a != nil {
					if gr := a.streams[1]; gr != nil && gr.last() >= 3 {
						break
					}
				}
				time.Sleep(200 * time.Microsecond)
			}
		}
		time.Sleep(crashDelay)
		simulation.CrashHost("db")

		simulation.Host("db", func() {
			simulation.Process("recover", func() {
				st, err := Open(context.Background(), "/wal", Options{
					SegmentSize:   o.SegmentSize,
					CacheBytes:    -1,
					EncryptionKey: o.EncryptionKey,
				})
				if err != nil {
					t.Errorf("reopen after crash: %v", err)
					return
				}
				defer func() { _ = st.Close() }()
				d, err := bubbleVerify(st, &oracles)
				switch {
				case expectLoss && err == nil:
					t.Errorf("seed %d delay %v: UnsafeNoFsync store recovered every acked write — the leg lost its missing-fsync sensitivity", seed, crashDelay)
				case !expectLoss && err != nil:
					t.Errorf("seed %d delay %v: %v", seed, crashDelay, err)
				}
				digest = d
			})
		})
	})
	return digest
}

// TestDSTBubbleCrashSchedules: the schedule × crash-point sweep over the
// real store, wave and pipe+prewarm, all-or-nothing and page-torn
// restores. Every recovered state must satisfy the per-stream
// two-candidate acked rule.
func TestDSTBubbleCrashSchedules(t *testing.T) {
	for name, o := range map[string]Options{
		"wave":                   {SegmentSize: 4096, CacheBytes: -1},
		"pipe+prewarm":           {SegmentSize: 4096, CacheBytes: -1, Pipe: true, Prewarm: true},
		"encrypted-pipe+prewarm": {SegmentSize: 8192, CacheBytes: -1, Pipe: true, Prewarm: true, EncryptionKey: testEncKey(0xaa)},
	} {
		t.Run(name, func(t *testing.T) {
			digests := map[string]int{}
			earlySeeds := map[string]int{}
			for _, tear := range []bool{false, true} {
				for seed := uint64(1); seed <= 5; seed++ {
					for _, delay := range []time.Duration{
						2 * time.Millisecond, 8 * time.Millisecond,
						25 * time.Millisecond, 80 * time.Millisecond,
						400 * time.Millisecond,
					} {
						d := bubbleRun(t, seed, o, tear, delay, false)
						digests[d]++
						if delay <= 8*time.Millisecond && !tear {
							earlySeeds[d]++ // two earliest delays: the schedule-axis sample
						}
					}
				}
			}
			// No silent caps, both axes: a sweep whose every crash recovers
			// the same state never landed mid-schedule (crash-point axis),
			// and a fixed EARLY delay whose every seed recovers the same
			// state has serialized workers — crash-point variety alone would
			// mask it (schedule axis).
			if len(digests) < 5 {
				t.Fatalf("sweep recovered only %d distinct states over 50 runs — the crash grid is not exploring the schedule (recalibrate delays)", len(digests))
			}
			if len(earlySeeds) < 3 {
				t.Fatalf("the two earliest crash delays recovered only %d distinct states across seeds — schedules are not varying (jitter or latency regressed?)", len(earlySeeds))
			}
			t.Logf("sweep: %d distinct recovered states over 50 runs (%d across seeds at the two earliest delays)", len(digests), len(earlySeeds))
		})
	}
}

// TestDSTBubbleDeterminism: the same seed replays to a bit-identical
// recovered state — the trace-determinism pin for the whole leg (any
// nondeterminism in the store's goroutines, the bubble's scheduling, or
// the tear draws would diverge the digest).
func TestDSTBubbleDeterminism(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{name: "plain", opts: Options{SegmentSize: 4096, CacheBytes: -1, Pipe: true, Prewarm: true}},
		{name: "encrypted", opts: Options{SegmentSize: 8192, CacheBytes: -1, Pipe: true, Prewarm: true, EncryptionKey: testEncKey(0xab)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := bubbleRun(t, 11, tc.opts, true, 20*time.Millisecond, false)
			b := bubbleRun(t, 11, tc.opts, true, 20*time.Millisecond, false)
			if a != b {
				t.Fatalf("same seed recovered different states:\n a: %s\n b: %s", a, b)
			}
			if c := bubbleRun(t, 12, tc.opts, true, 20*time.Millisecond, false); c == a && a != "" {
				t.Logf("note: seeds 11 and 12 recovered identical states (legal, but check the sweep is exploring)")
			}
		})
	}
}

// TestDSTBubbleMissingFsyncDetected: the leg's sensitivity pin. A store
// that elides every flush (UnsafeNoFsync) must FAIL the oracle check
// after a crash that follows acked writes — the missing-fsync mutation
// class, caught against the real flushers. If this arm ever passes
// verification, the leg has gone blind.
func TestDSTBubbleMissingFsyncDetected(t *testing.T) {
	bubbleRun(t, 21, Options{SegmentSize: 4096, CacheBytes: -1, UnsafeNoFsync: true}, false, 5*time.Millisecond, true)
}

// TestDSTBubbleCorruptionDetected: bit rot on a sealed segment must
// never be silently accepted. After a clean shutdown, every byte of the
// store is acked-durable; the reboot folds the injected flips into the
// platter, and the reopen (or the subsequent reads) must either refuse
// loudly or — when every flip landed in preallocated slack the records
// never occupied — recover the exact acked state. A successful open
// serving DIVERGENT data is the digest chain failing its one job.
func TestDSTBubbleCorruptionDetected(t *testing.T) {
	for _, tc := range []struct {
		name    string
		segSize int64
		key     []byte
	}{
		{name: "plain", segSize: 4096, key: nil},
		{name: "encrypted", segSize: 4096, key: testEncKey(0xac)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var oracles [bubbleStreams + 1]bubbleOracle
			sawRefusal := false
			simulation.RunWith(31, simulation.Options{}, func() {
				simulation.Host("db", func() {
					go simulation.Process("wal", func() {
						st, err := Open(context.Background(), "/wal", Options{SegmentSize: tc.segSize, CacheBytes: -1, EncryptionKey: tc.key})
						if err != nil {
							t.Errorf("open: %v", err)
							return
						}
						bubbleWorkload(t, st, &oracles, 40)
						// Poll on the virtual clock: a Gosched spin would keep this
						// goroutine runnable and freeze the very time the workers'
						// jitter sleeps wait on.
						for g := uint64(1); g <= bubbleStreams; g++ {
							for !oracles[g].done.Load() {
								time.Sleep(time.Millisecond)
							}
						}
						if err := st.Close(); err != nil {
							t.Errorf("close: %v", err)
						}
						oracles[0].done.Store(true) // workload complete, store closed
						select {}
					})
					for !oracles[0].done.Load() {
						time.Sleep(time.Millisecond)
					}
				})

				// Rot a spread of bits across the earliest segment — the one whose
				// records are all acked and cold.
				var target string
				simulation.Host("db", func() {
					segs, err := filepath.Glob("/wal/*.seg")
					if err != nil || len(segs) < 2 {
						t.Fatalf("need at least one sealed segment to corrupt, got %d (err=%v)", len(segs), err)
					}
					target = segs[0]
				})
				for i := 0; i < 64; i++ {
					simulation.CorruptFile("db", target)
				}
				simulation.CrashHost("db")

				simulation.Host("db", func() {
					simulation.Process("recover", func() {
						st, err := Open(context.Background(), "/wal", Options{SegmentSize: tc.segSize, CacheBytes: -1, EncryptionKey: tc.key})
						if err != nil {
							sawRefusal = true // loud refusal at replay: the digest chain caught it
							return
						}
						defer func() { _ = st.Close() }()
						if _, err := bubbleVerify(st, &oracles); err != nil {
							t.Errorf("corrupted store opened and served divergent state: %v", err)
						}
					})
				})
			})
			if sawRefusal {
				t.Logf("corruption refused at reopen (digest chain)")
			}
		})
	}
}

// TestDSTBubblePipeWaitersNoSpin: pipe mode with a LONG batching window
// and tightly-packed appenders — the shape that makes several sync
// waiters coexist while the flusher sits in its window timer. The store
// must stay quiescent-schedulable through it (the bubble's wedge
// detector fires on a virtual-time freeze; on real hardware the same
// shape is a CPU-burning spin masked by wall-clock timers). The run
// completing AT ALL is the assertion; the oracle check rides along.
func TestDSTBubblePipeWaitersNoSpin(t *testing.T) {
	o := Options{
		SegmentSize: 4096, CacheBytes: -1,
		Pipe: true, SyncWindow: 5 * time.Millisecond,
	}
	var oracles [bubbleStreams + 1]bubbleOracle
	simulation.RunWith(41, simulation.Options{}, func() {
		simulation.Host("db", func() {
			simulation.SlowDisk("db", 200*time.Microsecond) // fsync-under-mutex on a slow disk: the pileup at full pressure
			go simulation.Process("wal", func() {
				st, err := Open(context.Background(), "/wal", o)
				if err != nil {
					t.Errorf("open: %v", err)
					return
				}
				// All workers issue Durable entry appends back-to-back, so
				// sync waiters pile onto the flusher's 5ms window together.
				for g := uint64(1); g <= bubbleStreams; g++ {
					go func(g uint64) {
						ora := newAckedState()
						bo := &oracles[g]
						for n := uint64(1); n <= 12; n++ {
							ents := []Entry{ent(n, 2, []byte{byte(g), byte(n)})}
							cell := cellOf(2, 1, n-1)
							cand := ora.clone()
							cand.applyAppend(g, ents, cell, Durable)
							bo.inflight.Store(cand)
							if err := st.Append(g, ents, cell, Durable); err != nil {
								t.Errorf("s%d append %d: %v", g, n, err)
								return
							}
							ora = cand
							bo.acked.Store(cand)
							bo.inflight.Store(nil)
						}
						bo.done.Store(true)
					}(g)
				}
				select {}
			})
			for range 30 {
				runtime.Gosched()
			}
		})
		deadline := time.Now().Add(10 * time.Second)
		for {
			all := true
			for g := uint64(1); g <= bubbleStreams; g++ {
				all = all && oracles[g].done.Load()
			}
			if all {
				break
			}
			if time.Now().After(deadline) {
				t.Error("workload never completed on the virtual clock")
				break
			}
			time.Sleep(time.Millisecond)
		}
		simulation.CrashHost("db")
		simulation.Host("db", func() {
			simulation.Process("recover", func() {
				st, err := Open(context.Background(), "/wal", Options{SegmentSize: 4096, CacheBytes: -1})
				if err != nil {
					t.Errorf("reopen: %v", err)
					return
				}
				defer func() { _ = st.Close() }()
				if _, err := bubbleVerify(st, &oracles); err != nil {
					t.Errorf("recovered state: %v", err)
				}
			})
		})
	})
}

// TestDSTBubbleConfinedFSRootAndNestedCrashDurability exercises ConfinedFS
// over the godst simulated kernel filesystem across power-loss crashes
// (CrashTear false and true) for both direct (/data/wal) and nested
// (/data/a/b/wal) children beneath a caller-provisioned durable /data root.
func TestDSTBubbleConfinedFSRootAndNestedCrashDurability(t *testing.T) {
	for _, tear := range []bool{false, true} {
		for _, rel := range []string{"wal", filepath.Join("a", "b", "wal")} {
			storeDir := filepath.Join("/data", rel)
			t.Run(fmt.Sprintf("tear=%v/%s", tear, rel), func(t *testing.T) {
				simulation.RunWith(17, simulation.Options{CrashTear: tear}, func() {
					// Caller provisions durable /data root before confining the store.
					simulation.Host("db", func() {
						simulation.Process("provision-root", func() {
							if err := OSFS().MkdirAll("/data"); err != nil {
								t.Errorf("provision /data: %v", err)
								return
							}
							df, err := OSFS().OpenDir("/")
							if err != nil {
								t.Errorf("open /: %v", err)
								return
							}
							if err := df.Sync(); err != nil {
								_ = df.Close()
								t.Errorf("sync /: %v", err)
								return
							}
							_ = df.Close()
						})
					})
					simulation.CrashHost("db")

					// Open direct or nested store strictly through ConfinedFS("/data", OSFS()),
					// ack durable writes, then crash host immediately without Close().
					simulation.Host("db", func() {
						simulation.Process("wal-write", func() {
							cfs := ConfinedFS("/data", OSFS())
							st, err := Open(context.Background(), storeDir, Options{
								SegmentSize: 4096,
								CacheBytes:  -1,
								FS:          cfs,
							})
							if err != nil {
								t.Errorf("Open(%q): %v", storeDir, err)
								return
							}
							for i := uint64(1); i <= 8; i++ {
								if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 256))}, cellOf(1, 1, i), Durable); err != nil {
									t.Errorf("Append(%d): %v", i, err)
									return
								}
							}
						})
					})
					simulation.CrashHost("db")

					simulation.Host("db", func() {
						simulation.Process("recover", func() {
							cfs := ConfinedFS("/data", OSFS())
							sum, err := Inspect(context.Background(), storeDir, Options{FS: cfs})
							if err != nil {
								t.Errorf("Inspect(%q) after crash: %v", storeDir, err)
								return
							}
							if ss := sum.Streams[1]; ss.Last != 8 || !ss.HasCell || ss.Cell.Words[2] != 8 {
								t.Errorf("Inspect(%q) after crash = %+v, want Last=8 Words[2]=8", storeDir, ss)
								return
							}
							st, err := Open(context.Background(), storeDir, Options{
								SegmentSize: 4096,
								CacheBytes:  -1,
								FS:          cfs,
							})
							if err != nil {
								t.Errorf("Reopen(%q) after crash: %v", storeDir, err)
								return
							}
							defer func() { _ = st.Close() }()
							if last, err := st.Last(1); err != nil || last != 8 {
								t.Errorf("Last(1) after crash = (%d, %v), want (8, nil)", last, err)
							}
						})
					})
				})
			})
		}
	}
}

type bubblePipeStep struct {
	seq   uint64
	done  <-chan error
	acked bool
	state *ackedState
}

type bubblePipeSnapshot struct {
	steps []bubblePipeStep
}

type bubblePipeOracle struct {
	snap atomic.Pointer[bubblePipeSnapshot]
	done atomic.Bool
}

// TestDSTBubblePipelinedAsyncPrefixCrashSchedules exercises multi-stream
// pipelined AppendAsync workers (up to 4 concurrent outstanding submissions per
// stream, interleaved with rewinds, lazy cells, floor raises, removal +
// Install-above-1 recreation, and Seal) under godst CrashHost schedules and
// page tears, verifying REQ-wal-acked-durable ordered-prefix recovery covering
// at least all resolved completions and observed DurableSeq watermarks.
func TestDSTBubblePipelinedAsyncPrefixCrashSchedules(t *testing.T) {
	if testing.Short() {
		t.Skip("DST bubble crash sweep: off the -short path")
	}
	runOne := func(seed uint64, o Options, tear bool, delay time.Duration, expectLoss bool) error {
		var oracles [bubbleStreams + 1]bubblePipeOracle
		var maxDurSeq atomic.Uint64
		var verifyErr error

		simulation.RunWith(seed, simulation.Options{CrashTear: tear}, func() {
			simulation.Host("db", func() {
				go simulation.Process("wal", func() {
					st, err := Open(context.Background(), "/wal", o)
					if err != nil {
						t.Errorf("open: %v", err)
						return
					}
					for g := uint64(1); g <= bubbleStreams; g++ {
						go func(g uint64) {
							bo := &oracles[g]
							cur := newAckedState()
							steps := []bubblePipeStep{{acked: true, state: cur.clone()}}
							publish := func() {
								cp := make([]bubblePipeStep, len(steps))
								copy(cp, steps)
								bo.snap.Store(&bubblePipeSnapshot{steps: cp})
								if d := st.DurableSeq(); !st.Poisoned() {
									for {
										prev := maxDurSeq.Load()
										if d <= prev || maxDurSeq.CompareAndSwap(prev, d) {
											break
										}
									}
								}
							}
							publish()

							var inflight []int
							drainOldest := func(all bool) bool {
								for len(inflight) > 0 && (all || len(inflight) >= 4) {
									idx := inflight[0]
									inflight = inflight[1:]
									if err := <-steps[idx].done; err != nil {
										t.Errorf("s%d async step %d: %v", g, idx, err)
										bo.done.Store(true)
										return false
									}
									steps[idx].acked = true
									publish()
								}
								return true
							}

							next, epoch := uint64(0), uint64(1)
							for i := 0; i < 28; i++ {
								time.Sleep(time.Duration(40+rand.IntN(320)) * time.Microsecond)
								// Opportunistically record already-resolved channels
								// without blocking the pipeline.
								for len(inflight) > 0 && len(steps[inflight[0]].done) > 0 {
									idx := inflight[0]
									inflight = inflight[1:]
									if err := <-steps[idx].done; err != nil {
										t.Errorf("s%d async step %d: %v", g, idx, err)
										bo.done.Store(true)
										return
									}
									steps[idx].acked = true
									publish()
								}

								switch {
								case g == 3 && i == 24:
									if !drainOldest(true) {
										return
									}
									cand := cur.clone()
									cand.applySeal(g)
									steps = append(steps, bubblePipeStep{state: cand.clone()})
									publish()
									if err := st.Seal(g); err != nil {
										t.Errorf("s%d Seal: %v", g, err)
										bo.done.Store(true)
										return
									}
									cur = cand
									steps[len(steps)-1].acked = true
									publish()
									bo.done.Store(true)
									return

								case g == 2 && i == 12:
									if !drainOldest(true) {
										return
									}
									cand := cur.clone()
									cand.applyRemove(g)
									steps = append(steps, bubblePipeStep{state: cand.clone()})
									publish()
									if err := st.Remove(g); err != nil {
										t.Errorf("s%d Remove: %v", g, err)
										bo.done.Store(true)
										return
									}
									cur = cand
									steps[len(steps)-1].acked = true
									publish()

									// Restart above 1 via Install(4).
									epoch++
									cand2 := cur.clone()
									cand2.applyInstall(g, 4, epoch, []byte("inst4"))
									steps = append(steps, bubblePipeStep{state: cand2.clone()})
									publish()
									if err := st.Install(g, 4, epoch, []byte("inst4")); err != nil {
										t.Errorf("s%d Install: %v", g, err)
										bo.done.Store(true)
										return
									}
									cur = cand2
									steps[len(steps)-1].acked = true
									next = 4
									publish()

								case i%8 == 7 && next > cur.stream(g).floor+2:
									if !drainOldest(true) {
										return
									}
									fidx := next - 2
									fm := []byte{0xD7, byte(g), byte(fidx)}
									cand := cur.clone()
									cand.applyFloor(g, fidx, fm)
									steps = append(steps, bubblePipeStep{state: cand.clone()})
									publish()
									if err := st.SetFloor(g, fidx, fm); err != nil {
										t.Errorf("s%d SetFloor: %v", g, err)
										bo.done.Store(true)
										return
									}
									cur = cand
									steps[len(steps)-1].acked = true
									publish()

								case i%6 == 5:
									cell := cellOf(epoch, g, next)
									cand := cur.clone()
									cand.applyAppend(g, nil, cell, Lazy)
									steps = append(steps, bubblePipeStep{seq: ^uint64(0), state: cand.clone()})
									publish()
									if err := st.Append(g, nil, cell, Lazy); err != nil {
										t.Errorf("s%d Lazy: %v", g, err)
										bo.done.Store(true)
										return
									}
									cur = cand
									publish()

								default:
									if !drainOldest(false) {
										return
									}
									var ents []Entry
									var cell *Cell
									if i%7 == 6 && next > cur.stream(g).floor+1 {
										epoch++
										ents = []Entry{
											ent(next-1, epoch, []byte{0x91, byte(g), byte(i)}),
											ent(next, epoch, []byte{0x92, byte(g), byte(i)}),
										}
										cell = cellOf(epoch, g, next-2)
									} else {
										next++
										ents = []Entry{
											ent(next, epoch, []byte{byte(g), byte(next), byte(epoch), byte(i)}),
										}
										cell = cellOf(epoch, g, next-1)
									}
									cand := cur.clone()
									cand.applyAppend(g, ents, cell, Durable)
									// Publish pre-submit candidate before AppendAsync
									// in case CrashHost interrupts mid-submit.
									stepIdx := len(steps)
									steps = append(steps, bubblePipeStep{seq: ^uint64(0), state: cand.clone()})
									publish()
									seq, done, err := st.AppendAsync(g, ents, cell)
									if err != nil {
										t.Errorf("s%d AppendAsync: %v", g, err)
										bo.done.Store(true)
										return
									}
									cur = cand
									steps[stepIdx].seq = seq
									steps[stepIdx].done = done
									inflight = append(inflight, stepIdx)
									publish()
								}
							}
							_ = drainOldest(true)
							bo.done.Store(true)
						}(g)
					}
					select {}
				})
				for range 30 {
					runtime.Gosched()
				}
			})
			simulation.SlowDisk("db", 250*time.Microsecond)

			for {
				if maxDurSeq.Load() >= 3 {
					break
				}
				allDone := true
				for g := uint64(1); g <= bubbleStreams; g++ {
					allDone = allDone && oracles[g].done.Load()
				}
				if allDone {
					break
				}
				time.Sleep(100 * time.Microsecond)
			}
			time.Sleep(delay)
			simulation.CrashHost("db")

			simulation.Host("db", func() {
				simulation.Process("recover", func() {
					rec, err := Open(context.Background(), "/wal", Options{
						SegmentSize:   o.SegmentSize,
						CacheBytes:    -1,
						EncryptionKey: o.EncryptionKey,
					})
					if err != nil {
						verifyErr = fmt.Errorf("reopen after crash: %w", err)
						return
					}
					defer func() { _ = rec.Close() }()

					obsDur := maxDurSeq.Load()
					for g := uint64(1); g <= bubbleStreams; g++ {
						snap := oracles[g].snap.Load()
						if snap == nil || len(snap.steps) == 0 {
							continue
						}
						minIdx := 0
						for idx, sp := range snap.steps {
							resolvedNil := sp.done != nil && len(sp.done) > 0
							if sp.acked || resolvedNil || (sp.seq != 0 && sp.seq != ^uint64(0) && sp.seq <= obsDur) {
								minIdx = idx
							}
						}
						maxIdx := len(snap.steps) - 1
						matched := false
						for idx := minIdx; idx <= maxIdx; idx++ {
							if matchStreamReadOnly(rec, g, snap.steps[idx].state) == nil {
								matched = true
								break
							}
							if idx+1 <= maxIdx {
								if split := splitCellCandidate(snap.steps[idx].state, snap.steps[idx+1].state, g); split != nil {
									if matchStreamReadOnly(rec, g, split) == nil {
										matched = true
										break
									}
								}
							}
						}
						if !matched {
							verifyErr = fmt.Errorf("s%d (obsDur=%d) matched no prefix in [%d..%d]: minErr=%v maxErr=%v",
								g, obsDur, minIdx, maxIdx,
								matchStreamReadOnly(rec, g, snap.steps[minIdx].state),
								matchStreamReadOnly(rec, g, snap.steps[maxIdx].state))
							return
						}
					}
				})
			})
		})
		if expectLoss {
			return verifyErr
		}
		return verifyErr
	}

	for _, arm := range []struct {
		name string
		opts Options
	}{
		{"wave", Options{SegmentSize: 1024}},
		{"pipe+prewarm", Options{SegmentSize: 1024, Pipe: true, Prewarm: true}},
		{"encrypted-pipe+prewarm", Options{SegmentSize: 1024, Pipe: true, Prewarm: true, EncryptionKey: testEncKey(0x74)}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			for seed := uint64(1); seed <= 3; seed++ {
				for _, tear := range []bool{false, true} {
					for _, delay := range []time.Duration{400 * time.Microsecond, 1500 * time.Microsecond, 3200 * time.Microsecond} {
						if err := runOne(seed, arm.opts, tear, delay, false); err != nil {
							t.Fatalf("seed=%d tear=%v delay=%v: %v", seed, tear, delay, err)
						}
					}
				}
			}
		})
	}

	// Paired causal negative control: eliding device flushes (UnsafeNoFsync)
	// must violate the durable-prefix oracle on at least one crash point.
	t.Run("sensitivity-unsafe-nofsync", func(t *testing.T) {
		detected := false
		for seed := uint64(1); seed <= 4 && !detected; seed++ {
			for _, delay := range []time.Duration{600 * time.Microsecond, 1800 * time.Microsecond} {
				err := runOne(seed, Options{SegmentSize: 1024, Pipe: true, UnsafeNoFsync: true}, false, delay, true)
				if err != nil {
					detected = true
					break
				}
			}
		}
		if !detected {
			t.Fatal("pipelined bubble oracle failed to detect UnsafeNoFsync loss across crash schedules")
		}
	})
}
