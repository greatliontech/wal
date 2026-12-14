package wal

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"
)

func TestFaultDatasyncPoisons(t *testing.T) {
	// Both sync modes: in pipe mode the FLUSHER hits the fault inside
	// leadOneWave, must latch, wake the waiting appender with the error,
	// and exit so the poisoned Close's shutdown handoff completes.
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			ffs := newFaultFS()
			st := openFault(t, ffs, Options{SegmentSize: 1 << 20, Pipe: mode.pipe})
			if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable); err != nil {
				t.Fatalf("append: %v", err)
			}
			ffs.arm("datasync", func(string) error { return errInjected })
			err := st.Append(1, []Entry{ent(2, 1, []byte{2})}, cellOf(1, 1, 2), Durable)
			if !errors.Is(err, errInjected) {
				t.Fatalf("append returned %v, want the injected flush error", err)
			}
			ffs.arm("datasync", nil) // a LATER healthy flush must not unpoison
			assertPoisoned(t, st)
		})
	}
}

// The Seal retry trap (§8, REQ-wal-seal): a Seal whose covering flush failed
// leaves the seal set in MEMORY with a possibly-phantom record; the
// retry must return the latched cause — acking through the
// already-sealed fast path would vouch for a fence the crash image may
// not carry.
func TestFaultSealRetryStaysPoisoned(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 1 << 20})
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	ffs.arm("datasync", func(string) error { return errInjected })
	if err := st.Seal(1); !errors.Is(err, errInjected) {
		t.Fatalf("seal returned %v, want the injected flush error", err)
	}
	ffs.arm("datasync", nil) // the fault clears; the latch must not
	if err := st.Seal(1); !errors.Is(err, errInjected) {
		t.Fatalf("seal retry acked through the already-sealed fast path: %v", err)
	}
	assertPoisoned(t, st)
}

func TestFaultWriteAtPoisons(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 1 << 20})
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	ffs.arm("writeat", func(name string) error {
		if strings.HasSuffix(name, ".seg") {
			return errInjected
		}
		return nil
	})
	err := st.Append(1, []Entry{ent(2, 1, []byte{2})}, cellOf(1, 1, 2), Durable)
	if !errors.Is(err, errInjected) {
		t.Fatalf("append returned %v, want the injected write error", err)
	}
	ffs.arm("writeat", nil)
	assertPoisoned(t, st)
}

// UnsafeNoFsync elides flushes but write errors STILL poison
// (docs/specs/wal.md §4.4).
func TestFaultWriteErrorPoisonsUnderUnsafeNoFsync(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 1 << 20, UnsafeNoFsync: true})
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	ffs.arm("writeat", func(name string) error {
		if strings.HasSuffix(name, ".seg") {
			return errInjected
		}
		return nil
	})
	err := st.Append(1, []Entry{ent(2, 1, []byte{2})}, cellOf(1, 1, 2), Durable)
	if !errors.Is(err, errInjected) {
		t.Fatalf("append returned %v, want the injected write error", err)
	}
	ffs.arm("writeat", nil)
	assertPoisoned(t, st)
}

// The post-seal rotation failure class (fallocate ENOSPC is the realistic
// trigger): the old fd is sealed and closed, so without poison, waiters
// would retry a closed handle forever.
func TestFaultFallocatePoisons(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 256, PoolDepth: 1})
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	ffs.arm("fallocate", func(string) error { return errInjected })
	// Append until a rotation is forced (fresh create path; pool empty).
	var err error
	for i := uint64(2); i < 64 && err == nil; i++ {
		err = st.Append(1, []Entry{ent(i, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, i), Durable)
	}
	if !errors.Is(err, errInjected) {
		t.Fatalf("rotation never hit the injected fallocate: %v", err)
	}
	ffs.arm("fallocate", nil)
	assertPoisoned(t, st)
}

// Dirent durability failure at rotation: a segment whose create never
// persisted would be a lost suffix — the dir fsync must gate service and
// its failure must poison.
func TestFaultDirSyncPoisons(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 256})
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	ffs.arm("sync", func(string) error { return errInjected })
	var err error
	for i := uint64(2); i < 64 && err == nil; i++ {
		err = st.Append(1, []Entry{ent(i, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, i), Durable)
	}
	if !errors.Is(err, errInjected) {
		t.Fatalf("rotation never hit the injected dir fsync: %v", err)
	}
	ffs.arm("sync", nil)
	assertPoisoned(t, st)
}

// The non-latching arm of §8/REQ-wal-poison-latch and §9/REQ-wal-metrics:
// post-commit reclamation renames into .pool and .seg removes are NOT on the
// append path — neither immediate nor deferred cleanup failures fail a
// committed SetFloor, Install, or Remove or latch the store. Completed prefixes
// of an interrupted batch are still directory-synced, failures surface through
// Metrics (ReclaimFailures, ReclaimErrorActive, LastReclaimError), a subsequent
// pass retries and clears ReclaimErrorActive while retaining ReclaimFailures
// and LastReclaimError (including after Close), and a directory Sync failure on
// a partial batch DOES poison under §8.
func TestReclamationErrorDoesNotLatch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		poolDepth int
		op        string
		failAt    int32 // which cleanup op of the pass fails (0-based)
	}{
		{"first-rename", 4, "rename", 0},
		{"mid-batch-rename", 4, "rename", 1},
		{"first-remove", -1, "remove", 0},
		{"mid-batch-remove", -1, "remove", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			ffs := newFaultFS()
			opts := Options{SegmentSize: 320, PoolDepth: tc.poolDepth, FS: ffs}
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = st.Close() }()
			next := uint64(1)
			appendOne := func() {
				if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
					t.Fatalf("append: %v", err)
				}
				next++
			}
			for i := 0; i < 40; i++ {
				appendOne()
			}
			var cleanupOps atomic.Int32
			var dirSyncs atomic.Int32
			st.seg.reclaimGate = func() {
				ffs.arm("sync", func(name string) error {
					if filepath.Clean(name) == filepath.Clean(dir) {
						dirSyncs.Add(1)
					}
					return nil
				})
			}
			ffs.arm(tc.op, func(name string) error {
				isCleanup := (tc.op == "rename" && strings.HasSuffix(name, ".pool")) ||
					(tc.op == "remove" && strings.HasSuffix(name, ".seg"))
				if isCleanup && cleanupOps.Add(1)-1 == tc.failAt {
					return errInjected
				}
				return nil
			})
			if err := st.SetFloor(1, next-2, []byte("committed")); err != nil {
				t.Fatalf("committed SetFloor returned post-commit cleanup error: %v", err)
			}
			st.seg.reclaimGate = nil
			if fired := cleanupOps.Load(); fired != tc.failAt+1 {
				t.Fatalf("pass attempted %d cleanup ops, want %d", fired, tc.failAt+1)
			}
			wantDirSyncs := int32(0)
			if tc.failAt > 0 {
				wantDirSyncs = 1
			}
			if gotSyncs := dirSyncs.Load(); gotSyncs != wantDirSyncs {
				t.Fatalf("dir Sync calls during partial cleanup = %d, want %d", gotSyncs, wantDirSyncs)
			}
			ffs.arm(tc.op, nil)
			ffs.arm("sync", nil)

			m := st.Metrics()
			if m.Poisoned {
				t.Fatal("a reclamation cleanup error latched the store")
			}
			if m.ReclaimFailures != 1 || !m.ReclaimErrorActive || !errors.Is(m.LastReclaimError, errInjected) {
				t.Fatalf("Metrics after failed cleanup = (failures=%d active=%v err=%v), want (1, true, %v)",
					m.ReclaimFailures, m.ReclaimErrorActive, m.LastReclaimError, errInjected)
			}

			// Retry on the next reclamation pass: clears ReclaimErrorActive while
			// retaining ReclaimFailures and LastReclaimError.
			appendOne()
			if err := st.SetFloor(1, next-2, []byte("retried")); err != nil {
				t.Fatalf("retried reclamation pass failed: %v", err)
			}
			mAfter := st.Metrics()
			if mAfter.Poisoned || mAfter.ReclaimFailures != 1 || mAfter.ReclaimErrorActive || !errors.Is(mAfter.LastReclaimError, errInjected) {
				t.Fatalf("Metrics after successful retry = (poison=%v failures=%d active=%v err=%v), want (false, 1, false, %v)",
					mAfter.Poisoned, mAfter.ReclaimFailures, mAfter.ReclaimErrorActive, mAfter.LastReclaimError, errInjected)
			}
			if last, err := st.Last(1); err != nil || last != next-1 {
				t.Fatalf("Last after retry: got (%d,%v) want %d", last, err, next-1)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			// Metrics remain readable after Close with lifetime count and cause intact.
			mClosed := st.Metrics()
			if mClosed.ReclaimFailures != 1 || mClosed.ReclaimErrorActive || !errors.Is(mClosed.LastReclaimError, errInjected) {
				t.Fatalf("Metrics after Close = (failures=%d active=%v err=%v), want (1, false, %v)",
					mClosed.ReclaimFailures, mClosed.ReclaimErrorActive, mClosed.LastReclaimError, errInjected)
			}

			st2, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen after interrupted reclamation: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if last, _ := st2.Last(1); last != next-1 {
				t.Fatalf("Last after reopen: got %d want %d", last, next-1)
			}
			if meta, ok, merr := st2.FloorMeta(1); merr != nil || !ok || string(meta) != "retried" {
				t.Fatalf("FloorMeta after reopen = (%q, %v, %v), want retried", meta, ok, merr)
			}
		})
	}

	// Boundary pin: if a partial batch completes >= 1 rename/unlink before a
	// cleanup error AND the mandatory partial-batch directory Sync itself fails,
	// the directory Sync fault MUST still poison the store and surface to caller.
	t.Run("mid-batch-dir-sync-fault-poisons", func(t *testing.T) {
		dir := testStoreDir(t)
		ffs := newFaultFS()
		st, err := Open(context.Background(), dir, Options{SegmentSize: 320, PoolDepth: 4, FS: ffs})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()
		next := uint64(1)
		for i := 0; i < 30; i++ {
			if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, nil, Durable); err != nil {
				t.Fatalf("append: %v", err)
			}
			next++
		}
		errDirSync := errors.New("injected: partial-batch dir sync fault")
		var poolRenames atomic.Int32
		st.seg.reclaimGate = func() {
			ffs.arm("sync", func(name string) error {
				if filepath.Clean(name) == filepath.Clean(dir) {
					return errDirSync
				}
				return nil
			})
		}
		ffs.arm("rename", func(name string) error {
			if strings.HasSuffix(name, ".pool") && poolRenames.Add(1) == 2 {
				return errInjected
			}
			return nil
		})
		ferr := st.SetFloor(1, next-2, nil)
		if !errors.Is(ferr, errDirSync) {
			t.Fatalf("SetFloor on partial-batch dir Sync fault = %v, want %v", ferr, errDirSync)
		}
		if got := poolRenames.Load(); got != 2 {
			t.Fatalf("poolRenames = %d, want 2 (1 completed + 1 failed before dir Sync)", got)
		}
		m := st.Metrics()
		if !m.Poisoned || !errors.Is(m.PoisonCause, errDirSync) {
			t.Fatalf("store did not poison with dir Sync cause: %+v", m)
		}
		if m.ReclaimFailures != 1 || !m.ReclaimErrorActive || !errors.Is(m.LastReclaimError, errInjected) {
			t.Fatalf("cleanup failure telemetry lost alongside dir Sync poison: %+v", m)
		}
	})

	// Concurrency pin: a Remove/SetFloor that observed len(s.sealed) == 0 in
	// Phase 1 and lost the CPU while another stream rotated Seg 1 -> Seg 2 and
	// failed Seg 1's .pool rename MUST NOT clobber ReclaimErrorActive on return.
	t.Run("concurrent-no-sealed-pass-does-not-clobber-active-error", func(t *testing.T) {
		dir := testStoreDir(t)
		ffs := newFaultFS()
		st, err := Open(context.Background(), dir, Options{SegmentSize: 512, PoolDepth: 4, FS: ffs})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		if err := st.Append(1, []Entry{ent(1, 1, []byte("s1"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		g1Parked := make(chan struct{})
		g1Release := make(chan struct{})
		var parked atomic.Bool
		st.seg.reclaimGate = func() {
			if parked.CompareAndSwap(false, true) {
				close(g1Parked)
				<-g1Release
			}
		}

		g1Done := make(chan error, 1)
		go func() {
			g1Done <- st.Remove(1)
		}()
		<-g1Parked

		// While G1 is parked after observing len(s.sealed) == 0, G2 rotates
		// Seg 1 -> Seg 2 and triggers a failed .pool rename on Seg 1.
		for i := uint64(1); i <= 2; i++ {
			if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 260))}, nil, Durable); err != nil {
				close(g1Release)
				t.Fatal(err)
			}
		}
		ffs.arm("rename", func(name string) error {
			if strings.HasSuffix(name, ".pool") {
				return errInjected
			}
			return nil
		})
		if err := st.SetFloor(2, 2, nil); err != nil {
			close(g1Release)
			t.Fatal(err)
		}
		if m := st.Metrics(); !m.ReclaimErrorActive || m.ReclaimFailures != 1 {
			close(g1Release)
			t.Fatalf("expected active reclaim error after G2 failed rename, got %+v", m)
		}

		close(g1Release)
		if rerr := <-g1Done; rerr != nil {
			t.Fatalf("G1 Remove(1): %v", rerr)
		}
		st.seg.reclaimGate = nil

		if m := st.Metrics(); !m.ReclaimErrorActive || m.ReclaimFailures != 1 || !errors.Is(m.LastReclaimError, errInjected) {
			t.Fatalf("G1 stale no-sealed pass clobbered ReclaimErrorActive: %+v", m)
		}

		// Healing and retrying clears ReclaimErrorActive cleanly.
		ffs.arm("rename", nil)
		if err := st.Remove(999); err != nil {
			t.Fatal(err)
		}
		if m := st.Metrics(); m.ReclaimErrorActive || m.ReclaimFailures != 1 || !errors.Is(m.LastReclaimError, errInjected) {
			t.Fatalf("Metrics after healed retry = %+v", m)
		}
	})
}

// Recycle-rename failure: the pool file could not be renamed into
// service mid-rotation — past the seal, so it must poison, not retry
// (docs/specs/wal.md §8's recycle-pool rename clause).
func TestFaultRecycleRenamePoisons(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 320})
	// Build a pool: append + floor raises until segments are reclaimed.
	next := uint64(1)
	for i := 0; i < 30; i++ {
		if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
		if i%5 == 4 && next > 3 {
			if err := st.SetFloor(1, next-2, nil); err != nil {
				t.Fatalf("setfloor: %v", err)
			}
		}
	}
	if st.Metrics().PoolDepth == 0 {
		t.Fatal("setup built no recycle pool")
	}
	ffs.arm("rename", func(name string) error {
		if strings.HasSuffix(name, ".seg") {
			return errInjected // the pool->active rename only
		}
		return nil
	})
	var err error
	for i := 0; i < 64 && err == nil; i++ {
		err = st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable)
		next++
	}
	if !errors.Is(err, errInjected) {
		t.Fatalf("rotation never hit the injected recycle rename: %v", err)
	}
	ffs.arm("rename", nil)
	assertPoisoned(t, st)
}

// The open-time ancestor-chain walk's two refusal kinds
// (docs/specs/wal.md §3's dir-chain durability; the walk's contract
// comment at open): a level that will not SYNC is EIO-class and
// refuses the open at ANY level; a level that will not OPEN above
// the first is permission-shaped and pre-existing — the walk stops
// there best-effort; the first level is strict for both.
func TestOpenAncestorChainRefusals(t *testing.T) {
	mk := func(t *testing.T) (string, string) {
		base := testStoreDir(t)
		dir := filepath.Join(base, "a", "b", "store")
		return base, dir
	}

	// Strict: the first level's own parent refuses to sync — EIO
	// class, refused at open.
	base, dir := mk(t)
	f := newFaultFS()
	f.arm("sync", func(name string) error {
		if name == filepath.Join(base, "a", "b") {
			return errors.New("injected: EIO on first-level dirsync")
		}
		return nil
	})
	if _, err := Open(context.Background(), dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("first-level dirsync fault: open = %v, want the injected refusal", err)
	}

	// Strict at ANY level: a higher ancestor that opened but will not
	// sync still refuses.
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("sync", func(name string) error {
		if name == base {
			return errors.New("injected: EIO on ancestor dirsync")
		}
		return nil
	})
	if _, err := Open(context.Background(), dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("ancestor dirsync fault: open = %v, want the injected refusal", err)
	}

	// Best-effort: an ancestor above the first level that will not
	// OPEN is permission-shaped — the walk stops there and the open
	// SUCCEEDS.
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("opendir", func(name string) error {
		if name == base {
			return errors.New("injected: EACCES-shaped ancestor")
		}
		return nil
	})
	st, err := Open(context.Background(), dir, Options{SegmentSize: 1 << 20, FS: f})
	if err != nil {
		t.Fatalf("unopenable ancestor above the first level must be best-effort: %v", err)
	}
	_ = st.Close()

	// Strict: the FIRST level failing to open refuses.
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("opendir", func(name string) error {
		if name == filepath.Join(base, "a", "b") {
			return errors.New("injected: first level unopenable")
		}
		return nil
	})
	if _, err := Open(context.Background(), dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("first-level open fault: open = %v, want the injected refusal", err)
	}

	// The close legs: strict at the first level, best-effort stop
	// above it.
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("close", func(name string) error {
		if name == filepath.Join(base, "a", "b") {
			return errors.New("injected: first-level close fault")
		}
		return nil
	})
	if _, err := Open(context.Background(), dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("first-level close fault: open = %v, want the injected refusal", err)
	}
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("close", func(name string) error {
		if name == filepath.Join(base, "a") {
			return errors.New("injected: ancestor close fault")
		}
		return nil
	})
	st, err = Open(context.Background(), dir, Options{SegmentSize: 1 << 20, FS: f})
	if err != nil {
		t.Fatalf("ancestor close fault above the first level must be best-effort: %v", err)
	}
	_ = st.Close()
}

// TestPoisonLatchScheduleProperty quantifies REQ-wal-poison-latch
// beyond the per-site suite: for ANY fault site (op kind × Nth
// occurrence, healing afterwards or not) under ANY legal op
// schedule, the first surfaced error latches — every later
// operation fails, reads included, Close returns the cause, and the
// store issues NO further effectful FS calls after the latch (a
// healed medium never unpoisons).
func TestPoisonLatchScheduleProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		kinds := []string{"writeat", "datasync", "sync", "fallocate", "create", "rename", "remove"}
		kind := rapid.SampledFrom(kinds).Draw(rt, "kind")
		nth := rapid.IntRange(1, 10).Draw(rt, "nth")
		heal := rapid.Bool().Draw(rt, "heal")
		poolDepth := rapid.SampledFrom([]int{-1, 0, 2}).Draw(rt, "poolDepth")

		ffs := newFaultFS()
		// Every effectful kind counts into one shared counter (the
		// post-latch freeze observes ALL effectful FS traffic, not
		// just the armed kind); only the armed kind injects.
		var calls atomic.Int64
		var armedCalls atomic.Int64
		var fired atomic.Bool
		for _, k := range kinds {
			k := k
			ffs.arm(k, func(string) error {
				calls.Add(1)
				if k != kind {
					return nil
				}
				c := armedCalls.Add(1)
				if int(c) < nth {
					return nil
				}
				if int(c) == nth {
					fired.Store(true)
					return errInjected
				}
				if heal {
					return nil // the medium healed; the latch must not
				}
				return errInjected
			})
		}

		dir := testStoreDir(t)
		defer func() { _ = removeAllRetry(dir) }()
		st, err := Open(context.Background(), dir, Options{SegmentSize: 512, PoolDepth: poolDepth, FS: ffs})
		if err != nil {
			// The fault fired inside Open itself: a refused open is the
			// latch's construction-time form.
			if !errors.Is(err, errInjected) {
				rt.Fatalf("open failed oddly: %v", err)
			}
			return
		}
		defer func() {
			if st != nil {
				_ = st.Close()
			}
		}()

		next := uint64(1)
		floor := uint64(0)
		latched := false
		var latchCalls int64
		steps := rapid.IntRange(4, 30).Draw(rt, "steps")
		for i := 0; i < steps; i++ {
			var opErr error
			ran := true
			switch rapid.IntRange(0, 3).Draw(rt, fmt.Sprintf("op%d", i)) {
			case 0, 1: // durable append
				opErr = st.Append(1, []Entry{ent(next, 1, []byte{byte(i), 1, 2, 3})}, cellOf(1, 1, next), Durable)
				if opErr == nil {
					next++
				}
			case 2: // legal floor advance
				if next > floor+2 {
					opErr = st.SetFloor(1, floor+1, nil)
					// When SetFloor commits (or even if a future fault latches
					// after First updated), verify the served floor never regresses.
					if f, ferr := st.First(1); ferr == nil && f > 0 {
						if f-1 < floor {
							rt.Fatalf("step %d: floor regressed: first=%d, model floor %d", i, f, floor)
						}
						floor = f - 1
					}
				} else {
					ran = false
				}
			case 3: // read
				if next > floor+1 {
					_, opErr = st.Entries(1, floor+1, next, 1<<20)
				} else {
					ran = false
				}
			}
			if !ran {
				continue
			}
			if !latched {
				if opErr != nil {
					if !errors.Is(opErr, errInjected) {
						rt.Fatalf("step %d: non-injected failure before any fault: %v", i, opErr)
					}
					// Post-commit reclamation renames/removes never return an
					// error from a committed write (they report via Metrics), so
					// EVERY surfaced operational error here MUST latch poison.
					m := st.Metrics()
					if !m.Poisoned {
						rt.Fatalf("step %d: a %s fault surfaced (%v) without latching", i, kind, opErr)
					}
					if !errors.Is(m.PoisonCause, errInjected) {
						rt.Fatalf("step %d: latched a mangled cause: %+v", i, m)
					}
					latched = true
					latchCalls = calls.Load()
				}
			} else {
				if opErr == nil {
					rt.Fatalf("step %d: operation succeeded past the latch", i)
				}
			}
		}
		if latched {
			if !fired.Load() {
				rt.Fatal("latched without the injection firing")
			}
			if got := calls.Load(); got > latchCalls {
				rt.Fatalf("effectful FS calls after the latch: %d -> %d", latchCalls, got)
			}
			err := st.Close()
			st = nil
			if !errors.Is(err, errInjected) {
				rt.Fatalf("poisoned Close returned %v, want the latched cause", err)
			}
		} else {
			preCloseFired := fired.Load()
			if preCloseFired {
				m := st.Metrics()
				if (kind != "rename" && kind != "remove") || m.Poisoned || m.ReclaimFailures <= 0 || !errors.Is(m.LastReclaimError, errInjected) {
					rt.Fatalf("fault fired without latching on kind=%s: metrics=%+v", kind, m)
				}
				if !heal && !m.ReclaimErrorActive {
					rt.Fatalf("persistent %s cleanup fault cleared ReclaimErrorActive prematurely: %+v", kind, m)
				}
			}
			// A fault first surfacing inside Close's flush returns the
			// cause; closed is terminal either way, so no latch claim
			// rides it.
			err := st.Close()
			if preCloseFired {
				mClosed := st.Metrics()
				if mClosed.ReclaimFailures <= 0 || !errors.Is(mClosed.LastReclaimError, errInjected) {
					rt.Fatalf("post-Close Metrics dropped cleanup failure history: %+v", mClosed)
				}
			}
			st = nil
			if err != nil && !errors.Is(err, errInjected) {
				rt.Fatalf("close failed oddly: %v", err)
			}
		}
	})
}

// REQ-wal-error-reading & REQ-wal-poison-latch: a poisoned store fails
// every subsequent read and write with the latched error (never reporting
// ErrCompacted or serving potentially-unflushed state), while the durable
// on-disk state survives intact and recovers cleanly on reopen.
func TestPoisonedStoreReadsPreserveOnDiskState(t *testing.T) {
	ffs := newFaultFS()
	dir := testStoreDir(t)
	opts := Options{
		SegmentSize: 4 << 10,
		FS:          ConfinedFS(os.TempDir(), ffs),
	}
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	ackedCell := cellOf(3, 1, 2)
	if err := st.Append(1, []Entry{
		ent(1, 3, []byte("alpha")),
		ent(2, 3, []byte("bravo")),
	}, ackedCell, Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	if err := st.SetFloor(1, 1, []byte("floor-1")); err != nil {
		t.Fatalf("seed setfloor: %v", err)
	}
	if err := st.Seal(2); err != nil {
		t.Fatalf("seed seal: %v", err)
	}

	// Inject a flush failure on the next durable append so the store latches.
	ffs.arm("datasync", func(string) error { return errInjected })
	unackedCell := cellOf(9, 9, 9)
	if err := st.Append(1, []Entry{ent(3, 4, []byte("unacked"))}, unackedCell, Durable); !errors.Is(err, errInjected) {
		t.Fatalf("poisoning append = %v, want %v", err, errInjected)
	}
	ffs.arm("datasync", nil)

	// Every read and write verb on the poisoned handle must surface errInjected,
	// never ErrCompacted, ErrSealed, or nil.
	if _, err := st.First(1); !errors.Is(err, errInjected) {
		t.Fatalf("First on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Last(1); !errors.Is(err, errInjected) {
		t.Fatalf("Last on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Epoch(1, 2); !errors.Is(err, errInjected) {
		t.Fatalf("Epoch on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Entries(1, 2, 3, math.MaxInt64); !errors.Is(err, errInjected) {
		t.Fatalf("Entries on poisoned store = %v, want %v", err, errInjected)
	}
	if _, _, err := st.CellOf(1); !errors.Is(err, errInjected) {
		t.Fatalf("CellOf on poisoned store = %v, want %v", err, errInjected)
	}
	if _, _, err := st.FloorMeta(1); !errors.Is(err, errInjected) {
		t.Fatalf("FloorMeta on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Sealed(2); !errors.Is(err, errInjected) {
		t.Fatalf("Sealed on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Streams(); !errors.Is(err, errInjected) {
		t.Fatalf("Streams on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.ScanLive(context.Background(), func(uint64, []Entry) error { return nil }); !errors.Is(err, errInjected) {
		t.Fatalf("ScanLive on poisoned store = %v, want %v", err, errInjected)
	}
	if _, _, err := st.ReclaimBlockers(nil); !errors.Is(err, errInjected) {
		t.Fatalf("ReclaimBlockers on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.SetFloor(1, 1, nil); !errors.Is(err, errInjected) {
		t.Fatalf("SetFloor(at floor) on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Install(1, 1, 3, nil); !errors.Is(err, errInjected) {
		t.Fatalf("Install(at floor) on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Seal(2); !errors.Is(err, errInjected) {
		t.Fatalf("Seal(already sealed) on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Remove(1); !errors.Is(err, errInjected) {
		t.Fatalf("Remove on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Close(); !errors.Is(err, errInjected) {
		t.Fatalf("Close on poisoned store = %v, want %v", err, errInjected)
	}

	// Reopening after the transient fault clears proves the poisoned reads did
	// NOT mean data loss on disk: every acked durable record is intact.
	st2, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if first, err := st2.First(1); err != nil || first != 2 {
		t.Fatalf("reopened First(1) = (%d, %v), want 2", first, err)
	}
	last, err := st2.Last(1)
	if err != nil || (last != 2 && last != 3) {
		t.Fatalf("reopened Last(1) = (%d, %v), want 2 or 3 (in-flight write)", last, err)
	}
	ents, err := st2.Entries(1, 2, 3, math.MaxInt64)
	if err != nil || len(ents) != 1 || string(ents[0].Payload) != "bravo" {
		t.Fatalf("reopened Entries(1, 2, 3) = (%+v, %v), want bravo", ents, err)
	}
	meta, ok, err := st2.FloorMeta(1)
	if err != nil || !ok || string(meta) != "floor-1" {
		t.Fatalf("reopened FloorMeta(1) = (%q, %v, %v), want floor-1", meta, ok, err)
	}
	sealed, err := st2.Sealed(2)
	if err != nil || !sealed {
		t.Fatalf("reopened Sealed(2) = (%v, %v), want true", sealed, err)
	}
}

// The poison latch reaches reads (docs/specs/wal.md §8,
// REQ-wal-poison-latch): an unflushed published cell followed by a flush
// fault could otherwise leave reads silently serving a value never
// durably covered. Mutation pin: removing the read-side poison gate fails
// the cell assertion.
func TestPoisonedStoreFailsReads(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	// Simulate the hazard window: an unflushed cell advance is published in
	// memory, then a flush fault poisons the store.
	st.cl.publish(1, Cell{Words: [5]uint64{9, 9, 1}}, 2)
	st.seg.poison(os.ErrClosed)

	if _, _, err := st.CellOf(1); err == nil {
		t.Fatal("poisoned store served a cell (possibly phantom)")
	}
	if _, err := st.Last(1); err == nil {
		t.Fatal("poisoned store served Last")
	}
	if _, err := st.Entries(1, 1, 2, math.MaxInt64); err == nil {
		t.Fatal("poisoned store served Entries")
	}
}

// REQ-wal-poison-latch, REQ-wal-error-reading & REQ-wal-close: exhaustive
// Store method matrix verifying that (1) a poisoned store returns the original
// latched error on every operational read, write, scrub, and close verb (even
// on arguments that would otherwise return ErrSealed, ErrCompacted,
// ErrRecordTooLarge, or no-op) while keeping the observability surface safe,
// and (2) a closed store returns ErrClosed on every write verb and Scrub.
func TestStorePoisonedAndClosedFullSurfaceMatrix(t *testing.T) {
	t.Run("poisoned", func(t *testing.T) {
		ffs := newFaultFS()
		st := openFault(t, ffs, Options{SegmentSize: 4 << 10})

		for idx := uint64(1); idx <= 3; idx++ {
			if err := st.Append(1, []Entry{ent(idx, 1, make([]byte, 1500))}, cellOf(1, 1, idx), Durable); err != nil {
				t.Fatalf("seed stream 1 idx %d: %v", idx, err)
			}
		}
		if err := st.SetFloor(1, 1, []byte("f1")); err != nil {
			t.Fatalf("seed floor 1: %v", err)
		}
		if err := st.Seal(2); err != nil {
			t.Fatalf("seed seal 2: %v", err)
		}
		if err := st.Install(3, 10, 2, []byte("inst3")); err != nil {
			t.Fatalf("seed install 3: %v", err)
		}

		ffs.arm("datasync", func(string) error { return errInjected })
		if err := st.Append(1, []Entry{ent(4, 1, []byte("boom"))}, nil, Durable); !errors.Is(err, errInjected) {
			t.Fatalf("poisoning append = %v, want %v", err, errInjected)
		}
		ffs.arm("datasync", nil)

		// Observability surface remains safe and reports the latched cause.
		if !st.Poisoned() {
			t.Fatal("Poisoned() = false on latched store")
		}
		m := st.Metrics()
		if !m.Poisoned || !errors.Is(m.PoisonCause, errInjected) {
			t.Fatalf("Metrics() = %+v, want Poisoned with %v", m, errInjected)
		}
		_ = st.Stats()
		_ = st.FlushEMA()
		_ = st.DurableSeq()
		_, _, _ = st.FlushSignal()

		checks := []struct {
			name string
			fn   func() error
		}{
			{"First", func() error { _, err := st.First(1); return err }},
			{"Last", func() error { _, err := st.Last(1); return err }},
			{"Epoch", func() error { _, err := st.Epoch(1, 2); return err }},
			{"Entries", func() error { _, err := st.Entries(1, 2, 4, math.MaxInt64); return err }},
			{"CellOf", func() error { _, _, err := st.CellOf(1); return err }},
			{"FloorMeta", func() error { _, _, err := st.FloorMeta(1); return err }},
			{"Sealed", func() error { _, err := st.Sealed(2); return err }},
			{"Streams", func() error { _, err := st.Streams(); return err }},
			{"ScanLive", func() error { return st.ScanLive(context.Background(), func(uint64, []Entry) error { return nil }) }},
			{"ReclaimBlockers", func() error { _, _, err := st.ReclaimBlockers(nil); return err }},
			{"AppendDurableSealed", func() error { return st.Append(2, []Entry{ent(1, 1, []byte("x"))}, nil, Durable) }},
			{"AppendLazyCell", func() error { return st.Append(1, nil, cellOf(1, 1, 9), Lazy) }},
			{"AppendOversized", func() error { return st.Append(1, []Entry{ent(5, 1, make([]byte, 8<<10))}, nil, Durable) }},
			{"AppendAsync", func() error {
				_, _, err := st.AppendAsync(1, []Entry{ent(5, 1, []byte("x"))}, nil)
				return err
			}},
			{"AppendAsyncCellOnly", func() error { _, _, err := st.AppendAsync(1, nil, cellOf(1, 1, 9)); return err }},
			{"SetFloorCompacted", func() error { return st.SetFloor(1, 1, nil) }},
			{"InstallCompacted", func() error { return st.Install(3, 5, 2, nil) }},
			{"SealAlreadySealed", func() error { return st.Seal(2) }},
			{"Remove", func() error { return st.Remove(1) }},
			{"Scrub", func() error { _, err := st.Scrub(context.Background()); return err }},
			{"Close", func() error { return st.Close() }},
		}
		for _, tc := range checks {
			if err := tc.fn(); !errors.Is(err, errInjected) {
				t.Fatalf("poisoned %s = %v, want %v", tc.name, err, errInjected)
			}
		}
	})

	t.Run("closed", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if err := st.Append(1, []Entry{ent(1, 1, []byte("a")), ent(2, 1, []byte("b"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.SetFloor(1, 1, nil); err != nil {
			t.Fatal(err)
		}
		if err := st.Seal(2); err != nil {
			t.Fatal(err)
		}
		if err := st.Install(3, 10, 2, nil); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("idempotent second Close: %v", err)
		}

		// Observability surface remains safe on a closed store.
		if st.Poisoned() {
			t.Fatal("Poisoned() = true on cleanly closed store")
		}
		_ = st.Metrics()
		_ = st.Stats()
		_ = st.FlushEMA()
		_ = st.DurableSeq()
		_, _, _ = st.FlushSignal()

		checks := []struct {
			name string
			fn   func() error
		}{
			{"First", func() error { _, err := st.First(1); return err }},
			{"Last", func() error { _, err := st.Last(1); return err }},
			{"Epoch", func() error { _, err := st.Epoch(1, 2); return err }},
			{"Entries", func() error { _, err := st.Entries(1, 2, 3, math.MaxInt64); return err }},
			{"CellOf", func() error { _, _, err := st.CellOf(1); return err }},
			{"FloorMeta", func() error { _, _, err := st.FloorMeta(1); return err }},
			{"Sealed", func() error { _, err := st.Sealed(2); return err }},
			{"Streams", func() error { _, err := st.Streams(); return err }},
			{"ScanLive", func() error { return st.ScanLive(context.Background(), func(uint64, []Entry) error { return nil }) }},
			{"ReclaimBlockers", func() error { _, _, err := st.ReclaimBlockers(nil); return err }},
			{"AppendDurable", func() error { return st.Append(1, []Entry{ent(3, 1, []byte("x"))}, nil, Durable) }},
			{"AppendLazySealed", func() error { return st.Append(2, nil, cellOf(1, 1, 1), Lazy) }},
			{"AppendAsync", func() error {
				_, _, err := st.AppendAsync(1, []Entry{ent(3, 1, []byte("x"))}, nil)
				return err
			}},
			{"AppendAsyncCellOnly", func() error { _, _, err := st.AppendAsync(1, nil, cellOf(1, 1, 1)); return err }},
			{"SetFloorCompacted", func() error { return st.SetFloor(1, 1, nil) }},
			{"InstallCompacted", func() error { return st.Install(3, 5, 2, nil) }},
			{"SealAlreadySealed", func() error { return st.Seal(2) }},
			{"Remove", func() error { return st.Remove(1) }},
			{"Scrub", func() error { _, err := st.Scrub(context.Background()); return err }},
		}
		for _, tc := range checks {
			if err := tc.fn(); !errors.Is(err, ErrClosed) {
				t.Fatalf("closed %s = %v, want %v", tc.name, err, ErrClosed)
			}
		}
	})
}
