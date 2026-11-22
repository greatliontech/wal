package wal

import (
	"errors"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fmt"
	"os"
	syncpkg "sync"

	"pgregory.net/rapid"
)

// faultFS wraps the real seam with per-operation error hooks — the fault-
// injection half of the FS seam. Each test walks one previously uninjectable
// error path to its documented outcome: the store poisons and every
// subsequent operation fails (docs/specs/wal.md §8, REQ-wal-poison-latch).
type faultFS struct {
	FS
	mu    syncpkg.Mutex
	hooks map[string]func(name string) error
}

func newFaultFS() *faultFS {
	return &faultFS{FS: osFS{}, hooks: map[string]func(string) error{}}
}

func (f *faultFS) arm(op string, hook func(name string) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hooks[op] = hook
}

func (f *faultFS) fire(op, name string) error {
	f.mu.Lock()
	h := f.hooks[op]
	f.mu.Unlock()
	if h == nil {
		return nil
	}
	return h(name)
}

func (f *faultFS) Create(name string) (File, error) {
	if err := f.fire("create", name); err != nil {
		return nil, err
	}
	wf, err := f.FS.Create(name)
	if err != nil {
		return nil, err
	}
	return &faultFile{File: wf, name: name, fs: f}, nil
}

func (f *faultFS) OpenWrite(name string) (File, error) {
	if err := f.fire("openwrite", name); err != nil {
		return nil, err
	}
	wf, err := f.FS.OpenWrite(name)
	if err != nil {
		return nil, err
	}
	return &faultFile{File: wf, name: name, fs: f}, nil
}

func (f *faultFS) OpenRead(name string) (File, error) {
	if err := f.fire("openread", name); err != nil {
		return nil, err
	}
	wf, err := f.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	return &faultFile{File: wf, name: name, fs: f}, nil
}

func (f *faultFS) OpenDir(name string) (File, error) {
	if err := f.fire("opendir", name); err != nil {
		return nil, err
	}
	wf, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &faultFile{File: wf, name: name, fs: f}, nil
}

func (f *faultFS) Rename(oldpath, newpath string) error {
	if err := f.fire("rename", newpath); err != nil {
		return err
	}
	return f.FS.Rename(oldpath, newpath)
}

type faultFile struct {
	File
	name string
	fs   *faultFS
}

func (f *faultFile) WriteAt(p []byte, off int64) (int, error) {
	if err := f.fs.fire("writeat", f.name); err != nil {
		return 0, err
	}
	return f.File.WriteAt(p, off)
}

func (f *faultFile) Close() error {
	if err := f.fs.fire("close", f.name); err != nil {
		_ = f.File.Close()
		return err
	}
	return f.File.Close()
}

func (f *faultFile) Datasync() error {
	if err := f.fs.fire("datasync", f.name); err != nil {
		return err
	}
	return f.File.Datasync()
}

func (f *faultFile) Sync() error {
	if err := f.fs.fire("sync", f.name); err != nil {
		return err
	}
	return f.File.Sync()
}

func (f *faultFile) Fallocate(size int64) error {
	if err := f.fs.fire("fallocate", f.name); err != nil {
		return err
	}
	return f.File.Fallocate(size)
}

var errInjected = errors.New("injected fault")

// assertPoisoned: the poison contract after any append-path fault — every
// operation fails, reads included, and the cause is the injected error.
func assertPoisoned(t *testing.T, st *Store) {
	t.Helper()
	m := st.Metrics()
	if !m.Poisoned || !errors.Is(m.PoisonCause, errInjected) {
		t.Fatalf("store not poisoned by the injected fault: %+v", m)
	}
	if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err == nil {
		t.Fatal("poisoned store accepted an append")
	}
	// The discriminating probe: a Lazy append never reaches sync, so only
	// the write-side poison gate can fail it — without that gate it would
	// ack and mutate live state past the latch.
	if err := st.Append(9, nil, cellOf(9, 9, 9), Lazy); err == nil {
		t.Fatal("poisoned store acked a lazy append")
	}
	if _, err := st.Last(1); err == nil {
		t.Fatal("poisoned store served a read")
	}
	if _, err := st.Entries(1, 1, 2, math.MaxInt64); err == nil {
		t.Fatal("poisoned store served entries")
	}
	if err := st.Remove(1); err == nil {
		t.Fatal("poisoned store acked a removal")
	}
	// Seal's no-op fast path must not ack either: a retried Seal after a
	// failed flush would otherwise vouch for a possibly-phantom fence.
	if err := st.Seal(1); err == nil {
		t.Fatal("poisoned store acked a seal")
	}
	if err := st.Seal(9); err == nil {
		t.Fatal("poisoned store acked a fresh seal")
	}
	// Close is not exempt: a poisoned Close must return the latched
	// cause, never flush-and-ack (§2's clean-Close lazy promise would
	// otherwise ride a flush §8 says cannot be trusted).
	if err := st.Close(); !errors.Is(err, errInjected) {
		t.Fatalf("poisoned Close returned %v, want the latched cause", err)
	}
}

func openFault(t *testing.T, ffs *faultFS, o Options) *Store {
	t.Helper()
	o.FS = ffs
	st, err := Open(testStoreDir(t), o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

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

// The fd fence: a rotation seal must NOT close the active fd while a
// wave leader is mid-flush on it. Without the fence the parked leader
// resumes onto a closed fd — EBADF, a real-looking device error — and
// poisons a perfectly healthy store; worse, the very next create can
// REUSE the fd number, landing the resumed fdatasync on the WRONG FILE
// (a silent misdirected flush). The seam parks the leader
// deterministically in exactly that window.
func TestRotationWaitsForInflightFlush(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 512})

	entered := make(chan struct{})
	release := make(chan struct{})
	// CAS, not sync.Once: Once would BLOCK concurrent callers until the
	// parked first call returns — fencing the rotation's own seal flush
	// in the hook and masking exactly the race this test exists to pin.
	var parked atomic.Bool
	ffs.arm("datasync", func(string) error {
		if parked.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return nil
	})

	leaderDone := make(chan error, 1)
	go func() {
		leaderDone <- st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable)
	}()
	<-entered // the leader is inside its flush, holding the fd

	rotDone := make(chan error, 1)
	go func() {
		// Big enough to force a rotation (160 + 395 = 555 > 512) while staying
		// within the 448-byte single-record segment payload ceiling: the seal
		// must fence on the parked leader instead of closing the fd under it.
		rotDone <- st.Append(2, []Entry{ent(1, 1, make([]byte, 300))}, cellOf(1, 1, 1), Durable)
	}()

	// With the fence the rotation CANNOT complete while the leader is
	// parked (the seal waits on flushRefs). The conviction is the
	// rotation counter: it must not advance while the leader is parked.
	// (Read via the atomic, not Metrics(): the fenced world's rotation
	// legitimately holds s.mu while it waits.)
	var rotFinishedEarly bool
	select {
	case err := <-rotDone:
		rotFinishedEarly = true
		if err != nil {
			t.Fatalf("rotating append failed: %v", err)
		}
	case <-time.After(100 * time.Millisecond):
	}
	if got := st.seg.rotations.Load(); got != 1 {
		t.Fatalf("rotation completed under a parked leader's flush (rotations=%d): the sealed fd was closed in flight", got)
	}

	close(release)
	if err := <-leaderDone; err != nil {
		t.Fatalf("parked leader's append failed: %v", err)
	}
	if !rotFinishedEarly {
		if err := <-rotDone; err != nil {
			t.Fatalf("rotating append failed: %v", err)
		}
	}
	if m := st.Metrics(); m.Poisoned {
		t.Fatalf("healthy store poisoned by the seal/flush race: %v", m.PoisonCause)
	}
	if last, err := st.Last(1); err != nil || last != 1 {
		t.Fatalf("read after the race: last=%d err=%v", last, err)
	}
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

// The non-latching arm of §8/REQ-wal-poison-latch: reclamation renames and
// removes are NOT on the append path — their errors surface to the caller and
// latch nothing (no acked durability rides a deferred reclamation); a later
// pass retries and succeeds. Both interruption points: before anything was
// renamed, and MID-BATCH with part of the prefix already in the pool.
func TestReclamationErrorDoesNotLatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failAt int32 // which .pool rename of the pass fails (0-based)
	}{{"first-rename", 0}, {"mid-batch", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			ffs := newFaultFS()
			st, err := Open(dir, Options{SegmentSize: 320, FS: ffs})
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
			// Enough segments that one floor raise reclaims several.
			for i := 0; i < 40; i++ {
				appendOne()
			}
			// Fail the tc.failAt-th reclamation rename (its targets are
			// .pool names; the rotation-side rename targets .seg).
			var poolRenames atomic.Int32
			ffs.arm("rename", func(name string) error {
				if strings.HasSuffix(name, ".pool") && poolRenames.Add(1)-1 == tc.failAt {
					return errInjected
				}
				return nil
			})
			if err := st.SetFloor(1, next-2, nil); !errors.Is(err, errInjected) {
				t.Fatalf("floor raise did not surface the reclamation error: %v", err)
			}
			if fired := poolRenames.Load(); fired <= tc.failAt {
				t.Fatalf("test premise broken: pass attempted %d renames, needed > %d", fired, tc.failAt)
			}
			ffs.arm("rename", nil)
			if m := st.Metrics(); m.Poisoned {
				t.Fatal("a reclamation error latched the store")
			}
			appendOne()
			if err := st.SetFloor(1, next-2, nil); err != nil {
				t.Fatalf("retried reclamation pass failed: %v", err)
			}
			if last, err := st.Last(1); err != nil || last != next-1 {
				t.Fatalf("Last after retry: got (%d,%v) want %d", last, err, next-1)
			}
			// The interrupted pass left nothing replay stumbles on.
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2, err := Open(dir, Options{SegmentSize: 320, FS: ffs})
			if err != nil {
				t.Fatalf("reopen after interrupted reclamation: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if last, _ := st2.Last(1); last != next-1 {
				t.Fatalf("Last after reopen: got %d want %d", last, next-1)
			}
		})
	}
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

// The in-flight flush instrument: a flush stalled inside its syscall
// is visible through FlushSignal (and the metrics gauge) WHILE it
// stalls — completion-fed instruments cannot see it — and clears
// when the flush completes.
func TestFlushSignalSeesInFlightStall(t *testing.T) {
	ffs := newFaultFS()
	entered := make(chan struct{})
	release := make(chan struct{})
	// Arm only after Open: the store's own opening flushes must not
	// hit the wedge.
	st := openFault(t, ffs, Options{SegmentSize: 1 << 20})
	if _, _, stalled := st.FlushSignal(); stalled != 0 {
		t.Fatalf("stalled = %v before any flush", stalled)
	}
	var once syncpkg.Once
	ffs.arm("datasync", func(string) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return nil
	})
	done := make(chan error, 1)
	go func() {
		done <- st.Append(1, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
	}()
	<-entered
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, stalled := st.FlushSignal(); stalled > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a flush wedged inside its syscall never showed in the signal")
		}
		time.Sleep(100 * time.Microsecond)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("append: %v", err)
	}
	for {
		if _, _, stalled := st.FlushSignal(); stalled == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the in-flight age never cleared after completion")
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// The no-progress clock resets on every completion that leaves work
// outstanding: a busy period of continuously overlapping flushes
// reads as progress, never as an unbounded stall — only a true
// no-completion wedge grows the age.
func TestFlushInFlightAgeResetsOnCompletionUnderOverlap(t *testing.T) {
	st := openFault(t, newFaultFS(), Options{SegmentSize: 1 << 20})
	s := st.seg
	s.flushBegin()
	time.Sleep(60 * time.Millisecond)
	s.flushBegin() // overlap
	s.flushEnd()   // one completes; work still outstanding — progress
	if _, _, stalled := st.FlushSignal(); stalled > 30*time.Millisecond {
		t.Fatalf("stalled = %v after a completion with work outstanding — the busy period's start leaked", stalled)
	}
	s.flushEnd()
	if _, _, stalled := st.FlushSignal(); stalled != 0 {
		t.Fatalf("stalled = %v after the busy period ended, want 0", stalled)
	}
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
		dir := base + "/a/b/store"
		return base, dir
	}

	// Strict: the first level's own parent refuses to sync — EIO
	// class, refused at open.
	base, dir := mk(t)
	f := newFaultFS()
	f.arm("sync", func(name string) error {
		if name == base+"/a/b" {
			return errors.New("injected: EIO on first-level dirsync")
		}
		return nil
	})
	if _, err := Open(dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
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
	if _, err := Open(dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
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
	st, err := Open(dir, Options{SegmentSize: 1 << 20, FS: f})
	if err != nil {
		t.Fatalf("unopenable ancestor above the first level must be best-effort: %v", err)
	}
	_ = st.Close()

	// Strict: the FIRST level failing to open refuses.
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("opendir", func(name string) error {
		if name == base+"/a/b" {
			return errors.New("injected: first level unopenable")
		}
		return nil
	})
	if _, err := Open(dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("first-level open fault: open = %v, want the injected refusal", err)
	}

	// The close legs: strict at the first level, best-effort stop
	// above it.
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("close", func(name string) error {
		if name == base+"/a/b" {
			return errors.New("injected: first-level close fault")
		}
		return nil
	})
	if _, err := Open(dir, Options{SegmentSize: 1 << 20, FS: f}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("first-level close fault: open = %v, want the injected refusal", err)
	}
	base, dir = mk(t)
	f = newFaultFS()
	f.arm("close", func(name string) error {
		if name == base+"/a" {
			return errors.New("injected: ancestor close fault")
		}
		return nil
	})
	st, err = Open(dir, Options{SegmentSize: 1 << 20, FS: f})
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
		kinds := []string{"writeat", "datasync", "sync", "fallocate", "create", "rename"}
		kind := rapid.SampledFrom(kinds).Draw(rt, "kind")
		nth := rapid.IntRange(1, 10).Draw(rt, "nth")
		heal := rapid.Bool().Draw(rt, "heal")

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
		st, err := Open(dir, Options{SegmentSize: 512, FS: ffs})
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
					// A non-latching reclamation error surfaces AFTER
					// the floor record landed: re-sync the model from
					// the store's own answer — which must never
					// REGRESS (the independent half the resync would
					// otherwise erase).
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
					// The CONTRACT's classifier, never the store's own:
					// the one legally non-latching arm is the deferred
					// reclamation RENAME (retryable, no acked
					// durability rides it) — every other kind's
					// surfaced error MUST latch, immediately.
					m := st.Metrics()
					if kind != "rename" && !m.Poisoned {
						rt.Fatalf("step %d: a %s fault surfaced without latching", i, kind)
					}
					if m.Poisoned {
						if !errors.Is(m.PoisonCause, errInjected) {
							rt.Fatalf("step %d: latched a mangled cause: %+v", i, m)
						}
						latched = true
						latchCalls = calls.Load()
					}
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
			// A fault first surfacing inside Close's flush returns the
			// cause; closed is terminal either way, so no latch claim
			// rides it.
			err := st.Close()
			st = nil
			if err != nil && !errors.Is(err, errInjected) {
				rt.Fatalf("close failed oddly: %v", err)
			}
		}
	})
}

// removeAllRetry: property-iteration cleanup.
func removeAllRetry(dir string) error {
	return os.RemoveAll(dir)
}
