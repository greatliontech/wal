package wal

import (
	"bytes"
	"context"
	"errors"
	"math"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// REQ-wal-install: installation is a monotone floor raise — past last
// legal with the supplied epoch — carrying metadata that survives
// replay; entries above the index and the state cell are untouched,
// and appends continue contiguously above the installed floor.
func TestInstallContract(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	// Install on a never-written stream, past last.
	if err := st.Install(1, 10, 7, []byte("cs-1")); err != nil {
		t.Fatalf("install: %v", err)
	}
	if f, _ := st.First(1); f != 11 {
		t.Fatalf("First = %d, want 11", f)
	}
	if l, _ := st.Last(1); l != 10 {
		t.Fatalf("Last = %d, want 10", l)
	}
	if e, err := st.Epoch(1, 10); err != nil || e != 7 {
		t.Fatalf("Epoch(10) = (%d, %v), want 7", e, err)
	}
	// Contiguity resumes at index+1; the cell is untouched by install.
	if err := st.Append(1, []Entry{ent(11, 7, []byte("a"))}, cellOf(7, 1, 10), Durable); err != nil {
		t.Fatalf("post-install append: %v", err)
	}
	// At-or-below the floor refuses as already-compacted.
	if err := st.Install(1, 10, 7, nil); !errors.Is(err, ErrCompacted) {
		t.Fatalf("install at the floor = %v, want ErrCompacted", err)
	}
	// A newer installation replaces the metadata.
	if err := st.Install(1, 20, 9, []byte("cs-2")); err != nil {
		t.Fatalf("second install: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if m, ok, err := st.FloorMeta(1); err != nil || !ok || string(m) != "cs-2" {
		t.Fatalf("replayed meta = (%q, %v, %v), want cs-2", m, ok, err)
	}
	if l, _ := st.Last(1); l != 20 {
		t.Fatalf("replayed Last = %d, want 20", l)
	}
	if e, err := st.Epoch(1, 20); err != nil || e != 9 {
		t.Fatalf("replayed Epoch(20) = (%d, %v), want 9", e, err)
	}
}

// Pin-refresh re-emissions of install records land in file order
// after records that logically followed the original install; the
// order-independent folds (floor: monotone index; metadata: highest
// install index) mean replay can never let them displace newer
// appends or a newer installation (REQ-wal-install).
func TestInstallReplayOrderRobust(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(2, 1, 1, []byte("m1")); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(2, []Entry{ent(2, 1, nil), ent(3, 1, nil)}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	// The real refresh path: a duplicate of install(1, m1) now sits in
	// file order AFTER the appends.
	if err := st.ReemitInstallForTest(2); err != nil {
		t.Fatalf("reemit: %v", err)
	}
	// A newer installation after the stale-ordered duplicate.
	if err := st.Install(2, 10, 2, []byte("m2")); err != nil {
		t.Fatal(err)
	}
	// And a stale duplicate of the OLD triple after the newer install:
	// impossible via the public API post-fix, but replay must tolerate
	// any file order a refresh race could historically produce — the
	// metadata fold's install-index rule rejects it.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if l, _ := st.Last(2); l != 10 {
		t.Fatalf("replayed Last = %d, want 10", l)
	}
	if m, ok, err := st.FloorMeta(2); err != nil || !ok || string(m) != "m2" {
		t.Fatalf("replayed meta = (%q, %v, %v), want m2", m, ok, err)
	}
}

// The floor-metadata fold resolves by highest record index, never
// file order (REQ-wal-install, REQ-wal-setfloor): a stale-ordered
// floor-raising record can never displace a newer record's metadata.
// This is the fold's own pin — the only deterministic probe of the
// rule, since the public API cannot produce stale-after-newer
// records post-fix.
func TestFloorMetaFoldIsIndexGated(t *testing.T) {
	ix := newIndex(testStoreDir(t), 0, OSFS())
	ix.noteFloor(1, 10, 2, []byte("new"))
	ix.noteInstall(1, 1, 1, []byte("stale")) // file-order-later, index-older (even opposite kind)
	idx, epoch, meta, isInstall, ok := ix.floorMeta(1)
	if !ok || idx != 10 || epoch != 2 || string(meta) != "new" || isInstall {
		t.Fatalf("fold served (%d, %d, %q, isInstall=%v, ok=%v), want (10, 2, new, false, true)", idx, epoch, meta, isInstall, ok)
	}
	ix.noteInstall(2, 10, 2, []byte("new-inst"))
	ix.noteFloor(2, 1, 1, []byte("stale-floor"))
	idx2, epoch2, meta2, isInstall2, ok2 := ix.floorMeta(2)
	if !ok2 || idx2 != 10 || epoch2 != 2 || string(meta2) != "new-inst" || !isInstall2 {
		t.Fatalf("install fold served (%d, %d, %q, isInstall=%v, ok=%v), want (10, 2, new-inst, true, true)", idx2, epoch2, meta2, isInstall2, ok2)
	}
}

// A compaction floor raised past an installation supersedes its
// metadata in the shared fold (REQ-wal-setfloor): FloorMeta serves
// the newest floor-raising record's summary — live and across
// reopen — never a stale installation's, and the pin-refresh
// re-emission of the floor carries the summary with it.
func TestFloorMetaSupersedesInstallMeta(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(2, 1, 1, []byte("install-m")); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(2, []Entry{ent(2, 1, nil), ent(3, 1, nil), ent(4, 1, nil)}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFloor(2, 3, []byte("floor-m")); err != nil {
		t.Fatal(err)
	}
	if m, ok, err := st.FloorMeta(2); err != nil || !ok || string(m) != "floor-m" {
		t.Fatalf("live meta = (%q, %v, %v), want the floor's", m, ok, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if m, ok, err := st.FloorMeta(2); err != nil || !ok || string(m) != "floor-m" {
		t.Fatalf("replayed meta = (%q, %v, %v), want the floor's", m, ok, err)
	}
	if f, _ := st.First(2); f != 4 {
		t.Fatalf("replayed First = %d, want 4", f)
	}
}

// REQ-wal-install & REQ-wal-reclaim-safety: replay of an Install record on
// stream g != 0 must attribute segment metadata to r.stream (not stream 0),
// neither wedging prefix reclamation after stream g moves its pin nor allowing
// Remove(0) to reclaim a segment that still holds stream g's authoritative Install.
func TestInstallReopenReclamationAndZeroTombstone(t *testing.T) {
	t.Run("no-wedge-after-pin-advance", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: 1024})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if err := st.Install(7, 10, 1, []byte("m7-seg1")); err != nil {
			t.Fatalf("install s7: %v", err)
		}
		// Fill past segment 1 on stream 8 so segment 1 seals.
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(8, []Entry{ent(i, 1, make([]byte, 200))}, nil, Durable); err != nil {
				t.Fatalf("fill s8: %v", err)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		st, err = Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st.Close() }()

		// Move stream 7's install pin to the active segment and compact stream 8:
		// segment 1 must reclaim cleanly without wedging on phantom stream 0.
		if err := st.Install(7, 20, 2, []byte("m7-active")); err != nil {
			t.Fatalf("install2 s7: %v", err)
		}
		if err := st.SetFloor(8, 6, nil); err != nil {
			t.Fatalf("setfloor s8: %v", err)
		}
		st.seg.mu.Lock()
		remSealed := len(st.seg.sealed)
		st.seg.mu.Unlock()
		if remSealed != 0 {
			t.Fatalf("sealed segments remaining = %d, want 0 (phantom stream-0 install pin wedged reclamation)", remSealed)
		}
	})

	t.Run("remove-stream-zero-preserves-live-install", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: 1024, PoolDepth: -1})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if err := st.Append(0, []Entry{ent(1, 1, []byte("s0"))}, nil, Durable); err != nil {
			t.Fatalf("append s0: %v", err)
		}
		if err := st.Install(7, 10, 3, []byte("m7-authoritative")); err != nil {
			t.Fatalf("install s7: %v", err)
		}
		// Rotate past segment 1 using stream 8.
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(8, []Entry{ent(i, 1, make([]byte, 200))}, nil, Durable); err != nil {
				t.Fatalf("fill s8: %v", err)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		st, err = Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}

		// Append index 11 on stream 7 in the active segment, then tombstone
		// stream 0 and compact stream 8. Stream 7's Install in segment 1 must
		// remain protected (or refreshed before deletion) so reopen succeeds!
		if err := st.Append(7, []Entry{ent(11, 3, []byte("after-install"))}, nil, Durable); err != nil {
			_ = st.Close()
			t.Fatalf("append s7/11: %v", err)
		}
		if err := st.Remove(0); err != nil {
			_ = st.Close()
			t.Fatalf("remove s0: %v", err)
		}
		if err := st.SetFloor(8, 6, nil); err != nil {
			_ = st.Close()
			t.Fatalf("setfloor s8: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close 2: %v", err)
		}

		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen after Remove(0) failed (lost Install record): %v", err)
		}
		defer func() { _ = st2.Close() }()
		if first, ferr := st2.First(7); ferr != nil || first != 11 {
			t.Fatalf("First(7) = (%d, %v), want 11", first, ferr)
		}
		if fm, ok, merr := st2.FloorMeta(7); merr != nil || !ok || string(fm) != "m7-authoritative" {
			t.Fatalf("FloorMeta(7) = (%q, %v, %v), want m7-authoritative", fm, ok, merr)
		}
		if ents, eerr := st2.Entries(7, 11, 12, math.MaxInt64); eerr != nil || len(ents) != 1 || string(ents[0].Payload) != "after-install" {
			t.Fatalf("Entries(7, 11, 12) = (%+v, %v)", ents, eerr)
		}
	})
}

// A removed stream must stop pinning segments (docs/specs/wal.md §6.1):
// stream 2's entries and cell sit in early segments with NO floor —
// without removal that blocks the deletable prefix forever (pin-refresh
// does not apply: the entries themselves are live). Remove makes them
// tombstone-dead and reclamation proceeds.
func TestRemoveUnpinsSegments(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Append(2, []Entry{
		ent(1, 3, []byte{9}),
		ent(2, 3, []byte{9, 9}),
	}, cellOf(3, 2, 2), Durable); err != nil {
		t.Fatalf("idle append: %v", err)
	}
	// Roll a few segments before removing, so stream 2's records sit in
	// segments strictly OLDER than the tombstone's: the reclaim then rides
	// the tombstone-dead exemption in deletable(), not the same-segment
	// meta reset (which the same-segment test pins separately).
	for i := uint64(1); i <= 8; i++ {
		if err := st.Append(5, []Entry{ent(i, 1, []byte{0, 0, 0, 0, 0, 0, 0, 0})}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("filler append: %v", err)
		}
	}
	if err := st.SetFloor(5, 8, nil); err != nil {
		t.Fatalf("filler setfloor: %v", err)
	}

	fs0 := st.Stats().Flushes
	if err := st.Remove(2); err != nil {
		t.Fatalf("remove: %v", err)
	}
	// The tombstone must be durable before Remove returns
	// (REQ-wal-tombstone-final): unlike a lazy cell, a lost removal is
	// not reconstructible — it silently resurrects the stream on reopen.
	if fs1 := st.Stats().Flushes; fs1 <= fs0 {
		t.Fatalf("Remove returned without flushing (flushes %d -> %d)", fs0, fs1)
	}

	next := uint64(1)
	for i := 0; i < 40; i++ {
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
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	if len(segs) > 8 {
		t.Fatalf("reclamation halted by removed stream's records: %d live segments", len(segs))
	}
}

// Records a stream wrote into the SAME segment its tombstone lands in are
// dead too (the tombstone follows them under same-stream serialization),
// and must not block that segment: the stream's floor is gone with the
// removal, so stale per-segment meta would pin it — and the whole prefix
// behind it — forever.
func TestRemoveSameSegmentEntriesReclaim(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Stream 2's entries and its tombstone both land in the first segment
	// (512B holds them comfortably before any rotation).
	if err := st.Append(2, []Entry{ent(1, 3, []byte{9, 9, 9})}, cellOf(3, 2, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.Remove(2); err != nil {
		t.Fatalf("remove: %v", err)
	}

	next := uint64(1)
	for i := 0; i < 40; i++ {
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
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	if len(segs) > 8 {
		t.Fatalf("tombstone's own segment blocked reclamation: %d live segments", len(segs))
	}
}

// Removal survives reopen (the stream reads as never-written) and the id is
// reusable: a recreated life's records replay normally
// (REQ-wal-tombstone-final).
func TestRemoveReopenFreshAndRecreate(t *testing.T) {
	dir := testStoreDir(t)
	open := func() (*Store, error) {
		return Open(context.Background(), dir, testOptions(Options{SegmentSize: testSegSize}))
	}
	st, err := open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(4, []Entry{
		ent(1, 2, []byte{1}),
		ent(2, 2, []byte{2}),
	}, cellOf(2, 1, 2), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.SetFloor(4, 1, nil); err != nil {
		t.Fatalf("setfloor: %v", err)
	}
	fs0 := st.Stats().Flushes
	if err := st.Remove(4); err != nil {
		t.Fatalf("remove: %v", err)
	}
	// An acked removal must be durable — unlike a lazy cell, a lost one
	// is not reconstructible.
	if fs1 := st.Stats().Flushes; fs1 <= fs0 {
		t.Fatalf("Remove returned without flushing (flushes %d -> %d)", fs0, fs1)
	}
	assertFresh := func(when string) {
		first, _ := st.First(4)
		last, _ := st.Last(4)
		if first != 1 || last != 0 {
			t.Fatalf("%s: not fresh: first=%d last=%d", when, first, last)
		}
		if cell, ok, _ := st.CellOf(4); ok {
			t.Fatalf("%s: cell survived removal: %v", when, cell)
		}
	}
	assertFresh("live")
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if st, err = open(); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	assertFresh("reopened")

	// Recreated life under the same id: starts at index 1, epoch 1 —
	// indexes and epochs BELOW the removed life's are legal again.
	if err := st.Append(4, []Entry{ent(1, 1, []byte{7})}, cellOf(1, 0, 1), Durable); err != nil {
		t.Fatalf("recreate append: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if st, err = open(); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	last, _ := st.Last(4)
	epoch, _ := st.Epoch(4, 1)
	if last != 1 || epoch != 1 {
		t.Fatalf("recreated life lost: last=%d epoch=%d", last, epoch)
	}
}

// A recreated life must SURVIVE reclamation: the removed life was floored
// (its floor covered high indexes), and the new life's records — living
// in the same segment as the tombstone — sit at low indexes. Two distinct
// faults would lose them: a stale floor map (removal must delete the
// floor, or floor 3 "covers" the new life's index 1) and a tombstone-dead
// rule of >= instead of > (the tombstone's own segment holds the LIVE new
// life, not just dead records).
func TestRecreatedLifeSurvivesReclaim(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Append(2, []Entry{
		ent(1, 3, []byte{9}),
		ent(2, 3, []byte{9}),
		ent(3, 3, []byte{9}),
	}, cellOf(3, 2, 3), Durable); err != nil {
		t.Fatalf("old life append: %v", err)
	}
	if err := st.SetFloor(2, 3, nil); err != nil {
		t.Fatalf("old life setfloor: %v", err)
	}
	if err := st.Remove(2); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := st.Append(2, []Entry{ent(1, 1, []byte{7})}, cellOf(1, 0, 1), Durable); err != nil {
		t.Fatalf("new life append: %v", err)
	}

	next := uint64(1)
	for i := 0; i < 40; i++ {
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

	check := func(when string, st *Store) {
		last, _ := st.Last(2)
		epoch, err := st.Epoch(2, 1)
		if last != 1 || epoch != 1 || err != nil {
			t.Fatalf("%s: recreated life lost: last=%d epoch=%d err=%v", when, last, epoch, err)
		}
	}
	check("live", st)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	check("reopened", st2)
}

// Pin-refresh must not interleave with a removal (docs/specs/wal.md
// §6.2): a refresh that read stream 2's cell, then lost the CPU while
// Remove(2) ran to completion, would write its record PAST the tombstone
// in file order — replay would resurrect the removed stream's cell. The
// refreshGate seam parks a refresh in exactly that read-done/
// write-pending window; refreshMu must hold Remove out until the write
// lands (record before tombstone, which replay then kills).
func TestRemoveExcludesPinRefresh(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(2, []Entry{ent(1, 3, []byte{9})}, cellOf(3, 2, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	st.refreshGate = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := st.refreshPins(pinReport{cellStreams: []uint64{2}}); err != nil {
			t.Errorf("refreshPins: %v", err)
		}
	}()
	<-entered
	removed := make(chan error, 1)
	go func() { removed <- st.Remove(2) }()
	select {
	case err := <-removed:
		// The removal ran to completion inside the refresh's read-done/
		// write-pending window — the exclusion is broken. Release the
		// refresh so its record lands after the tombstone; the reopen
		// below convicts the resurrection.
		if err != nil {
			t.Fatalf("remove: %v", err)
		}
		close(release)
	case <-time.After(100 * time.Millisecond):
		// The removal is parked behind the refresh (the exclusion holds;
		// with refreshMu it CANNOT complete before release, so this arm
		// is deterministic for correct code).
		close(release)
		if err := <-removed; err != nil {
			t.Fatalf("remove: %v", err)
		}
	}
	wg.Wait()
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if cell, ok, _ := st2.CellOf(2); ok {
		t.Fatalf("refresh record outlived the tombstone: resurrected cell %v", cell)
	}
	if first, _ := st2.First(2); first != 1 {
		t.Fatalf("removed stream not fresh: first=%d", first)
	}
	if last, _ := st2.Last(2); last != 0 {
		t.Fatalf("removed stream not fresh: last=%d", last)
	}
}

// The seal fence (docs/specs/wal.md §2, REQ-wal-seal): after Seal acks, every
// Append shape refuses with ErrSealed — entries, cell-only, either
// class — across a reopen, until Remove; reads and floor raises stay
// legal; a removed-then-recreated stream is unsealed.
func TestSealFencesAppends(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 5; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, []byte{byte(i)})}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Seal(1); err != nil {
		t.Fatalf("seal: %v", err)
	}
	if err := st.Seal(1); err != nil {
		t.Fatalf("re-seal not a no-op: %v", err)
	}
	probes := map[string]func() error{
		"entries":   func() error { return st.Append(1, []Entry{ent(6, 1, nil)}, nil, Durable) },
		"cell":      func() error { return st.Append(1, nil, cellOf(2, 1, 5), Durable) },
		"lazy-cell": func() error { return st.Append(1, nil, cellOf(1, 1, 5), Lazy) },
	}
	for name, probe := range probes {
		if err := probe(); !errors.Is(err, ErrSealed) {
			t.Fatalf("sealed stream accepted %s append: %v", name, err)
		}
	}
	// Reads and compaction stay legal on a fenced stream.
	if last, err := st.Last(1); err != nil || last != 5 {
		t.Fatalf("Last on sealed stream: (%d,%v)", last, err)
	}
	if _, err := st.Entries(1, 1, 6, math.MaxInt64); err != nil {
		t.Fatalf("Entries on sealed stream: %v", err)
	}
	if err := st.SetFloor(1, 3, nil); err != nil {
		t.Fatalf("SetFloor on sealed stream: %v", err)
	}

	// The fence survives a reopen.
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if err := st2.Append(1, []Entry{ent(6, 1, nil)}, nil, Durable); !errors.Is(err, ErrSealed) {
		t.Fatalf("fence lost across reopen: %v", err)
	}

	// Removal retires the fence; the recreated id appends freely.
	if err := st2.Remove(1); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := st2.Append(1, []Entry{ent(1, 1, []byte{9})}, nil, Durable); err != nil {
		t.Fatalf("recreated stream still fenced: %v", err)
	}
}

// Sealing a never-written stream fences the id preemptively — the
// chain-rebind shape where the successor is placed before the old id
// ever carried data.
func TestSealPreemptive(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Seal(9); err != nil {
		t.Fatalf("preemptive seal: %v", err)
	}
	if err := st.Append(9, []Entry{ent(1, 1, nil)}, nil, Durable); !errors.Is(err, ErrSealed) {
		t.Fatalf("preemptively sealed id accepted an append: %v", err)
	}
	if first, _ := st.First(9); first != 1 {
		t.Fatalf("sealed empty stream First: %d", first)
	}
	if last, _ := st.Last(9); last != 0 {
		t.Fatalf("sealed empty stream Last: %d", last)
	}
}

// A stale pin-refresh report naming a stream REMOVED between the report and
// the refresh must not re-emit its seal: a seal record landing after the
// tombstone would permanently fence the recreated id (the seal analog of the
// cell exclusion REQ-wal-tombstone-final's tests pin). The report is computed
// outside refreshMu, so this window is reachable by a different-stream
// SetFloor racing a Remove — driven directly here.
func TestRemoveExcludesSealRefresh(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(2, []Entry{ent(1, 1, []byte{9})}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.Seal(2); err != nil {
		t.Fatalf("seal: %v", err)
	}
	if err := st.Remove(2); err != nil {
		t.Fatalf("remove: %v", err)
	}
	// The stale report arrives after the removal completed.
	if err := st.refreshPins(pinReport{sealStreams: []uint64{2}}); err != nil {
		t.Fatalf("refreshPins: %v", err)
	}
	if err := st.Append(2, []Entry{ent(1, 1, []byte{7})}, nil, Durable); err != nil {
		t.Fatalf("recreated stream fenced by a stale seal refresh: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if err := st2.Append(2, []Entry{ent(2, 1, []byte{8})}, nil, Durable); err != nil {
		t.Fatalf("recreated stream fenced after replay: %v", err)
	}
}

// A seal record pins its segment exactly as cells and floors do
// (REQ-wal-reclaim-safety, REQ-wal-seal): when a sealed idle stream's seal is the sole
// blocker of the reclamation prefix, pin refresh re-emits it into the active
// segment and reclamation proceeds — and the fence survives both the
// reclamation and a reopen.
func TestSealPinRefreshUnblocksReclamation(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Stream 9: one entry and its floor land early; stream-1 churn then
	// moves the active segment PAST them before the seal is written, so
	// the seal record sits in a segment where it is stream 9's ONLY
	// record — the seal pin alone holds that segment, with no co-located
	// floor or cell pin to mask it.
	if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.SetFloor(9, 1, nil); err != nil {
		t.Fatalf("setfloor: %v", err)
	}
	next := uint64(1)
	churn := func(n int) {
		for i := range n {
			if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
				t.Fatalf("append: %v", err)
			}
			next++
			if i%6 == 5 {
				if err := st.SetFloor(1, next-2, nil); err != nil {
					t.Fatalf("setfloor: %v", err)
				}
			}
		}
	}
	churn(8)
	if err := st.Seal(9); err != nil {
		t.Fatalf("seal: %v", err)
	}
	// Stream 1 churns far past the seal: reclamation must not be blocked
	// forever by stream 9's stale seal pin.
	churn(40)
	if got := st.Metrics().Segments; got > 6 {
		t.Fatalf("reclamation stalled behind the seal pin: %d segments live", got)
	}
	if err := st.Append(9, nil, cellOf(1, 1, 1), Durable); !errors.Is(err, ErrSealed) {
		t.Fatalf("fence lost after pin refresh: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if err := st2.Append(9, []Entry{ent(2, 1, nil)}, nil, Durable); !errors.Is(err, ErrSealed) {
		t.Fatalf("fence lost after reclamation + reopen: %v", err)
	}
}

// TestRemoveRestartRuleAndInstallAboveOne verifies REQ-wal-remove and
// REQ-wal-append: a removed stream resets to never-written (First == 1,
// Last == 0, no cell, floor metadata, or seal), rejects gap starts above 1
// without mutating state (both before and after cell-only writes, reclamation,
// and reopen), and supports recreating the stream either directly at index 1
// or above 1 after establishing a floor with Install.
func TestRemoveRestartRuleAndInstallAboveOne(t *testing.T) {
	for _, startViaInstall := range []bool{false, true} {
		name := "start-at-one"
		if startViaInstall {
			name = "start-above-one-via-install"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			opts := testOptions(Options{SegmentSize: 512})
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() {
				if st != nil {
					_ = st.Close()
				}
			}()

			for i := uint64(1); i <= 5; i++ {
				if err := st.Append(4, []Entry{ent(i, 2, bytes.Repeat([]byte{byte(i)}, 48))}, cellOf(2, 1, i), Durable); err != nil {
					t.Fatalf("seed %d: %v", i, err)
				}
			}
			if err := st.SetFloor(4, 3, []byte("old-meta")); err != nil {
				t.Fatalf("setfloor: %v", err)
			}
			if err := st.Seal(4); err != nil {
				t.Fatalf("seal: %v", err)
			}
			if err := st.Remove(4); err != nil {
				t.Fatalf("remove: %v", err)
			}

			assertNeverWritten := func(phase string) {
				t.Helper()
				first, err := st.First(4)
				if err != nil || first != 1 {
					t.Fatalf("%s: First(4) = (%d, %v), want (1, nil)", phase, first, err)
				}
				last, err := st.Last(4)
				if err != nil || last != 0 {
					t.Fatalf("%s: Last(4) = (%d, %v), want (0, nil)", phase, last, err)
				}
				if c, ok, err := st.CellOf(4); err != nil || ok {
					t.Fatalf("%s: CellOf(4) = (%+v, %v, %v), want absent", phase, c, ok, err)
				}
				if fm, ok, err := st.FloorMeta(4); err != nil || ok {
					t.Fatalf("%s: FloorMeta(4) = (%q, %v, %v), want absent", phase, fm, ok, err)
				}
				if sealed, err := st.Sealed(4); err != nil || sealed {
					t.Fatalf("%s: Sealed(4) = (%v, %v), want false", phase, sealed, err)
				}
				streams, err := st.Streams()
				if err != nil || slices.Contains(streams, 4) {
					t.Fatalf("%s: Streams() = (%v, %v), must exclude 4", phase, streams, err)
				}
			}

			checkGapRejectedNoMutation := func(phase string) {
				t.Helper()
				for _, badIdx := range []uint64{2, 4, 7} {
					if err := st.Append(4, []Entry{ent(badIdx, 1, []byte("gap"))}, cellOf(9, 9, 9), Durable); err == nil {
						t.Fatalf("%s: Append at gap index %d succeeded after Remove", phase, badIdx)
					}
					if seq, done, err := st.AppendAsync(4, []Entry{ent(badIdx, 1, []byte("gap"))}, cellOf(9, 9, 9)); err == nil || seq != 0 || done != nil {
						t.Fatalf("%s: AppendAsync at gap index %d = (%d, %v, %v), want rejection", phase, badIdx, seq, done, err)
					}
					assertNeverWritten(phase)
				}
			}

			assertNeverWritten("live-after-remove")
			checkGapRejectedNoMutation("live-after-remove")

			// Churn stream 1 and compact so segment 1 (and the tombstone segment)
			// reclaims, then reopen and confirm the identical starting-index rule.
			for i := uint64(1); i <= 8; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{0xaa}, 64))}, nil, Durable); err != nil {
					t.Fatalf("churn %d: %v", i, err)
				}
			}
			if err := st.SetFloor(1, 7, nil); err != nil {
				t.Fatalf("churn floor: %v", err)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st, err = Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			assertNeverWritten("reopened-after-reclaim")
			checkGapRejectedNoMutation("reopened-after-reclaim")

			// Cell-only writes (Lazy and Durable AppendAsync) are legal before the
			// first entry and leave First == 1, Last == 0, so a gap entry > 1 still
			// refuses without mutating the cell.
			if err := st.Append(4, nil, cellOf(3, 1, 0), Lazy); err != nil {
				t.Fatalf("pre-entry lazy cell: %v", err)
			}
			if _, done, err := st.AppendAsync(4, nil, cellOf(3, 2, 0)); err != nil {
				t.Fatalf("pre-entry async cell: %v", err)
			} else if cerr := <-done; cerr != nil {
				t.Fatalf("pre-entry async cell done: %v", cerr)
			}
			if err := st.Append(4, []Entry{ent(7, 3, []byte("still-gap"))}, cellOf(9, 9, 9), Durable); err == nil {
				t.Fatal("gap index 7 accepted after cell-only write")
			}
			if c, ok, err := st.CellOf(4); err != nil || !ok || c.Words[1] != 2 {
				t.Fatalf("CellOf(4) after rejected gap = (%+v, %v, %v), want Words[1]=2", c, ok, err)
			}

			var wantFirst, wantLast uint64
			if !startViaInstall {
				if _, done, err := st.AppendAsync(4, []Entry{ent(1, 3, []byte("e1")), ent(2, 3, []byte("e2"))}, cellOf(3, 2, 2)); err != nil {
					t.Fatalf("recreate at 1: %v", err)
				} else if cerr := <-done; cerr != nil {
					t.Fatalf("recreate at 1 done: %v", cerr)
				}
				wantFirst, wantLast = 1, 2
			} else {
				if err := st.Install(4, 6, 5, []byte("snap-6")); err != nil {
					t.Fatalf("Install(6): %v", err)
				}
				// Gap at 8 (> last+1 = 7) and compacted at 6 (<= floor = 6) must refuse.
				if err := st.Append(4, []Entry{ent(8, 5, []byte("gap-8"))}, nil, Durable); err == nil {
					t.Fatal("gap index 8 accepted after Install(6)")
				}
				if err := st.Append(4, []Entry{ent(6, 5, []byte("at-floor"))}, nil, Durable); err == nil {
					t.Fatal("at-floor index 6 accepted after Install(6)")
				}
				if _, done, err := st.AppendAsync(4, []Entry{ent(7, 5, []byte("e7"))}, cellOf(5, 2, 7)); err != nil {
					t.Fatalf("append at 7 after Install(6): %v", err)
				} else if cerr := <-done; cerr != nil {
					t.Fatalf("append at 7 done: %v", cerr)
				}
				wantFirst, wantLast = 7, 7
			}

			if err := st.Close(); err != nil {
				t.Fatalf("close recreated: %v", err)
			}
			st, err = Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen recreated: %v", err)
			}
			if first, err := st.First(4); err != nil || first != wantFirst {
				t.Fatalf("reopened First(4) = (%d, %v), want %d", first, err, wantFirst)
			}
			if last, err := st.Last(4); err != nil || last != wantLast {
				t.Fatalf("reopened Last(4) = (%d, %v), want %d", last, err, wantLast)
			}
			if startViaInstall {
				if ep, err := st.Epoch(4, 6); err != nil || ep != 5 {
					t.Fatalf("reopened Epoch(4, 6) = (%d, %v), want 5", ep, err)
				}
				if fm, ok, err := st.FloorMeta(4); err != nil || !ok || string(fm) != "snap-6" {
					t.Fatalf("reopened FloorMeta(4) = (%q, %v, %v), want snap-6", fm, ok, err)
				}
			}
		})
	}
}
