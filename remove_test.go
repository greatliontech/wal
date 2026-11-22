package wal

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// A removed stream must stop pinning segments (docs/specs/wal.md §6.1):
// stream 2's entries and cell sit in early segments with NO floor —
// without removal that blocks the deletable prefix forever (pin-refresh
// does not apply: the entries themselves are live). Remove makes them
// tombstone-dead and reclamation proceeds.
func TestRemoveUnpinsSegments(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
	open := func() (*Store, error) { return Open(dir, testOptions(Options{SegmentSize: testSegSize})) }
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
	st2, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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

	st2, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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
