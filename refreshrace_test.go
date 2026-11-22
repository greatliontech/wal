package wal

import (
	"bytes"
	"path/filepath"
	"sync"
	"testing"
)

// The stale-relocation race (docs/specs/wal.md §6.1-6.2): a pin
// refresh reads its snapshot, loses the CPU while the pinned stream's
// own floor raise lands and a rotation moves the active segment, and
// then writes the OLD record into the LATER segment. The pins gate on
// their record's own index, so the stale relocation must not steal
// the pin from the authoritative record's segment: reclamation keeps
// that segment, and replay serves the acked floor and metadata. The
// refreshGate seam parks the refresh in exactly the read-done/
// write-pending window; these tests drive the floor and install
// variants of the race the seam's cell-path user (remove_test.go)
// cannot reach.
//
// Load-bearing layout: while the refresh is PARKED it holds
// refreshMu, and the racing raise runs removeDeletable — a nonempty
// stale-pin report there would nest refreshPins and self-deadlock on
// refreshMu. The filler stream's live entries in the first segment
// keep that report empty (the prefix is entry-blocked, not
// stale-pin-blocked) until the squeeze, which runs after release.

// fillRotate appends enough stream filler to guarantee at least one
// rotation at the given segment size, returning the stream's new last
// index.
func fillRotate(t *testing.T, st *Store, stream, from uint64, segSize int) uint64 {
	t.Helper()
	payload := bytes.Repeat([]byte("f"), 700)
	n := uint64(segSize/700 + 2)
	for i := uint64(0); i < n; i++ {
		if err := st.Append(stream, []Entry{ent(from+1+i, 1, payload)}, nil, Durable); err != nil {
			t.Fatalf("filler append: %v", err)
		}
	}
	return from + n
}

// parkRefresh installs the seam so the FIRST refresh parks after its
// snapshot read until release closes; later calls pass through.
func parkRefresh(st *Store) (entered, release chan struct{}) {
	entered = make(chan struct{})
	release = make(chan struct{})
	var once sync.Once
	st.refreshGate = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	return entered, release
}

func TestStaleFloorRefreshKeepsAuthoritativePin(t *testing.T) {
	const segSize = 4 << 10
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Stream 7: ten entries, floor 2 — the state the stale snapshot
	// will carry.
	var ents []Entry
	for i := uint64(1); i <= 10; i++ {
		ents = append(ents, ent(i, 1, []byte{byte(i)}))
	}
	if err := st.Append(7, ents, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.SetFloor(7, 2, []byte("meta-stale")); err != nil {
		t.Fatalf("floor 2: %v", err)
	}
	// Rotate so the authoritative record lands in its own segment,
	// apart from 7's entries.
	last8 := fillRotate(t, st, 8, 0, segSize)

	entered, release := parkRefresh(st)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := st.refreshPins(pinReport{floorStreams: []uint64{7}}); err != nil {
			t.Errorf("refreshPins: %v", err)
		}
	}()
	<-entered // snapshot (2, meta-stale) read; write pending

	// The racing floor raise lands its record and its note, and a
	// further rotation moves the active segment: the parked refresh
	// will write floor-2 into a segment LATER than floor-10's. The
	// raise goes to the stream's LAST index deliberately: reclamation
	// is prefix-only, so the entry-holding first segment must become
	// deletable for the pin alone to decide the authoritative
	// record's segment — the layout in which a stolen pin is
	// convictable.
	if err := st.SetFloor(7, 10, []byte("meta-acked")); err != nil {
		t.Fatalf("floor 10: %v", err)
	}
	last8 = fillRotate(t, st, 8, last8, segSize)
	close(release)
	wg.Wait()

	// Reclamation squeeze: raise the filler stream's floor over its
	// entries so only the pins decide the older segments' fate — a
	// stolen pin would free the authoritative record's segment here.
	before, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err := st.SetFloor(8, last8, nil); err != nil {
		t.Fatalf("floor 8: %v", err)
	}
	// The squeeze must actually reclaim: a stale re-emission that
	// REGRESSED the tracked floor (the pin gate's other half) would
	// stall reclamation of the whole prefix — the authoritative
	// segment then survives vacuously and disk grows without bound.
	after, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	if len(after) >= len(before) {
		t.Fatalf("squeeze reclaimed nothing (%d -> %d segments) — reclamation stalled", len(before), len(after))
	}

	check := func(stage string, s *Store) {
		t.Helper()
		first, err := s.First(7)
		if err != nil {
			t.Fatalf("%s: first: %v", stage, err)
		}
		if first != 11 {
			t.Fatalf("%s: floor regressed: first=%d, want 11 (floor 10)", stage, first)
		}
		meta, ok, err := s.FloorMeta(7)
		if err != nil || !ok {
			t.Fatalf("%s: floor meta: ok=%v err=%v", stage, ok, err)
		}
		if string(meta) != "meta-acked" {
			t.Fatalf("%s: stale refresh stole the metadata: %q", stage, meta)
		}
	}
	check("live", st)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	check("reopened", st2)
}

func TestStaleInstallRefreshKeepsAuthoritativePin(t *testing.T) {
	const segSize = 4 << 10
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	var ents []Entry
	for i := uint64(1); i <= 4; i++ {
		ents = append(ents, ent(i, 3, []byte{byte(i)}))
	}
	if err := st.Append(7, ents, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.Install(7, 11, 3, []byte("meta-stale")); err != nil {
		t.Fatalf("install 11: %v", err)
	}
	last8 := fillRotate(t, st, 8, 0, segSize)

	entered, release := parkRefresh(st)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := st.refreshPins(pinReport{instStreams: []uint64{7}}); err != nil {
			t.Errorf("refreshPins: %v", err)
		}
	}()
	<-entered // snapshot triple (11, 3, meta-stale) read; write pending

	if err := st.Install(7, 12, 3, []byte("meta-acked")); err != nil {
		t.Fatalf("install 12: %v", err)
	}
	last8 = fillRotate(t, st, 8, last8, segSize)
	close(release)
	wg.Wait()

	if err := st.SetFloor(8, last8, nil); err != nil {
		t.Fatalf("floor 8: %v", err)
	}

	check := func(stage string, s *Store) {
		t.Helper()
		first, err := s.First(7)
		if err != nil {
			t.Fatalf("%s: first: %v", stage, err)
		}
		if first != 13 {
			t.Fatalf("%s: floor regressed: first=%d, want 13 (install 12)", stage, first)
		}
		meta, ok, err := s.FloorMeta(7)
		if err != nil || !ok {
			t.Fatalf("%s: floor meta: ok=%v err=%v", stage, ok, err)
		}
		if string(meta) != "meta-acked" {
			t.Fatalf("%s: stale re-emission stole the metadata: %q", stage, meta)
		}
	}
	check("live", st)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	check("reopened", st2)
}

// The cell pin's half of the same race (REQ-wal-revision-order over
// REQ-wal-acked-durable): a pin-refresh snapshots (cell, rev N-1),
// parks; a racing cell advance allocates rev N; the released
// refresh's stale record lands in a LATER segment. The pin must stay
// with the authoritative rev-N record — a stolen pin lets the
// reclamation squeeze free rev N's segment, and reopen would resolve
// the stream's cell to the stale revision: an acked durable cell
// lost across restart.
func TestStaleCellRefreshKeepsAuthoritativePin(t *testing.T) {
	const segSize = 4 << 10
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Stream 7: the cell the stale snapshot will carry (rev 1).
	if err := st.Append(7, nil, cellOf(1, 7, 1), Durable); err != nil {
		t.Fatalf("cell rev 1: %v", err)
	}
	last8 := fillRotate(t, st, 8, 0, segSize)

	entered, release := parkRefresh(st)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := st.refreshPins(pinReport{cellStreams: []uint64{7}}); err != nil {
			t.Errorf("refreshPins: %v", err)
		}
	}()
	<-entered // snapshot (rev 1) read; write pending

	// The racing real advance: rev 2 lands NOW, in the pre-rotation
	// segment; a further rotation moves the active segment so the
	// parked refresh writes rev 1 into a LATER one.
	acked := cellOf(2, 7, 2)
	if err := st.Append(7, nil, acked, Durable); err != nil {
		t.Fatalf("cell rev 2: %v", err)
	}
	last8 = fillRotate(t, st, 8, last8, segSize)
	close(release)
	wg.Wait()

	// Reclamation squeeze: only the pins decide the older segments'
	// fate — a stolen pin frees the authoritative record's segment.
	if err := st.SetFloor(8, last8, nil); err != nil {
		t.Fatalf("floor 8: %v", err)
	}

	check := func(stage string, s *Store) {
		t.Helper()
		got, ok, err := s.CellOf(7)
		if err != nil || !ok {
			t.Fatalf("%s: cell: ok=%v err=%v", stage, ok, err)
		}
		if got != *acked {
			t.Fatalf("%s: stale refresh stole the cell pin: %v, want the acked %v", stage, got, *acked)
		}
	}
	check("live", st)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	check("reopen", st2)

	// The REPLAY pin faces the same theft: the reopened store's pin
	// state was rebuilt from file order, and a post-reopen squeeze
	// frees whatever it left unpinned. A replay pin that followed
	// file order instead of the fold's winner loses the acked cell
	// at the THIRD open.
	last8b := fillRotate(t, st2, 8, last8, segSize)
	if err := st2.SetFloor(8, last8b, nil); err != nil {
		t.Fatalf("post-reopen floor 8: %v", err)
	}
	check("post-reopen squeeze", st2)
	if err := st2.Close(); err != nil {
		t.Fatalf("close 2: %v", err)
	}
	st3, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("third open: %v", err)
	}
	defer func() { _ = st3.Close() }()
	check("third open", st3)
}
