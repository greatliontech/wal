package wal

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

// The §7 trap: an observed same-stream overlap with an append's
// SERIALIZED REGION — the submit, where the record writes and the
// index mutates — panics: a caller bug made loud instead of a silent
// record-stream/live-state divergence. The submitGate seam parks an
// append inside that region; a same-stream SetFloor landing there
// must trip the stream's write-op token, while a different stream's
// op stays legal and concurrent. The append's FLUSH WAIT is outside
// the region: its index effects are fully noted at submit, so a
// same-stream floor verb during the outstanding flush is legal —
// the second half pins that edge (the pipelined drive's
// floor-advance-without-drain rests on it).
func TestSameStreamOverlapTrapsLoud(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	if err := st.Append(7, []Entry{ent(1, 1, []byte{7})}, nil, Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	st.submitGate = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = st.Append(9, []Entry{ent(2, 1, []byte{2})}, nil, Durable)
	}()
	<-entered
	// Cross-stream stays legal against a held serialized region.
	if err := st.SetFloor(7, 1, nil); err != nil {
		t.Fatalf("cross-stream op during stream 9's submit: %v", err)
	}
	// Same-stream overlap with the serialized region trips the trap.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("same-stream SetFloor during an in-flight submit did not trip the §7 trap")
			}
		}()
		_ = st.SetFloor(9, 1, nil)
	}()
	close(release)
	wg.Wait()
	st.submitGate = nil

	// The flush wait is OUTSIDE the serialized region: an async
	// append's completion outstanding, a same-stream SetFloor is
	// legal and the completion still resolves.
	sentered := make(chan struct{})
	srelease := make(chan struct{})
	var sonce sync.Once
	st.syncGate = func() {
		sonce.Do(func() {
			close(sentered)
			<-srelease
		})
	}
	var done <-chan error
	var aerr error
	adone := make(chan struct{})
	go func() {
		defer close(adone)
		_, done, aerr = st.AppendAsync(9, []Entry{ent(3, 1, []byte{3})}, nil, Durable)
	}()
	<-sentered
	// The submit's serialized region is over (the gate parks after
	// it) — wait for the submit call itself to return, then overlap
	// the outstanding flush.
	close(srelease)
	<-adone
	if aerr != nil {
		t.Fatalf("async submit: %v", aerr)
	}
	if err := st.SetFloor(9, 2, nil); err != nil {
		t.Fatalf("same-stream SetFloor during an outstanding flush: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("outstanding completion after the floor raise: %v", err)
	}
}

// §2 append rejections (docs/specs/wal.md): a gap above last, and entries
// wholly at or below the floor, error WITHOUT mutating the stream — an
// accepted gap record would be durably written before the fold errors,
// and replay would then refuse a log the live store acked.
func TestAppendRejections(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ents := make([]Entry, 5)
	for i := range ents {
		ents[i] = ent(uint64(i+1), 1, []byte{byte(i + 1)})
	}
	if err := st.Append(1, ents, cellOf(1, 1, 5), Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}

	if err := st.Append(1, []Entry{ent(7, 1, nil)}, nil, Durable); err == nil {
		t.Fatal("gap append (first 7 > last+1 6) accepted")
	}
	if err := st.SetFloor(1, 3, nil); err != nil {
		t.Fatalf("setfloor: %v", err)
	}
	if err := st.Append(1, []Entry{ent(2, 1, nil), ent(3, 1, nil)}, nil, Durable); err == nil {
		t.Fatal("append wholly at-or-below the floor accepted")
	}

	// The rejections mutated nothing.
	if last, _ := st.Last(1); last != 5 {
		t.Fatalf("Last after rejections: got %d want 5", last)
	}
	if first, _ := st.First(1); first != 4 {
		t.Fatalf("First after rejections: got %d want 4", first)
	}

	// Boundary legals: a rewind overlapping the floor but ending above it,
	// and an append at exactly last+1.
	if err := st.Append(1, []Entry{ent(3, 2, nil), ent(4, 2, nil), ent(5, 2, nil), ent(6, 2, nil)}, nil, Durable); err != nil {
		t.Fatalf("floor-overlapping rewind rejected: %v", err)
	}
	if err := st.Append(1, []Entry{ent(7, 2, nil)}, nil, Durable); err != nil {
		t.Fatalf("append at last+1 rejected: %v", err)
	}
	if last, _ := st.Last(1); last != 7 {
		t.Fatalf("Last: got %d want 7", last)
	}

	// Replay accepts exactly what the live store acked.
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if last, _ := st2.Last(1); last != 7 {
		t.Fatalf("Last after reopen: got %d want 7", last)
	}
}

// §3.1 single-opener exclusion: a live directory refuses a second
// opener — recovery mutates the directory, so a concurrent open could
// durably destroy bytes the first opener is about to ack. The lock dies
// with the handle: after Close (or opener death) the directory opens.
func TestSecondOpenerRefused(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10})); !errors.Is(err, ErrLocked) {
		if st2 != nil {
			_ = st2.Close()
		}
		t.Fatalf("second opener on live directory: err = %v, want ErrLocked", err)
	}
	// The refused open mutated nothing the first opener misses.
	if err := st.Append(1, []Entry{ent(2, 1, []byte{2})}, nil, Durable); err != nil {
		t.Fatalf("append after refused second open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st3, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen after Close refused: %v", err)
	}
	defer func() { _ = st3.Close() }()
	if last, _ := st3.Last(1); last != 2 {
		t.Fatalf("Last: got %d want 2", last)
	}
}

// TestOpenRequiresSegmentSize pins Options.SegmentSize default and bounds:
// 0 defaults to DefaultSegmentSize (64 MiB), values >= MinSegmentSize (256 B)
// succeed, and negative or positive sub-minimum values (< MinSegmentSize)
// refuse loudly at Open and Inspect.
func TestOpenRequiresSegmentSize(t *testing.T) {
	for _, sz := range []int64{-4096, -1, 1, headerLen, MinSegmentSize - 1} {
		if _, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: sz})); err == nil || !strings.Contains(err.Error(), "SegmentSize") {
			t.Fatalf("Open(SegmentSize=%d): err=%v, want loud SegmentSize refusal", sz, err)
		}
		if _, err := Inspect(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: sz})); err == nil || !strings.Contains(err.Error(), "SegmentSize") {
			t.Fatalf("Inspect(SegmentSize=%d): err=%v, want loud SegmentSize refusal", sz, err)
		}
	}
	minDir := testStoreDir(t)
	stMin, err := Open(context.Background(), minDir, testOptions(Options{SegmentSize: MinSegmentSize}))
	if err != nil {
		t.Fatalf("Open(MinSegmentSize=%d): %v", MinSegmentSize, err)
	}
	if stMin.seg.maxSize != MinSegmentSize {
		t.Fatalf("MinSegmentSize maxSize = %d, want %d", stMin.seg.maxSize, MinSegmentSize)
	}
	_ = stMin.Close()

	// Reopening an existing store with SegmentSize == 0 inherits its persisted
	// SegmentSize, whereas a mismatched non-zero SegmentSize refuses upfront.
	stInh, err := Open(context.Background(), minDir, testOptions(Options{}))
	if err != nil {
		t.Fatalf("Open(inherit SegmentSize=0): %v", err)
	}
	if stInh.seg.maxSize != MinSegmentSize {
		t.Fatalf("inherited maxSize = %d, want %d", stInh.seg.maxSize, MinSegmentSize)
	}
	_ = stInh.Close()
	if _, err := Open(context.Background(), minDir, testOptions(Options{SegmentSize: MinSegmentSize * 2})); !errors.Is(err, ErrSegmentSizeMismatch) {
		t.Fatalf("Open(mismatched SegmentSize) = %v, want ErrSegmentSizeMismatch", err)
	}
	if _, err := Inspect(context.Background(), minDir, testOptions(Options{SegmentSize: MinSegmentSize * 2})); !errors.Is(err, ErrSegmentSizeMismatch) {
		t.Fatalf("Inspect(mismatched SegmentSize) = %v, want ErrSegmentSizeMismatch", err)
	}

	// Verify SegmentSize == 0 defaults to DefaultSegmentSize (64 MiB) using an
	// in-memory/no-sync seam without zero-filling 64 MiB on physical disk twice.
	stDef, err := Open(context.Background(), testStoreDir(t), testOptions(Options{}))
	if err != nil {
		t.Fatalf("Open(default SegmentSize=0): %v", err)
	}
	if stDef.seg.maxSize != DefaultSegmentSize {
		t.Fatalf("default maxSize = %d, want DefaultSegmentSize (%d)", stDef.seg.maxSize, DefaultSegmentSize)
	}
	if err := stDef.Close(); err != nil {
		t.Fatalf("Close(default SegmentSize): %v", err)
	}
}

// REQ-wal-close: a released store is a refusal state — a write after
// Close errors distinguishably, never undefined behavior.
func TestWriteAfterCloseRefuses(t *testing.T) {
	st, err := Open(context.Background(), testStoreDir(t), Options{SegmentSize: 4 << 10})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, []byte("a"))}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := st.Append(1, []Entry{ent(2, 1, []byte("b"))}, nil, Durable); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after close = %v, want ErrClosed", err)
	}
}
