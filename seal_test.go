package wal

import (
	"errors"
	"math"
	"testing"
)

// The seal fence (docs/specs/wal.md §2, REQ-wal-seal): after Seal acks, every
// Append shape refuses with ErrSealed — entries, cell-only, either
// class — across a reopen, until Remove; reads and floor raises stay
// legal; a removed-then-recreated stream is unsealed.
func TestSealFencesAppends(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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
	st2, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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
	st2, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
	st2, err := Open(dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if err := st2.Append(9, []Entry{ent(2, 1, nil)}, nil, Durable); !errors.Is(err, ErrSealed) {
		t.Fatalf("fence lost after reclamation + reopen: %v", err)
	}
}
