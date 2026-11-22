package wal

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

// The close-straddling append (docs/specs/wal.md §7): an Append still
// in flight when Close begins breaches the caller-serialization
// contract — behavior is undefined, but the store hardens the
// interleaving to a loud wave failure rather than a nil dereference
// or a fake device fault. Three windows, three pins:
//
//   - write stage vs a completed Close: segments.write's closed gate
//     (pinned by the post-close append in contract_test.go);
//   - sync stage vs a completing Close: the record is written, Close
//     runs to completion, and the append's own wave meets the nil
//     file — ErrClosed, no durability ack (the syncGate seam parks
//     the append in exactly that window);
//   - a wave leader's captured fd vs Close: the leader holds the fd
//     in an in-flight flush, and Close must wait the flushRefs fence
//     out before closing it — otherwise the flush fails EBADF and
//     poisons the store as a fake device fault (the flushGate seam
//     parks the leader in exactly that window; found by schedule
//     exploration under the dst toolchain).

func TestCloseStraddleSyncStageFailsLoud(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(9, []Entry{ent(1, 1, []byte{1}), ent(2, 1, []byte{2}), ent(3, 1, []byte{3})}, nil, Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	st.syncGate = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	var appendErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		appendErr = st.Append(9, []Entry{ent(4, 1, []byte{4})}, nil, Durable)
	}()
	<-entered // record 4 written; durability wave pending
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	close(release)
	wg.Wait()
	if !errors.Is(appendErr, ErrClosed) {
		t.Fatalf("straddled append = %v, want ErrClosed (loud, no ack)", appendErr)
	}
	// The record was written before Close's final flush, so it is
	// durable — the loud failure withheld the ACK, not the bytes.
	st2, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	last, err := st2.Last(9)
	if err != nil || last != 4 {
		t.Fatalf("reopen last = %d, %v; want 4 (written before Close's flush)", last, err)
	}
}

func TestCloseWaitsOutInFlightFlush(t *testing.T) {
	dir := testStoreDir(t)
	// A REAL-sync seam, deliberately: the breakage this fence prevents
	// is a flush landing on a closed fd, and the suite's default
	// NoSyncFS elides exactly that flush — under it a broken fence is
	// unobservable. EBADF comes from fd validity, not the medium, so
	// the tempdir is fine.
	st, err := Open(dir, Options{SegmentSize: 4 << 10, FS: ConfinedFS(os.TempDir(), OSFS())})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	st.seg.flushGate = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	var appendErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		appendErr = st.Append(9, []Entry{ent(2, 1, []byte{2})}, nil, Durable)
	}()
	<-entered // the append's wave holds the captured fd, flush pending
	closed := make(chan error, 1)
	go func() { closed <- st.Close() }()
	select {
	case err := <-closed:
		// Close ran to completion under a leader-held fd — the fence is
		// broken. Release the leader so its flush convicts the breakage
		// below (EBADF on the closed fd).
		if err != nil {
			t.Fatalf("close: %v", err)
		}
		close(release)
	case <-time.After(100 * time.Millisecond):
		// Close is parked behind the flushRefs fence (with the fence it
		// CANNOT complete before release, so this arm is deterministic
		// for correct code).
		close(release)
		if err := <-closed; err != nil {
			t.Fatalf("close: %v", err)
		}
	}
	wg.Wait()
	if appendErr != nil {
		t.Fatalf("append under a fenced close = %v, want clean ack (its flush ran on a live fd)", appendErr)
	}
	st2, err := Open(dir, Options{SegmentSize: 4 << 10, FS: ConfinedFS(os.TempDir(), OSFS())})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	last, err := st2.Last(9)
	if err != nil || last != 2 {
		t.Fatalf("reopen last = %d, %v; want 2", last, err)
	}
}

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
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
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
