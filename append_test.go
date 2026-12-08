package wal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// The async append surface (docs/specs/wal.md §7): AppendAsync's
// serialized region is the submit; the completion resolves at flush
// coverage, in submission order per stream, with poison and close
// surfacing through outstanding completions.

// TestAsyncAppendAckAfterFlushOnly: a completion must not resolve
// before its record's flush completes — the seam's entire point is
// overlapping the wait, never skipping it. The flushGate parks the
// wave between fd capture and flush; the completion must stay
// unresolved until release. Both sync modes.
func TestAsyncAppendAckAfterFlushOnly(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer st.Close()
			gate := make(chan struct{})
			entered := make(chan struct{}, 8)
			st.seg.flushGate = func() {
				entered <- struct{}{}
				<-gate
			}
			_, done, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
			if err != nil {
				t.Fatalf("submit: %v", err)
			}
			<-entered
			select {
			case e := <-done:
				t.Fatalf("completion resolved (%v) while the flush was parked", e)
			case <-time.After(20 * time.Millisecond):
			}
			close(gate)
			st.seg.flushGate = nil
			select {
			case e := <-done:
				if e != nil {
					t.Fatalf("completion: %v", e)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("completion never resolved after the flush")
			}
		})
	}
}

// TestAsyncAppendAloneMakesProgress: one async append with no other
// traffic resolves in BOTH modes (REQ-wal-flush-progress — wave mode
// has no blocked waiter to lead, so the completion driver must).
func TestAsyncAppendAloneMakesProgress(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer st.Close()
			_, done, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
			if err != nil {
				t.Fatalf("submit: %v", err)
			}
			select {
			case e := <-done:
				if e != nil {
					t.Fatalf("completion: %v", e)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a lone async append never completed (flush progress)")
			}
		})
	}
}

// TestAsyncAppendCompletionCoversOnlyFlushed: a wave's publish
// resolves exactly the completions its flush COVERED — a submit
// landing mid-flush stays outstanding until its own covering wave.
// Wave 1 is parked after A submits; B submits during the park; wave
// 1's release must resolve A alone, with wave 2 (B's) parked to
// hold the observation window open deterministically.
func TestAsyncAppendCompletionCoversOnlyFlushed(t *testing.T) {
	st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	entered := make(chan struct{})
	gate := make(chan struct{})
	st.seg.flushGate = func() {
		entered <- struct{}{}
		<-gate
	}
	_, doneA, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
	if err != nil {
		t.Fatalf("submit A: %v", err)
	}
	<-entered // wave 1 parked; its captured target covers A only
	_, doneB, err := st.AppendAsync(9, []Entry{ent(2, 1, []byte{2})}, nil, Durable)
	if err != nil {
		t.Fatalf("submit B: %v", err)
	}
	gate <- struct{}{} // release wave 1
	select {
	case e := <-doneA:
		if e != nil {
			t.Fatalf("A: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("A never resolved after its covering wave")
	}
	// A wrongly-covered B fires under the SAME lock hold as A, so
	// its buffer is already full here — this check is deterministic,
	// before wave 2 is waited on (a starved wave 2 must not convert
	// the defect into a hang).
	select {
	case e := <-doneB:
		t.Fatalf("B resolved (%v) by wave 1, which did not cover it", e)
	default:
	}
	<-entered          // wave 2: B's covering wave
	gate <- struct{}{} // release wave 2
	select {
	case e := <-doneB:
		if e != nil {
			t.Fatalf("B: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("B never resolved after its covering wave")
	}
	st.seg.flushGate = nil
}

// TestAsyncAppendCompletionOrder: per-stream completions resolve in
// submission order — when a later submit's completion has resolved,
// every earlier one of that stream has too (the monotone watermark's
// entailed ordering, pinned). Interleaved across streams from one
// caller (same-stream serialization is the caller's).
func TestAsyncAppendCompletionOrder(t *testing.T) {
	st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 64 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	const perStream = 16
	streams := []uint64{3, 9, 40}
	dones := map[uint64][]<-chan error{}
	for i := 1; i <= perStream; i++ {
		for _, s := range streams {
			_, d, err := st.AppendAsync(s, []Entry{ent(uint64(i), 1, []byte{byte(i)})}, nil, Durable)
			if err != nil {
				t.Fatalf("submit stream %d idx %d: %v", s, i, err)
			}
			dones[s] = append(dones[s], d)
		}
	}
	// Wait for each stream's LAST completion, then every earlier one
	// must already be resolved: the firing is heap-ordered under one
	// lock, so a resolved later completion proves the earlier fired.
	for _, s := range streams {
		ds := dones[s]
		select {
		case e := <-ds[len(ds)-1]:
			if e != nil {
				t.Fatalf("stream %d last completion: %v", s, e)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("stream %d last completion never resolved", s)
		}
		for i := 0; i < len(ds)-1; i++ {
			select {
			case e := <-ds[i]:
				if e != nil {
					t.Fatalf("stream %d completion %d: %v", s, i, e)
				}
			default:
				t.Fatalf("stream %d completion %d unresolved though a later one resolved (submission order broken)", s, i)
			}
		}
	}
}

// TestAsyncAppendPoisonCompletesOutstanding: a failing flush poisons
// the store and every outstanding completion resolves with the
// ORIGINAL error (REQ-wal-poison-latch's async surface) — nothing
// hangs, nothing acks.
func TestAsyncAppendPoisonCompletesOutstanding(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 4 << 10})
	boom := errors.New("device gone")
	ffs.arm("datasync", func(string) error { return boom })
	// Park the flush while every submit lands: without the park, the
	// first wave's poison can legitimately refuse later SUBMITS (the
	// write's poison gate) — the staged case is all four OUTSTANDING
	// when the flush fails.
	gate := make(chan struct{})
	entered := make(chan struct{}, 8)
	st.seg.flushGate = func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
	}
	var dones []<-chan error
	for i := 1; i <= 4; i++ {
		_, d, err := st.AppendAsync(9, []Entry{ent(uint64(i), 1, []byte{byte(i)})}, nil, Durable)
		if err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
		dones = append(dones, d)
	}
	<-entered
	close(gate)
	for i, d := range dones {
		select {
		case e := <-d:
			if !errors.Is(e, boom) {
				t.Fatalf("completion %d resolved %v, want the original poison error", i, e)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("completion %d never resolved after the poison", i)
		}
	}
	// The latch holds: later submits refuse with the original error.
	if _, _, err := st.AppendAsync(9, []Entry{ent(5, 1, []byte{5})}, nil, Durable); !errors.Is(err, boom) {
		t.Fatalf("post-poison submit = %v, want the latched original error", err)
	}
}

// TestAsyncAppendCrossStreamPoisonCompletesOutstanding: a poison
// arriving through the WRITE path (another stream's faulted submit)
// must resolve every outstanding completion with the latched error —
// the flush drivers exit on the latch, so an unfired completion
// would strand forever, not just late.
func TestAsyncAppendCrossStreamPoisonCompletesOutstanding(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 4 << 10})
	gate := make(chan struct{})
	entered := make(chan struct{}, 8)
	var closing atomic.Bool
	st.seg.flushGate = func() {
		if closing.Load() {
			return
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
	}
	_, doneA, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
	if err != nil {
		t.Fatalf("submit A: %v", err)
	}
	<-entered // wave in flight (covers A)
	_, doneB, err := st.AppendAsync(9, []Entry{ent(2, 1, []byte{2})}, nil, Durable)
	if err != nil {
		t.Fatalf("submit B: %v", err)
	}
	boom := errors.New("write torn")
	ffs.arm("writeat", func(string) error { return boom })
	if _, _, err := st.AppendAsync(7, []Entry{ent(1, 1, []byte{7})}, nil, Durable); !errors.Is(err, boom) {
		t.Fatalf("faulted submit = %v, want the injected error", err)
	}
	// The write-path poison must resolve BOTH outstanding
	// completions with the latched error, in-flight wave or not —
	// conservative for A (its flush may yet succeed), mandatory for
	// B (no future wave will ever fire under the latch).
	for name, d := range map[string]<-chan error{"A": doneA, "B": doneB} {
		select {
		case e := <-d:
			if !errors.Is(e, boom) {
				t.Fatalf("%s resolved %v, want the latched error", name, e)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s stranded after a write-path poison", name)
		}
	}
	closing.Store(true)
	close(gate)
}

// TestAsyncAppendCloseFailsOutstanding: Close over an outstanding
// completion is a §7 caller breach — loud and safe, never silent:
// the completion resolves ErrClosed, no durability ack.
func TestAsyncAppendCloseFailsOutstanding(t *testing.T) {
	st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	gate := make(chan struct{})
	entered := make(chan struct{}, 8)
	st.seg.flushGate = func() {
		entered <- struct{}{}
		<-gate
	}
	_, done, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- st.Close() }()
	select {
	case e := <-done:
		if !errors.Is(e, ErrClosed) {
			t.Fatalf("outstanding completion resolved %v at Close, want ErrClosed", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("outstanding completion never resolved at Close")
	}
	close(gate)
	<-closed
}

// TestAsyncAppendCompletionsSurviveCrossStreamSeal: a Seal issued
// against one stream while ANOTHER stream's wave is held mid-flush
// neither wedges the held completion nor the machinery after it —
// the outstanding completion resolves at release, the seal lands
// (its own record is durable, so it cannot resolve while every
// flush is parked), and a post-seal async append on the unsealed
// stream completes. The interleaving is the chain-rebind fan-out's:
// one group's stream seals while sibling groups' async traffic is
// in flight on the same store.
func TestAsyncAppendCompletionsSurviveCrossStreamSeal(t *testing.T) {
	st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	// The hook stays installed for the store's whole life (the seal's
	// wave reads it concurrently — a mid-run reset would race): after
	// release it is a pass-through, the closed gate returning
	// immediately and the non-blocking send dropping.
	gate := make(chan struct{})
	entered := make(chan struct{}, 8)
	st.seg.flushGate = func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
	}
	_, d1, err := st.AppendAsync(1, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	<-entered // the wave holds mid-flush
	sealDone := make(chan error, 1)
	go func() { sealDone <- st.Seal(2) }()
	select {
	case e := <-sealDone:
		t.Fatalf("seal resolved (%v) while every flush was parked — an unflushed seal would un-fence at the next crash", e)
	case <-time.After(20 * time.Millisecond):
	}
	close(gate)
	select {
	case e := <-d1:
		if e != nil {
			t.Fatalf("held completion: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the held completion never resolved after the seal")
	}
	select {
	case e := <-sealDone:
		if e != nil {
			t.Fatalf("seal: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the seal never resolved after release")
	}
	_, d2, err := st.AppendAsync(1, []Entry{ent(2, 1, []byte{2})}, nil, Durable)
	if err != nil {
		t.Fatalf("post-seal submit: %v", err)
	}
	select {
	case e := <-d2:
		if e != nil {
			t.Fatalf("post-seal completion: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a post-seal async append on the unsealed stream never completed")
	}
}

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
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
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
			if st.Poisoned() {
				t.Fatal("straddled Close poisoned the store instead of returning ErrClosed cleanly")
			}
			// The record was written before Close's final flush, so it is
			// durable — the loud failure withheld the ACK, not the bytes.
			st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()
			last, err := st2.Last(9)
			if err != nil || last != 4 {
				t.Fatalf("reopen last = %d, %v; want 4 (written before Close's flush)", last, err)
			}
		})
	}
}

func TestCloseWaitsOutInFlightFlush(t *testing.T) {
	dir := testStoreDir(t)
	// A REAL-sync seam, deliberately: the breakage this fence prevents
	// is a flush landing on a closed fd, and the suite's default
	// NoSyncFS elides exactly that flush — under it a broken fence is
	// unobservable. EBADF comes from fd validity, not the medium, so
	// the tempdir is fine.
	st, err := Open(context.Background(), dir, Options{SegmentSize: 4 << 10, FS: ConfinedFS(os.TempDir(), OSFS())})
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
	st2, err := Open(context.Background(), dir, Options{SegmentSize: 4 << 10, FS: ConfinedFS(os.TempDir(), OSFS())})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	last, err := st2.Last(9)
	if err != nil || last != 2 {
		t.Fatalf("reopen last = %d, %v; want 2", last, err)
	}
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

// The flush-progress witness (REQ-wal-flush-progress), sequential
// half: a durable append on an otherwise-idle store reaches its
// barrier with NO future work — for every reachable store state a
// single-goroutine sequence can build, each durable Append returns
// with a covering flush already issued. A store that waited on later
// appends to form its batch would hang here (nothing else ever
// arrives), and a store that returned WITHOUT the covering flush
// shows a non-advanced flush counter. Both sync modes swept.
func TestFlushProgressProperty(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 1 << 20, Pipe: mode.pipe}))
				if err != nil {
					rt.Fatalf("open: %v", err)
				}
				defer func() { _ = st.Close() }()
				next := map[uint64]uint64{}
				ops := rapid.IntRange(1, 24).Draw(rt, "ops")
				for i := 0; i < ops; i++ {
					stream := rapid.Uint64Range(1, 3).Draw(rt, "stream")
					durable := rapid.Bool().Draw(rt, "durable")
					cell := &Cell{Words: [5]uint64{uint64(i) + 1}}
					var ents []Entry
					class := Lazy
					if durable {
						class = Durable
						if rapid.Bool().Draw(rt, "entries") {
							next[stream]++
							ents = []Entry{{Index: next[stream], Epoch: 1, Payload: []byte{byte(i)}}}
						}
					}
					before := st.Stats().Flushes
					if err := st.Append(stream, ents, cell, class); err != nil {
						rt.Fatalf("op %d append: %v", i, err)
					}
					if durable && st.Stats().Flushes <= before {
						rt.Fatalf("op %d: durable append returned without a covering flush (%d)", i, before)
					}
				}
			})
		})
	}
}

// The concurrent half: a burst of durable appends across streams all
// reach their barriers with no trailing work — batching windows are
// bounded by observed flush activity, never by the arrival of later
// appends, so no straggler is left waiting for an append that never
// comes.
func TestFlushProgressConcurrentBurst(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 1 << 20, Pipe: mode.pipe}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = st.Close() }()
			const writers = 8
			var wg sync.WaitGroup
			errs := make(chan error, writers)
			for w := 0; w < writers; w++ {
				wg.Add(1)
				go func(stream uint64) {
					defer wg.Done()
					for i := uint64(1); i <= 4; i++ {
						if err := st.Append(stream, []Entry{{Index: i, Epoch: 1, Payload: []byte{byte(i)}}}, nil, Durable); err != nil {
							errs <- fmt.Errorf("stream %d append %d: %w", stream, i, err)
							return
						}
					}
				}(uint64(w + 1))
			}
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("durable appends stalled: a batching window waited on future work")
			}
			close(errs)
			for err := range errs {
				t.Error(err)
			}
		})
	}
}

// TestAppendAsyncEncryptedPipeProperty exercises AppendAsync monotonic sequence
// assignment, DurableSeq watermarks, segment rotation, cold reads (CacheBytes: -1),
// Scrub, and Close/Open replay under encrypted Pipe mode.
func TestAppendAsyncEncryptedPipeProperty(t *testing.T) {
	baseDir := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		dir, err := os.MkdirTemp(baseDir, "encpipe-*")
		if err != nil {
			rt.Fatalf("MkdirTemp: %v", err)
		}
		defer os.RemoveAll(dir)
		key := testEncKey(byte(rapid.Uint8().Draw(rt, "keyByte")))
		opts := testOptions(Options{
			SegmentSize:   1024,
			CacheBytes:    -1,
			Pipe:          rapid.Bool().Draw(rt, "pipe"),
			EncryptionKey: key,
		})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			rt.Fatalf("Open: %v", err)
		}
		closed := false
		defer func() {
			if !closed {
				_ = st.Close()
			}
		}()

		type pending struct {
			seq  uint64
			done <-chan error
		}
		var (
			waiters []pending
			prevSeq uint64
			want    = map[uint64][]Entry{}
			cells   = map[uint64]Cell{}
		)

		steps := rapid.IntRange(4, 24).Draw(rt, "steps")
		for range steps {
			stream := rapid.Uint64Range(1, 3).Draw(rt, "stream")
			cur := want[stream]
			nextIdx := uint64(len(cur) + 1)
			nEnts := rapid.IntRange(0, 3).Draw(rt, "nEnts")
			var ents []Entry
			if nEnts > 0 {
				ents = make([]Entry, nEnts)
				for i := range ents {
					plen := rapid.IntRange(0, 96).Draw(rt, "plen")
					var pay []byte
					if plen > 0 {
						pay = bytes.Repeat([]byte{byte(nextIdx) + byte(i)}, plen)
					}
					ents[i] = Entry{
						Index:   nextIdx + uint64(i),
						Epoch:   rapid.Uint64Range(1, 5).Draw(rt, "epoch"),
						Tag:     byte(rapid.IntRange(0, 2).Draw(rt, "tag")),
						Payload: pay,
					}
				}
			}
			var cell *Cell
			if nEnts == 0 || rapid.Bool().Draw(rt, "hasCell") {
				c := Cell{Words: [5]uint64{
					rapid.Uint64Range(1, 100).Draw(rt, "w0"),
					stream,
					nextIdx + uint64(max(nEnts, 1)) - 1,
					1,
					rapid.Uint64Range(0, 50).Draw(rt, "w4"),
				}}
				cell = &c
			}
			class := Durable
			if nEnts == 0 && rapid.Bool().Draw(rt, "lazy") {
				class = Lazy
			}
			seq, done, err := st.AppendAsync(stream, ents, cell, class)
			if err != nil {
				rt.Fatalf("AppendAsync: %v", err)
			}
			want[stream] = append(cur, cloneEntries(ents)...)
			if cell != nil {
				cells[stream] = *cell
			}
			if class == Durable {
				if seq <= prevSeq {
					rt.Fatalf("non-monotonic Durable AppendAsync seq: %d <= %d", seq, prevSeq)
				}
				prevSeq = seq
				waiters = append(waiters, pending{seq: seq, done: done})
			} else {
				if seq != 0 || done == nil {
					rt.Fatalf("Lazy AppendAsync returned (seq=%d, done=%v), want (0, non-nil ready ch)", seq, done)
				}
				if lerr := <-done; lerr != nil {
					rt.Fatalf("Lazy AppendAsync done err = %v, want nil", lerr)
				}
			}
		}

		for _, w := range waiters {
			if err := <-w.done; err != nil {
				rt.Fatalf("waiter seq=%d failed: %v", w.seq, err)
			}
			if got := st.DurableSeq(); got < w.seq {
				rt.Fatalf("DurableSeq = %d after seq=%d resolved, want >= %d", got, w.seq, w.seq)
			}
		}

		if _, err := st.Scrub(context.Background()); err != nil {
			rt.Fatalf("Scrub: %v", err)
		}
		if err := st.Close(); err != nil {
			rt.Fatalf("Close: %v", err)
		}
		closed = true

		// Wrong key must fail with ErrInvalidKey before reopening with the right key.
		wrongKey := bytes.Clone(key)
		wrongKey[0] ^= 0xff
		if _, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1024, EncryptionKey: wrongKey})); !errors.Is(err, ErrInvalidKey) {
			rt.Fatalf("Open with wrong key = %v, want ErrInvalidKey", err)
		}

		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			rt.Fatalf("Reopen: %v", err)
		}
		defer st2.Close()

		for stream, wantEnts := range want {
			if len(wantEnts) > 0 {
				gotEnts, err := st2.Entries(stream, 1, uint64(len(wantEnts)+1), 1<<20)
				if err != nil {
					rt.Fatalf("Entries(%d): %v", stream, err)
				}
				if !reflect.DeepEqual(gotEnts, wantEnts) {
					rt.Fatalf("Entries(%d) mismatch after encrypted replay:\ngot:  %+v\nwant: %+v", stream, gotEnts, wantEnts)
				}
			}
			if wantCell, ok := cells[stream]; ok {
				gotCell, gotOK, err := st2.CellOf(stream)
				if err != nil || !gotOK || gotCell != wantCell {
					rt.Fatalf("CellOf(%d) = (%+v, %v, %v), want (%+v, true, nil)", stream, gotCell, gotOK, err, wantCell)
				}
			}
		}
	})
}

func TestWritevAtSteppedChunkingShortWritesEINTRAndErrors(t *testing.T) {
	// 1. Empty / all-zero-len slices issue zero calls.
	calls := 0
	n, err := writevAtStepped(func([][]byte, int64) (int, error) {
		calls++
		return 0, nil
	}, [][]byte{nil, {}}, 128, 4)
	if err != nil || n != 0 || calls != 0 {
		t.Fatalf("empty bufs = (%d, %v, calls=%d), want (0, nil, 0)", n, err, calls)
	}

	// 2. Chunking across maxIov (both <=8 stack splitScratch and >8 heap splitScratch),
	// interleaved empty slices, 1-byte and mid-iovec short writes, and EINTR retries
	// without mutating caller slice headers.
	for _, maxIov := range []int{3, 12} {
		orig := make([][]byte, 29)
		var want []byte
		for i := range orig {
			if i%5 == 2 {
				orig[i] = nil
				continue
			}
			b := bytes.Repeat([]byte{byte(0x20 + i)}, 13+i*3)
			orig[i] = b
			want = append(want, b...)
		}
		savedPtrs := make([]*byte, len(orig))
		savedLens := make([]int, len(orig))
		for i := range orig {
			savedLens[i] = len(orig[i])
			if len(orig[i]) > 0 {
				savedPtrs[i] = &orig[i][0]
			}
		}

		const baseOff = 64
		disk := make([]byte, baseOff+len(want)+64)
		step := 0
		gotN, err := writevAtStepped(func(chunk [][]byte, off int64) (int, error) {
			if len(chunk) > maxIov {
				t.Fatalf("chunk len %d exceeds maxIov %d", len(chunk), maxIov)
			}
			step++
			if step%4 == 1 {
				return 0, syscall.EINTR
			}
			var flat []byte
			for _, c := range chunk {
				flat = append(flat, c...)
			}
			// Deterministic short writes splitting across slice boundaries:
			limit := len(flat)
			switch step % 3 {
			case 0:
				limit = min(limit, 1)
			case 1:
				limit = min(limit, max(1, len(flat)/2))
			}
			copy(disk[off:], flat[:limit])
			if step%5 == 0 {
				return limit, syscall.EINTR
			}
			return limit, nil
		}, orig, baseOff, maxIov)
		if err != nil || gotN != len(want) {
			t.Fatalf("maxIov=%d writevAtStepped = (%d, %v), want (%d, nil)", maxIov, gotN, err, len(want))
		}
		if !bytes.Equal(disk[baseOff:baseOff+len(want)], want) {
			t.Fatalf("maxIov=%d disk bytes mismatch", maxIov)
		}
		for i := range orig {
			if len(orig[i]) != savedLens[i] {
				t.Fatalf("caller slice %d len mutated: %d != %d", i, len(orig[i]), savedLens[i])
			}
			if len(orig[i]) > 0 && &orig[i][0] != savedPtrs[i] {
				t.Fatalf("caller slice %d base pointer mutated", i)
			}
		}
	}

	// 3. Zero-byte progress without error -> io.ErrShortWrite.
	if _, err := writevAtStepped(func([][]byte, int64) (int, error) {
		return 0, nil
	}, [][]byte{[]byte("abc")}, 0, 4); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("(0, nil) err = %v, want io.ErrShortWrite", err)
	}

	// 4. Over-reported byte count (> remaining) -> io.ErrShortWrite.
	if _, err := writevAtStepped(func([][]byte, int64) (int, error) {
		return 10, nil
	}, [][]byte{[]byte("abc")}, 0, 4); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("over-report err = %v, want io.ErrShortWrite", err)
	}

	// 5. Partial write followed by hard error returns partial count + error.
	sentinel := errors.New("enospc")
	calls = 0
	gotN, err := writevAtStepped(func([][]byte, int64) (int, error) {
		calls++
		if calls == 1 {
			return 2, nil
		}
		return 1, sentinel
	}, [][]byte{[]byte("abcdef")}, 0, 4)
	if !errors.Is(err, sentinel) || gotN != 3 {
		t.Fatalf("partial+err = (%d, %v), want (3, sentinel)", gotN, err)
	}
}

// REQ-wal-append, REQ-wal-encryption, & REQ-wal-poison-latch:
// oversized unencrypted appends issue scatter-gather writevAt across pooled
// and unpooled iovec shapes (including short writes, maxIov splits, and
// mid-call rotation fallback onto a non-vectored File), oversized
// encrypted/non-vectored appends and metadata records frame outside s.mu via
// bounded size-bucketed pools, and writevAt errors latch poison.
func TestOversizedAppendVectoredAndPooledStoreLifecycle(t *testing.T) {
	t.Run("vectored-short-writes-and-pools", func(t *testing.T) {
		vfs := &steppedVectoredFS{
			FS:        testFS(),
			maxIov:    4,
			shortStep: 40<<10 + 13,
		}
		dir := testStoreDir(t)
		opts := Options{
			SegmentSize: 32 << 20,
			CacheBytes:  -1,
			FS:          NoSyncFS(vfs), // exercises NoSyncFS -> steppedVectoredFile unwrapping!
		}
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}

		// 1. Single-entry 256 KiB batch (pooled vectoredScratch path).
		p1 := bytes.Repeat([]byte{0xa1}, 256<<10)
		if err := st.Append(1, []Entry{ent(1, 1, p1)}, cellOf(1, 9, 1), Durable); err != nil {
			t.Fatalf("append 256KiB: %v", err)
		}
		if vfs.writevCalls.Load() != 1 {
			t.Fatalf("expected 1 writevAt call after 256KiB append, got %d", vfs.writevCalls.Load())
		}

		// 2. Multi-entry batch with mixed empty + non-empty payloads (>4 entries -> vectoredScratchPool).
		var batch2 []Entry
		for i := uint64(2); i <= 21; i++ {
			var pl []byte
			if i%3 != 0 {
				pl = bytes.Repeat([]byte{byte(i)}, 16<<10)
			}
			batch2 = append(batch2, ent(i, 1, pl))
		}
		if err := st.Append(1, batch2, nil, Durable); err != nil {
			t.Fatalf("append multi-entry: %v", err)
		}
		if vfs.writevCalls.Load() != 2 {
			t.Fatalf("expected 2 writevAt calls, got %d", vfs.writevCalls.Load())
		}

		// 3. Unpooled vectored header path (> maxPooledVectoredEnts = 2048 entries).
		batch3 := make([]Entry, 2100)
		for i := range batch3 {
			idx := uint64(22 + i)
			batch3[i] = ent(idx, 2, []byte{byte(idx), byte(idx >> 8), 0x5a, 0xa5, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc})
		}
		if err := st.Append(1, batch3, nil, Durable); err != nil {
			t.Fatalf("append 2100-entry vectored batch: %v", err)
		}
		if vfs.writevCalls.Load() != 3 {
			t.Fatalf("expected 3 writevAt calls, got %d", vfs.writevCalls.Load())
		}

		// Verify cold Entries, ScanLive, and Scrub before and after reopen.
		got1, err := st.Entries(1, 1, 2122, math.MaxInt64)
		if err != nil || len(got1) != 2121 || !bytes.Equal(got1[0].Payload, p1) {
			t.Fatalf("Entries(1) = (len=%d, err=%v)", len(got1), err)
		}
		scanCount := 0
		if err := st.ScanLive(context.Background(), func(_ uint64, ents []Entry) error {
			scanCount += len(ents)
			return nil
		}); err != nil || scanCount != 2121 {
			t.Fatalf("ScanLive = (count=%d, err=%v)", scanCount, err)
		}
		if rep, err := st.Scrub(context.Background()); err != nil || len(rep.Findings) != 0 {
			t.Fatalf("Scrub = (%+v, %v)", rep, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}

		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		if last, err := st2.Last(1); err != nil || last != 2121 {
			_ = st2.Close()
			t.Fatalf("reopened Last = (%d, %v), want 2121", last, err)
		}

		// 4. Mid-call rotation fallback: writeAppend enters with vectoredHint=true,
		// then precheckAndRotateLocked rotates onto a non-vectored File
		// (dropVecOnOpen=true) and flattens iovs into getOversizedFrameBuf.
		if err := st2.Append(1, []Entry{ent(2122, 2, bytes.Repeat([]byte{0xcc}, 31<<20))}, nil, Durable); err != nil {
			_ = st2.Close()
			t.Fatalf("fill near maxSize: %v", err)
		}
		vfs.dropVecOnOpen.Store(true)
		vecBeforeFallback := vfs.writevCalls.Load()
		pFallback := bytes.Repeat([]byte{0xdd}, 1<<20)
		if err := st2.Append(1, []Entry{ent(2123, 2, pFallback)}, nil, Durable); err != nil {
			_ = st2.Close()
			t.Fatalf("append across non-vectored rotation: %v", err)
		}
		if vfs.writevCalls.Load() != vecBeforeFallback {
			_ = st2.Close()
			t.Fatalf("expected non-vectored fallback to use WriteAt, writevCalls=%d->%d", vecBeforeFallback, vfs.writevCalls.Load())
		}
		gotFb, err := st2.Entries(1, 2123, 2124, math.MaxInt64)
		if err != nil || len(gotFb) != 1 || !bytes.Equal(gotFb[0].Payload, pFallback) {
			_ = st2.Close()
			t.Fatalf("fallback Entries(2123) = (len=%d, err=%v)", len(gotFb), err)
		}

		// Rotate back onto a vectored File and inject writevAt fault -> must poison (REQ-wal-poison-latch).
		vfs.dropVecOnOpen.Store(false)
		if err := st2.Append(1, []Entry{ent(2124, 2, bytes.Repeat([]byte{0xef}, 31<<20+512<<10))}, nil, Durable); err != nil {
			_ = st2.Close()
			t.Fatalf("rotate back to vectored segment: %v", err)
		}
		vfs.failOnWritev.Store(vfs.writevCalls.Load() + 1)
		werr := st2.Append(1, []Entry{ent(2125, 2, bytes.Repeat([]byte{0xee}, 128<<10))}, nil, Durable)
		if werr == nil || !st2.Poisoned() {
			_ = st2.Close()
			t.Fatalf("expected writevAt error to poison store, got err=%v poisoned=%v", werr, st2.Poisoned())
		}
		_ = st2.Close()
	})

	// 5. Encrypted and non-vectored oversized framing across pool buckets (64 KiB+1 .. >16 MiB unpooled)
	// plus oversized SetFloor / Install metadata (> 64 KiB).
	for _, encKey := range [][]byte{nil, testEncKey(0x88)} {
		mode := "non-vectored-plain"
		if encKey != nil {
			mode = "encrypted"
		}
		t.Run(mode, func(t *testing.T) {
			vfs := &steppedVectoredFS{FS: testFS()}
			vfs.dropVecOnOpen.Store(true)
			dir := testStoreDir(t)
			opts := Options{
				SegmentSize:   32 << 20,
				CacheBytes:    -1,
				EncryptionKey: encKey,
				FS:            vfs,
			}
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			sizes := []int{
				64<<10 + 17, // bucket 0 (128 KiB)
				256 << 10,   // bucket 1 (256 KiB)
				2 << 20,     // bucket 4 (2 MiB)
				17 << 20,    // > 16 MiB unpooled path!
			}
			for i, sz := range sizes {
				idx := uint64(i + 1)
				pl := bytes.Repeat([]byte{byte(0x30 + i)}, sz)
				if err := st.Append(1, []Entry{ent(idx, 1, pl)}, nil, Durable); err != nil {
					t.Fatalf("append size %d: %v", sz, err)
				}
			}
			bigMeta := bytes.Repeat([]byte{0x77}, 96<<10)
			if err := st.SetFloor(1, 2, bigMeta); err != nil {
				t.Fatalf("oversized SetFloor: %v", err)
			}
			bigInstMeta := bytes.Repeat([]byte{0x99}, 100<<10)
			if err := st.Install(2, 50, 3, bigInstMeta); err != nil {
				t.Fatalf("oversized Install: %v", err)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			st2, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()
			gotEnts, err := st2.Entries(1, 3, 5, math.MaxInt64)
			if err != nil || len(gotEnts) != 2 || len(gotEnts[1].Payload) != 17<<20 {
				t.Fatalf("reopened Entries(1, 3, 5) = (len=%d, err=%v)", len(gotEnts), err)
			}
			if fm1, ok, err := st2.FloorMeta(1); err != nil || !ok || !bytes.Equal(fm1, bigMeta) {
				t.Fatalf("FloorMeta(1) mismatch: ok=%v err=%v", ok, err)
			}
			if fm2, ok, err := st2.FloorMeta(2); err != nil || !ok || !bytes.Equal(fm2, bigInstMeta) {
				t.Fatalf("FloorMeta(2) mismatch: ok=%v err=%v", ok, err)
			}
		})
	}
}

// A Lazy cell-only append must not flush; a Durable one must
// (docs/specs/wal.md §2, §4.2). The class is the caller's, so this pins
// the store honoring both durability classes on cell-only appends.
func TestLazyCellNoFlush(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 0), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	base := st.Stats().Flushes
	if err := st.Append(1, nil, cellOf(1, 1, 1), Lazy); err != nil { // commit-only shape
		t.Fatalf("lazy append: %v", err)
	}
	if got := st.Stats().Flushes; got != base {
		t.Fatalf("lazy cell write flushed: flushes %d -> %d", base, got)
	}
	if err := st.Append(1, nil, cellOf(2, 1, 1), Durable); err != nil { // word-0-change shape
		t.Fatalf("durable append: %v", err)
	}
	if got := st.Stats().Flushes; got <= base {
		t.Fatalf("durable cell write did not flush: flushes still %d", got)
	}
	// A lazy append carrying entries is outside the contract.
	if err := st.Append(1, []Entry{ent(2, 2, []byte{2})}, nil, Lazy); err == nil {
		t.Fatal("lazy append with entries was accepted")
	}
}

// The batching-window gate (pure decision: wall-clock batching effects
// are bench territory). Mutation pins: dropping the pending>1 condition
// fails the lone-append case; dropping w>0 fails the eager case.
func TestWindowGate(t *testing.T) {
	for _, tc := range []struct {
		pending, lastBatch uint64
		w                  time.Duration
		want               bool
	}{
		{0, 0, time.Millisecond, false}, // idle store
		{1, 1, time.Millisecond, false}, // steady single writer: eager, no idle-floored sleep
		{2, 0, time.Millisecond, true},  // burst on idle store: engage immediately
		{1, 8, time.Millisecond, true},  // sustained load, queue momentarily drained: keep the window
		{8, 8, time.Millisecond, true},
		{8, 8, 0, false}, // eager/adaptive-unprimed: no window resolved
	} {
		if got := shouldWaitWindow(tc.pending, tc.lastBatch, tc.w); got != tc.want {
			t.Fatalf("shouldWaitWindow(%d, %d, %v) = %v, want %v", tc.pending, tc.lastBatch, tc.w, got, tc.want)
		}
	}
}

// Pins the cell-revision replay rule (max-rev-wins, not last-in-file-order;
// docs/specs/wal.md REQ-wal-revision-order): a pin-refresh record carrying a
// STALE revision is written AFTER a newer real cell record — the exact
// outcome of the refresh/append race — and reopen must keep the newer state.
// Mutation pin: reverting the replay fold to last-record-wins fails this.
func TestCellRevisionBeatsFileOrder(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(1, []Entry{ent(1, 3, []byte{1})}, cellOf(3, 2, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	staleCell, staleRev, ok := st.cl.withRev(1)
	if !ok {
		t.Fatal("no cell")
	}
	newCell := cellOf(4, 3, 1) // the racing real append: words 0/1 advanced
	if err := st.Append(1, nil, newCell, Durable); err != nil {
		t.Fatalf("append new cell: %v", err)
	}
	// The refresh's stale record lands AFTER the newer one in file order.
	if _, _, err := st.seg.write(func(buf []byte) []byte {
		return appendPayload(buf, 1, nil, &staleCell, staleRev)
	}, writeTouch{stream: 1, hasCell: true}); err != nil {
		t.Fatalf("stale refresh write: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	got, ok, err := st2.CellOf(1)
	if err != nil || !ok || got != *newCell {
		t.Fatalf("stale refresh beat newer cell on replay: got %v (ok=%v, err=%v), want %v", got, ok, err, *newCell)
	}
}

// Pins window()'s duration resolution: fixed passes through, eager
// resolves 0, adaptive = EMA/3 clamped to [100µs, 2ms], unprimed EMA
// runs eager.
func TestWindowResolution(t *testing.T) {
	mk := func(sw time.Duration, ema int64) *segments {
		s := &segments{syncWindow: sw}
		s.flushEMA.Store(ema)
		return s
	}
	for _, tc := range []struct {
		name string
		sw   time.Duration
		ema  int64
		want time.Duration
	}{
		{"fixed", 300 * time.Microsecond, int64(9 * time.Millisecond), 300 * time.Microsecond},
		{"eager", -1, int64(9 * time.Millisecond), 0},
		{"adaptive-unprimed", 0, 0, 0},
		{"adaptive-mid", 0, int64(900 * time.Microsecond), 300 * time.Microsecond},
		{"adaptive-clamp-lo", 0, int64(90 * time.Microsecond), 100 * time.Microsecond},
		{"adaptive-clamp-hi", 0, int64(30 * time.Millisecond), 2 * time.Millisecond},
	} {
		if got := mk(tc.sw, tc.ema).window(); got != tc.want {
			t.Fatalf("%s: window() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// UnsafeNoFsync elides every flush (docs/specs/wal.md §4.4; mutation pin:
// removing the option check reintroduces flushes). The store still
// functions and replays within a process lifetime; it just claims nothing
// across a crash.
func TestUnsafeNoFsync(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20, UnsafeNoFsync: true, Prewarm: true}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 8; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, []byte{1})}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if got := st.Stats().Flushes; got != 0 {
		t.Fatalf("unsafe store performed %d flushes", got)
	}
	if got := st.Metrics().FlushEMA; got != 0 {
		t.Fatalf("unsafe store recorded FlushEMA = %v, want 0", got)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20, UnsafeNoFsync: true}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if last, _ := st2.Last(1); last != 8 {
		t.Fatalf("same-process replay lost data: last=%d", last)
	}
}

// TestCellRevisionOrderProperty quantifies REQ-wal-revision-order
// beyond the directed race: for ANY interleaving of real cell
// advances and stale pin-refresh re-emissions — across streams, in
// any file order the refresh/append race can produce — replay
// resolves every stream's cell to the highest revision, never to
// file order.
func TestCellRevisionOrderProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20}))
		if err != nil {
			rt.Fatalf("open: %v", err)
		}
		defer func() {
			if st != nil {
				_ = st.Close()
			}
		}()
		streams := []uint64{1, 2, 3}
		type held struct {
			cell Cell
			rev  uint64
		}
		captured := map[uint64][]held{} // per stream: refresh-capturable snapshots
		want := map[uint64]Cell{}       // per stream: the max-revision cell
		wantRev := map[uint64]uint64{}
		next := map[uint64]uint64{1: 1, 2: 1, 3: 1}

		steps := rapid.IntRange(1, 25).Draw(rt, "steps")
		for i := 0; i < steps; i++ {
			s := rapid.SampledFrom(streams).Draw(rt, fmt.Sprintf("s%d", i))
			if len(captured[s]) > 0 && rapid.Bool().Draw(rt, fmt.Sprintf("stale%d", i)) {
				// A pin-refresh re-emission of a previously captured
				// snapshot: the race's stale record, landing later in
				// file order than newer real records.
				h := captured[s][rapid.IntRange(0, len(captured[s])-1).Draw(rt, fmt.Sprintf("pick%d", i))]
				if _, _, err := st.seg.write(func(buf []byte) []byte {
					return appendPayload(buf, s, nil, &h.cell, h.rev)
				}, writeTouch{stream: s, hasCell: true, cellRev: h.rev}); err != nil {
					rt.Fatalf("stale refresh write: %v", err)
				}
				continue
			}
			// A real cell advance through the public surface.
			c := cellOf(uint64(i)+10, s, next[s])
			if err := st.Append(s, nil, c, Durable); err != nil {
				rt.Fatalf("append: %v", err)
			}
			next[s]++
			cell, rev, ok := st.cl.withRev(s)
			if !ok {
				rt.Fatal("no cell after append")
			}
			captured[s] = append(captured[s], held{cell: cell, rev: rev})
			if rev > wantRev[s] {
				wantRev[s] = rev
				want[s] = cell
			}
		}
		if err := st.Close(); err != nil {
			rt.Fatalf("close: %v", err)
		}
		st = nil
		st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20}))
		if err != nil {
			rt.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st2.Close() }()
		for s, w := range want {
			got, ok, err := st2.CellOf(s)
			if err != nil || !ok || got != w {
				rt.Fatalf("stream %d: replay cell %v (ok=%v err=%v), want max-revision %v", s, got, ok, err, w)
			}
		}
	})
}

// delaySyncFS injects a fixed Datasync latency: the wave-formation
// clock keys off observed flush duration, so the witness gives it a
// real (but fast) flush to observe.
type delaySyncFS struct {
	FS
	d time.Duration
}

func (f delaySyncFS) Create(name string) (File, error) { return f.wrap(f.FS.Create(name)) }

func (f delaySyncFS) OpenWrite(name string) (File, error) { return f.wrap(f.FS.OpenWrite(name)) }

func (f delaySyncFS) wrap(fl File, err error) (File, error) {
	if err != nil {
		return nil, err
	}
	return delaySyncFile{File: fl, d: f.d}, nil
}

type delaySyncFile struct {
	File
	d time.Duration
}

func (f delaySyncFile) Datasync() error {
	time.Sleep(f.d)
	return f.File.Datasync()
}

// Lockstep concurrent appenders coalesce into FULL waves: one flush
// covers the whole round, not a 1+(N-1) split — the wave-formation
// window closes on arrival stability (REQ-wal-flush-progress permits
// exactly this: a window bounded by observed flush activity, never by
// later arrivals). The bound allows the first eager waves and ragged
// tail rounds; the pre-formation shape (~2 flushes per round) sits
// far outside it.
func TestWaveFormationCoalescesLockstepRounds(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 1 << 20,
		FS:          delaySyncFS{FS: testFS(), d: 4 * time.Millisecond},
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	const groups, per = 16, 30
	pay := make([]byte, 256)
	var wg sync.WaitGroup
	for g := 1; g <= groups; g++ {
		wg.Add(1)
		go func(g uint64) {
			defer wg.Done()
			for i := uint64(1); i <= per; i++ {
				if err := st.Append(g, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
					t.Error(err)
					return
				}
			}
		}(uint64(g))
	}
	wg.Wait()
	const ops = groups * per
	ideal := int64(ops / groups)
	flushes := st.Metrics().Flushes
	limit := ideal + ideal/2
	if raceEnabled {
		// The race runtime stretches the wake stagger past the
		// formation windows; only the catastrophic split must fail.
		limit = ideal * 7 / 4
	}
	if flushes > limit {
		t.Fatalf("%d flushes for %d lockstep ops in %d groups; want near %d (limit %d) — the wave split",
			flushes, ops, groups, ideal, limit)
	}
	for g := uint64(1); g <= groups; g++ {
		if last, err := st.Last(g); err != nil || last != per {
			t.Fatalf("stream %d last = %d, %v; want %d", g, last, err, per)
		}
	}
}

// A continuous arrival trickle never goes quiet — only the
// EMA-derived deadline may close the formation (§9: the window is a
// fraction of observed flush duration). The poll cap is the
// deterministic-scheduler backstop and runs ~25x longer; a formation
// that outlives the deadline bound has lost the clock exit.
func TestWaveFormationDeadlineBoundsTrickle(t *testing.T) {
	if raceEnabled {
		t.Skip("wall-clock bound; the race runtime distorts both exits")
	}
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 1 << 20,
		FS:          delaySyncFS{FS: testFS(), d: time.Millisecond},
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	// Prime the flush EMA (~1ms): limit = EMA/8 = ~125us.
	if err := st.Append(1, []Entry{ent(1, 1, make([]byte, 64))}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	st.seg.lastBatch.Store(8) // evident concurrency: the guard admits
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the trickle: growth on every poll, quiet never fires
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				st.seg.writeSeq.Add(1)
				runtime.Gosched()
			}
		}
	}()
	t0 := time.Now()
	st.seg.waveFormation()
	el := time.Since(t0)
	close(stop)
	wg.Wait()
	// Deadline exit: ~125us (+ scheduler slack). Cap exit under the
	// contending trickle: >=3ms. The gate sits far from both.
	if el > 1500*time.Microsecond {
		t.Fatalf("formation ran %v under a continuous trickle; the deadline bound (~125us) did not close it", el)
	}
}
