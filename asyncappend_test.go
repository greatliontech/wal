package wal

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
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
			st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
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
			st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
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
	st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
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
	st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 64 << 10}))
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
	st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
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
	st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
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
