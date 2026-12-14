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
	"testing/synctest"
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
			_, done, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil)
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
			_, done, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil)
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
	_, doneA, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil)
	if err != nil {
		t.Fatalf("submit A: %v", err)
	}
	<-entered // wave 1 parked; its captured target covers A only
	_, doneB, err := st.AppendAsync(9, []Entry{ent(2, 1, []byte{2})}, nil)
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
			_, d, err := st.AppendAsync(s, []Entry{ent(uint64(i), 1, []byte{byte(i)})}, nil)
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
		_, d, err := st.AppendAsync(9, []Entry{ent(uint64(i), 1, []byte{byte(i)})}, nil)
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
	if _, _, err := st.AppendAsync(9, []Entry{ent(5, 1, []byte{5})}, nil); !errors.Is(err, boom) {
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
	_, doneA, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte{1})}, nil)
	if err != nil {
		t.Fatalf("submit A: %v", err)
	}
	<-entered // wave in flight (covers A)
	_, doneB, err := st.AppendAsync(9, []Entry{ent(2, 1, []byte{2})}, nil)
	if err != nil {
		t.Fatalf("submit B: %v", err)
	}
	boom := errors.New("write torn")
	ffs.arm("writeat", func(string) error { return boom })
	if _, _, err := st.AppendAsync(7, []Entry{ent(1, 1, []byte{7})}, nil); !errors.Is(err, boom) {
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

// TestAsyncAppendCloseDrainsAcceptedAndPoisonsOnFailedFinalFlush verifies
// Close over accepted AppendAsync submissions (REQ-wal-close,
// REQ-wal-concurrency, REQ-wal-poison-latch, REQ-wal-noflush-mode):
//   - accepted AppendAsync completions (both in-flight wave and trailing
//     partial wave, read or unread) drain in per-stream submission order with
//     nil before Close returns, DurableSeq advances to the final writeSeq,
//     lazy cell writes persist across reopen, and repeat Close is idempotent;
//   - a failed final flush during Close (with pending accepted completions or
//     lazy-only shutdown) latches poison, leaves DurableSeq unadvanced for the
//     unflushed tail, resolves unresolved completions with the original error,
//     and repeats that latched error on subsequent Close calls;
//   - concurrent on-demand and periodic Scrub passes drain before cipher key
//     zeroing during Close;
//   - an out-of-contract AppendAsync straddling Close after shutdown began
//     resolves ErrClosed without poisoning while preserving written bytes.
func TestAsyncAppendCloseDrainsAcceptedAndPoisonsOnFailedFinalFlush(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		for _, enc := range []struct {
			name string
			key  []byte
		}{{"plain", nil}, {"encrypted", testEncKey(0x61)}} {
			t.Run(mode.name+"/"+enc.name+"/clean-drain", func(t *testing.T) {
				dir := testStoreDir(t)
				opts := Options{
					SegmentSize:   4 << 10,
					Pipe:          mode.pipe,
					EncryptionKey: enc.key,
					FS:            newCrashFS(),
				}
				st, err := Open(context.Background(), dir, opts)
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				gate := make(chan struct{})
				entered := make(chan struct{}, 1)
				var once sync.Once
				st.seg.flushGate = func() {
					once.Do(func() {
						entered <- struct{}{}
						<-gate
					})
				}
				seqA1, doneA1, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte("a1"))}, cellOf(9, 1, 1))
				if err != nil {
					t.Fatalf("submit A1: %v", err)
				}
				<-entered // wave 1 captured seqA1 only

				seqA2, doneA2, err := st.AppendAsync(9, []Entry{ent(2, 1, []byte("a2"))}, nil)
				if err != nil {
					t.Fatalf("submit A2: %v", err)
				}
				seqB1, doneB1, err := st.AppendAsync(3, []Entry{ent(1, 2, []byte("b1"))}, cellOf(3, 2, 1))
				if err != nil {
					t.Fatalf("submit B1: %v", err)
				}
				seqA3, doneA3, err := st.AppendAsync(9, []Entry{ent(3, 1, []byte("a3"))}, cellOf(9, 1, 3))
				if err != nil {
					t.Fatalf("submit A3: %v", err)
				}
				if err := st.Append(5, nil, cellOf(5, 9, 99), Lazy); err != nil {
					t.Fatalf("lazy cell: %v", err)
				}
				// Leave doneUnread completely unread to prove Close drains
				// without waiting on channel consumers.
				seqUnread, doneUnread, err := st.AppendAsync(7, []Entry{ent(1, 4, []byte("u1"))}, nil)
				if err != nil {
					t.Fatalf("submit unread: %v", err)
				}
				if !(seqA1 < seqA2 && seqA2 < seqB1 && seqB1 < seqA3 && seqA3 < seqUnread) {
					t.Fatalf("non-monotone seqs: %d, %d, %d, %d, %d", seqA1, seqA2, seqB1, seqA3, seqUnread)
				}

				closed := make(chan error, 1)
				go func() { closed <- st.Close() }()
				waitClosingFlag(t, st)
				close(gate)

				if err := <-closed; err != nil {
					t.Fatalf("Close: %v", err)
				}
				if st.Poisoned() {
					t.Fatalf("clean Close poisoned store: %v", st.Metrics().PoisonCause)
				}
				if got := st.DurableSeq(); got < seqUnread {
					t.Fatalf("DurableSeq after Close = %d, want >= %d", got, seqUnread)
				}
				for name, ch := range map[string]<-chan error{
					"A1":     doneA1,
					"A2":     doneA2,
					"B1":     doneB1,
					"A3":     doneA3,
					"unread": doneUnread,
				} {
					if len(ch) != 1 {
						t.Fatalf("completion %s not pre-populated before Close returned (len=%d)", name, len(ch))
					}
				}
				for _, tc := range []struct {
					name string
					ch   <-chan error
				}{{"A1", doneA1}, {"A2", doneA2}, {"A3", doneA3}, {"B1", doneB1}} {
					if err := <-tc.ch; err != nil {
						t.Fatalf("%s resolved %v, want nil", tc.name, err)
					}
				}
				// Repeat Close is idempotent even with doneUnread still unread.
				if err := st.Close(); err != nil {
					t.Fatalf("second Close: %v", err)
				}
				if len(doneUnread) != 1 {
					t.Fatalf("doneUnread len after second Close = %d, want 1", len(doneUnread))
				}

				st2, err := Open(context.Background(), dir, opts)
				if err != nil {
					t.Fatalf("reopen: %v", err)
				}
				defer func() { _ = st2.Close() }()
				ents9, err := st2.Entries(9, 1, 4, 1<<20)
				if err != nil || len(ents9) != 3 || string(ents9[2].Payload) != "a3" {
					t.Fatalf("reopened stream 9 = (%+v, %v)", ents9, err)
				}
				if c9, ok, err := st2.CellOf(9); err != nil || !ok || c9.Words[2] != 3 {
					t.Fatalf("reopened cell 9 = (%+v, %v, %v)", c9, ok, err)
				}
				if c5, ok, err := st2.CellOf(5); err != nil || !ok || c5.Words[2] != 99 {
					t.Fatalf("reopened lazy cell 5 = (%+v, %v, %v)", c5, ok, err)
				}
				if last7, err := st2.Last(7); err != nil || last7 != 1 {
					t.Fatalf("reopened stream 7 last = (%d, %v), want 1", last7, err)
				}
			})

			t.Run(mode.name+"/"+enc.name+"/noflush-drain", func(t *testing.T) {
				cfs := newCrashFS()
				st, err := Open(context.Background(), "wal", Options{
					SegmentSize:   4 << 10,
					Pipe:          mode.pipe,
					EncryptionKey: enc.key,
					UnsafeNoFsync: true,
					FS:            cfs,
				})
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				gate := make(chan struct{})
				entered := make(chan struct{}, 1)
				var once sync.Once
				st.seg.flushGate = func() {
					once.Do(func() {
						entered <- struct{}{}
						<-gate
					})
				}
				_, done1, err := st.AppendAsync(1, []Entry{ent(1, 1, []byte("n1"))}, nil)
				if err != nil {
					t.Fatalf("submit 1: %v", err)
				}
				<-entered
				seq2, done2, err := st.AppendAsync(1, []Entry{ent(2, 1, []byte("n2"))}, nil)
				if err != nil {
					t.Fatalf("submit 2: %v", err)
				}
				closed := make(chan error, 1)
				go func() { closed <- st.Close() }()
				waitClosingFlag(t, st)
				close(gate)
				if err := <-closed; err != nil {
					t.Fatalf("Close: %v", err)
				}
				if fl := st.Stats().Flushes; fl != 0 {
					t.Fatalf("UnsafeNoFsync issued %d flushes, want 0", fl)
				}
				if got := st.DurableSeq(); got < seq2 {
					t.Fatalf("DurableSeq = %d, want >= %d", got, seq2)
				}
				if err := <-done1; err != nil {
					t.Fatalf("done1: %v", err)
				}
				if err := <-done2; err != nil {
					t.Fatalf("done2: %v", err)
				}
			})

			t.Run(mode.name+"/"+enc.name+"/failed-final-flush-pending", func(t *testing.T) {
				ffs := newFaultFS()
				ffs.FS = newCrashFS()
				st, err := Open(context.Background(), "wal", Options{
					SegmentSize:   4 << 10,
					Pipe:          mode.pipe,
					EncryptionKey: enc.key,
					FS:            ffs,
				})
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				gate := make(chan struct{})
				entered := make(chan struct{}, 1)
				var once sync.Once
				st.seg.flushGate = func() {
					once.Do(func() {
						entered <- struct{}{}
						<-gate
					})
				}
				seq1, done1, err := st.AppendAsync(9, []Entry{ent(1, 1, []byte("p1"))}, nil)
				if err != nil {
					t.Fatalf("submit 1: %v", err)
				}
				<-entered
				_, done2, err := st.AppendAsync(9, []Entry{ent(2, 1, []byte("p2"))}, nil)
				if err != nil {
					t.Fatalf("submit 2: %v", err)
				}
				_, done3, err := st.AppendAsync(4, []Entry{ent(1, 1, []byte("p3"))}, cellOf(4, 1, 1))
				if err != nil {
					t.Fatalf("submit 3: %v", err)
				}

				boom := errors.New("final datasync fault")
				var syncs atomic.Int32
				ffs.arm("datasync", func(string) error {
					// Sync 1 is wave 1's flush (covers seq1); sync 2 is Close's
					// final flush (covers seq2 and seq3).
					if syncs.Add(1) >= 2 {
						return boom
					}
					return nil
				})

				closed := make(chan error, 1)
				go func() { closed <- st.Close() }()
				waitClosingFlag(t, st)
				close(gate)

				if err := <-closed; !errors.Is(err, boom) {
					t.Fatalf("Close = %v, want %v", err, boom)
				}
				if !st.Poisoned() || !errors.Is(st.Metrics().PoisonCause, boom) {
					t.Fatalf("Poisoned=%v Cause=%v, want true and %v", st.Poisoned(), st.Metrics().PoisonCause, boom)
				}
				if got := st.DurableSeq(); got != seq1 {
					t.Fatalf("DurableSeq = %d, want %d (failed final flush must not advance watermark)", got, seq1)
				}
				if err := <-done1; err != nil {
					t.Fatalf("wave-1 covered done1 = %v, want nil", err)
				}
				for name, ch := range map[string]<-chan error{"done2": done2, "done3": done3} {
					if err := <-ch; !errors.Is(err, boom) {
						t.Fatalf("%s = %v, want %v", name, err, boom)
					}
				}
				if err := st.Close(); !errors.Is(err, boom) {
					t.Fatalf("repeat Close = %v, want latched %v", err, boom)
				}
			})

			t.Run(mode.name+"/"+enc.name+"/failed-final-flush-lazy-only", func(t *testing.T) {
				ffs := newFaultFS()
				ffs.FS = newCrashFS()
				st, err := Open(context.Background(), "wal", Options{
					SegmentSize:   4 << 10,
					Pipe:          mode.pipe,
					EncryptionKey: enc.key,
					FS:            ffs,
				})
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				if err := st.Append(1, []Entry{ent(1, 1, []byte("ok"))}, nil, Durable); err != nil {
					t.Fatalf("durable append: %v", err)
				}
				durBefore := st.DurableSeq()
				if err := st.Append(1, nil, cellOf(1, 2, 3), Lazy); err != nil {
					t.Fatalf("lazy append: %v", err)
				}
				boom := errors.New("lazy close datasync fault")
				ffs.arm("datasync", func(string) error { return boom })
				if err := st.Close(); !errors.Is(err, boom) {
					t.Fatalf("Close = %v, want %v", err, boom)
				}
				if !st.Poisoned() || !errors.Is(st.Metrics().PoisonCause, boom) {
					t.Fatalf("Poisoned=%v Cause=%v, want true and %v", st.Poisoned(), st.Metrics().PoisonCause, boom)
				}
				if got := st.DurableSeq(); got != durBefore {
					t.Fatalf("DurableSeq = %d, want %d", got, durBefore)
				}
				if err := st.Close(); !errors.Is(err, boom) {
					t.Fatalf("repeat Close = %v, want latched %v", err, boom)
				}
			})
		}

		t.Run(mode.name+"/scrub-drains-before-cipher-zero", func(t *testing.T) {
			st, err := Open(context.Background(), "wal", Options{
				SegmentSize:   1024,
				Pipe:          mode.pipe,
				EncryptionKey: testEncKey(0x73),
				ScrubEvery:    2 * time.Millisecond,
				FS:            NoSyncFS(newCrashFS()),
			})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			for i := uint64(1); i <= 12; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 64))}, cellOf(1, 1, i), Durable); err != nil {
					t.Fatalf("seed %d: %v", i, err)
				}
			}
			var dones []<-chan error
			for i := uint64(13); i <= 18; i++ {
				_, d, err := st.AppendAsync(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 32))}, nil)
				if err != nil {
					t.Fatalf("async %d: %v", i, err)
				}
				dones = append(dones, d)
			}
			var stop atomic.Bool
			var wg sync.WaitGroup
			for w := 0; w < 3; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for !stop.Load() {
						if _, serr := st.Scrub(context.Background()); serr != nil && !errors.Is(serr, ErrClosed) {
							t.Errorf("concurrent Scrub error: %v", serr)
							return
						}
					}
				}()
			}
			runtime.Gosched()
			if err := st.Close(); err != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("Close: %v", err)
			}
			stop.Store(true)
			wg.Wait()
			for idx, d := range dones {
				if err := <-d; err != nil {
					t.Fatalf("async completion %d = %v, want nil", idx, err)
				}
			}
		})

		t.Run(mode.name+"/straddle-sync-stage-refuses", func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
				t.Fatalf("seed: %v", err)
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
			var done <-chan error
			var submitErr error
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, done, submitErr = st.AppendAsync(9, []Entry{ent(2, 1, []byte{2})}, nil)
			}()
			<-entered
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			close(release)
			wg.Wait()
			if submitErr != nil {
				t.Fatalf("submitErr = %v, want nil (write succeeded before Close)", submitErr)
			}
			if err := <-done; !errors.Is(err, ErrClosed) {
				t.Fatalf("straddled AppendAsync done = %v, want ErrClosed", err)
			}
			if st.Poisoned() {
				t.Fatal("straddled AppendAsync poisoned the store")
			}
			st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10, Pipe: mode.pipe}))
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if last, err := st2.Last(9); err != nil || last != 2 {
				t.Fatalf("reopen last = (%d, %v), want 2", last, err)
			}
		})

		t.Run(mode.name+"/straddle-during-scrub-drain-refuses", func(t *testing.T) {
			st, err := Open(context.Background(), "wal", Options{
				SegmentSize: 1024,
				Pipe:        mode.pipe,
				FS:          NoSyncFS(newCrashFS()),
			})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
				t.Fatalf("seed: %v", err)
			}

			enteredSync := make(chan struct{})
			releaseSync := make(chan struct{})
			var once sync.Once
			st.syncGate = func() {
				once.Do(func() {
					close(enteredSync)
					<-releaseSync
				})
			}

			var done <-chan error
			var submitErr error
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, done, submitErr = st.AppendAsync(9, []Entry{ent(2, 1, []byte{2})}, nil)
			}()
			<-enteredSync

			// Hold scrubSem as if an active Scrub pass is mid-read when Close()
			// begins, so Close() parks on w.scrubSem BEFORE w.seg.close() runs.
			st.scrubRan.Store(true)
			st.scrubSem <- struct{}{}
			scrubHeld := true
			defer func() {
				if scrubHeld {
					<-st.scrubSem
				}
			}()
			closed := make(chan error, 1)
			go func() { closed <- st.Close() }()
			waitClosingFlag(t, st)
			if !st.seg.closed.Load() {
				t.Fatal("sy.closing set before s.closed became visible")
			}

			// Release the straddling AppendAsync while Close() is STILL parked on
			// scrubSem: shutdown has already begun, so registerCompletion must
			// already observe sy.closing == true and resolve done with ErrClosed
			// rather than queueing onto sy.comps for Close's final flush to ack nil.
			close(releaseSync)
			wg.Wait()
			scrubHeld = false
			<-st.scrubSem
			closeErr := <-closed
			if submitErr != nil {
				t.Fatalf("submitErr = %v, want nil", submitErr)
			}
			if err := <-done; !errors.Is(err, ErrClosed) {
				t.Fatalf("straddled AppendAsync during Scrub drain = %v, want ErrClosed", err)
			}
			if closeErr != nil {
				t.Fatalf("Close: %v", closeErr)
			}
		})
	}
}

func waitClosingFlag(t *testing.T, st *Store) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for i := 0; ; i++ {
		st.seg.sy.mu.Lock()
		closing := st.seg.sy.closing
		st.seg.sy.mu.Unlock()
		if closing {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for Close to set sy.closing")
		}
		if i < 256 {
			runtime.Gosched()
		} else {
			time.Sleep(100 * time.Microsecond)
		}
	}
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
	_, d1, err := st.AppendAsync(1, []Entry{ent(1, 1, []byte{1})}, nil)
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
	_, d2, err := st.AppendAsync(1, []Entry{ent(2, 1, []byte{2})}, nil)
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
	for _, async := range []bool{false, true} {
		name := "sync-straddle"
		if async {
			name = "accepted-async"
		}
		t.Run(name, func(t *testing.T) {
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
			var asyncDone <-chan error
			var asyncSeq uint64
			var wg sync.WaitGroup
			if async {
				var serr error
				asyncSeq, asyncDone, serr = st.AppendAsync(9, []Entry{ent(2, 1, []byte{2})}, nil)
				if serr != nil {
					t.Fatalf("AppendAsync: %v", serr)
				}
			} else {
				wg.Add(1)
				go func() {
					defer wg.Done()
					appendErr = st.Append(9, []Entry{ent(2, 1, []byte{2})}, nil, Durable)
				}()
			}
			<-entered // the wave holds the captured fd, flush pending

			closed := make(chan error, 1)
			go func() { closed <- st.Close() }()

			// Synchronize deterministically on Close entering shutdown (and for
			// sync-straddle, reaching waitForFlushLocked under s.mu; for
			// accepted-async, Close joins compDriverDone before taking s.mu).
			waitClosingFlag(t, st)
			if !async {
				deadline := time.Now().Add(5 * time.Second)
				for i := 0; ; i++ {
					if !st.seg.mu.TryLock() {
						break
					}
					st.seg.mu.Unlock()
					if time.Now().After(deadline) {
						t.Fatal("timed out waiting for Close to reach waitForFlushLocked under s.mu")
					}
					if i < 256 {
						runtime.Gosched()
					} else {
						time.Sleep(100 * time.Microsecond)
					}
				}
			}
			select {
			case err := <-closed:
				close(release)
				t.Fatalf("Close completed while flushRefs was held: %v", err)
			default:
			}

			close(release)
			if err := <-closed; err != nil {
				t.Fatalf("close: %v", err)
			}
			wg.Wait()
			if st.Poisoned() {
				t.Fatalf("fenced Close poisoned store: %v", st.Metrics().PoisonCause)
			}
			if async {
				// Submission completed before Close began, so Close drains the
				// accepted completion with nil and advances DurableSeq.
				if err := <-asyncDone; err != nil {
					t.Fatalf("accepted AppendAsync completion = %v, want nil", err)
				}
				if got := st.DurableSeq(); got < asyncSeq {
					t.Fatalf("DurableSeq = %d, want >= %d", got, asyncSeq)
				}
			} else {
				// Synchronous Append was still active when Close began (§7):
				// its flush ran safely on a live fd, its bytes are durable, and
				// the straddling call receives ErrClosed rather than a success ack.
				if !errors.Is(appendErr, ErrClosed) {
					t.Fatalf("straddling synchronous Append = %v, want ErrClosed", appendErr)
				}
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
		})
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
		// Big enough to force a rotation (175 + 395 = 570 > 512) while staying
		// within the 420-byte single-record segment payload ceiling: the seal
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
			lazy := nEnts == 0 && rapid.Bool().Draw(rt, "lazy")
			if lazy {
				if err := st.Append(stream, nil, cell, Lazy); err != nil {
					rt.Fatalf("Append(Lazy): %v", err)
				}
			} else {
				seq, done, err := st.AppendAsync(stream, ents, cell)
				if err != nil {
					rt.Fatalf("AppendAsync: %v", err)
				}
				if seq <= prevSeq {
					rt.Fatalf("non-monotonic AppendAsync seq: %d <= %d", seq, prevSeq)
				}
				prevSeq = seq
				waiters = append(waiters, pending{seq: seq, done: done})
			}
			want[stream] = append(cur, cloneEntries(ents)...)
			if cell != nil {
				cells[stream] = *cell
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

func (f delaySyncFS) Unwrap() FS { return f.FS }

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
	// Prime the flush EMA (~1ms on Unix; >=1ms tick on Windows).
	if err := st.Append(1, []Entry{ent(1, 1, make([]byte, 64))}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	primedEMA := st.seg.flushEMA.Load()
	st.seg.lastBatch.Store(8) // evident concurrency: the guard admits

	// Control without trickle: quiet stability (512 polls) or the 500us
	// deadline closes well below the 16384-poll backstop.
	st.seg.flushEMA.Store(int64(400 * time.Millisecond))
	if quietPolls, _ := st.seg.runWaveFormation(); quietPolls >= 16384 {
		t.Fatalf("quiet waveFormation exhausted poll cap (%d)", quietPolls)
	}
	st.seg.flushEMA.Store(primedEMA)

	stop := make(chan struct{})
	ready := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the trickle: growth on every poll, quiet never fires
		defer wg.Done()
		st.seg.writeSeq.Add(1)
		close(ready)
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
	defer func() {
		close(stop)
		wg.Wait()
	}()
	<-ready

	checkDeadlineExit := func(label string, minBound, unixMaxBound time.Duration) {
		t.Helper()
		maxBound := unixMaxBound
		if runtime.GOOS == "windows" {
			// Go's runtime.nanotime1 on Windows reads KUSER_SHARED_DATA.InterruptTime,
			// which advances in discrete 1.5625ms..15.625ms OS timer ticks; 25ms
			// accommodates one full coarse tick while still refuting an unclamped
			// 400ms/8 = 50ms window.
			maxBound = 25 * time.Millisecond
		}
		const retryBudget = 750 * time.Millisecond
		retryEnd := time.Now().Add(retryBudget)
		attempts := 0
		deadlineHits := 0
		bestEl := time.Duration(math.MaxInt64)
		bestPolls := 0
		for time.Now().Before(retryEnd) {
			// Ensure the trickle goroutine is actively scheduled before each sample
			// so a descheduled M1 cannot burn attempts via quietPolls.
			prev := st.seg.writeSeq.Load()
			for st.seg.writeSeq.Load() == prev && time.Now().Before(retryEnd) {
				runtime.Gosched()
			}
			attempts++
			t0 := time.Now()
			polls, byDeadline := st.seg.runWaveFormation()
			el := time.Since(t0)
			if !byDeadline {
				continue
			}
			deadlineHits++
			if polls <= 0 || polls > 16384 {
				t.Fatalf("%s: deadline exit reported invalid poll count %d", label, polls)
			}
			if el < minBound {
				t.Fatalf("%s: formation exited early after %v < min deadline %v", label, el, minBound)
			}
			if polls == 16384 {
				// Boundary hit where deadline expired on the final iteration (n == 16383):
				// retry so acceptance requires strictly fewer polls than capPolls.
				continue
			}
			if el < bestEl {
				bestEl = el
				bestPolls = polls
			}
			if el <= maxBound {
				return
			}
		}
		if bestPolls > 0 {
			t.Fatalf("%s: best sub-cap deadline exit across %d hits (%d attempts) took %v > max deadline bound %v (polls=%d)",
				label, deadlineHits, attempts, bestEl, maxBound, bestPolls)
		}
		t.Fatalf("%s: waveFormation never closed via deadline exit across %d attempts in %v under trickle",
			label, attempts, retryBudget)
	}

	checkDeadlineExit("primed-1ms", 0, 1500*time.Microsecond)
	// Verify the 500us upper clamp (unclamped 400ms/8 = 50ms >> maxBound) and
	// exact monotonic lower bound (el >= 500us whenever byDeadline is true).
	st.seg.flushEMA.Store(int64(400 * time.Millisecond))
	checkDeadlineExit("clamped-500us", 500*time.Microsecond, 2500*time.Microsecond)
}

// Keep the entire schedule inside the bubble. Arm faults only after Open's
// own barriers, and check that poisoned shutdown releases both handles.
func openFlushOrderStore(t *testing.T, opts Options) (*Store, *faultFS, *crashFS) {
	t.Helper()
	disk := newCrashFS()
	faults := newFaultFS()
	faults.FS = disk
	handles := &strictHandleFS{FS: faults, t: t}
	opts.FS = handles
	if opts.SegmentSize == 0 {
		opts.SegmentSize = MinSegmentSize
	}
	st, err := Open(context.Background(), "wal", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if n := handles.openCnt.Load(); n != 0 && !t.Failed() {
			t.Errorf("Close leaked %d handles", n)
		}
		if err := st.Close(); !errors.Is(err, syscall.EIO) && !t.Failed() {
			t.Errorf("repeated Close = %v, want the original EIO", err)
		}
	})
	return st, faults, disk
}

// A and B each carry one empty entry and must fit together. Give C the
// entire record area of a fresh segment so it has to rotate in either mode.
func flushOrderRotatingEntry(t *testing.T, encrypted bool) Entry {
	t.Helper()
	room := MinSegmentSize - headerLen
	frame, ok := appendWireLen([]Entry{ent(1, 1, nil)}, false, encrypted)
	if !ok || 2*frame > room {
		t.Fatalf("two empty entry frames of %d bytes must fit in %d bytes", frame, room)
	}
	return ent(1, 1, make([]byte, room-frame))
}

// Cleanup opens the gates before closing the store even on a setup failure.
func flushOrderGate(t *testing.T) (<-chan struct{}, func()) {
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	return gate, release
}

// The deadline is virtual and only diagnoses a missing event. The gates
// and synctest.Wait, rather than elapsed time, establish the interleaving.
func awaitFlushOrder[T any](t *testing.T, event string, ch <-chan T) T {
	t.Helper()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("%s: channel closed without a result", event)
		}
		return v
	case <-time.After(time.Second):
		t.Fatalf("%s: no result", event)
		var zero T
		return zero
	}
}

// A caller-led wave isn't joined by shutting down the background drivers.
// Even on this Close straddle, a second, apparently healthy sync must not
// hide the original writeback failure.
func TestCloseWaitsForFlushError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, faults, _ := openFlushOrderStore(t, Options{})
		entered := make(chan struct{}, 1)
		wave, releaseWave := flushOrderGate(t)
		var calls atomic.Int32
		faults.arm("datasync", func(string) error {
			if calls.Add(1) == 1 {
				entered <- struct{}{}
				<-wave
				return syscall.EIO
			}
			return nil
		})
		appended, closed := make(chan error, 1), make(chan error, 1)
		go func() { appended <- st.Append(1, []Entry{ent(1, 1, nil)}, nil, Durable) }()
		awaitFlushOrder(t, "caller-led Datasync", entered)
		go func() { closed <- st.Close() }()
		synctest.Wait()
		started, finished, parked := st.seg.isClosed(), len(closed) != 0, calls.Load()
		releaseWave()
		appendErr := awaitFlushOrder(t, "Append", appended)
		closeErr := awaitFlushOrder(t, "Close", closed)
		if !started || finished {
			t.Errorf("while the wave was parked: Close started=%v finished=%v; want started and waiting", started, finished)
		}
		if parked != 1 || calls.Load() != 1 || !errors.Is(appendErr, syscall.EIO) || !errors.Is(closeErr, syscall.EIO) {
			t.Errorf("syncs while parked=%d total=%d Append=%v Close=%v; want one failed sync and EIO from both calls", parked, calls.Load(), appendErr, closeErr)
		}
		if !st.Poisoned() || !errors.Is(st.Metrics().PoisonCause, syscall.EIO) || st.DurableSeq() != 0 {
			t.Errorf("after Close: poison=%v watermark=%d; want EIO and no progress", st.Metrics().PoisonCause, st.DurableSeq())
		}
	})
}

// One writeback failure, reported only once. An overlapping seal can
// consume the error but return it late, letting the wave issue a false
// receipt. A failure confined to the later seal must preserve the wave's
// successful receipt, without covering a submit that missed its capture.
func TestRotationOrdersFlushResults(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		for _, fail := range []string{"wave", "seal"} {
			for _, enc := range []struct {
				name string
				key  []byte
			}{{"plain", nil}, {"encrypted", make([]byte, 32)}} {
				t.Run(mode.name+"/"+fail+"/"+enc.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						opts := Options{Pipe: mode.pipe, SyncWindow: -1, EncryptionKey: enc.key}
						testRotationFlushOrder(t, opts, fail == "wave")
					})
				})
			}
		}
	}
}

func testRotationFlushOrder(t *testing.T, opts Options, failWave bool) {
	c := flushOrderRotatingEntry(t, len(opts.EncryptionKey) != 0)
	st, faults, disk := openFlushOrderStore(t, opts)
	entered := make(chan struct{}, 1)
	wave, releaseWave := flushOrderGate(t)
	report, reportSeal := flushOrderGate(t)
	var calls atomic.Int32
	var claimed atomic.Bool
	var atSeal atomic.Uint64
	faults.arm("datasync", func(name string) error {
		if name != segFilePath("wal", 1) {
			return nil
		}
		switch calls.Add(1) {
		case 1:
			entered <- struct{}{}
			<-wave
			if failWave && claimed.CompareAndSwap(false, true) {
				return syscall.EIO
			}
		case 2:
			atSeal.Store(st.DurableSeq())
			if claimed.CompareAndSwap(false, true) {
				<-report
				return syscall.EIO
			}
		}
		return nil // a retry after the one reported fault appears healthy
	})

	seq, done, err := st.AppendAsync(1, []Entry{ent(1, 1, nil)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	awaitFlushOrder(t, "first Datasync", entered)
	// B lands after A's capture, on the same file.
	next, pending, err := st.AppendAsync(1, []Entry{ent(2, 1, nil)}, nil)
	if err != nil || seq == 0 || next <= seq {
		t.Fatalf("submit A seq=%d, B seq=%d err=%v; want increasing durable submissions", seq, next, err)
	}
	cut := disk.opCount()
	rotated := make(chan error, 1)
	go func() {
		rotated <- st.Append(2, []Entry{c}, nil, Durable)
	}()
	// Rotation is parked either on the wave reference or in the second
	// Datasync. Never require that second call: a failed wave forbids it.
	synctest.Wait()
	parked, effects := calls.Load(), disk.opCount()-cut
	releaseWave()
	// A can publish without taking the writer lock. A new wave for B
	// may be waiting on that lock, so don't wait for quiescence here.
	result := awaitFlushOrder(t, "A before seal reports", done)
	watermark, poisoned := st.DurableSeq(), st.Poisoned()
	if !failWave && len(pending) != 0 {
		t.Error("B resolved before the seal reported its fault, despite missing A's capture")
	}
	reportSeal()
	rotErr := awaitFlushOrder(t, "rotating append", rotated)
	pendingErr := awaitFlushOrder(t, "B", pending)
	closeErr := st.Close()

	wantCalls, wantSeq, wantErr := int32(1), uint64(0), error(syscall.EIO)
	if !failWave {
		wantCalls, wantSeq, wantErr = 2, seq, nil
	}
	if parked != 1 || effects != 0 || calls.Load() != wantCalls {
		t.Errorf("while A parked: syncs=%d new disk events=%d; total syncs=%d; want 1, 0, %d", parked, effects, calls.Load(), wantCalls)
	}
	if !errors.Is(result, wantErr) || watermark != wantSeq || poisoned != failWave || st.DurableSeq() != wantSeq {
		t.Errorf("A=%v watermark=%d poisoned=%v final watermark=%d; want %v, %d, %v, %d", result, watermark, poisoned, st.DurableSeq(), wantErr, wantSeq, failWave, wantSeq)
	}
	if !errors.Is(rotErr, syscall.EIO) || !errors.Is(pendingErr, syscall.EIO) || !errors.Is(closeErr, syscall.EIO) || !st.Poisoned() || !errors.Is(st.Metrics().PoisonCause, syscall.EIO) {
		t.Errorf("rotation=%v B=%v Close=%v poison=%v; want the original EIO throughout", rotErr, pendingErr, closeErr, st.Metrics().PoisonCause)
	}
	if len(done) != 0 || len(pending) != 0 {
		t.Errorf("duplicate completion after Close: A=%d B=%d", len(done), len(pending))
	}
	// faultFS forwards only successful syncs. After B, expect either no
	// more disk effects, or A's sync followed by the stamp on that file.
	events := disk.events[cut:]
	if failWave {
		if len(events) != 0 {
			t.Errorf("disk effects after failed wave: %+v; want no seal or successor", events)
		}
	} else if len(events) != 2 || events[0].kind != 's' || events[1].kind != 'w' ||
		events[1].id != events[0].id || events[1].off != sealOff || len(events[1].data) != 8 || atSeal.Load() != seq {
		t.Errorf("events after B: %+v, watermark at seal sync=%d; want A's sync, seal stamp and published seq %d", events, atSeal.Load(), seq)
	}
}

// If Scrub latches a finding during the seal, the seal must not advance
// the watermark or start provisioning. A fault closing the old handle or
// provisioning the new one, by contrast, must preserve the seal's credit
// without overwriting wave-only LastWave.
func TestRotationSealPublishesBeforeSuccessorFailure(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		for _, fault := range []string{"poison", "close", "fallocate"} {
			for _, coverage := range []string{"covered", "advancing"} {
				t.Run(mode.name+"/"+fault+"/"+coverage, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						testSealPublication(t, mode.pipe, coverage == "advancing", fault)
					})
				})
			}
		}
	}
}

func testSealPublication(t *testing.T, pipe, pending bool, fault string) {
	st, faults, disk := openFlushOrderStore(t, Options{Pipe: pipe, SyncWindow: -1})
	synctest.Wait() // pipe asleep before the unsignalled lazy write
	if err := st.Append(1, nil, cellOf(0, 0, 1), Lazy); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, nil)}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()

	// One more empty entry fits, but a second cell forces rotation either
	// way. Its Lazy submit can't hide a missed rotation error at sync.
	old := segFilePath("wal", 1)
	entered := make(chan struct{}, 1)
	seal, release := flushOrderGate(t)
	faults.arm("datasync", func(name string) error {
		if name == old {
			entered <- struct{}{}
			<-seal
		}
		return nil
	})
	rotated := make(chan error, 1)
	var base Metrics
	cut := disk.opCount()
	rotate := func() {
		base = st.Metrics()
		go func() { rotated <- st.Append(2, nil, cellOf(0, 0, 2), Lazy) }()
		awaitFlushOrder(t, "seal Datasync", entered)
	}
	var done <-chan error
	if pending {
		st.syncGate = rotate // register seq 3 while the seal holds the file
		seq, ch, err := st.AppendAsync(1, []Entry{ent(2, 1, nil)}, nil)
		if err != nil || seq != 3 || len(ch) != 0 {
			t.Fatalf("pending submit: seq=%d ready=%v err=%v", seq, len(ch) != 0, err)
		}
		done = ch
	} else {
		rotate()
	}
	if seq := st.DurableSeq(); seq != 2 || base.LastWave != 2 {
		t.Fatalf("before seal returns: DurableSeq=%d LastWave=%d, want 2 and 2", seq, base.LastWave)
	}

	wantSeq := uint64(2)
	const wantBatch = uint64(2) // wave-only: neither covered nor advancing seals overwrite LastWave
	var wantResult error
	if fault == "poison" {
		// Scrub drops the segment lock before latching a live finding.
		st.seg.poison(syscall.EIO)
		wantResult = syscall.EIO
		if pending && len(done) == 0 {
			t.Error("poison left seq 3 waiting for the seal")
		}
	} else if pending {
		wantSeq = 3
	}
	var closes int
	faults.arm("close", func(name string) error {
		if name != old {
			return errInjected // directory teardown must not replace the cause
		}
		closes++
		if seq := st.DurableSeq(); seq != wantSeq || pending && len(done) == 0 && fault != "poison" {
			t.Errorf("at old file Close: DurableSeq=%d ready=%v, want coverage through %d", seq, len(done) != 0, wantSeq)
		}
		if fault == "close" {
			return syscall.EIO
		}
		return nil
	})
	var failedAlloc bool
	faults.arm("fallocate", func(name string) error {
		if fault == "fallocate" && name == segFilePath("wal", 2) {
			failedAlloc = true
			return syscall.EIO
		}
		return nil
	})
	release()
	rotErr := awaitFlushOrder(t, "rotating lazy append", rotated)
	if pending {
		if err := awaitFlushOrder(t, "seq 3", done); !errors.Is(err, wantResult) {
			t.Errorf("seq 3 = %v, want %v", err, wantResult)
		}
	}
	if (closes == 1) != (fault != "poison") || failedAlloc != (fault == "fallocate") {
		t.Errorf("before shutdown: old file closes=%d allocation fault=%v, expected %s", closes, failedAlloc, fault)
	}
	check := func(op string, err error) {
		m := st.Metrics()
		if !errors.Is(err, syscall.EIO) || !st.Poisoned() || !errors.Is(m.PoisonCause, syscall.EIO) {
			t.Errorf("%s=%v poison=%v, want original EIO", op, err, m.PoisonCause)
		}
		if seq := st.DurableSeq(); seq != wantSeq || m.LastWave != wantBatch || len(done) != 0 {
			t.Errorf("after %s: DurableSeq=%d LastWave=%d extra results=%d, want %d, %d, 0", op, seq, m.LastWave, len(done), wantSeq, wantBatch)
		}
		wantSegs := base.Segments
		if op == "Close" && fault == "poison" {
			// Concurrent poison aborted rotation before closing/sealing the
			// active handle; Close() then released the active handle (s.f = nil).
			wantSegs = base.Segments - 1
		}
		if m.Appends != base.Appends || m.Rotations != base.Rotations || m.Flushes != base.Flushes+1 || m.Segments != wantSegs {
			t.Errorf("after %s: new appends=%d rotations=%d flushes=%d segments=%d->%d, want 0, 0, 1, %d",
				op, m.Appends-base.Appends, m.Rotations-base.Rotations, m.Flushes-base.Flushes, base.Segments, m.Segments, wantSegs)
		}
	}
	check("rotation", rotErr)
	check("Close", st.Close())
	events := disk.events[cut:]
	if pending {
		if len(events) == 0 || events[0].kind != 'w' || events[0].id != disk.names[old] || events[0].off < headerLen {
			t.Fatalf("expected seq 3 written to the old file before the stamp: %+v", events)
		}
		events = events[1:]
	}
	if failedAlloc {
		if len(events) != 3 || events[2].kind != 'c' {
			t.Fatalf("expected successor creation after the stamp and sync: %+v", events)
		}
		events = events[:2]
	}
	if len(events) != 2 || events[0].kind != 'w' || events[0].off != sealOff || events[1].kind != 's' ||
		events[0].id != disk.names[old] || events[1].id != disk.names[old] || closes != 1 {
		t.Errorf("events=%+v closes=%d; want just the stamp, its sync and one close", events, closes)
	}
}

// Concurrent plain oversized appends arriving while rotation is parked in
// syncDir (after closing the sealed handle and before installing the new one)
// must retain vectoredHint and write via writevAt rather than copying into an
// oversized flat buffer; if the successor handle drops vectored capability, it
// still falls back safely under s.mu.
func TestRotationPreservesVectoredHintAcrossSyncDir(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dropNext bool
		wantVec  int64
	}{
		{"keep-vectored", false, 1},
		{"fallback-non-vectored", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faults := newFaultFS()
			faults.FS = newCrashFS()
			vfs := &steppedVectoredFS{FS: faults}
			st, err := Open(context.Background(), "wal", Options{
				FS:          vfs,
				SegmentSize: 256 << 10,
				CacheBytes:  -1,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()

			// Fill segment 1 near capacity so stream 1's next write rotates.
			fill := bytes.Repeat([]byte{0x11}, 200<<10)
			if err := st.Append(1, []Entry{ent(1, 1, fill)}, nil, Durable); err != nil {
				t.Fatal(err)
			}

			vfs.dropVecOnOpen.Store(tc.dropNext)
			enteredDirSync := make(chan struct{}, 1)
			dirGate, releaseDir := flushOrderGate(t)
			faults.arm("sync", func(string) error {
				enteredDirSync <- struct{}{}
				<-dirGate
				return nil
			})

			rotDone := make(chan error, 1)
			go func() {
				rotDone <- st.Append(1, []Entry{ent(2, 1, bytes.Repeat([]byte{0x22}, 60<<10))}, nil, Durable)
			}()
			<-enteredDirSync

			// At this point s.f == nil and syncDir holds s.mu. Observing
			// vecScratchPool.New proves writeAppend passed the unlocked
			// vectoredHint gate and reached buildAppendIovs while syncDir was
			// still parked.
			if !st.seg.vectoredHint.Load() {
				t.Fatal("vectoredHint cleared during rotation syncDir")
			}
			reachedIovBuild := make(chan struct{}, 1)
			st.seg.vecScratchPool = sync.Pool{
				New: func() any {
					select {
					case reachedIovBuild <- struct{}{}:
					default:
					}
					return new(vectoredScratch)
				},
			}
			vecBefore := vfs.writevCalls.Load()
			oversized := bytes.Repeat([]byte{0x33}, 80<<10) // > smallWriteLimit (64 KiB)
			overDone := make(chan error, 1)
			go func() {
				overDone <- st.Append(2, []Entry{ent(1, 1, oversized)}, nil, Durable)
			}()
			<-reachedIovBuild
			releaseDir()

			if err := <-rotDone; err != nil {
				t.Fatalf("rotating append: %v", err)
			}
			if err := <-overDone; err != nil {
				t.Fatalf("oversized append: %v", err)
			}
			if got := vfs.writevCalls.Load() - vecBefore; got != tc.wantVec {
				t.Fatalf("writevAt delta = %d, want %d", got, tc.wantVec)
			}
			if st.seg.vectoredHint.Load() != !tc.dropNext {
				t.Fatalf("post-rotation vectoredHint = %v, want %v", st.seg.vectoredHint.Load(), !tc.dropNext)
			}
			got, err := st.Entries(2, 1, 2, math.MaxInt64)
			if err != nil || len(got) != 1 || !bytes.Equal(got[0].Payload, oversized) {
				t.Fatalf("Entries(2) = len %d, err %v", len(got), err)
			}
		})
	}
}

// When an elected wave leader or pipe flusher has its demand covered by an
// intervening rotation seal before active-file capture, it must skip flushing
// a Lazy-only successor segment, while still making immediate progress if a
// newer Durable demand lands on the successor segment.
func TestRotationSealSkipsCoveredFlushElection(t *testing.T) {
	for _, async := range []bool{false, true} {
		for _, successorDurable := range []bool{false, true} {
			kind := "sync"
			if async {
				kind = "async"
			}
			arm := "lazy-successor"
			if successorDurable {
				arm = "durable-successor"
			}
			// Pipe mode under synctest: park flusherLoop durably inside
			// windowedWait (no mutex held) after it elects demand=2, run the
			// covering Lazy rotation on seg1 -> seg2, then let windowedWait
			// finish and verify zero redundant seg2 wave Datasyncs.
			t.Run("pipe-"+kind+"/"+arm, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					disk := newCrashFS()
					faults := newFaultFS()
					faults.FS = disk
					st, err := Open(context.Background(), "wal", Options{
						FS:          faults,
						SegmentSize: MinSegmentSize,
						Pipe:        true,
						SyncWindow:  10 * time.Millisecond,
					})
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = st.Close() }()
					synctest.Wait()

					if err := st.Append(1, nil, cellOf(0, 0, 1), Durable); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					// Enable shouldWaitWindow so flusherLoop sleeps in windowedWait
					// immediately after electing demand=2.
					st.seg.lastBatch.Store(2)

					seg2 := segFilePath("wal", 2)
					var seg2Syncs atomic.Int32
					faults.arm("datasync", func(name string) error {
						if name == seg2 {
							seg2Syncs.Add(1)
						}
						return nil
					})

					w1Done := make(chan error, 1)
					if async {
						seq, ch, err := st.AppendAsync(1, nil, cellOf(0, 0, 2))
						if err != nil || seq != 2 {
							t.Fatalf("AppendAsync seq=%d err=%v, want 2, nil", seq, err)
						}
						go func() { w1Done <- <-ch }()
					} else {
						go func() { w1Done <- st.Append(1, nil, cellOf(0, 0, 2), Durable) }()
					}
					// Deterministically parks flusherLoop inside windowedWait's
					// time.Sleep after electing demand=2, with s.mu unheld.
					synctest.Wait()

					// Trigger Lazy rotation: seals seg1 (covering seq=2), warms seg2
					// (1 warmZeroFill Datasync), and writes Lazy seq=3 into seg2.
					if err := st.Append(2, nil, cellOf(0, 0, 2), Lazy); err != nil {
						t.Fatalf("Lazy rotating append: %v", err)
					}
					if err := awaitFlushOrder(t, "covered demand=2", w1Done); err != nil {
						t.Fatalf("demand=2 wait: %v", err)
					}

					if successorDurable {
						if async {
							_, ch, err := st.AppendAsync(3, nil, cellOf(0, 0, 3))
							if err != nil {
								t.Fatalf("successor AppendAsync: %v", err)
							}
							if err := awaitFlushOrder(t, "successor async", ch); err != nil {
								t.Fatalf("successor async wait: %v", err)
							}
						} else if err := st.Append(3, nil, cellOf(0, 0, 3), Durable); err != nil {
							t.Fatalf("successor Append: %v", err)
						}
					}
					// Advance past windowedWait and let flusherLoop settle.
					time.Sleep(25 * time.Millisecond)
					synctest.Wait()

					wantSeg2Syncs := int32(1)
					wantDurable := uint64(2)
					if successorDurable {
						wantSeg2Syncs = 2
						wantDurable = 4
					}
					if got := seg2Syncs.Load(); got != wantSeg2Syncs {
						t.Fatalf("seg2 Datasync count = %d, want %d (1 warmZeroFill + %d wave)", got, wantSeg2Syncs, wantSeg2Syncs-1)
					}
					if got := st.DurableSeq(); got != wantDurable {
						t.Fatalf("DurableSeq = %d, want %d", got, wantDurable)
					}
				})
			})

			// Wave mode: pause stampSeal(seg1) under s.mu until sy.syncing
			// confirms the wave leader/compDriver was elected for demand=2,
			// then release stampSeal and verify zero redundant seg2 Datasyncs.
			t.Run("wave-"+kind+"/"+arm, func(t *testing.T) {
				disk := newCrashFS()
				faults := newFaultFS()
				faults.FS = disk
				st, err := Open(context.Background(), "wal", Options{
					FS:          faults,
					SegmentSize: MinSegmentSize,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()

				if err := st.Append(1, nil, cellOf(0, 0, 1), Durable); err != nil {
					t.Fatal(err)
				}

				seg1 := segFilePath("wal", 1)
				seg2 := segFilePath("wal", 2)
				enteredSeal := make(chan struct{}, 1)
				sealGate, releaseSeal := flushOrderGate(t)
				var seg2Syncs atomic.Int32
				faults.arm("datasync", func(name string) error {
					if name == seg1 {
						enteredSeal <- struct{}{}
						<-sealGate
					} else if name == seg2 {
						seg2Syncs.Add(1)
					}
					return nil
				})

				rotDone := make(chan error, 1)
				st.syncGate = sync.OnceFunc(func() {
					go func() {
						rotDone <- st.Append(2, nil, cellOf(0, 0, 2), Lazy)
					}()
					<-enteredSeal
				})

				w1Done := make(chan error, 1)
				if async {
					seq, ch, err := st.AppendAsync(1, nil, cellOf(0, 0, 2))
					if err != nil || seq != 2 {
						t.Fatalf("AppendAsync seq=%d err=%v, want 2, nil", seq, err)
					}
					go func() { w1Done <- <-ch }()
				} else {
					go func() {
						w1Done <- st.Append(1, nil, cellOf(0, 0, 2), Durable)
					}()
				}

				// Wait for the wave leader or compDriver to claim sy.syncing=true.
				waitSyncing := func(want bool, msg string) {
					deadline := time.Now().Add(5 * time.Second)
					for i := 0; ; i++ {
						st.seg.sy.mu.Lock()
						got := st.seg.sy.syncing
						st.seg.sy.mu.Unlock()
						if got == want {
							return
						}
						if time.Now().After(deadline) {
							t.Fatal(msg)
						}
						if i < 256 {
							runtime.Gosched()
						} else {
							time.Sleep(100 * time.Microsecond)
						}
					}
				}
				waitSyncing(true, "wave leader never claimed sy.syncing")

				releaseSeal()
				if err := <-rotDone; err != nil {
					t.Fatalf("Lazy rotating append: %v", err)
				}
				if err := <-w1Done; err != nil {
					t.Fatalf("demand=2 wait: %v", err)
				}
				waitSyncing(false, "wave leader never released sy.syncing")

				if successorDurable {
					if async {
						_, ch, err := st.AppendAsync(3, nil, cellOf(0, 0, 3))
						if err != nil {
							t.Fatalf("successor AppendAsync: %v", err)
						}
						if err := <-ch; err != nil {
							t.Fatalf("successor async wait: %v", err)
						}
					} else if err := st.Append(3, nil, cellOf(0, 0, 3), Durable); err != nil {
						t.Fatalf("successor Append: %v", err)
					}
				}

				wantSeg2Syncs := int32(1)
				wantDurable := uint64(2)
				if successorDurable {
					wantSeg2Syncs = 2
					wantDurable = 4
				}
				if got := seg2Syncs.Load(); got != wantSeg2Syncs {
					t.Fatalf("seg2 Datasync count = %d, want %d (1 warmZeroFill + %d wave)", got, wantSeg2Syncs, wantSeg2Syncs-1)
				}
				if got := st.DurableSeq(); got != wantDurable {
					t.Fatalf("DurableSeq = %d, want %d", got, wantDurable)
				}
			})
		}
	}
}

// If poison latches between SetFloor's initial sync(target) and Phase 2 of
// removeDeletable (either via a failed rotation leaving s.f == nil or a failed
// wave flush leaving s.f != nil), SetFloor must report the latched poison cause
// without issuing post-latch Rename/Remove/syncDir calls; and if poison latches
// while a deferred segment awaits pin release, the background retry worker must
// abort without mutating files while subsequent calls and Close report the
// latched cause rather than ErrClosed (REQ-wal-close, REQ-wal-poison-latch).
func TestReclaimReturnsPoisonCauseAfterFailedRotation(t *testing.T) {
	for _, mode := range []string{"reclaim-gate-rotation", "reclaim-gate-wave-flush", "deferred-pin-poisoned"} {
		t.Run(mode, func(t *testing.T) {
			disk := newCrashFS()
			faults := newFaultFS()
			faults.FS = disk
			st, err := Open(context.Background(), "wal", Options{
				FS:          faults,
				SegmentSize: 512,
				CacheBytes:  -1,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()

			// Entry 1 (300B payload) fills seg 1 near 512B; entry 2 (120B payload)
			// rotates to seg 2 while leaving ample room in seg 2 for SetFloor's
			// 41B floor record without triggering rotation during writeSized.
			if err := st.Append(1, []Entry{ent(1, 1, make([]byte, 300))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(1, []Entry{ent(2, 1, make([]byte, 120))}, nil, Durable); err != nil {
				t.Fatal(err)
			}

			var postLatchCleanup atomic.Int32
			armPostLatchCleanupProbe := func() {
				faults.arm("rename", func(string) error {
					postLatchCleanup.Add(1)
					return nil
				})
				faults.arm("remove", func(string) error {
					postLatchCleanup.Add(1)
					return nil
				})
			}

			wantCause := syscall.ENOSPC
			triggerPoison := func() {
				if mode == "reclaim-gate-wave-flush" {
					wantCause = syscall.EIO
					faults.arm("datasync", func(string) error {
						return syscall.EIO
					})
					// Small 16B append fits in seg 2 without rotating (s.f stays non-nil)
					// and poisons on wave Datasync.
					werr := st.Append(2, []Entry{ent(1, 1, make([]byte, 16))}, nil, Durable)
					if !errors.Is(werr, syscall.EIO) {
						t.Errorf("failed wave flush = %v, want EIO", werr)
					}
					faults.arm("datasync", nil)
				} else {
					faults.arm("fallocate", func(string) error {
						return syscall.ENOSPC
					})
					rerr := st.Append(2, []Entry{ent(1, 1, make([]byte, 300))}, nil, Durable)
					if !errors.Is(rerr, syscall.ENOSPC) {
						t.Errorf("failed rotation = %v, want ENOSPC", rerr)
					}
					faults.arm("fallocate", nil)
				}
				armPostLatchCleanupProbe()
			}

			if mode == "deferred-pin-poisoned" {
				if !st.seg.readPins.tryAcquire(1) {
					t.Fatal("failed to pin sealed seg 1")
				}
				if ferr := st.SetFloor(1, 2, []byte("f2")); ferr != nil {
					st.seg.readPins.release(1)
					t.Fatalf("non-blocking SetFloor under pin = %v, want nil", ferr)
				}
				triggerPoison()
				st.seg.readPins.release(1)
				// Wait for the background deferred-reclaim worker to wake on pin
				// release and terminate on the poison latch BEFORE Close signals
				// shutdown, proving poison (not Close) stopped post-latch cleanup.
				<-st.seg.deferReclaimDone
				if _, lerr := st.Last(1); !errors.Is(lerr, wantCause) {
					t.Fatalf("Last after poison = %v, want %v", lerr, wantCause)
				}
				if cerr := st.Close(); !errors.Is(cerr, wantCause) {
					t.Fatalf("Close after deferred-pin poison = %v, want %v", cerr, wantCause)
				}
			} else {
				st.seg.reclaimGate = sync.OnceFunc(triggerPoison)
				if ferr := st.SetFloor(1, 2, []byte("f2")); !errors.Is(ferr, wantCause) {
					t.Fatalf("SetFloor after reclaimGate poison = %v, want %v (never ErrClosed)", ferr, wantCause)
				}
				if cerr := st.Close(); !errors.Is(cerr, wantCause) {
					t.Fatalf("Close after reclaimGate poison = %v, want %v", cerr, wantCause)
				}
			}
			if got := postLatchCleanup.Load(); got != 0 {
				t.Fatalf("reclamation issued %d Rename/Remove calls after poison latch", got)
			}

			// Reopening over the underlying CrashFS verifies SetFloor's durable
			// floor record survived cleanly on disk despite the post-sync fault.
			st2, err := Open(context.Background(), "wal", Options{
				FS:          disk,
				SegmentSize: 512,
				CacheBytes:  -1,
			})
			if err != nil {
				t.Fatalf("reopen after post-sync poison: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if first, ferr := st2.First(1); ferr != nil || first != 3 {
				t.Fatalf("reopened First(1) = (%d, %v), want 3", first, ferr)
			}
			if meta, ok, merr := st2.FloorMeta(1); merr != nil || !ok || string(meta) != "f2" {
				t.Fatalf("reopened FloorMeta(1) = (%q, %v, %v), want f2", meta, ok, merr)
			}
		})
	}
}
