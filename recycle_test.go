package wal

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// The recycle-stale invariant (docs/specs/wal.md REQ-wal-previous-life): a
// segment file reused from the recycle pool carries its previous life's
// records — with valid digests under the OLD chain — beyond the new life's
// tail. Replay must reject them via the chain reseed (header epoch), or a
// crash after a short new life would resurrect reclaimed entries.
// Deterministic (tiny segments force heavy rotation; floor raises feed the
// pool; later rotations reuse it), and the mutation target for "neuter the
// chain seed".
func TestRecycleStaleRejected(t *testing.T) {
	const g, segSize = uint64(1), int64(320)
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(dir, testOptions(Options{SegmentSize: segSize, Pipe: mode.pipe, Prewarm: true}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			var want []Entry
			next := uint64(1)
			appendN := func(n int) {
				for i := 0; i < n; i++ {
					ents := []Entry{
						ent(next, 1, []byte{byte(next), byte(next >> 8), 0xAA}),
						ent(next+1, 1, []byte{byte(next), 0xBB}),
					}
					if err := st.Append(g, ents, cellOf(1, 1, next+1), Durable); err != nil {
						t.Fatalf("append: %v", err)
					}
					want = append(want, ents...)
					next += 2
				}
			}

			appendN(1)
			st.seg.mu.Lock()
			recSize := st.seg.size - headerLen // every append writes this exact size
			st.seg.mu.Unlock()

			appendN(19) // several segments, each filled with identical records
			if err := st.SetFloor(g, next-4, nil); err != nil {
				t.Fatalf("setfloor: %v", err)
			}

			// Drive appends until one lands as the FIRST record of a
			// freshly recycled segment, then stop immediately: the old
			// life filled this file with identically-sized records, so a
			// full, boundary-ALIGNED stale record sits right past the new
			// tail — the one exposure only the chain reseed rejects
			// (misaligned stale bytes fail the digest by accident; aligned
			// ones verify under a constant seed). Periodic floor raises
			// keep the pool fed.
			exposed := false
			base := st.seg.recycles.Load()
			for i := 0; i < 60 && !exposed; i++ {
				appendN(1)
				if i%6 == 5 {
					if err := st.SetFloor(g, next-4, nil); err != nil {
						t.Fatalf("setfloor: %v", err)
					}
				}
				st.seg.mu.Lock()
				exposed = st.seg.recycles.Load() > base && st.seg.size == headerLen+recSize
				st.seg.mu.Unlock()
			}
			if !exposed {
				t.Fatalf("test premise broken: never closed on a recycled segment's first record (seq %d, recycles %d)",
					st.seg.seq, st.seg.recycles.Load())
			}

			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2, err := Open(dir, testOptions(Options{SegmentSize: segSize, Pipe: mode.pipe, Prewarm: true}))
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()

			first, _ := st2.First(g)
			last, err := st2.Last(g)
			if err != nil || last != next-1 {
				t.Fatalf("Last: got (%d,%v) want %d", last, err, next-1)
			}
			got, err := st2.Entries(g, first, last+1, math.MaxInt64)
			if err != nil {
				t.Fatalf("Entries: %v", err)
			}
			for _, e := range got {
				if !entryEqual(e, want[e.Index-1]) {
					t.Fatalf("entry %d: got %+v want %+v (stale-life record?)", e.Index, e, want[e.Index-1])
				}
			}
		})
	}
}

// The chain reseed's discriminating exposure (docs/specs/wal.md
// REQ-wal-previous-life): a recycled FINAL segment whose new life wrote NO
// records — the crash-after-header-rewrite-before-first-append shape — holds an entire
// previous life whose records are internally chain-consistent; only the
// epoch-derived seed rejects them (with even one new record, the content
// difference alone breaks the stale chain, which is what
// TestRecycleStaleRejected exercises). Replay must resume the segment empty,
// never resurrecting the old life.
func TestRecycledEmptyLifeNeverResurrectsOldLife(t *testing.T) {
	// Both header-rewrite outcomes the crash model permits: the rewrite
	// fully applied (seal point zeroed with the rest of the header) and a
	// TORN rewrite that pairs the new epoch with the previous life's
	// stale, nonzero stamp — the §3.2 untrusted-final-stamp shape.
	for _, tc := range []struct {
		name       string
		staleStamp bool
	}{{"clean-rewrite", false}, {"torn-rewrite-stale-stamp", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			fillSegments(t, st, 3, dir)
			lastBefore, _ := st.Last(1)
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			// Simulate the crash state by hand: an old sealed segment's
			// full content under the next seq's name, header rewritten as
			// rotation does before the first append (epoch=new seq,
			// recycled=1), old records intact past the header.
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			var lastSeq int
			if _, err := fmt.Sscanf(filepath.Base(segs[len(segs)-1]), "%d.seg", &lastSeq); err != nil {
				t.Fatalf("seq parse: %v", err)
			}
			stampSeal(t, segs[len(segs)-1]) // rotation seals before the successor exists
			data, err := os.ReadFile(segs[0])
			if err != nil {
				t.Fatalf("read old life: %v", err)
			}
			newSeq := lastSeq + 1
			binary.LittleEndian.PutUint64(data[epochOff:], uint64(newSeq))
			data[10] = 1 // recycled
			if !tc.staleStamp {
				// The fully-applied rewrite zeroes the seal point (the
				// new life is unsealed); the torn variant keeps the copied
				// old-life stamp exactly as the tear would.
				binary.LittleEndian.PutUint64(data[sealOff:], 0)
			}
			if err := os.WriteFile(filepath.Join(dir, segName(newSeq)), data, 0o644); err != nil {
				t.Fatalf("write recycled residue: %v", err)
			}

			st2, err := Open(dir, testOptions(Options{SegmentSize: 512}))
			if err != nil {
				t.Fatalf("reopen refused: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if last, _ := st2.Last(1); last != lastBefore {
				t.Fatalf("old life resurrected: last=%d want %d", last, lastBefore)
			}
			// The resumed-empty segment stays writable.
			if err := st2.Append(1, []Entry{ent(lastBefore+1, 1, []byte{9})}, nil, Durable); err != nil {
				t.Fatalf("post-resume append: %v", err)
			}
			if last, _ := st2.Last(1); last != lastBefore+1 {
				t.Fatalf("post-resume Last: got %d want %d", last, lastBefore+1)
			}
		})
	}
}

// The pool-watermark invariant (docs/specs/wal.md §3.1): the seq
// watermark must cover pool origins, not just .seg files. A double-crash
// around the crash-residue discard can leave a directory whose only seq
// carriers are pool files; seeding seq below a pool origin would rename a
// pool file back onto its own old epoch and let the old life's chain
// verify.
func TestPoolSeqWatermark(t *testing.T) {
	dir := testStoreDir(t)
	// prewarm=false deliberately: exercises the disabled-path config
	// (inline warming fallback) that no other harness covers.
	st, err := Open(dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	next := uint64(1)
	for i := 0; i < 20; i++ {
		if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
	}
	if err := st.SetFloor(1, next-2, nil); err != nil {
		t.Fatalf("setfloor: %v", err)
	}
	if len(st.seg.pool) == 0 {
		t.Fatal("premise broken: pool empty after floor raise")
	}
	maxPool := 0
	for _, pp := range st.seg.pool {
		var pseq int
		fmt.Sscanf(filepath.Base(pp), "%d.pool", &pseq)
		if pseq > maxPool {
			maxPool = pseq
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Simulate the double-crash end state: every .seg gone, pool intact.
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	for _, sp := range segs {
		if err := os.Remove(sp); err != nil {
			t.Fatalf("remove: %v", err)
		}
	}
	st2, err := Open(dir, testOptions(Options{SegmentSize: 320, Prewarm: true}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	st2.seg.mu.Lock()
	seq := st2.seg.seq
	st2.seg.mu.Unlock()
	if seq <= maxPool {
		t.Fatalf("seq watermark %d not above max pool origin %d: pool reuse would repeat an epoch", seq, maxPool)
	}
}

// Rotations with an empty pool must be served by the pre-warm spare
// (mutation pin: neutering takeSpare fails this).
func TestPrewarmServesRotation(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 320, Prewarm: true}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	// The creator is async: wait for the first spare so the assertion is
	// deterministic (without this, rotations can outrun the creator under
	// -race scheduling and legitimately fall back inline).
	deadline := time.Now().Add(5 * time.Second)
	for {
		st.seg.sp.mu.Lock()
		ready := st.seg.sp.file != nil
		st.seg.sp.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("spare creator never produced a spare")
		}
		time.Sleep(time.Millisecond)
	}
	next := uint64(1)
	for i := 0; i < 12; i++ { // several rotations, no floor raise -> pool stays empty
		if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
	}
	if st.seg.prewarmed.Load() == 0 {
		t.Fatalf("no rotation was served by a pre-warmed spare (seq %d)", st.seg.seq)
	}
}

// A Lazy cell-only append must not flush; a Durable one must
// (docs/specs/wal.md §2, §4.2). The class is the caller's, so this pins
// the store honoring both durability classes on cell-only appends.
func TestLazyCellNoFlush(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20}))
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

// Pin refresh (docs/specs/wal.md §6.2): one idle stream's stale
// cell/floor records pin their segment, and the prefix rule then halts
// ALL reclamation behind it — pin-refresh re-emits the pins into the
// active segment so reclamation proceeds. Mutation pin: ignoring the
// pinReport (or neutering the refresh loop) fails the segment-count
// bound; the reopen block pins refreshed-record replay fidelity.
func TestPinRefreshUnblocksReclamation(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 352}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	// Idle stream 2: two entries + cell, then fully floored. Its pin
	// records now sit in an early segment and nothing will ever advance
	// them without refresh.
	idleCell := cellOf(3, 2, 2)
	if err := st.Append(2, []Entry{
		ent(1, 3, []byte{9}),
		ent(2, 3, []byte{9, 9}),
	}, idleCell, Durable); err != nil {
		t.Fatalf("idle append: %v", err)
	}
	if err := st.SetFloor(2, 2, nil); err != nil {
		t.Fatalf("idle setfloor: %v", err)
	}
	// A second idle stream in a LATER segment: stacked blockers need one
	// SetFloor call each (retry-once bound) — the churn loop provides them.
	if err := st.Append(3, []Entry{
		ent(1, 5, []byte{7, 7, 7, 7, 7, 7, 7, 7, 7, 7}),
	}, cellOf(5, 1, 1), Durable); err != nil {
		t.Fatalf("idle-2 append: %v", err)
	}
	if err := st.SetFloor(3, 1, nil); err != nil {
		t.Fatalf("idle-2 setfloor: %v", err)
	}

	// Active stream 1 churns: appends force rotations, floor raises
	// attempt reclamation on every call.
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
		t.Fatalf("reclamation halted by stale pins: %d live segments", len(segs))
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st2, err := Open(dir, testOptions(Options{SegmentSize: 352}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	first, _ := st2.First(2)
	last, _ := st2.Last(2)
	if first != 3 || last != 2 {
		t.Fatalf("idle stream floor lost: first=%d last=%d (want 3, 2)", first, last)
	}
	cell, ok, err := st2.CellOf(2)
	if err != nil || !ok || cell != *idleCell {
		t.Fatalf("idle stream cell lost: %v (ok=%v, err=%v)", cell, ok, err)
	}
	if epoch, err := st2.Epoch(2, 2); err != nil || epoch != 3 {
		t.Fatalf("floor epoch lost: %d %v", epoch, err)
	}
}

// Pins the cell-revision replay rule (max-rev-wins, not last-in-file-order;
// docs/specs/wal.md REQ-wal-revision-order): a pin-refresh record carrying a
// STALE revision is written AFTER a newer real cell record — the exact
// outcome of the refresh/append race — and reopen must keep the newer state.
// Mutation pin: reverting the replay fold to last-record-wins fails this.
func TestCellRevisionBeatsFileOrder(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20}))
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
	st2, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20}))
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

// The poison latch reaches reads (docs/specs/wal.md §8,
// REQ-wal-poison-latch): an unflushed published cell followed by a flush
// fault could otherwise leave reads silently serving a value never
// durably covered. Mutation pin: removing the read-side poison gate fails
// the cell assertion.
func TestPoisonedStoreFailsReads(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	// Simulate the hazard window: an unflushed cell advance is published in
	// memory, then a flush fault poisons the store.
	st.cl.publish(1, Cell{Words: [5]uint64{9, 9, 1}}, 2)
	st.seg.poison(os.ErrClosed)

	if _, _, err := st.CellOf(1); err == nil {
		t.Fatal("poisoned store served a cell (possibly phantom)")
	}
	if _, err := st.Last(1); err == nil {
		t.Fatal("poisoned store served Last")
	}
	if _, err := st.Entries(1, 1, 2, math.MaxInt64); err == nil {
		t.Fatal("poisoned store served Entries")
	}
}

// UnsafeNoFsync elides every flush (docs/specs/wal.md §4.4; mutation pin:
// removing the option check reintroduces flushes). The store still
// functions and replays within a process lifetime; it just claims nothing
// across a crash.
func TestUnsafeNoFsync(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20, UnsafeNoFsync: true, Prewarm: true}))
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
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20, UnsafeNoFsync: true}))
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
		st, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20}))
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
		st2, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20}))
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
