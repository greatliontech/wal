package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Reopening a recycled encrypted active segment whose stale previous-life tail
// carries random u32 frame lengths (> SegmentSize and in (replayChunk, SegmentSize))
// must reject the chain stop without allocating multi-chunk frame buffers.
func TestRecycledEncryptedActiveSegmentBoundedOpen(t *testing.T) {
	const segSize = 16 << 20 // 4 * replayChunk

	for _, tc := range []struct {
		name      string
		stalePlen uint32 // 0 = natural ciphertext; >0 = planted u32 at chain stop
		maxRead   int64
	}{
		{name: "natural-ciphertext", stalePlen: 0, maxRead: segSize + (64 << 10)},
		{name: "stale-plen-past-eof", stalePlen: 100 << 20, maxRead: replayChunk + (64 << 10)},
		{name: "stale-plen-in-bounds", stalePlen: 14 << 20, maxRead: segSize + (64 << 10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			key := testEncKey(0x91)
			opts := testOptions(Options{
				SegmentSize:   segSize,
				PoolDepth:     2,
				CacheBytes:    -1,
				EncryptionKey: key,
			})
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			// Fill segment 1 with ciphertext (1..15 in seg 1; 16 rotates to seg 2),
			// compact segment 1 into .pool, and rotate into recycled segment 3.
			pay := bytes.Repeat([]byte{0x7a}, 1<<20)
			for i := uint64(1); i <= 16; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
					t.Fatalf("fill s1/%d: %v", i, err)
				}
			}
			if err := st.SetFloor(1, 15, nil); err != nil {
				t.Fatalf("floor 15: %v", err)
			}
			if st.Metrics().PoolDepth < 1 {
				t.Fatalf("expected pooled segment, got PoolDepth=%d", st.Metrics().PoolDepth)
			}
			// Segment 2 already holds 1 MiB (s1/16), so 15 x 1 MiB on stream 2
			// fills segment 2 (s2/1..14) and rotates s2/15 into recycled segment 3!
			for i := uint64(1); i <= 15; i++ {
				if err := st.Append(2, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
					t.Fatalf("fill s2/%d: %v", i, err)
				}
			}
			if st.Metrics().Recycles < 1 {
				t.Fatal("expected active segment to be recycled from pool")
			}
			// Retire stream 1 and compact stream 2's sealed prefix so ONLY recycled
			// active segment 3 remains on disk (holding ~1 MiB live + ~14 MiB stale ciphertext).
			if err := st.Remove(1); err != nil {
				t.Fatalf("remove s1: %v", err)
			}
			if err := st.Append(2, []Entry{ent(16, 1, []byte("active-small"))}, nil, Durable); err != nil {
				t.Fatalf("active append: %v", err)
			}
			if err := st.SetFloor(2, 14, nil); err != nil {
				t.Fatalf("floor s2: %v", err)
			}
			st.seg.mu.Lock()
			activePath := st.seg.active.path
			activeStop := st.seg.size
			st.seg.mu.Unlock()
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			if tc.stalePlen != 0 {
				f, oerr := os.OpenFile(activePath, os.O_RDWR, 0o644)
				if oerr != nil {
					t.Fatal(oerr)
				}
				var raw [4]byte
				binary.LittleEndian.PutUint32(raw[:], tc.stalePlen)
				if _, werr := f.WriteAt(raw[:], activeStop); werr != nil {
					_ = f.Close()
					t.Fatal(werr)
				}
				_ = f.Close()
			}

			var readBytes atomic.Int64
			runtime.GC()
			var mBefore, mAfter runtime.MemStats
			runtime.ReadMemStats(&mBefore)

			st2, err := Open(context.Background(), dir, testOptions(Options{
				SegmentSize:   segSize,
				PoolDepth:     2,
				CacheBytes:    -1,
				EncryptionKey: key,
				FS:            &countingReadFS{FS: testFS(), readBytes: &readBytes},
			}))
			if err != nil {
				t.Fatalf("reopen failed: %v", err)
			}
			runtime.ReadMemStats(&mAfter)
			defer func() { _ = st2.Close() }()

			if gotRead := readBytes.Load(); gotRead > tc.maxRead {
				t.Fatalf("reopen read %d bytes > bound %d", gotRead, tc.maxRead)
			}
			// Active segment speculative read is 4 MiB + 1 sealed segment < 2 MiB:
			// TotalAlloc across Open() must stay well below segSize (16 MiB), whereas
			// growing buf to segSize allocated 8 + 16 = 24+ MiB on top of spec.
			if allocDelta := mAfter.TotalAlloc - mBefore.TotalAlloc; allocDelta > 12<<20 {
				t.Fatalf("reopen TotalAlloc delta = %d bytes (> 12 MiB), scanFinal grew oversized buffer on stale tail", allocDelta)
			}
			ents, err := st2.Entries(2, 16, 17, math.MaxInt64)
			if err != nil || len(ents) != 1 || string(ents[0].Payload) != "active-small" {
				t.Fatalf("Entries(2, 16, 17) = (%+v, %v)", ents, err)
			}
		})
	}
}

// REQ-wal-reclaim-blockers: ReclaimBlockers reports only non-tombstoned streams
// with uncompacted entries in s.sealed[0] (floor < maxIdx), excluding streams
// holding only metadata pins (cell, floor, install, seal) or tombstoned streams.
func TestReclaimBlockersPrecision(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1024}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	dst := make([]uint64, 3, 8)
	got, sealedN, err := st.ReclaimBlockers(dst)
	if err != nil || sealedN != 0 || len(got) != 0 || cap(got) != 8 {
		t.Fatalf("no-sealed ReclaimBlockers = (len=%d cap=%d sealed=%d err=%v), want (0, 8, 0, nil)", len(got), cap(got), sealedN, err)
	}

	// Populate segment 1 with every distinct stream category:
	// - stream 10 & stream 5: live uncompacted entries (MUST be reported)
	// - stream 20: entries that will be compacted in segment 2 (MUST NOT be reported)
	// - stream 30: cell-only pin (MUST NOT be reported)
	// - stream 40: install-only pin (MUST NOT be reported)
	// - stream 50: preemptive seal pin (MUST NOT be reported)
	// - stream 60: entries tombstoned in segment 2 then recreated (MUST NOT be reported)
	if err := st.Append(10, []Entry{ent(1, 1, []byte("ten-1")), ent(2, 1, []byte("ten-2"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(5, []Entry{ent(1, 1, []byte("five-1"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(20, []Entry{ent(1, 1, []byte("twenty"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(30, nil, cellOf(1, 30, 0), Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Install(40, 9, 1, []byte("inst40")); err != nil {
		t.Fatal(err)
	}
	if err := st.Seal(50); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(60, []Entry{ent(1, 1, []byte("sixty-old"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}

	// Force rotation into segment 2 via stream 20, then compact 20 and remove+recreate 60.
	for i := uint64(2); i <= 7; i++ {
		if err := st.Append(20, []Entry{ent(i, 1, make([]byte, 160))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetFloor(20, 7, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(60); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(60, []Entry{ent(1, 2, []byte("sixty-new"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}

	got, sealedN, err = st.ReclaimBlockers(dst)
	if err != nil || sealedN < 1 || !slices.Equal(got, []uint64{5, 10}) {
		t.Fatalf("ReclaimBlockers = (%v, sealed=%d, err=%v), want ([5 10], >=1, nil)", got, sealedN, err)
	}

	// Compact blockers 5 and 10 (move their heads to active segment first so SetFloor covers seg 1):
	if err := st.Append(5, []Entry{ent(2, 1, []byte("five-2"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(10, []Entry{ent(3, 1, []byte("ten-3"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFloor(5, 1, nil); err != nil {
		t.Fatal(err)
	}
	// Now only stream 10 blocks segment 1!
	got, _, err = st.ReclaimBlockers(dst)
	if err != nil || !slices.Equal(got, []uint64{10}) {
		t.Fatalf("ReclaimBlockers after compacting 5 = (%v, %v), want [10]", got, err)
	}
	// Compacting stream 10 refreshes stale pins (30, 40, 50) and reclaims segment 1;
	// retiring recreated stream 60 reclaims segment 2 as well!
	if err := st.SetFloor(10, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(60); err != nil {
		t.Fatal(err)
	}
	got, sealedN, err = st.ReclaimBlockers(dst)
	if err != nil || sealedN != 0 || len(got) != 0 {
		t.Fatalf("ReclaimBlockers after full prefix reclaim = (%v, %d, %v), want ([], 0, nil)", got, sealedN, err)
	}
}

// REQ-wal-pin-refresh & REQ-wal-setfloor: batched refreshPins across 2,000
// idle streams (cells, floors, installs, seals) reclaims the pinned prefix in
// coalesced writes (plain and encrypted), and subsequent SetFloor with 2,000
// idle streams evaluates deletability directly without cloning the stream map
// while still issuing the mandatory durability flush.
func TestHighStreamCountNarrowedSnapAndBatchedRefresh(t *testing.T) {
	for _, encKey := range [][]byte{nil, testEncKey(0x5e)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			const segSize = 1 << 20
			opts := testOptions(Options{
				SegmentSize:   segSize,
				EncryptionKey: encKey,
			})
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			// Seed 2,000 streams (500 cell-only, 500 floor, 500 install, 500 seal)
			// inside segment 1 (~240 KiB encrypted < 1 MiB).
			for g := uint64(1); g <= 500; g++ {
				if err := st.Append(g, nil, cellOf(1, g, 0), Lazy); err != nil {
					t.Fatalf("cell %d: %v", g, err)
				}
			}
			for g := uint64(501); g <= 1000; g++ {
				if err := st.Append(g, []Entry{ent(1, 1, []byte("x"))}, nil, Durable); err != nil {
					t.Fatalf("ent %d: %v", g, err)
				}
				if err := st.SetFloor(g, 1, []byte("fm")); err != nil {
					t.Fatalf("floor %d: %v", g, err)
				}
			}
			for g := uint64(1001); g <= 1500; g++ {
				if err := st.Install(g, 4, 2, []byte("im")); err != nil {
					t.Fatalf("install %d: %v", g, err)
				}
			}
			for g := uint64(1501); g <= 2000; g++ {
				if err := st.Seal(g); err != nil {
					t.Fatalf("seal %d: %v", g, err)
				}
			}

			// Rotate past segment 1 via active stream 5000 (~960 KiB pushes past 1 MiB
			// into segment 2 in both plaintext and encrypted modes while leaving ample
			// room in segment 2 for the 2,000-stream refresh).
			fill := bytes.Repeat([]byte{0x42}, 32<<10)
			for i := uint64(1); i <= 30; i++ {
				if err := st.Append(5000, []Entry{ent(i, 1, fill)}, nil, Durable); err != nil {
					t.Fatalf("fill 5000/%d: %v", i, err)
				}
			}
			if _, sealedBefore, err := st.ReclaimBlockers(nil); err != nil || sealedBefore == 0 {
				t.Fatalf("expected rotation out of segment 1 before SetFloor, got sealed=%d err=%v", sealedBefore, err)
			}
			// Compact stream 5000: triggers batched refreshPins for all 2,000 idle streams!
			if err := st.SetFloor(5000, 30, nil); err != nil {
				t.Fatalf("floor 5000: %v", err)
			}
			if _, sealedN, err := st.ReclaimBlockers(nil); err != nil || sealedN != 0 {
				t.Fatalf("expected all sealed segments reclaimed after 2,000-stream refreshPins, got sealed=%d err=%v", sealedN, err)
			}
			if st.Metrics().PoolDepth == 0 {
				t.Fatal("expected reclaimed segment 1 in recycle pool after 2,000-stream refreshPins")
			}

			// With len(s.sealed) == 0 and 2,001 streams in s.streams, SetFloor
			// MUST still flush durably AND allocate near-zero heap (no 2,001-entry map clone).
			for i := uint64(31); i <= 35; i++ {
				if err := st.Append(5000, []Entry{ent(i, 1, []byte("small"))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}
			flushesBefore := st.Stats().Flushes
			var mBefore, mAfter runtime.MemStats
			runtime.ReadMemStats(&mBefore)
			for f := uint64(31); f <= 35; f++ {
				if err := st.SetFloor(5000, f, nil); err != nil {
					t.Fatal(err)
				}
			}
			runtime.ReadMemStats(&mAfter)
			if gotFlushes := st.Stats().Flushes - flushesBefore; gotFlushes < 5 {
				t.Fatalf("SetFloor skipped mandatory durability flushes: got %d flushes for 5 SetFloors", gotFlushes)
			}
			// 5 clones of a 2,001-entry map[uint64]streamState (~56B value + bucket overhead)
			// would allocate > 1 MiB; direct in-place evaluation with len(s.sealed) == 0 allocates < 32 KiB.
			if allocs := mAfter.TotalAlloc - mBefore.TotalAlloc; allocs > 256<<10 {
				t.Fatalf("5 SetFloors with 2,000 idle streams allocated %d bytes, want <= 256 KiB", allocs)
			}

			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if c, ok, err := st2.CellOf(250); err != nil || !ok || c.Words[1] != 250 {
				t.Fatalf("reopened CellOf(250) = (%+v, %v, %v)", c, ok, err)
			}
			if fm, ok, err := st2.FloorMeta(750); err != nil || !ok || string(fm) != "fm" {
				t.Fatalf("reopened FloorMeta(750) = (%q, %v, %v)", fm, ok, err)
			}
			if im, ok, err := st2.FloorMeta(1250); err != nil || !ok || string(im) != "im" {
				t.Fatalf("reopened FloorMeta(1250) = (%q, %v, %v)", im, ok, err)
			}
			if sealed, err := st2.Sealed(1750); err != nil || !sealed {
				t.Fatalf("reopened Sealed(1750) = (%v, %v)", sealed, err)
			}
		})

		// Exercise writeBatch's multi-segment split + mid-batch rotateLocked():
		// 800 streams' refreshed pins (~50-75 KiB) straddle a nearly-full 128 KiB
		// active segment, forcing writeBatch to split across a rotation boundary
		// and reset (chain, recSeq=0, segSeq) for the new segment.
		t.Run(name+"/split-batch-across-rotation", func(t *testing.T) {
			dir := testStoreDir(t)
			const segSize = 128 << 10
			opts := testOptions(Options{
				SegmentSize:   segSize,
				EncryptionKey: encKey,
			})
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			for g := uint64(1); g <= 200; g++ {
				if err := st.Append(g, nil, cellOf(3, g, 0), Lazy); err != nil {
					t.Fatal(err)
				}
			}
			for g := uint64(201); g <= 400; g++ {
				if err := st.Append(g, []Entry{ent(1, 1, []byte("x"))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
				if err := st.SetFloor(g, 1, []byte("fm")); err != nil {
					t.Fatal(err)
				}
			}
			for g := uint64(401); g <= 600; g++ {
				if err := st.Install(g, 4, 2, []byte("im")); err != nil {
					t.Fatal(err)
				}
			}
			for g := uint64(601); g <= 800; g++ {
				if err := st.Seal(g); err != nil {
					t.Fatal(err)
				}
			}
			// Rotate into segment 2 and leave < 32 KiB free in segment 2 so
			// refreshing 800 streams (~50-75 KiB) MUST split across segment 2 -> 3!
			fill := bytes.Repeat([]byte{0x33}, 24<<10)
			idx := uint64(1)
			for {
				if err := st.Append(5000, []Entry{ent(idx, 1, fill)}, nil, Durable); err != nil {
					t.Fatal(err)
				}
				st.seg.mu.Lock()
				rem := segSize - st.seg.size
				sealed := len(st.seg.sealed)
				st.seg.mu.Unlock()
				if sealed >= 1 && rem < 32<<10 {
					break
				}
				idx++
			}
			rotBefore := st.Metrics().Rotations
			if err := st.SetFloor(5000, idx, nil); err != nil {
				t.Fatalf("split-batch SetFloor: %v", err)
			}
			if st.Metrics().Rotations <= rotBefore {
				t.Fatalf("expected writeBatch to rotate mid-batch (rotations stayed %d)", rotBefore)
			}
			if rep, serr := st.Scrub(context.Background()); serr != nil || len(rep.Findings) != 0 {
				t.Fatalf("Scrub after split writeBatch = (%+v, %v)", rep, serr)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen after split writeBatch: %v", err)
			}
			defer func() { _ = st2.Close() }()
			for _, probe := range []uint64{1, 200} {
				if c, ok, cerr := st2.CellOf(probe); cerr != nil || !ok || c.Words[1] != probe {
					t.Fatalf("CellOf(%d) = (%+v, %v, %v)", probe, c, ok, cerr)
				}
			}
			for _, probe := range []uint64{201, 400, 401, 600} {
				if _, ok, merr := st2.FloorMeta(probe); merr != nil || !ok {
					t.Fatalf("FloorMeta(%d) = (%v, %v)", probe, ok, merr)
				}
			}
			for _, probe := range []uint64{601, 800} {
				if s, serr := st2.Sealed(probe); serr != nil || !s {
					t.Fatalf("Sealed(%d) = (%v, %v)", probe, s, serr)
				}
			}
		})
	}
}

// REQ-wal-reclaim-safety & REQ-wal-reclaim-blockers: when a shrinking rewind
// supersedes higher entry indices from an older sealed segment, compacting up
// to the new lower last index satisfies the older segment's floor predicate
// without wedging prefix reclamation or reporting a phantom ReclaimBlocker.
func TestShrinkingRewindUnblocksReclamationAndReclaimBlockers(t *testing.T) {
	dir := testStoreDir(t)
	opts := testOptions(Options{SegmentSize: 1024})
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 6; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 160))}, nil, Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	// Shrinking rewind in active segment: replaces [1..6] with [1..2] (last = 2).
	if err := st.Append(1, []Entry{
		ent(1, 2, []byte("rw1")),
		ent(2, 2, []byte("rw2")),
	}, nil, Durable); err != nil {
		t.Fatalf("shrinking rewind: %v", err)
	}
	// Compact all remaining live entries [1..2] (floor = 2 == last):
	// must NOT report stream 1 as a blocker and MUST reclaim sealed segments!
	if err := st.SetFloor(1, 2, []byte("f2")); err != nil {
		t.Fatalf("setfloor 2: %v", err)
	}
	blockers, sealedN, err := st.ReclaimBlockers(nil)
	if err != nil || len(blockers) != 0 || sealedN != 0 {
		_ = st.Close()
		t.Fatalf("after shrinking rewind + SetFloor(2): blockers=%v sealed=%d err=%v, want ([], 0, nil)", blockers, sealedN, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if first, _ := st2.First(1); first != 3 {
		t.Fatalf("reopened First(1) = %d, want 3", first)
	}
	if last, _ := st2.Last(1); last != 2 {
		t.Fatalf("reopened Last(1) = %d, want 2", last)
	}
}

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
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize, Pipe: mode.pipe, Prewarm: true}))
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
			st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize, Pipe: mode.pipe, Prewarm: true}))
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
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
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

			st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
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
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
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
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320, Prewarm: true}))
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
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320, Prewarm: true}))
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

// Pin refresh (docs/specs/wal.md §6.2): one idle stream's stale
// cell/floor records pin their segment, and the prefix rule then halts
// ALL reclamation behind it — pin-refresh re-emits the pins into the
// active segment so reclamation proceeds. Mutation pin: ignoring the
// pinReport (or neutering the refresh loop) fails the segment-count
// bound; the reopen block pins refreshed-record replay fidelity.
func TestPinRefreshUnblocksReclamation(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 352}))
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
	// A second idle stream in a LATER segment so multiple stacked idle-pinned
	// segments sit ahead of active stream 1's churn.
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

	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 352}))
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

// The stale-relocation race (docs/specs/wal.md §6.1-6.2): a pin
// refresh reads its snapshot, loses the CPU while the pinned stream's
// own floor raise lands and a rotation moves the active segment, and
// then writes the OLD record into the LATER segment. The pins gate on
// their record's own index, so the stale relocation must not steal
// the pin from the authoritative record's segment: reclamation keeps
// that segment, and replay serves the acked floor and metadata. The
// refreshGate seam parks the refresh in exactly the read-done/
// write-pending window; these tests drive the floor and install
// variants of the race the seam's cell-path user (lifecycle_test.go)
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
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	check("reopened", st2)
}

func TestStaleInstallRefreshKeepsAuthoritativePin(t *testing.T) {
	const segSize = 4 << 10
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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
		if err := st.refreshPins(pinReport{floorStreams: []uint64{7}}); err != nil {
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

	before, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err := st.SetFloor(8, last8, nil); err != nil {
		t.Fatalf("floor 8: %v", err)
	}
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
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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
	st3, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("third open: %v", err)
	}
	defer func() { _ = st3.Close() }()
	check("third open", st3)
}

type gatedSegReadFS struct {
	FS
	targetSuffix string
	armed        *atomic.Bool
	enteredOnce  sync.Once
	entered      chan struct{}
	release      <-chan struct{}
}

func (g *gatedSegReadFS) Unwrap() FS { return g.FS }

func (g *gatedSegReadFS) OpenRead(name string) (File, error) {
	f, err := g.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(name, g.targetSuffix) {
		return &gatedSegReadFile{File: f, parent: g}, nil
	}
	return f, nil
}

type gatedSegReadFile struct {
	File
	parent *gatedSegReadFS
}

func (f *gatedSegReadFile) ReadAt(p []byte, off int64) (int, error) {
	if f.parent.armed.Load() {
		f.parent.enteredOnce.Do(func() { close(f.parent.entered) })
		<-f.parent.release
	}
	return f.File.ReadAt(p, off)
}

// REQ-wal-reclaim-safety & REQ-wal-concurrency: concurrent reclamation callers
// (SetFloor and Remove) return promptly without blocking when an in-flight cold
// reader pins the oldest sealed segment, preserve all pinned and live segments
// on disk while the pin is held, and automatically reclaim the deferred prefix
// (and only the deletable prefix) once the reader releases its pin.
func TestConcurrentReclaimWaitDrainedRace(t *testing.T) {
	dir := testStoreDir(t)
	var armed atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	gfs := &gatedSegReadFS{
		FS:           testFS(),
		targetSuffix: "0000000000000001.seg",
		armed:        &armed,
		entered:      entered,
		release:      release,
	}

	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 1024,
		CacheBytes:  -1,
		PoolDepth:   4,
		FS:          gfs,
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Segment 1: stream 1 entry 1 (600B).
	if err := st.Append(1, []Entry{ent(1, 1, bytes.Repeat([]byte("a"), 600))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	// Rotate into Segment 2: stream 1 entry 2 (600B).
	if err := st.Append(1, []Entry{ent(2, 1, bytes.Repeat([]byte("b"), 600))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	// Rotate into Segment 3: stream 3 live entry 1 (600B) — must NEVER be reclaimed!
	wantLive := bytes.Repeat([]byte("L"), 600)
	if err := st.Append(3, []Entry{ent(1, 1, wantLive)}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	// Rotate into Segment 4 (active): stream 1 entry 3 + stream 3 entry 2.
	if err := st.Append(1, []Entry{ent(3, 1, bytes.Repeat([]byte("c"), 500))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(3, []Entry{ent(2, 1, []byte("live-tail"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}

	// Pin segment 1 inside a cold Entries read.
	armed.Store(true)
	var readWG sync.WaitGroup
	errCh := make(chan error, 3)
	readWG.Add(1)
	go func() {
		defer readWG.Done()
		ents, rerr := st.Entries(1, 1, 2, math.MaxInt64)
		if rerr != nil {
			errCh <- fmt.Errorf("cold read: %w", rerr)
			return
		}
		if len(ents) != 1 || len(ents[0].Payload) != 600 {
			errCh <- fmt.Errorf("cold read got %d entries", len(ents))
		}
	}()
	<-entered

	// Synchronize SetFloor(1, 3) and Remove(99) at reclaimGate so both
	// concurrently contend on reclaimMu while segment 1 is pinned; neither
	// may block waiting for the pinned cold reader to finish.
	var gateArrivals atomic.Int32
	bothAtGate := make(chan struct{})
	st.seg.reclaimGate = func() {
		if gateArrivals.Add(1) == 2 {
			close(bothAtGate)
		}
		<-bothAtGate
	}

	var writeWG sync.WaitGroup
	writeWG.Add(2)
	go func() {
		defer writeWG.Done()
		if ferr := st.SetFloor(1, 3, nil); ferr != nil {
			errCh <- fmt.Errorf("SetFloor(1, 3): %w", ferr)
		}
	}()
	go func() {
		defer writeWG.Done()
		if rerr := st.Remove(99); rerr != nil {
			errCh <- fmt.Errorf("Remove(99): %w", rerr)
		}
	}()
	writeWG.Wait()
	st.seg.reclaimGate = nil

	// While the cold reader still holds segment 1's pin, both segment 1 and
	// segment 2 (behind segment 1 by prefix-only deletion) remain sealed on disk.
	if _, sealedWhilePinned, berr := st.ReclaimBlockers(nil); berr != nil || sealedWhilePinned != 3 {
		close(release)
		t.Fatalf("sealed segments while seg 1 pinned = (%d, %v), want 3", sealedWhilePinned, berr)
	}

	armed.Store(false)
	close(release)
	readWG.Wait()
	close(errCh)
	for gerr := range errCh {
		t.Fatal(gerr)
	}

	// Automatic background retry reclaims segments 1 and 2 into the pool once
	// the pin drains, stopping strictly at segment 3 (stream 3 live entry 1).
	waitDeadline := time.Now().Add(5 * time.Second)
	for {
		blockers, sealedN, berr := st.ReclaimBlockers(nil)
		if berr == nil && sealedN == 1 && slices.Equal(blockers, []uint64{3}) {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatalf("timed out waiting for deferred reclamation of segments 1..2 (sealed=%d blockers=%v err=%v)", sealedN, blockers, berr)
		}
		time.Sleep(time.Millisecond)
	}

	// Segment 3 (holding stream 3's live entry 1) must still be intact on disk
	// and readable both live and across reopen.
	got3, err := st.Entries(3, 1, 3, math.MaxInt64)
	if err != nil || len(got3) != 2 || !bytes.Equal(got3[0].Payload, wantLive) || string(got3[1].Payload) != "live-tail" {
		t.Fatalf("live Entries(3, 1, 3) = (len=%d, err=%v)", len(got3), err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	stReopen, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1024, CacheBytes: -1}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = stReopen.Close() }()
	gotReopen, err := stReopen.Entries(3, 1, 3, math.MaxInt64)
	if err != nil || len(gotReopen) != 2 || !bytes.Equal(gotReopen[0].Payload, wantLive) {
		t.Fatalf("reopened Entries(3, 1, 3) = (len=%d, err=%v)", len(gotReopen), err)
	}
}

// REQ-wal-pin-refresh & REQ-wal-reclaim-safety: when two stacked sealed
// segments are each pinned by a distinct idle stream's cell and two concurrent
// SetFloor calls compact their respective entry streams across the same window
// (Goroutine A running Phase 1 of removeDeletable while Goroutine B is still
// refreshing segment 1's cell pin), Goroutine A's Phase 2 evaluates pinReport
// against the newly exposed head blocker (segment 2) so both segments reclaim.
func TestConcurrentSetFloorStackedPinRefreshProgress(t *testing.T) {
	// Segment placement on 4 KiB segments (ample active-segment headroom so
	// pin refreshes never trigger an extra rotation):
	// seg1: stream 9 cell + stream 2 entry 1 (2500B)
	// seg2: stream 1 entry 1 (2500B) + stream 8 cell
	// seg3 (active): stream 2 entry 2 (2500B) + stream 1 entry 2
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10, PoolDepth: 4}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Append(9, nil, cellOf(1, 9, 1), Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(2, []Entry{ent(1, 1, bytes.Repeat([]byte("a"), 2500))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	// Triggers rotation to seg2 (2500B + 2500B > 4 KiB):
	if err := st.Append(1, []Entry{ent(1, 1, bytes.Repeat([]byte("b"), 2500))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(8, nil, cellOf(1, 8, 1), Durable); err != nil {
		t.Fatal(err)
	}
	// Triggers rotation to seg3 (active, ~2600B used out of 4096B):
	if err := st.Append(2, []Entry{ent(2, 1, bytes.Repeat([]byte("c"), 2500))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(1, []Entry{ent(2, 1, []byte("d"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}

	var firstCall atomic.Bool
	parkedA := make(chan struct{})
	releaseA := make(chan struct{})
	st.seg.reclaimGate = func() {
		if firstCall.CompareAndSwap(false, true) {
			close(parkedA)
			<-releaseA
		}
	}

	// Goroutine A compacts stream 1's entry in seg2, runs Phase 1 of
	// removeDeletable while seg1 is STILL s.sealed[0] (entry-blocked by stream 2),
	// finishes s.sync(target), and parks at reclaimGate before Phase 2.
	errA := make(chan error, 1)
	go func() {
		errA <- st.SetFloor(1, 1, nil)
	}()
	<-parkedA

	// While Goroutine A is parked between Phase 1 and Phase 2, SetFloor(2, 1)
	// refreshes stream 9's cell pin and reclaims seg1, advancing s.sealed[0] to seg2.
	if err := st.SetFloor(2, 1, nil); err != nil {
		close(releaseA)
		t.Fatalf("SetFloor(2, 1): %v", err)
	}

	// Release Goroutine A into Phase 2: it must inspect the current head blocker
	// (seg2), refresh stream 8's cell pin, and reclaim seg2 on its retry pass.
	close(releaseA)
	if err := <-errA; err != nil {
		t.Fatalf("SetFloor(1, 1): %v", err)
	}

	blockers, sealedN, err := st.ReclaimBlockers(nil)
	if err != nil || sealedN != 0 || len(blockers) != 0 {
		t.Fatalf("after stacked concurrent SetFloors: ReclaimBlockers = (%v, %d, %v), want ([], 0, nil)", blockers, sealedN, err)
	}
}

// TestPartialFloorMultiStreamRotationPreservesLivePrefixAcrossReopen pins the
// multi-stream partial-floor prefix-reclamation invariant across wave and pipe
// modes: when stream 1 compacts past segment 1 while stream 2's partial floor
// still leaves live entries in segment 1 (and continues into later segments),
// segment 1 must remain on disk so reopening never encounters a provider gap.
func TestPartialFloorMultiStreamRotationPreservesLivePrefixAcrossReopen(t *testing.T) {
	for _, pipe := range []bool{false, true} {
		name := "wave"
		if pipe {
			name = "pipe"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			o := testOptions(Options{SegmentSize: 1024, Pipe: pipe, CacheBytes: -1})
			st, err := Open(context.Background(), dir, o)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			// Interleave stream 1 and stream 2 across 3 segments:
			// seg1 holds stream 1 [1..2] and stream 2 [1..3]; seg2+ hold stream 1 [3..4] and stream 2 [4..6].
			p := bytes.Repeat([]byte("m"), 180)
			if err := st.Append(1, []Entry{ent(1, 1, p), ent(2, 1, p)}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(2, []Entry{ent(1, 1, p), ent(2, 1, p), ent(3, 1, p)}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(1, []Entry{ent(3, 1, p), ent(4, 1, p)}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(2, []Entry{ent(4, 1, p), ent(5, 1, p), ent(6, 1, p)}, nil, Durable); err != nil {
				t.Fatal(err)
			}

			// Stream 1 compacts all its seg1 entries; stream 2 compacts only index 1,
			// leaving entries 2..3 in seg1 live before entries 4..6 in later segments.
			if err := st.SetFloor(1, 3, []byte("s1-f3")); err != nil {
				t.Fatal(err)
			}
			if err := st.SetFloor(2, 1, []byte("s2-f1")); err != nil {
				t.Fatal(err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}

			st2, err := Open(context.Background(), dir, o)
			if err != nil {
				t.Fatalf("reopen after partial multi-stream floor: %v", err)
			}
			defer func() { _ = st2.Close() }()

			ents2, err := st2.Entries(2, 2, 7, math.MaxInt64)
			if err != nil || len(ents2) != 5 || ents2[0].Index != 2 || ents2[4].Index != 6 {
				t.Fatalf("reopened stream 2 Entries(2..6) = (len=%d, err=%v), want 5 contiguous entries", len(ents2), err)
			}
			ents1, err := st2.Entries(1, 4, 5, math.MaxInt64)
			if err != nil || len(ents1) != 1 || ents1[0].Index != 4 {
				t.Fatalf("reopened stream 1 Entries(4..4) = (len=%d, err=%v), want index 4", len(ents1), err)
			}
		})
	}
}

// REQ-wal-seq-no-reuse & REQ-wal-recycle: Open counts all .pool origins toward
// the sequence watermark, unlinks .pool files whose origin seq collides with a
// surviving sealed or active .seg file (preventing duplicate s.pool paths and
// second-recycle ENOENT poisoning), unlinks .pool files whose physical length
// disagrees with SegmentSize (preserving older valid .pool files within
// PoolDepth), retains non-colliding .pool files when a same-seq final .seg was
// discarded as rotation residue while keeping the residue watermark, and
// propagates real I/O errors encountered during pool size probing.
func TestPoolOriginOverlapAndSizeExclusion(t *testing.T) {
	ctx := context.Background()

	// 1. Overlapping .pool with surviving sealed and active .seg files: Open
	// removes colliding .pool files so reclaiming 1.seg -> 1.pool and rotating
	// twice never pops 1.pool twice.
	dir := testStoreDir(t)
	st, err := Open(ctx, dir, testOptions(Options{SegmentSize: 512, PoolDepth: 4}))
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 8; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	if len(segs) < 2 {
		t.Fatalf("expected >= 2 segments, got %d", len(segs))
	}
	// 1a. Overlapping .pool with surviving sealed and active .seg files under
	// ample PoolDepth (no newer non-colliding pool files masking them behind
	// depth trimming): Open MUST unlink both colliding .pool files so s.pool
	// starts empty and reclaiming 1.seg -> 1.pool followed by rotations never
	// enqueues 1.pool twice!
	overlapDir := testStoreDir(t)
	copyDirContents(t, dir, overlapDir)
	firstSeq, _ := parseCanonicalSeqFile(segs[0], ".seg")
	lastSeq, _ := parseCanonicalSeqFile(segs[len(segs)-1], ".seg")
	for _, cseq := range []int{firstSeq, lastSeq} {
		if err := os.WriteFile(filepath.Join(overlapDir, fmt.Sprintf("%016d.pool", cseq)), make([]byte, 512), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stOverlap, err := Open(ctx, overlapDir, testOptions(Options{PoolDepth: 4}))
	if err != nil {
		t.Fatalf("Open with colliding .pool files: %v", err)
	}
	if len(stOverlap.seg.pool) != 0 {
		t.Fatalf("colliding .pool files survived into s.pool: %v", stOverlap.seg.pool)
	}
	if onDisk, _ := filepath.Glob(filepath.Join(overlapDir, "*.pool")); len(onDisk) != 0 {
		t.Fatalf("colliding .pool files remained on disk: %v", onDisk)
	}
	if err := stOverlap.SetFloor(1, 8, nil); err != nil {
		t.Fatalf("SetFloor reclaim after collision cleanup: %v", err)
	}
	for i := uint64(9); i <= 24; i++ {
		if err := stOverlap.Append(1, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
			t.Fatalf("post-collision Append %d: %v", i, err)
		}
	}
	if err := stOverlap.Close(); err != nil {
		t.Fatal(err)
	}

	// 1b. Wrong-size newer .pool files + valid older non-colliding .pool under
	// PoolDepth=1: watermark covers all .pool origins (lastSeq+3), wrong-size
	// newer files are unlinked first, and the older valid 512B pool file survives!
	for _, cseq := range []int{firstSeq, lastSeq} {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%016d.pool", cseq)), make([]byte, 512), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%016d.pool", lastSeq+1)), make([]byte, 512), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%016d.pool", lastSeq+2)), make([]byte, 256), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%016d.pool", lastSeq+3)), make([]byte, 513), 0o644); err != nil {
		t.Fatal(err)
	}

	st2, err := Open(ctx, dir, testOptions(Options{PoolDepth: 1}))
	if err != nil {
		t.Fatalf("Open with colliding and wrong-size .pool files: %v", err)
	}
	// Watermark must cover all .pool origins (lastSeq+3), while only the single
	// valid non-colliding 512B pool file (lastSeq+1) survives into s.pool!
	if st2.seg.seq != lastSeq+3 {
		t.Fatalf("watermark seq = %d, want %d", st2.seg.seq, lastSeq+3)
	}
	if len(st2.seg.pool) != 1 || filepath.Base(st2.seg.pool[0]) != fmt.Sprintf("%016d.pool", lastSeq+1) {
		t.Fatalf("retained s.pool = %v, want [%016d.pool]", st2.seg.pool, lastSeq+1)
	}
	onDisk2, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
	sort.Strings(onDisk2)
	if !slices.Equal(onDisk2, st2.seg.pool) {
		t.Fatalf("on-disk .pool files = %v, want %v", onDisk2, st2.seg.pool)
	}
	// Reclaim sealed segments and drive multiple rotations to confirm zero
	// duplicate pool-path ENOENT poison!
	if err := st2.SetFloor(1, 8, nil); err != nil {
		t.Fatalf("SetFloor reclaim: %v", err)
	}
	for i := uint64(9); i <= 24; i++ {
		if err := st2.Append(1, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
			t.Fatalf("post-reopen Append %d: %v", i, err)
		}
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. Discarded final residue N.seg + valid N.pool: residue N.seg does not
	// survive, so N.pool is not a live duplicate and may recycle into (N+1).seg
	// while the watermark stays >= N!
	resDir := testStoreDir(t)
	if err := os.WriteFile(filepath.Join(resDir, "0000000000000007.pool"), make([]byte, 512), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resDir, "0000000000000007.seg"), make([]byte, 512), 0o644); err != nil {
		t.Fatal(err)
	}
	stRes, err := Open(ctx, resDir, testOptions(Options{SegmentSize: 512, PoolDepth: 2}))
	if err != nil {
		t.Fatalf("Open residue+same-seq-pool: %v", err)
	}
	if stRes.seg.active.seq != 8 || stRes.Metrics().Recycles != 1 || stRes.Metrics().PoolDepth != 0 {
		t.Fatalf("residue+same-seq-pool state: activeSeq=%d recycles=%d pool=%d, want 8, 1, 0",
			stRes.seg.active.seq, stRes.Metrics().Recycles, stRes.Metrics().PoolDepth)
	}
	_ = stRes.Close()

	// 3. Real I/O error during .pool size probing refuses Open with original cause.
	ioDir := testStoreDir(t)
	poolFile := filepath.Join(ioDir, "0000000000000002.pool")
	if err := os.MkdirAll(ioDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(poolFile, make([]byte, 512), 0o644); err != nil {
		t.Fatal(err)
	}
	ffs := newFaultFS()
	ffs.arm("readat", func(name string) error {
		if filepath.Clean(name) == filepath.Clean(poolFile) {
			return syscall.EIO
		}
		return nil
	})
	if _, err := Open(ctx, ioDir, Options{FS: ffs, SegmentSize: 512, PoolDepth: 2}); !errors.Is(err, syscall.EIO) {
		t.Fatalf("Open with pool ReadAt EIO = %v, want EIO", err)
	}
}

func TestPoolEligibilityAndWatermarkProperty(t *testing.T) {
	ctx := context.Background()
	rapid.Check(t, func(rt *rapid.T) {
		disk := newCrashFS()
		const segSz int64 = MinSegmentSize
		st, err := Open(ctx, "wal", Options{FS: disk, SegmentSize: segSz, UnsafeNoFsync: true})
		if err != nil {
			rt.Fatal(err)
		}
		nApp := rapid.IntRange(1, 5).Draw(rt, "nApp")
		for i := 1; i <= nApp; i++ {
			if err := st.Append(1, []Entry{ent(uint64(i), 1, make([]byte, 64))}, nil, Durable); err != nil {
				rt.Fatal(err)
			}
		}
		if err := st.Close(); err != nil {
			rt.Fatal(err)
		}

		segs := disk.globTest("wal/*.seg")
		sort.Strings(segs)
		surviving := map[int]bool{}
		maxOrigin := 0
		for _, sp := range segs {
			sq, _ := parseCanonicalSeqFile(sp, ".seg")
			surviving[sq] = true
			if sq > maxOrigin {
				maxOrigin = sq
			}
		}

		// Optionally add a trailing all-zero residue .seg at maxOrigin+1.
		if rapid.Bool().Draw(rt, "trailingResidue") {
			stampPath := segs[len(segs)-1]
			id := disk.names[stampPath]
			sq, _ := parseCanonicalSeqFile(stampPath, ".seg")
			root := initialChainSeed(binary.LittleEndian.Uint64(disk.content[id][chainSeedOff:]), uint64(sq))
			v, _, _, serr := scan(bytes.Clone(disk.content[id][headerLen:]), uint64(sq), 0, root, nil, nil, nil, nil, nil, nil)
			if serr != nil {
				rt.Fatal(serr)
			}
			binary.LittleEndian.PutUint64(disk.content[id][sealOff:], uint64(headerLen+v))
			maxOrigin++
			rf, _ := disk.Create(segFilePath("wal", maxOrigin))
			_, _ = rf.WriteAt(make([]byte, segSz), 0)
			_ = rf.Close()
		}

		poolDepth := rapid.IntRange(0, 4).Draw(rt, "poolDepth")
		var validNonColliding []int
		nPools := rapid.IntRange(1, 6).Draw(rt, "nPools")
		usedPoolSeq := map[int]bool{}
		for i := 0; i < nPools; i++ {
			pseq := rapid.IntRange(1, maxOrigin+4).Draw(rt, fmt.Sprintf("pseq%d", i))
			if usedPoolSeq[pseq] {
				continue
			}
			usedPoolSeq[pseq] = true
			if pseq > maxOrigin {
				maxOrigin = pseq
			}
			psz := rapid.SampledFrom([]int64{0, segSz - 1, segSz, segSz + 1}).Draw(rt, fmt.Sprintf("psz%d", i))
			pf, err := disk.Create(filepath.Join("wal", fmt.Sprintf("%016d.pool", pseq)))
			if err != nil {
				rt.Fatal(err)
			}
			if psz > 0 {
				_, _ = pf.WriteAt(make([]byte, psz), 0)
			}
			_ = pf.Close()
			if !surviving[pseq] && psz == segSz {
				validNonColliding = append(validNonColliding, pseq)
			}
		}
		sort.Ints(validNonColliding)
		wantRetained := min(len(validNonColliding), poolDepth)

		optDepth := poolDepth
		if poolDepth == 0 {
			optDepth = -1
		}
		st2, err := Open(ctx, "wal", Options{FS: disk, PoolDepth: optDepth, UnsafeNoFsync: true})
		if err != nil {
			rt.Fatalf("reopen failed: %v", err)
		}
		if st2.seg.seq < maxOrigin {
			_ = st2.Close()
			rt.Fatalf("seq watermark %d < maxOrigin %d", st2.seg.seq, maxOrigin)
		}
		if got := len(st2.seg.pool) + int(st2.Metrics().Recycles); got != wantRetained {
			_ = st2.Close()
			rt.Fatalf("len(s.pool)+Recycles = %d+%d = %d, want exact %d",
				len(st2.seg.pool), st2.Metrics().Recycles, got, wantRetained)
		}
		diskPools := disk.globTest("wal/*.pool")
		sort.Strings(diskPools)
		if !slices.Equal(diskPools, st2.seg.pool) {
			_ = st2.Close()
			rt.Fatalf("on-disk .pool files %v != s.pool %v", diskPools, st2.seg.pool)
		}
		// Compact and rotate twice to prove zero duplicate pool path hazard.
		if err := st2.SetFloor(1, uint64(nApp), nil); err != nil {
			_ = st2.Close()
			rt.Fatalf("SetFloor: %v", err)
		}
		for k := 1; k <= 4; k++ {
			if err := st2.Append(1, []Entry{ent(uint64(nApp+k), 1, make([]byte, 80))}, nil, Durable); err != nil {
				_ = st2.Close()
				rt.Fatalf("Append post-reclaim: %v", err)
			}
		}
		if err := st2.Close(); err != nil {
			rt.Fatal(err)
		}
	})
}

// TestReclaimBlockersLinearizableWithReads verifies that ReclaimBlockers
// linearizes at the identical index publication point as First, Last, and
// Streams across concurrent SetFloor, Install, and Remove transitions
// (REQ-wal-reclaim-blockers, REQ-wal-reads, REQ-wal-concurrency).
func TestReclaimBlockersLinearizableWithReads(t *testing.T) {
	// 1. Concurrent hammer: once ReclaimBlockers omits stream 1 while segment 1
	// remains sealed (sealedN >= 1), an immediately subsequent First(1) /
	// Last(1) / Streams() read must already observe the floor advance or removal.
	for _, op := range []string{"setfloor", "install", "remove"} {
		t.Run("concurrent-"+op, func(t *testing.T) {
			for round := 0; round < 32; round++ {
				st, err := Open(context.Background(), "wal", Options{
					SegmentSize:   512,
					UnsafeNoFsync: true,
					FS:            newCrashFS(),
				})
				if err != nil {
					t.Fatal(err)
				}
				// Segment 1 holds stream 1 entries 1..2 and stream 2 entry 1
				// (80 + 3*127 = 461 <= 512); stream 2 entries 2..4 rotate into
				// segment 2 and keep segment 1 sealed throughout stream 1's update.
				for i := uint64(1); i <= 2; i++ {
					if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
						t.Fatal(err)
					}
				}
				for i := uint64(1); i <= 4; i++ {
					if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
						t.Fatal(err)
					}
				}
				initB, sealedN, err := st.ReclaimBlockers(nil)
				if err != nil || sealedN < 1 || !slices.Contains(initB, 1) || !slices.Contains(initB, 2) {
					_ = st.Close()
					t.Fatalf("initial ReclaimBlockers = (%v, %d, %v), want [1, 2] with sealed>=1", initB, sealedN, err)
				}

				start := make(chan struct{})
				var writerFinished atomic.Bool
				writerDone := make(chan error, 1)
				go func() {
					<-start
					var werr error
					switch op {
					case "setfloor":
						werr = st.SetFloor(1, 2, []byte("m"))
					case "install":
						werr = st.Install(1, 5, 2, []byte("im"))
					case "remove":
						werr = st.Remove(1)
					}
					writerFinished.Store(true)
					writerDone <- werr
				}()

				var readerWG sync.WaitGroup
				for r := 0; r < 3; r++ {
					readerWG.Add(1)
					go func() {
						defer readerWG.Done()
						<-start
						var scratch []uint64
						for !writerFinished.Load() {
							var bErr error
							var n int
							scratch, n, bErr = st.ReclaimBlockers(scratch)
							if bErr != nil {
								t.Errorf("ReclaimBlockers: %v", bErr)
								return
							}
							if n >= 1 && !slices.Contains(scratch, 1) {
								switch op {
								case "setfloor":
									first, ferr := st.First(1)
									if ferr != nil || first != 3 {
										t.Errorf("ReclaimBlockers omitted stream 1 before First(1) observed floor 2: First=(%d, %v)", first, ferr)
										return
									}
								case "install":
									first, ferr := st.First(1)
									if ferr != nil || first != 6 {
										t.Errorf("ReclaimBlockers omitted stream 1 before First(1) observed install 5: First=(%d, %v)", first, ferr)
										return
									}
								case "remove":
									last, lerr := st.Last(1)
									streams, serr := st.Streams()
									if lerr != nil || serr != nil || last != 0 || slices.Contains(streams, 1) {
										t.Errorf("ReclaimBlockers omitted stream 1 before Remove published: Last=(%d,%v) Streams=(%v,%v)", last, lerr, streams, serr)
										return
									}
								}
							}
							runtime.Gosched()
						}
					}()
				}
				close(start)
				if werr := <-writerDone; werr != nil {
					readerWG.Wait()
					_ = st.Close()
					t.Fatalf("writer %s: %v", op, werr)
				}
				readerWG.Wait()
				_ = st.Close()
			}
		})
	}

	// 2. Recreated life inside the tombstone's own segment: ix.lastTombSeg[1] == 1
	// must NOT exempt post-tombstone entries appended in segment 1 before rotation.
	t.Run("same-segment-remove-recreate", func(t *testing.T) {
		st, err := Open(context.Background(), "wal", Options{
			SegmentSize:   1024,
			UnsafeNoFsync: true,
			FS:            newCrashFS(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.Append(1, []Entry{ent(1, 1, []byte("life1"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Remove(1); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(1, []Entry{ent(1, 2, []byte("life2"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		// Force rotation into segment 2 via stream 2 so segment 1 becomes sealed[0].
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 140))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		blockers, sealedN, err := st.ReclaimBlockers(nil)
		if err != nil || sealedN < 1 || !slices.Equal(blockers, []uint64{1, 2}) {
			t.Fatalf("ReclaimBlockers after same-segment recreate = (%v, %d, %v), want ([1 2], >=1, nil)", blockers, sealedN, err)
		}
	})

	// 3. Unpublished same-segment tombstone window: if a tombstone was written to
	// segment 1 under s.mu (setting m.streams[1] = {tomb: true, maxIdx: 0}) and
	// segment 1 rotated before ix.removeStream(1, 1) ran, ReclaimBlockers must
	// still report stream 1 so it agrees with First(1)/Last(1)/Streams().
	t.Run("unpublished-same-segment-tombstone", func(t *testing.T) {
		st, err := Open(context.Background(), "wal", Options{
			SegmentSize:   512,
			UnsafeNoFsync: true,
			FS:            newCrashFS(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.Append(1, []Entry{ent(1, 1, make([]byte, 80))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		// Simulate the exact window after Remove's writeSized in segment 1 and
		// before ix.removeStream(1, 1), followed by stream 2 rotating segment 1.
		_, loc, err := st.seg.writeSized(controlWireLen(false), func(buf []byte) []byte {
			return tombstonePayload(buf, 1)
		}, writeTouch{stream: 1, tombstone: true})
		if err != nil || loc.seg != 1 {
			t.Fatalf("writeSized tombstone = (seg=%d, err=%v), want seg=1", loc.seg, err)
		}
		for i := uint64(1); i <= 4; i++ {
			if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		blockers, sealedN, err := st.ReclaimBlockers(nil)
		if err != nil || sealedN < 1 || !slices.Equal(blockers, []uint64{1, 2}) {
			t.Fatalf("ReclaimBlockers before ix.removeStream = (%v, %d, %v), want ([1 2], >=1, nil)", blockers, sealedN, err)
		}
		st.ix.removeStream(1, loc.seg)
		blockers, sealedN, err = st.ReclaimBlockers(nil)
		if err != nil || sealedN < 1 || !slices.Equal(blockers, []uint64{2}) {
			t.Fatalf("ReclaimBlockers after ix.removeStream = (%v, %d, %v), want ([2], >=1, nil)", blockers, sealedN, err)
		}
	})

	// 4. Second unpublished tombstone in the same segment after an earlier
	// Remove+recreate in segment 1 (where ix.lastTombSeg[1] == 1 from the first
	// tombstone): ReclaimBlockers must still report stream 1 until the second
	// ix.removeStream(1, 1) publishes.
	t.Run("unpublished-second-same-segment-tombstone", func(t *testing.T) {
		st, err := Open(context.Background(), "wal", Options{
			SegmentSize:   1024,
			UnsafeNoFsync: true,
			FS:            newCrashFS(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.Append(1, []Entry{ent(1, 1, []byte("life1"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Remove(1); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(1, []Entry{ent(1, 2, []byte("life2"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		_, loc, err := st.seg.writeSized(controlWireLen(false), func(buf []byte) []byte {
			return tombstonePayload(buf, 1)
		}, writeTouch{stream: 1, tombstone: true})
		if err != nil || loc.seg != 1 {
			t.Fatalf("second writeSized tombstone = (seg=%d, err=%v), want seg=1", loc.seg, err)
		}
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 140))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		blockers, sealedN, err := st.ReclaimBlockers(nil)
		if err != nil || sealedN < 1 || !slices.Equal(blockers, []uint64{1, 2}) {
			t.Fatalf("ReclaimBlockers before second ix.removeStream = (%v, %d, %v), want ([1 2], >=1, nil)", blockers, sealedN, err)
		}
		st.ix.removeStream(1, loc.seg)
		blockers, sealedN, err = st.ReclaimBlockers(nil)
		if err != nil || sealedN < 1 || !slices.Equal(blockers, []uint64{2}) {
			t.Fatalf("ReclaimBlockers after second ix.removeStream = (%v, %d, %v), want ([2], >=1, nil)", blockers, sealedN, err)
		}
	})
}

func waitForSealedCount(t *testing.T, st *Store, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, sealedN, err := st.ReclaimBlockers(nil)
		if err == nil && sealedN == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for sealed segment count %d (got %d, err=%v)", want, sealedN, err)
		}
		time.Sleep(time.Millisecond)
	}
}

// REQ-wal-reads, REQ-wal-reclaim-safety, REQ-wal-concurrency, REQ-wal-poison-latch,
// REQ-wal-metrics: ScanLive callbacks may directly invoke SetFloor, Install,
// Remove, Seal, Append, and AppendAsync (or block waiting on another writer
// goroutine) without deadlocking against the scan's own snapshot pins; unpinned
// prefixes reclaim immediately, pinned bytes stay intact for the whole scan
// (including overlapping scans), cancellation and early callback exit release
// pins and reclaim automatically with zero later writes, pooled files recycle
// safely afterward, and deferred cleanup failures report via Metrics.
func TestScanLiveCallbackWritesAndAutomaticDeferredReclaim(t *testing.T) {
	t.Run("direct-callback-writes-prefix-split-recycle-and-zero-later-writes", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{
			SegmentSize: 512,
			CacheBytes:  -1,
			PoolDepth:   4,
		})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		// Seg 1: stream 10 only (260B) -> compacted before ScanLive so Seg 1 is
		// NOT pinned by ScanLive, except stream 20 holds Seg 1 until callback!
		if err := st.Append(20, []Entry{ent(1, 1, bytes.Repeat([]byte{0x20}, 260))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.SetFloor(20, 1, []byte("s20-seg1")); err != nil {
			t.Fatal(err)
		}
		// Seg 1 holds stream 20's floor pin (no live entries above floor);
		// streams 1, 2, and 3 span Segs 2..4 so ScanLive pins multiple sealed
		// segments and releases them incrementally as scanning advances.
		p1 := bytes.Repeat([]byte{0xA1}, 240)
		p2 := bytes.Repeat([]byte{0xB2}, 240)
		p3 := bytes.Repeat([]byte{0xC3}, 240)
		if err := st.Append(1, []Entry{ent(1, 1, p1)}, cellOf(1, 1, 1), Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(2, []Entry{ent(1, 1, p2)}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(1, []Entry{ent(2, 1, p3)}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(3, []Entry{ent(1, 1, []byte("s3-tail"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}

		got := map[uint64][]Entry{}
		var asyncDone <-chan error
		err = st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
			for _, e := range ents {
				got[stream] = append(got[stream], Entry{
					Index:   e.Index,
					Epoch:   e.Epoch,
					Payload: append([]byte(nil), e.Payload...),
				})
			}
			switch {
			case stream == 1 && ents[len(ents)-1].Index == 1:
				// Same-stream SetFloor on the segment currently being scanned,
				// plus cross-stream Install, Seal, and AppendAsync!
				if ferr := st.SetFloor(1, 1, []byte("cb-f1")); ferr != nil {
					return fmt.Errorf("callback SetFloor(1, 1): %w", ferr)
				}
				if ierr := st.Install(40, 9, 2, []byte("cb-inst40")); ierr != nil {
					return fmt.Errorf("callback Install(40): %w", ierr)
				}
				if serr := st.Seal(50); serr != nil {
					return fmt.Errorf("callback Seal(50): %w", serr)
				}
				if serr := st.Append(55, []Entry{ent(1, 1, bytes.Repeat([]byte{0x55}, 120))}, cellOf(55, 1, 1), Durable); serr != nil {
					return fmt.Errorf("callback Append(55): %w", serr)
				}
				var aerr error
				_, asyncDone, aerr = st.AppendAsync(60, []Entry{ent(1, 1, bytes.Repeat([]byte{0x60}, 180))}, nil)
				if aerr != nil {
					return fmt.Errorf("callback AppendAsync(60): %w", aerr)
				}
			case stream == 2:
				// Remove stream 2 directly from callback while its segment is pinned!
				if rerr := st.Remove(2); rerr != nil {
					return fmt.Errorf("callback Remove(2): %w", rerr)
				}
			case stream == 1 && ents[len(ents)-1].Index == 2:
				// Compact stream 1's second entry and stream 3's entry so every
				// pre-callback segment becomes reclaimable once ScanLive exits!
				if ferr := st.SetFloor(1, 2, []byte("cb-f2")); ferr != nil {
					return fmt.Errorf("callback SetFloor(1, 2): %w", ferr)
				}
				if rerr := st.Remove(3); rerr != nil {
					return fmt.Errorf("callback Remove(3): %w", rerr)
				}
				if ferr := st.SetFloor(60, 1, []byte("cb-f60")); ferr != nil {
					return fmt.Errorf("callback SetFloor(60, 1): %w", ferr)
				}
				if ferr := st.SetFloor(55, 1, []byte("cb-f55")); ferr != nil {
					return fmt.Errorf("callback SetFloor(55, 1): %w", ferr)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ScanLive with callback writes: %v", err)
		}
		if asyncDone == nil {
			t.Fatal("callback AppendAsync did not execute")
		}
		if aerr := <-asyncDone; aerr != nil {
			t.Fatalf("callback AppendAsync completion: %v", aerr)
		}

		// Point-in-time snapshot integrity: ScanLive saw stream 1 [1, 2], stream 2 [1],
		// stream 3 [1], and NONE of stream 40 or stream 60 written during the callback.
		if len(got[1]) != 2 || !bytes.Equal(got[1][0].Payload, p1) || !bytes.Equal(got[1][1].Payload, p3) {
			t.Fatalf("ScanLive stream 1 snapshot corrupted: len=%d", len(got[1]))
		}
		if len(got[2]) != 1 || !bytes.Equal(got[2][0].Payload, p2) {
			t.Fatalf("ScanLive stream 2 snapshot corrupted: len=%d", len(got[2]))
		}
		if len(got[3]) != 1 || string(got[3][0].Payload) != "s3-tail" {
			t.Fatalf("ScanLive stream 3 snapshot corrupted: %+v", got[3])
		}
		if len(got[40]) != 0 || len(got[55]) != 0 || len(got[60]) != 0 {
			t.Fatalf("ScanLive leaked post-snapshot callback writes: s40=%d s55=%d s60=%d", len(got[40]), len(got[55]), len(got[60]))
		}

		// Automatic background retry WITHOUT any subsequent writes must drain all
		// sealed segments into the recycle pool.
		waitForSealedCount(t, st, 0)
		m := st.Metrics()
		if m.PoolDepth == 0 || m.ReclaimFailures != 0 || m.ReclaimErrorActive {
			t.Fatalf("post-drain Metrics = %+v, want PoolDepth>0 and zero reclaim errors", m)
		}

		// Subsequent rotations must recycle the pooled segments cleanly.
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(70, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 220))}, nil, Durable); err != nil {
				t.Fatalf("recycle append %d: %v", i, err)
			}
		}
		if st.Metrics().Recycles == 0 {
			t.Fatal("expected pooled deferred segments to be recycled")
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if f1, _ := st2.First(1); f1 != 3 {
			t.Fatalf("reopened First(1) = %d, want 3", f1)
		}
		if l2, _ := st2.Last(2); l2 != 0 {
			t.Fatalf("reopened Last(2) = %d, want 0 (removed)", l2)
		}
		if f40, _ := st2.First(40); f40 != 10 {
			t.Fatalf("reopened First(40) = %d, want 10", f40)
		}
		if sealed50, _ := st2.Sealed(50); !sealed50 {
			t.Fatal("reopened Sealed(50) = false, want true")
		}
		if c55, ok55, err := st2.CellOf(55); err != nil || !ok55 || c55 != *cellOf(55, 1, 1) {
			t.Fatalf("reopened CellOf(55) = (%+v, %v, %v)", c55, ok55, err)
		}
	})

	t.Run("unpinned-prefix-reclaims-immediately-while-pinned-suffix-defers", func(t *testing.T) {
		dir := testStoreDir(t)
		var armed atomic.Bool
		entered := make(chan struct{})
		release := make(chan struct{})
		// Gate cold read on segment 2 (leaving segment 1 unpinned!).
		gfs := &gatedSegReadFS{
			FS:           testFS(),
			targetSuffix: "0000000000000002.seg",
			armed:        &armed,
			entered:      entered,
			release:      release,
		}
		st, err := Open(context.Background(), dir, testOptions(Options{
			SegmentSize: 512,
			CacheBytes:  -1,
			PoolDepth:   4,
			FS:          gfs,
		}))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		// Seg 1: stream 1 entry 1 (300B). Seg 2: stream 1 entry 2 (300B).
		// Seg 3: stream 1 entry 3 (300B). Seg 4 (active): stream 1 entry 4 (50B).
		for i := uint64(1); i <= 3; i++ {
			if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 300))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Append(1, []Entry{ent(4, 1, make([]byte, 50))}, nil, Durable); err != nil {
			t.Fatal(err)
		}

		// Cold read [2, 3) pins ONLY segment 2!
		armed.Store(true)
		readDone := make(chan error, 1)
		go func() {
			es, rerr := st.Entries(1, 2, 3, math.MaxInt64)
			if rerr == nil && len(es) != 1 {
				rerr = fmt.Errorf("len=%d", len(es))
			}
			readDone <- rerr
		}()
		<-entered

		// SetFloor(1, 3) makes Segs 1, 2, 3 all deletable: Seg 1 (< minPin=2)
		// MUST reclaim immediately into .pool, while Seg 2 (pinned) and Seg 3
		// (behind Seg 2 by prefix-only deletion) defer!
		if err := st.SetFloor(1, 3, []byte("f3")); err != nil {
			close(release)
			t.Fatalf("SetFloor(1, 3): %v", err)
		}
		if st.Metrics().PoolDepth != 1 {
			close(release)
			t.Fatalf("PoolDepth while seg 2 pinned = %d, want 1 (unpinned seg 1 reclaimed immediately)", st.Metrics().PoolDepth)
		}
		if _, err := os.Stat(filepath.Join(dir, "0000000000000002.seg")); err != nil {
			close(release)
			t.Fatalf("pinned seg 2 vanished prematurely: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "0000000000000003.seg")); err != nil {
			close(release)
			t.Fatalf("suffix seg 3 behind pinned seg 2 violated prefix-only deletion: %v", err)
		}

		armed.Store(false)
		close(release)
		if rerr := <-readDone; rerr != nil {
			t.Fatalf("cold read seg 2: %v", rerr)
		}
		// Zero later writes: Seg 2 and Seg 3 automatically drain into .pool!
		waitForSealedCount(t, st, 0)
		if st.Metrics().PoolDepth != 3 {
			t.Fatalf("PoolDepth after pin release = %d, want 3", st.Metrics().PoolDepth)
		}
	})

	t.Run("callback-waiting-on-other-writer-overlapping-scans-cancel-and-early-exit", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{
			SegmentSize: 512,
			CacheBytes:  -1,
			PoolDepth:   4,
		}))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		for i := uint64(1); i <= 4; i++ {
			if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 280))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}

		// Scan A and Scan B overlap: Scan A enters callback on entry 1 (holding
		// pins on Segs 1..4) and blocks waiting for an external writer goroutine
		// to run SetFloor(1, 3)! Scan B concurrently pauses on entry 2 (Seg 2)
		// and exits early via context cancellation after Scan A exits early with
		// a sentinel callback error.
		scanBEntered := make(chan struct{})
		scanBRelease := make(chan struct{})
		ctxB, cancelB := context.WithCancel(context.Background())
		defer cancelB()
		scanBDone := make(chan error, 1)
		go func() {
			scanBDone <- st.ScanLive(ctxB, func(stream uint64, ents []Entry) error {
				if stream == 1 && ents[0].Index == 2 {
					close(scanBEntered)
					<-scanBRelease
					cancelB()
				}
				return nil
			})
		}()
		<-scanBEntered
		// Notice Scan B has already finished Seg 1 (released Seg 1's pin!) and
		// currently holds pins on Segs 2..4!

		errStopA := errors.New("stop-scan-a")
		err = st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
			if stream == 1 && ents[0].Index == 1 {
				writerDone := make(chan error, 1)
				go func() {
					writerDone <- st.SetFloor(1, 3, []byte("ext-writer"))
				}()
				if werr := <-writerDone; werr != nil {
					return werr
				}
				return errStopA
			}
			return nil
		})
		if !errors.Is(err, errStopA) {
			close(scanBRelease)
			t.Fatalf("Scan A err = %v, want %v", err, errStopA)
		}

		// Scan A exited early and released all its pins, while Scan B already
		// released Seg 1 and still holds Segs 2..4: Seg 1 MUST reclaim
		// automatically while Seg 2 and Seg 3 stay protected for Scan B!
		deadline := time.Now().Add(5 * time.Second)
		for st.Metrics().PoolDepth < 1 {
			if time.Now().After(deadline) {
				close(scanBRelease)
				t.Fatal("Seg 1 did not automatically reclaim after Scan A exited while Scan B held Seg 2")
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := os.Stat(filepath.Join(dir, "0000000000000002.seg")); err != nil {
			close(scanBRelease)
			t.Fatalf("Seg 2 vanished while overlapping Scan B still pinned it: %v", err)
		}

		close(scanBRelease)
		if berr := <-scanBDone; !errors.Is(berr, context.Canceled) {
			t.Fatalf("Scan B canceled err = %v, want context.Canceled", berr)
		}

		// Once Scan B aborts on ctx cancellation, Segs 2 and 3 automatically
		// reclaim into .pool with zero later writes (leaving 0 sealed segments
		// since entry 4 sits in active Seg 4).
		waitForSealedCount(t, st, 0)
		if st.Metrics().PoolDepth != 3 {
			t.Fatalf("PoolDepth after overlapping scans drained = %d, want 3", st.Metrics().PoolDepth)
		}
	})

	t.Run("deferred-background-cleanup-failure-reports-metrics-and-recovers", func(t *testing.T) {
		dir := testStoreDir(t)
		ffs := newFaultFS()
		st, err := Open(context.Background(), dir, Options{
			SegmentSize: 512,
			CacheBytes:  -1,
			PoolDepth:   4,
			FS:          ffs,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		for i := uint64(1); i <= 3; i++ {
			if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 280))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}

		// Arm .pool rename failure BEFORE ScanLive releases pins so the failure
		// occurs asynchronously inside the deferred background retry worker!
		ffs.arm("rename", func(name string) error {
			if strings.HasSuffix(name, ".pool") {
				return errInjected
			}
			return nil
		})
		err = st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
			if stream == 1 && ents[len(ents)-1].Index == 2 {
				return st.SetFloor(1, 2, []byte("deferred-fault"))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ScanLive: %v", err)
		}

		deadline := time.Now().Add(5 * time.Second)
		for {
			m := st.Metrics()
			if m.ReclaimFailures >= 1 {
				if m.Poisoned || !m.ReclaimErrorActive || !errors.Is(m.LastReclaimError, errInjected) {
					t.Fatalf("unexpected deferred failure Metrics: %+v", m)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for deferred background reclaim failure telemetry")
			}
			time.Sleep(time.Millisecond)
		}

		// Heal the fault and run another reclamation pass: clears ReclaimErrorActive
		// while preserving ReclaimFailures and LastReclaimError across Close.
		ffs.arm("rename", nil)
		if err := st.Remove(999); err != nil {
			t.Fatalf("retry Remove: %v", err)
		}
		waitForSealedCount(t, st, 0)
		mHealed := st.Metrics()
		if mHealed.Poisoned || mHealed.ReclaimErrorActive || mHealed.ReclaimFailures < 1 || !errors.Is(mHealed.LastReclaimError, errInjected) {
			t.Fatalf("Metrics after healed retry = %+v", mHealed)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		mClosed := st.Metrics()
		if mClosed.ReclaimErrorActive || mClosed.ReclaimFailures != mHealed.ReclaimFailures || !errors.Is(mClosed.LastReclaimError, errInjected) {
			t.Fatalf("Metrics after Close = %+v", mClosed)
		}
	})

	t.Run("deferred-pass-with-non-deletable-head-preserves-active-reclaim-error", func(t *testing.T) {
		dir := testStoreDir(t)
		ffs := newFaultFS()
		var armed atomic.Bool
		entered := make(chan struct{})
		release := make(chan struct{})
		gfs := &gatedSegReadFS{
			FS:           ffs,
			targetSuffix: "0000000000000002.seg",
			armed:        &armed,
			entered:      entered,
			release:      release,
		}
		st, err := Open(context.Background(), dir, Options{
			SegmentSize: 1024,
			CacheBytes:  -1,
			PoolDepth:   4,
			FS:          gfs,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		// Seg 1: stream 1 entries 1..4 (seg1.maxIdx = 4).
		for i := uint64(1); i <= 4; i++ {
			if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 180))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		// Seg 2: stream 2 entries 1..2 (rotates to Seg 3).
		for i := uint64(1); i <= 2; i++ {
			if err := st.Append(2, []Entry{ent(i, 1, bytes.Repeat([]byte{0x20 + byte(i)}, 360))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		// Seg 3 (active): shrinking rewind on stream 1 down to 1..2, and stream 2
		// compacts entry 1 (leaving entry 2 live in Seg 2 so a cold reader can pin Seg 2!).
		if err := st.Append(1, []Entry{ent(1, 2, []byte("rw1")), ent(2, 2, []byte("rw2"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.SetFloor(2, 1, nil); err != nil {
			t.Fatal(err)
		}

		// Pin Seg 2 inside a cold Entries read on stream 2 [2, 3), then compact
		// stream 2 to 2 so both Seg 1 and Seg 2 become deletable once stream 1
		// raises its floor to 2!
		armed.Store(true)
		readDone := make(chan error, 1)
		go func() {
			_, rerr := st.Entries(2, 2, 3, math.MaxInt64)
			readDone <- rerr
		}()
		<-entered
		if err := st.SetFloor(2, 2, nil); err != nil {
			close(release)
			t.Fatal(err)
		}

		// Fail .pool renames persistently and call SetFloor(1, 2): Seg 1 fails
		// Rename (ReclaimErrorActive = true) while Seg 2 is deferred behind pin!
		ffs.arm("rename", func(name string) error {
			if strings.HasSuffix(name, ".pool") {
				return errInjected
			}
			return nil
		})
		if err := st.SetFloor(1, 2, nil); err != nil {
			close(release)
			t.Fatal(err)
		}
		if m := st.Metrics(); m.ReclaimFailures != 1 || !m.ReclaimErrorActive {
			close(release)
			t.Fatalf("expected active reclaim error after failed Seg 1 rename, got %+v", m)
		}

		// Grow stream 1's lastIdx back to 5 in Seg 3 so effectiveMaxIdx(1, 4, cur)
		// becomes min(4, 5) == 4 > floor(2), making Seg 1 non-deletable when the
		// deferred background pass wakes on Seg 2's pin release.
		for i := uint64(3); i <= 5; i++ {
			if err := st.Append(1, []Entry{ent(i, 2, []byte("grow"))}, nil, Durable); err != nil {
				close(release)
				t.Fatal(err)
			}
		}

		deferPassDone := make(chan struct{}, 1)
		st.seg.deferReclaimHook = func() {
			select {
			case deferPassDone <- struct{}{}:
			default:
			}
		}
		armed.Store(false)
		close(release)
		if rerr := <-readDone; rerr != nil {
			t.Fatalf("cold read seg 2: %v", rerr)
		}
		<-deferPassDone
		st.seg.deferReclaimHook = nil

		// Because Seg 1 and Seg 2 remain unreclaimed under the persistent fault,
		// the no-work deferred pass MUST NOT clear ReclaimErrorActive!
		if m := st.Metrics(); !m.ReclaimErrorActive || m.ReclaimFailures != 1 || !errors.Is(m.LastReclaimError, errInjected) {
			t.Fatalf("no-work deferred pass cleared ReclaimErrorActive while fault remained unresolved: %+v", m)
		}

		// Disarm fault and compact stream 1 to 5: now cleanup actually resolves
		// and ReclaimErrorActive clears while retaining ReclaimFailures == 1.
		ffs.arm("rename", nil)
		if err := st.SetFloor(1, 5, nil); err != nil {
			t.Fatal(err)
		}
		waitForSealedCount(t, st, 0)
		if m := st.Metrics(); m.ReclaimErrorActive || m.ReclaimFailures != 1 || !errors.Is(m.LastReclaimError, errInjected) {
			t.Fatalf("Metrics after resolving cleanup = %+v", m)
		}
	})
}

// REQ-wal-pin-refresh & REQ-wal-reclaim-safety: (1) stacked idle metadata pins
// across 4 consecutive sealed segments (cell, SetFloor, Install, Seal) are all
// refreshed and reclaimed in a SINGLE SetFloor trigger; and (2) the unified
// index-gated floor/install summary pin prevents orphan pins and wrong-kind
// re-emissions across SetFloor -> Install, Install -> SetFloor, and
// SetFloor -> Remove -> Install -> newer Install with a racing stale refresh.
func TestStackedIdlePinsSingleTriggerAndUnifiedFloorInstallPin(t *testing.T) {
	t.Run("four-stacked-idle-pinned-segments-cleared-by-one-trigger", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: 1024})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		next1 := uint64(1)
		rotateSeg := func() {
			for i := 0; i < 3; i++ {
				if err := st.Append(1, []Entry{ent(next1, 1, bytes.Repeat([]byte{0x11}, 280))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
				next1++
			}
		}

		// Seg 1: idle cell stream 10, then rotate to Seg 2.
		if err := st.Append(10, nil, cellOf(10, 1, 1), Durable); err != nil {
			t.Fatal(err)
		}
		rotateSeg()
		// Seg 2: idle SetFloor stream 20, then rotate to Seg 3.
		if err := st.Append(20, []Entry{ent(1, 2, []byte("v20"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.SetFloor(20, 1, []byte("m20")); err != nil {
			t.Fatal(err)
		}
		rotateSeg()
		// Seg 3: idle Install stream 30, then rotate to Seg 4.
		if err := st.Install(30, 15, 4, []byte("m30")); err != nil {
			t.Fatal(err)
		}
		rotateSeg()
		// Seg 4: idle Seal stream 40, then rotate to Seg 5.
		if err := st.Seal(40); err != nil {
			t.Fatal(err)
		}
		rotateSeg()

		if _, sealedBefore, err := st.ReclaimBlockers(nil); err != nil || sealedBefore < 4 {
			t.Fatalf("sealedBefore = (%d, %v), want >= 4", sealedBefore, err)
		}

		// ONE SetFloor call on stream 1 must clear all 4 stacked idle-pinned segments!
		if err := st.SetFloor(1, next1-1, []byte("m1")); err != nil {
			t.Fatalf("single-trigger SetFloor: %v", err)
		}
		if blockers, sealedAfter, err := st.ReclaimBlockers(nil); err != nil || sealedAfter != 0 || len(blockers) != 0 {
			t.Fatalf("after single-trigger SetFloor: blockers=%v sealed=%d err=%v, want ([], 0, nil)", blockers, sealedAfter, err)
		}

		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if c, ok, err := st2.CellOf(10); err != nil || !ok || c != *cellOf(10, 1, 1) {
			t.Fatalf("reopened CellOf(10) = (%+v, %v, %v)", c, ok, err)
		}
		if f20, _ := st2.First(20); f20 != 2 {
			t.Fatalf("reopened First(20) = %d, want 2", f20)
		}
		if m20, ok, _ := st2.FloorMeta(20); !ok || string(m20) != "m20" {
			t.Fatalf("reopened FloorMeta(20) = (%q, %v)", m20, ok)
		}
		if _, _, _, isInst20, ok := st2.ix.floorMeta(20); !ok || isInst20 {
			t.Fatalf("reopened floorMeta(20) kind = (isInstall=%v, ok=%v), want (false, true)", isInst20, ok)
		}
		// Crucial: stream 30's Install(15, 4, "m30") must have been re-emitted
		// as an install record (preserving wire kind recInstall, First=16, Last=15,
		// Epoch(15)=4, Meta="m30").
		if f30, _ := st2.First(30); f30 != 16 {
			t.Fatalf("reopened First(30) = %d, want 16", f30)
		}
		if l30, _ := st2.Last(30); l30 != 15 {
			t.Fatalf("reopened Last(30) = %d, want 15", l30)
		}
		if e30, err := st2.Epoch(30, 15); err != nil || e30 != 4 {
			t.Fatalf("reopened Epoch(30, 15) = (%d, %v), want 4", e30, err)
		}
		if m30, ok, _ := st2.FloorMeta(30); !ok || string(m30) != "m30" {
			t.Fatalf("reopened FloorMeta(30) = (%q, %v)", m30, ok)
		}
		if _, _, _, isInst30, ok := st2.ix.floorMeta(30); !ok || !isInst30 {
			t.Fatalf("reopened floorMeta(30) kind = (isInstall=%v, ok=%v), want (true, true)", isInst30, ok)
		}
		if s40, _ := st2.Sealed(40); !s40 {
			t.Fatal("reopened Sealed(40) = false, want true")
		}
	})

	t.Run("remove-install-newer-install-with-stale-floor-report-and-cross-kind-supersession", func(t *testing.T) {
		const segSize = 4 << 10
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: segSize})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		// Also seed cross-kind streams 11 (SetFloor -> Install) and 12
		// (Install -> Append -> SetFloor) across rotations to prove unified
		// pin supersession leaves zero stale pins in either direction.
		if err := st.Append(11, []Entry{ent(1, 1, []byte("a"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.SetFloor(11, 1, []byte("f11")); err != nil {
			t.Fatal(err)
		}
		if err := st.Install(12, 3, 2, []byte("i12")); err != nil {
			t.Fatal(err)
		}

		// Stream 7 starts with SetFloor(7, 2) in Seg 1 (imagining a stale
		// pinReport{floorStreams: [7]} captured before Remove(7)).
		if err := st.Append(7, []Entry{ent(1, 1, []byte("x")), ent(2, 1, []byte("y"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.SetFloor(7, 2, []byte("pre-remove")); err != nil {
			t.Fatal(err)
		}
		last8 := fillRotate(t, st, 8, 0, segSize)

		// Supersede stream 11 with Install and stream 12 with SetFloor in Seg 2.
		if err := st.Install(11, 9, 3, []byte("i11-acked")); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(12, []Entry{ent(4, 2, []byte("b")), ent(5, 2, []byte("c"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.SetFloor(12, 5, []byte("f12-acked")); err != nil {
			t.Fatal(err)
		}

		// Stream 7: Remove -> Install(5) BEFORE stale refreshPins enters refreshMu!
		if err := st.Remove(7); err != nil {
			t.Fatal(err)
		}
		if err := st.Install(7, 5, 2, []byte("i5-stale")); err != nil {
			t.Fatal(err)
		}

		entered, release := parkRefresh(st)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rerr := st.refreshPins(pinReport{floorStreams: []uint64{7}}); rerr != nil {
				t.Errorf("refreshPins: %v", rerr)
			}
		}()
		<-entered // refreshPins snapshotted (5, 2, "i5-stale") and parked

		// Newer Install(10) lands in Seg 2, then filler rotates to Seg 3 so the
		// parked stale refresh lands in Seg 3 AFTER Install(10).
		if err := st.Install(7, 10, 4, []byte("i10-acked")); err != nil {
			t.Fatal(err)
		}
		last8 = fillRotate(t, st, 8, last8, segSize)
		close(release)
		wg.Wait()

		// Stage 1 squeeze (while Seg 3 — holding the stale refresh record — is
		// still ACTIVE): compacting filler stream 8 reclaims Seg 1 while Seg 2
		// (holding the authoritative Install(10, "i10-acked")) MUST remain pinned!
		// If the stale refresh in active Seg 3 stole floorSeg, Seg 2 would be
		// reclaimed here without any refresh into Seg 3, losing Install(10) on reopen.
		if err := st.SetFloor(8, last8, nil); err != nil {
			t.Fatal(err)
		}
		verify := func(stage string, s *Store) {
			t.Helper()
			if f7, _ := s.First(7); f7 != 11 {
				t.Fatalf("%s: First(7) = %d, want 11", stage, f7)
			}
			if l7, _ := s.Last(7); l7 != 10 {
				t.Fatalf("%s: Last(7) = %d, want 10", stage, l7)
			}
			if m7, ok, _ := s.FloorMeta(7); !ok || string(m7) != "i10-acked" {
				t.Fatalf("%s: FloorMeta(7) = (%q, %v), want i10-acked", stage, m7, ok)
			}
			if f11, _ := s.First(11); f11 != 10 {
				t.Fatalf("%s: First(11) = %d, want 10", stage, f11)
			}
			if m11, ok, _ := s.FloorMeta(11); !ok || string(m11) != "i11-acked" {
				t.Fatalf("%s: FloorMeta(11) = (%q, %v), want i11-acked", stage, m11, ok)
			}
			if f12, _ := s.First(12); f12 != 6 {
				t.Fatalf("%s: First(12) = %d, want 6", stage, f12)
			}
			if m12, ok, _ := s.FloorMeta(12); !ok || string(m12) != "f12-acked" {
				t.Fatalf("%s: FloorMeta(12) = (%q, %v), want f12-acked", stage, m12, ok)
			}
		}
		verify("live-stage1", st)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		// Reopen after Stage 1 proves Seg 2 survived on disk with "i10-acked".
		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen stage1: %v", err)
		}
		verify("reopened-stage1", st2)

		// Stage 2 squeeze: rotate past Seg 3 into Seg 4 and compact filler
		// stream 8 completely — ALL sealed segments (including Seg 3 holding the
		// stale refresh record) MUST reclaim cleanly down to 0 sealed segments!
		last8 = fillRotate(t, st2, 8, last8, segSize)
		if err := st2.SetFloor(8, last8, nil); err != nil {
			_ = st2.Close()
			t.Fatal(err)
		}
		if blockers, sealedN, err := st2.ReclaimBlockers(nil); err != nil || sealedN != 0 || len(blockers) != 0 {
			_ = st2.Close()
			t.Fatalf("stale refresh stranded sealed segments: blockers=%v sealed=%d err=%v", blockers, sealedN, err)
		}
		if err := st2.Close(); err != nil {
			t.Fatal(err)
		}

		st3, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen stage2: %v", err)
		}
		defer func() { _ = st3.Close() }()
		verify("reopened-stage2", st3)
	})

	t.Run("concurrent-unpinning-append-between-reclaim-phases-does-not-strand", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			class Class
		}{
			{"durable-cell", Durable},
			{"lazy-cell", Lazy},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := testStoreDir(t)
				opts := testOptions(Options{SegmentSize: 1024})
				st, err := Open(context.Background(), dir, opts)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()

				// Seg 1: stream 10's idle cell + stream 1 entries 1..3 (rotates to Seg 2).
				if err := st.Append(10, nil, cellOf(10, 1, 1), Durable); err != nil {
					t.Fatal(err)
				}
				for i := uint64(1); i <= 4; i++ {
					if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 260))}, nil, Durable); err != nil {
						t.Fatal(err)
					}
				}
				if _, sealedBefore, err := st.ReclaimBlockers(nil); err != nil || sealedBefore == 0 {
					t.Fatalf("sealedBefore = (%d, %v), want >= 1", sealedBefore, err)
				}

				// Park SetFloor(1, 4) at reclaimGate (AFTER Phase 1 evaluated
				// Seg 1 as pinned by stream 10 and synced target), and advance
				// stream 10's cell into active Seg 2 via Append (which does not
				// call reclaim itself). Phase 2 MUST catch up and reclaim Seg 1
				// rather than stranding Seg 1 with an empty pinReport!
				newCell := cellOf(10, 2, 2)
				st.seg.reclaimGate = sync.OnceFunc(func() {
					if aerr := st.Append(10, nil, newCell, tc.class); aerr != nil {
						t.Errorf("concurrent Append(10, %v): %v", tc.class, aerr)
					}
				})
				if err := st.SetFloor(1, 4, []byte("f4")); err != nil {
					t.Fatalf("SetFloor(1, 4): %v", err)
				}
				st.seg.reclaimGate = nil

				if blockers, sealedAfter, err := st.ReclaimBlockers(nil); err != nil || sealedAfter != 0 || len(blockers) != 0 {
					t.Fatalf("Seg 1 stranded after concurrent %s unpin: blockers=%v sealed=%d err=%v", tc.name, blockers, sealedAfter, err)
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				st2, err := Open(context.Background(), dir, opts)
				if err != nil {
					t.Fatalf("reopen: %v", err)
				}
				defer func() { _ = st2.Close() }()
				if gotC, ok, err := st2.CellOf(10); err != nil || !ok || gotC != *newCell {
					t.Fatalf("reopened CellOf(10) = (%+v, %v, %v), want %+v", gotC, ok, err, *newCell)
				}
				if f1, _ := st2.First(1); f1 != 5 {
					t.Fatalf("reopened First(1) = %d, want 5", f1)
				}
			})
		}
	})
}

// REQ-wal-reads, REQ-wal-reclaim-safety, REQ-wal-pin-refresh, REQ-wal-metrics:
// randomized multi-stream property test exercising ScanLive callback writes
// (same-stream SetFloor, cross-stream Install/Remove/Append, early callback
// abort), stacked idle pins, pool vs unlink reclamation, and transient
// post-commit cleanup faults against an independent in-memory reference model.
func TestScanLiveCallbackAndDeferredReclaimProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		dir := testStoreDir(t)
		defer func() { _ = removeAllRetry(dir) }()

		segSize := int64(rapid.IntRange(384, 768).Draw(rt, "segSize"))
		poolDepth := rapid.SampledFrom([]int{-1, 0, 2}).Draw(rt, "poolDepth")
		injectCleanupFault := rapid.Bool().Draw(rt, "injectCleanupFault")

		ffs := newFaultFS()
		ffs.FS = NoSyncFS(OSFS())
		var faultRemaining atomic.Int32
		if injectCleanupFault {
			faultRemaining.Store(int32(rapid.IntRange(1, 2).Draw(rt, "faultCount")))
			ffs.arm("rename", func(name string) error {
				if strings.HasSuffix(name, ".pool") && faultRemaining.Add(-1) >= 0 {
					return errInjected
				}
				return nil
			})
			ffs.arm("remove", func(name string) error {
				if strings.HasSuffix(name, ".seg") && faultRemaining.Add(-1) >= 0 {
					return errInjected
				}
				return nil
			})
		}

		opts := Options{
			SegmentSize: segSize,
			PoolDepth:   poolDepth,
			CacheBytes:  -1,
			FS:          ffs,
		}
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			rt.Fatalf("open: %v", err)
		}
		defer func() {
			if st != nil {
				_ = st.Close()
			}
		}()

		type streamModel struct {
			floor  uint64
			last   uint64
			meta   []byte
			hasM   bool
			cell   Cell
			hasC   bool
			sealed bool
			ents   map[uint64][]byte
		}
		model := map[uint64]*streamModel{}
		getM := func(g uint64) *streamModel {
			m := model[g]
			if m == nil {
				m = &streamModel{ents: map[uint64][]byte{}}
				model[g] = m
			}
			return m
		}

		steps := rapid.IntRange(8, 22).Draw(rt, "steps")
		for step := 0; step < steps; step++ {
			g := uint64(rapid.IntRange(1, 5).Draw(rt, fmt.Sprintf("g%d", step)))
			op := rapid.IntRange(0, 5).Draw(rt, fmt.Sprintf("op%d", step))
			switch op {
			case 0, 1: // Append entry (with optional Cell) or Cell-only
				if cur := model[g]; cur != nil && cur.sealed {
					continue
				}
				sm := getM(g)
				var cellPtr *Cell
				if rapid.Bool().Draw(rt, fmt.Sprintf("withCell%d", step)) {
					c := Cell{Words: [5]uint64{g, uint64(step + 1), sm.last + 1}}
					cellPtr = &c
				}
				if cellPtr != nil && rapid.IntRange(0, 3).Draw(rt, fmt.Sprintf("cellOnly%d", step)) == 0 {
					if err := st.Append(g, nil, cellPtr, Durable); err != nil {
						rt.Fatalf("step %d cell-only Append(%d): %v", step, g, err)
					}
					sm.cell = *cellPtr
					sm.hasC = true
					continue
				}
				idx := sm.last + 1
				if idx == 0 {
					idx = 1
				}
				maxPay := int(segSize) - int(headerLen) - 112
				pay := bytes.Repeat([]byte{byte(step+1) ^ byte(g)}, rapid.IntRange(16, maxPay).Draw(rt, fmt.Sprintf("plen%d", step)))
				if err := st.Append(g, []Entry{ent(idx, uint64(step+1), pay)}, cellPtr, Durable); err != nil {
					rt.Fatalf("step %d Append(%d, %d): %v", step, g, idx, err)
				}
				sm.last = idx
				sm.ents[idx] = pay
				if cellPtr != nil {
					sm.cell = *cellPtr
					sm.hasC = true
				}
			case 2: // SetFloor or Install
				sm := getM(g)
				if sm.last > sm.floor {
					newF := sm.floor + 1
					meta := []byte(fmt.Sprintf("f-%d-%d", step, newF))
					if err := st.SetFloor(g, newF, meta); err != nil {
						rt.Fatalf("step %d SetFloor(%d, %d): %v", step, g, newF, err)
					}
					for k := sm.floor + 1; k <= newF; k++ {
						delete(sm.ents, k)
					}
					sm.floor = newF
					sm.meta = meta
					sm.hasM = true
				} else if !sm.sealed {
					newF := sm.last + uint64(rapid.IntRange(1, 3).Draw(rt, fmt.Sprintf("instJump%d", step)))
					meta := []byte(fmt.Sprintf("i-%d-%d", step, newF))
					if err := st.Install(g, newF, uint64(step+1), meta); err != nil {
						rt.Fatalf("step %d Install(%d, %d): %v", step, g, newF, err)
					}
					clear(sm.ents)
					sm.floor = newF
					sm.last = newF
					sm.meta = meta
					sm.hasM = true
				}
			case 3: // Remove
				if err := st.Remove(g); err != nil {
					rt.Fatalf("step %d Remove(%d): %v", step, g, err)
				}
				delete(model, g)
			case 4: // Seal
				sm := getM(g)
				if err := st.Seal(g); err != nil {
					rt.Fatalf("step %d Seal(%d): %v", step, g, err)
				}
				sm.sealed = true
			case 5: // ScanLive with in-callback same-stream and cross-stream writes!
				snapWant := map[uint64][]uint64{}
				snapPay := map[uint64]map[uint64][]byte{}
				for sg, sm := range model {
					if sm.last > sm.floor {
						snapPay[sg] = map[uint64][]byte{}
						for k := sm.floor + 1; k <= sm.last; k++ {
							snapWant[sg] = append(snapWant[sg], k)
							snapPay[sg][k] = sm.ents[k]
						}
					}
				}
				abortEarly := rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("abort%d", step)) == 0
				cbKind := rapid.IntRange(0, 3).Draw(rt, fmt.Sprintf("cbKind%d", step))
				otherG := (g % 5) + 1
				errStop := errors.New("prop-early-stop")
				didCallbackWrite := false
				gotSnap := map[uint64][]uint64{}
				serr := st.ScanLive(context.Background(), func(sg uint64, ents []Entry) error {
					for _, e := range ents {
						if !bytes.Equal(e.Payload, snapPay[sg][e.Index]) {
							return fmt.Errorf("snapshot payload mismatch stream %d idx %d", sg, e.Index)
						}
						gotSnap[sg] = append(gotSnap[sg], e.Index)
					}
					if !didCallbackWrite {
						didCallbackWrite = true
						switch cbKind {
						case 0: // same-stream SetFloor
							sm := getM(sg)
							newF := ents[0].Index
							if newF > sm.floor && newF <= sm.last {
								meta := []byte(fmt.Sprintf("cb-%d-%d", step, newF))
								if ferr := st.SetFloor(sg, newF, meta); ferr != nil {
									return ferr
								}
								for k := sm.floor + 1; k <= newF; k++ {
									delete(sm.ents, k)
								}
								sm.floor = newF
								sm.meta = meta
								sm.hasM = true
							}
						case 1: // cross-stream Install
							tg := otherG
							if tg == sg {
								tg = (sg % 5) + 1
							}
							tsm := getM(tg)
							if !tsm.sealed {
								newF := tsm.last + 2
								meta := []byte(fmt.Sprintf("cb-i-%d-%d", step, newF))
								if ierr := st.Install(tg, newF, uint64(step+1), meta); ierr != nil {
									return ierr
								}
								clear(tsm.ents)
								tsm.floor = newF
								tsm.last = newF
								tsm.meta = meta
								tsm.hasM = true
							}
						case 2: // cross-stream Remove
							tg := otherG
							if tg == sg {
								tg = (sg % 5) + 1
							}
							if _, hasSnap := snapWant[tg]; !hasSnap {
								if rerr := st.Remove(tg); rerr != nil {
									return rerr
								}
								delete(model, tg)
							}
						case 3: // cross-stream Append
							tg := otherG
							if tg == sg {
								tg = (sg % 5) + 1
							}
							if cur := model[tg]; cur == nil || !cur.sealed {
								tsm := getM(tg)
								idx := tsm.last + 1
								if idx == 0 {
									idx = 1
								}
								pay := []byte(fmt.Sprintf("cb-app-%d-%d", step, idx))
								if aerr := st.Append(tg, []Entry{ent(idx, uint64(step+1), pay)}, nil, Durable); aerr != nil {
									return aerr
								}
								tsm.last = idx
								tsm.ents[idx] = pay
							}
						}
						if abortEarly {
							return errStop
						}
					}
					return nil
				})
				if abortEarly && didCallbackWrite {
					if !errors.Is(serr, errStop) {
						rt.Fatalf("step %d ScanLive early abort = %v, want %v", step, serr, errStop)
					}
				} else if serr != nil {
					rt.Fatalf("step %d ScanLive: %v", step, serr)
				} else {
					for sg, wantIdx := range snapWant {
						if !slices.Equal(gotSnap[sg], wantIdx) {
							rt.Fatalf("step %d ScanLive(%d) = %v, want %v", step, sg, gotSnap[sg], wantIdx)
						}
					}
				}
			}
		}

		// Disarm faults and compact all remaining streams completely: every
		// sealed segment must drain to 0 and ReclaimErrorActive must clear.
		ffs.arm("rename", nil)
		ffs.arm("remove", nil)
		for sg, sm := range model {
			if sm.last > sm.floor {
				meta := []byte("final-compact")
				if err := st.SetFloor(sg, sm.last, meta); err != nil {
					rt.Fatalf("final SetFloor(%d, %d): %v", sg, sm.last, err)
				}
				clear(sm.ents)
				sm.floor = sm.last
				sm.meta = meta
				sm.hasM = true
			}
		}
		// Trigger one guaranteed reclamation pass after disarming faults in case
		// all streams already had floor == last while an injected fault was active.
		// On tiny segments (for example, 384B), 5 streams' live cell+floor+seal
		// pin records (~770B) can legitimately span multiple segments without any
		// entry blockers (testing that reclaimLoop's initMaxSealedSeq bound never
		// livelocks when total pin records exceed one segment).
		if err := st.Remove(999); err != nil {
			rt.Fatalf("final cleanup trigger Remove(999): %v", err)
		}
		maxPinSealed := int((900+(segSize-headerLen)-1)/(segSize-headerLen)) + 1
		blockers, sealedAfterCompact, berr := st.ReclaimBlockers(nil)
		if berr != nil || len(blockers) != 0 || sealedAfterCompact > maxPinSealed {
			rt.Fatalf("after entry compaction: blockers=%v sealed=%d (maxPinSealed=%d) err=%v",
				blockers, sealedAfterCompact, maxPinSealed, berr)
		}

		m := st.Metrics()
		if m.Poisoned || m.ReclaimErrorActive {
			rt.Fatalf("final Metrics = %+v, want unpoisoned and ReclaimErrorActive=false", m)
		}
		if m.Rotations != m.Recycles+m.PrewarmServed+m.WarmStalls {
			rt.Fatalf("rotation accounting identity broken: %+v", m)
		}
		if m.ReclaimFailures > 0 && !errors.Is(m.LastReclaimError, errInjected) {
			rt.Fatalf("unexpected LastReclaimError: %+v", m)
		}

		checkModel := func(stage string, s *Store) {
			for g := uint64(1); g <= 5; g++ {
				sm := model[g]
				f, ferr := s.First(g)
				l, lerr := s.Last(g)
				if ferr != nil || lerr != nil {
					rt.Fatalf("%s bounds(%d) err: %v / %v", stage, g, ferr, lerr)
				}
				if sm == nil || (sm.last == 0 && !sm.hasM && !sm.hasC && !sm.sealed) {
					if f != 1 || l != 0 {
						rt.Fatalf("%s removed stream %d bounds = (%d, %d), want (1, 0)", stage, g, f, l)
					}
					if c, ok, cerr := s.CellOf(g); cerr != nil || ok {
						rt.Fatalf("%s removed stream %d CellOf = (%+v, %v, %v)", stage, g, c, ok, cerr)
					}
					if sealed, serr := s.Sealed(g); serr != nil || sealed {
						rt.Fatalf("%s removed stream %d Sealed = (%v, %v)", stage, g, sealed, serr)
					}
					continue
				}
				if f != sm.floor+1 || l != sm.last {
					rt.Fatalf("%s stream %d bounds = (%d, %d), want (%d, %d)", stage, g, f, l, sm.floor+1, sm.last)
				}
				gm, ok, merr := s.FloorMeta(g)
				if merr != nil || ok != sm.hasM || (ok && !bytes.Equal(gm, sm.meta)) {
					rt.Fatalf("%s stream %d FloorMeta = (%q, %v, %v), want (%q, %v)", stage, g, gm, ok, merr, sm.meta, sm.hasM)
				}
				gc, cok, cerr := s.CellOf(g)
				if cerr != nil || cok != sm.hasC || (cok && gc != sm.cell) {
					rt.Fatalf("%s stream %d CellOf = (%+v, %v, %v), want (%+v, %v)", stage, g, gc, cok, cerr, sm.cell, sm.hasC)
				}
				gs, serr := s.Sealed(g)
				if serr != nil || gs != sm.sealed {
					rt.Fatalf("%s stream %d Sealed = (%v, %v), want %v", stage, g, gs, serr, sm.sealed)
				}
			}
		}
		checkModel("live", st)
		if rep, serr := st.Scrub(context.Background()); serr != nil || len(rep.Findings) != 0 {
			rt.Fatalf("Scrub: rep=%+v err=%v", rep, serr)
		}
		if err := st.Close(); err != nil {
			rt.Fatalf("close: %v", err)
		}
		mClosed := st.Metrics()
		if mClosed.ReclaimFailures != m.ReclaimFailures || mClosed.ReclaimErrorActive {
			rt.Fatalf("closed Metrics mismatch: before=%+v after=%+v", m, mClosed)
		}
		st = nil

		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			rt.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st2.Close() }()
		checkModel("reopen", st2)

		// Once all remaining live streams are removed, every metadata pin is
		// tombstoned and sealed segments must drain all the way to 0.
		for g := uint64(1); g <= 5; g++ {
			if err := st2.Remove(g); err != nil {
				rt.Fatalf("post-reopen Remove(%d): %v", g, err)
			}
		}
		waitForSealedCount(t, st2, 0)
	})
}
