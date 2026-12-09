package wal

import (
	"bytes"
	"container/list"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"pgregory.net/rapid"
)

// modelEntryCache is the reference the ring cache must equal observably:
// a globally keyed FIFO (insertion-ordered list + per-index map) — the
// representation the ring replaced. Under the store's caller shapes
// (contiguous appends, rewinds pre-dropped before re-put, floor raises
// dropping prefixes) the two must agree on every probe, the resident
// window, and the byte accounting — the ring's eviction-by-minimum-
// insertion-stamp IS global FIFO, not an approximation of it.
type modelEntryCache struct {
	budget int64
	used   int64
	ll     *list.List
	byKey  map[cacheKey]*list.Element
}

type cacheKey struct{ stream, idx uint64 }

type modelEnt struct {
	key  cacheKey
	e    Entry
	cost int64
}

func newModelEntryCache(budget int64) *modelEntryCache {
	return &modelEntryCache{budget: budget, ll: list.New(), byKey: map[cacheKey]*list.Element{}}
}

func (c *modelEntryCache) put(stream uint64, ents []Entry) {
	if len(ents) == 0 || c.budget <= 0 {
		return
	}
	if batchCacheCost(ents) > cacheAdmitLimit(c.budget) {
		for el := c.ll.Front(); el != nil; {
			next := el.Next()
			if el.Value.(*modelEnt).key.stream == stream {
				c.remove(el)
			}
			el = next
		}
		return
	}
	for _, e := range ents {
		k := cacheKey{stream, e.Index}
		if el, ok := c.byKey[k]; ok {
			c.remove(el)
		}
		cost := entStoredSize(e) + cacheEntOverhead
		c.byKey[k] = c.ll.PushBack(&modelEnt{key: k, e: e, cost: cost})
		c.used += cost
	}
	for c.used > c.budget {
		front := c.ll.Front()
		if front == nil {
			return
		}
		c.remove(front)
	}
}

func (c *modelEntryCache) get(stream, idx uint64) (Entry, bool) {
	el, ok := c.byKey[cacheKey{stream, idx}]
	if !ok {
		return Entry{}, false
	}
	return el.Value.(*modelEnt).e, true
}

func (c *modelEntryCache) dropRange(stream, lo, hi uint64) {
	for i := lo; i <= hi; i++ {
		if el, ok := c.byKey[cacheKey{stream, i}]; ok {
			c.remove(el)
		}
	}
}

func (c *modelEntryCache) remove(el *list.Element) {
	me := el.Value.(*modelEnt)
	c.ll.Remove(el)
	delete(c.byKey, me.key)
	c.used -= me.cost
}

// TestCacheGapPutRestartsWindow pins the replay-fill gap shape: the
// replay fold tolerates an index gap a later floor record legitimizes
// (a reclaimed middle segment), so put can see a forward jump with no
// pre-drop. The window must restart at the jump — never represent a
// hole — or ring arithmetic would serve the wrong entry for an
// in-spec post-replay read.
func TestCacheGapPutRestartsWindow(t *testing.T) {
	c := newEntryCache(1 << 20)
	ents := func(lo, hi uint64) []Entry {
		out := make([]Entry, 0, hi-lo+1)
		for i := lo; i <= hi; i++ {
			out = append(out, Entry{Index: i, Epoch: 1, Payload: []byte{byte(i)}})
		}
		return out
	}
	c.put(1, ents(1, 10))
	c.put(1, ents(15, 20)) // the reclaimed-segment jump: no drop preceded
	if wlo, whi, ok := c.window(1); !ok || wlo != 15 || whi != 20 {
		t.Fatalf("window after gap put: [%d,%d] ok=%v, want [15,20]", wlo, whi, ok)
	}
	for i := uint64(1); i <= 10; i++ {
		if _, ok := c.get(1, i); ok {
			t.Fatalf("pre-gap index %d still resident after window restart", i)
		}
	}
	for i := uint64(15); i <= 20; i++ {
		e, ok := c.get(1, i)
		if !ok || e.Index != i || e.Payload[0] != byte(i) {
			t.Fatalf("post-gap index %d: ok=%v e=%+v", i, ok, e)
		}
	}
	// The restart uncharged the dropped prefix: residency accounting
	// must equal exactly the six resident entries.
	var want int64
	for _, e := range ents(15, 20) {
		want += entStoredSize(e) + cacheEntOverhead
	}
	c.mu.Lock()
	used := c.used
	c.mu.Unlock()
	if used != want {
		t.Fatalf("used %d after window restart, want %d", used, want)
	}
}

// TestCacheRingEqualsGlobalFIFO drives the ring cache and the keyed-FIFO
// model through random caller-shaped operation sequences and demands
// observational equality: every index probe, the resident window, the
// serveRangeInto feed, and the charged bytes.
func TestCacheRingEqualsGlobalFIFO(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		budget := int64(rapid.IntRange(0, 8<<10).Draw(rt, "budget"))
		ring := newEntryCache(budget)
		model := newModelEntryCache(budget)
		streams := []uint64{1, 2, 7}
		last := map[uint64]uint64{}
		floor := map[uint64]uint64{}

		mkEnts := func(lo uint64, cnt int) []Entry {
			ents := make([]Entry, cnt)
			for i := range ents {
				pl := rapid.IntRange(0, 256).Draw(rt, "plen")
				ents[i] = Entry{
					Index:   lo + uint64(i),
					Epoch:   uint64(rapid.IntRange(1, 5).Draw(rt, "epoch")),
					Payload: bytes.Repeat([]byte{byte(lo + uint64(i))}, pl),
				}
			}
			return ents
		}

		check := func(s uint64) {
			if ring.used != model.used {
				rt.Fatalf("stream %d: used %d, model %d", s, ring.used, model.used)
			}
			// Probe the whole plausible range plus the edges beyond it.
			for i := uint64(0); i <= last[s]+2; i++ {
				ge, gok := ring.get(s, i)
				me, mok := model.get(s, i)
				if gok != mok {
					rt.Fatalf("stream %d idx %d: ring hit=%v model hit=%v", s, i, gok, mok)
				}
				if gok && (ge.Index != me.Index || ge.Epoch != me.Epoch || !bytes.Equal(ge.Payload, me.Payload)) {
					rt.Fatalf("stream %d idx %d: ring %+v model %+v", s, i, ge, me)
				}
			}
			// The window must be exactly the model's resident set (which
			// is contiguous under caller shapes).
			wlo, whi, ok := ring.window(s)
			var mlo, mhi uint64
			var mok bool
			for i := uint64(0); i <= last[s]+2; i++ {
				if _, hit := model.get(s, i); hit {
					if !mok {
						mlo, mok = i, true
					}
					mhi = i
				}
			}
			if ok != mok || (ok && (wlo != mlo || whi != mhi)) {
				rt.Fatalf("stream %d window: ring [%d,%d] ok=%v, model [%d,%d] ok=%v", s, wlo, whi, ok, mlo, mhi, mok)
			}
			// serveRangeInto must feed the model's contiguous hit run from lo
			// under the maxBytes budget, report exact payload slabBytes, and
			// signal stopped with the declined index as next (the flag is what
			// spares the caller a redundant cold run).
			if last[s] > 0 {
				lo := rapid.Uint64Range(1, last[s]).Draw(rt, "srlo")
				// hi ranges below, at, and past the window end so the
				// clamp to the requested range is under the model too.
				srHi := rapid.Uint64Range(lo+1, last[s]+2).Draw(rt, "srhi")
				maxB := rapid.SampledFrom([]int64{0, 1, 32, 64, 128, 1 << 30}).Draw(rt, "srmax")
				preCount := rapid.IntRange(0, 2).Draw(rt, "srpre")
				var initOut []Entry
				var initSize int64
				if preCount > 0 {
					initOut = make([]Entry, preCount)
					for p := range initOut {
						initOut[p] = Entry{Index: uint64(90000 + p), Epoch: 99, Payload: []byte{0xaa}}
						initSize += entStoredSize(initOut[p])
					}
				}
				size := initSize
				fed, slabBytes, next, stopped := ring.serveRangeInto(s, lo, srHi, maxB, &size, initOut)
				var wantAdded []Entry
				wantSize := initSize
				wantSlab := 0
				wantStop := false
				for i := lo; i < srHi; i++ {
					me, hit := model.get(s, i)
					if !hit {
						break
					}
					es := entStoredSize(me)
					if (preCount+len(wantAdded)) != 0 && wantSize+es > maxB {
						wantStop = true
						break
					}
					wantAdded = append(wantAdded, me)
					wantSize += es
					wantSlab += len(me.Payload)
				}
				if len(fed) != preCount+len(wantAdded) {
					rt.Fatalf("serveRangeInto fed %d (pre=%d) from %d, want %d (maxB=%d)", len(fed), preCount, lo, preCount+len(wantAdded), maxB)
				}
				for p := 0; p < preCount; p++ {
					if fed[p].Index != uint64(90000+p) || fed[p].Epoch != 99 {
						rt.Fatalf("serveRangeInto mutated pre-existing out[%d]: %+v", p, fed[p])
					}
				}
				if stopped != wantStop {
					rt.Fatalf("serveRangeInto stopped=%v, want %v (pre=%d maxB=%d)", stopped, wantStop, preCount, maxB)
				}
				if size != wantSize || slabBytes != wantSlab {
					rt.Fatalf("serveRangeInto size=%d/%d slabBytes=%d/%d", size, wantSize, slabBytes, wantSlab)
				}
				if next != lo+uint64(len(wantAdded)) {
					rt.Fatalf("serveRangeInto next %d after %d fed from %d", next, len(wantAdded), lo)
				}
				for k, e := range fed[preCount:] {
					me, hit := model.get(s, lo+uint64(k))
					if !hit || me.Index != e.Index || me.Epoch != e.Epoch {
						rt.Fatalf("serveRangeInto fed idx %d diverges from model", e.Index)
					}
				}
			}
		}

		n := rapid.IntRange(1, 60).Draw(rt, "ops")
		for range n {
			s := rapid.SampledFrom(streams).Draw(rt, "stream")
			switch rapid.IntRange(0, 3).Draw(rt, "op") {
			case 0: // contiguous append
				lo := last[s] + 1
				cnt := rapid.IntRange(1, 4).Draw(rt, "cnt")
				ents := mkEnts(lo, cnt)
				ring.put(s, ents)
				model.put(s, ents)
				last[s] = lo + uint64(cnt) - 1
			case 1: // rewind: pre-drop the superseded suffix, re-put
				if last[s] <= floor[s] {
					continue // nothing above the floor to rewind
				}
				lo := rapid.Uint64Range(floor[s]+1, last[s]).Draw(rt, "rwlo")
				ring.dropRange(s, lo, last[s])
				model.dropRange(s, lo, last[s])
				cnt := rapid.IntRange(1, 3).Draw(rt, "rwcnt")
				ents := mkEnts(lo, cnt)
				ring.put(s, ents)
				model.put(s, ents)
				last[s] = lo + uint64(cnt) - 1
			case 2: // floor raise: prefix drop
				if last[s] <= floor[s] {
					continue
				}
				nf := rapid.Uint64Range(floor[s], last[s]).Draw(rt, "floor")
				ring.dropRange(s, floor[s]+1, nf)
				model.dropRange(s, floor[s]+1, nf)
				floor[s] = nf
			case 3: // remove: full live-window drop
				ring.dropRange(s, floor[s]+1, last[s])
				model.dropRange(s, floor[s]+1, last[s])
				last[s], floor[s] = 0, 0
			}
			check(s)
		}
		for _, s := range streams {
			check(s)
		}
	})
}

// A floor raise that empties the window keeps the stream's container:
// the stream is still hot, and deleting it made every floor cycle pay
// a fresh streamCache and ring backing. Removal drops it — that path
// means cold.
func TestCacheFloorDropKeepsContainer(t *testing.T) {
	c := newEntryCache(1 << 20)
	ents := []Entry{{Index: 1, Epoch: 1, Payload: []byte{1}}, {Index: 2, Epoch: 1, Payload: []byte{2}}}
	c.put(1, ents)
	c.mu.Lock()
	sc := c.streams[1]
	c.mu.Unlock()
	c.dropRange(1, 1, 2) // floor raise over the whole window
	c.mu.Lock()
	kept := c.streams[1]
	used := c.used
	c.mu.Unlock()
	if kept != sc {
		t.Fatal("floor drop discarded the hot stream's container")
	}
	if used != 0 {
		t.Fatalf("emptied window still charged %d", used)
	}
	c.put(1, ents)
	if _, ok := c.get(1, 2); !ok {
		t.Fatal("refill after floor drop missed")
	}
	c.drop(1)
	c.mu.Lock()
	_, still := c.streams[1]
	used = c.used
	c.mu.Unlock()
	if still || used != 0 {
		t.Fatalf("drop left container=%v used=%d", still, used)
	}
}

// Multi-chunk streaming walkSealed and scanFinal (>16 MiB records and segments
// across >5 4 MiB chunks), 16 MiB Scrub buffer retention cap, 1 MiB s.scratch
// retention cap after multi-MB writes, and peer-stream cache preservation
// under both moderate (admitLimit < cost <= budget) and >budget batch bypasses.
func TestStreamingLargeSegmentCapsAndCacheAdmissionBypass(t *testing.T) {
	for _, encKey := range [][]byte{nil, testEncKey(0x3c)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			const (
				segSize    = 24 << 20 // > maxRetainedScanBuf (16 MiB)
				cacheBytes = 1 << 20  // admitLimit = 128 KiB
				midSize    = 256 << 10
				bigSize    = 2 << 20  // > maxRetainedScratch (1 MiB) and > cacheBytes (1 MiB)
				hugeSize   = 18 << 20 // > maxRetainedScanBuf (16 MiB) and > replayChunk (4 MiB)
			)
			opts := testOptions(Options{
				SegmentSize:   segSize,
				CacheBytes:    cacheBytes,
				EncryptionKey: encKey,
			})
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			// 1. Seed peer stream 1 with hot small entries in entryCache.
			for i := uint64(1); i <= 16; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 256))}, nil, Durable); err != nil {
					t.Fatalf("seed s1/%d: %v", i, err)
				}
			}
			if err := st.Append(2, []Entry{ent(1, 1, []byte("small-head"))}, nil, Durable); err != nil {
				t.Fatalf("s2 head: %v", err)
			}
			// Exercise admitLimit < batchCost <= budget (256 KiB in 1 MiB cache):
			// without the budget/8 guard this fits inside budget and evicts peers.
			midBuf := bytes.Repeat([]byte{0x5c}, midSize)
			if err := st.Append(2, []Entry{ent(2, 1, midBuf)}, nil, Durable); err != nil {
				t.Fatalf("s2 mid: %v", err)
			}
			if _, _, ok := st.ix.cache.window(2); ok {
				t.Fatal("stream 2 cache window remained populated after >admitLimit batch")
			}
			scansMid := st.Metrics().ColdScans
			if s1Mid, merr := st.Entries(1, 1, 17, math.MaxInt64); merr != nil || len(s1Mid) != 16 || st.Metrics().ColdScans != scansMid {
				t.Fatalf("256 KiB batch evicted peer stream 1 (err=%v len=%d coldDelta=%d)", merr, len(s1Mid), st.Metrics().ColdScans-scansMid)
			}

			// Append 10 x 2 MiB batches (~20.25 MiB in segment 1), then an 18 MiB
			// single record (rotates into segment 2), then a second 18 MiB single
			// record (rotates into active segment 3, sealing segment 2 with an
			// >16 MiB single record!).
			bigBuf := make([]byte, bigSize)
			for i := range bigBuf {
				bigBuf[i] = byte(i*29 + 7)
			}
			for idx := uint64(3); idx <= 12; idx++ {
				binary.LittleEndian.PutUint64(bigBuf[0:8], idx)
				if err := st.Append(2, []Entry{ent(idx, 1, bigBuf)}, nil, Durable); err != nil {
					t.Fatalf("s2 big %d: %v", idx, err)
				}
			}
			hugeBuf := make([]byte, hugeSize)
			for i := range hugeBuf {
				hugeBuf[i] = byte(i*13 + 3)
			}
			for _, idx := range []uint64{13, 14} {
				binary.LittleEndian.PutUint64(hugeBuf[0:8], idx)
				if err := st.Append(2, []Entry{ent(idx, 1, hugeBuf)}, nil, Durable); err != nil {
					t.Fatalf("s2 huge %d: %v", idx, err)
				}
			}

			// Verify s.scratch did NOT retain the multi-MiB transient frame buffer!
			st.seg.mu.Lock()
			scratchCap := cap(st.seg.scratch)
			sealedCount := len(st.seg.sealed)
			st.seg.mu.Unlock()
			if scratchCap > maxRetainedScratch {
				t.Fatalf("s.scratch retained %d bytes > maxRetainedScratch (%d)", scratchCap, maxRetainedScratch)
			}
			if sealedCount < 2 {
				t.Fatalf("expected >= 2 sealed 24 MiB segments, got %d", sealedCount)
			}

			// Verify peer stream 1's hot tail was NOT evicted by stream 2's multi-MiB writes!
			scansBefore := st.Metrics().ColdScans
			s1Ents, err := st.Entries(1, 1, 17, math.MaxInt64)
			if err != nil || len(s1Ents) != 16 {
				t.Fatalf("Entries(1) = (%d, %v), want 16", len(s1Ents), err)
			}
			if gotScans := st.Metrics().ColdScans; gotScans != scansBefore {
				t.Fatalf("peer stream 1 went cold (%d scans): oversized batches on stream 2 wiped peer cache", gotScans-scansBefore)
			}

			// Append a small tail entry on stream 2 in active segment 3: must start
			// a fresh contiguous cached suffix [15, 15] while [1..14] stay cold.
			if err := st.Append(2, []Entry{ent(15, 1, []byte("small-tail"))}, nil, Durable); err != nil {
				t.Fatalf("s2 tail: %v", err)
			}
			if wlo, whi, ok := st.ix.cache.window(2); !ok || wlo != 15 || whi != 15 {
				t.Fatalf("stream 2 cache window = [%d, %d] ok=%v, want [15, 15]", wlo, whi, ok)
			}

			// 2. Scrub the sealed segments (including segment 2's 18 MiB single
			// record, which forces walkSealed's work buffer > maxRetainedScanBuf):
			// must stream cleanly AND drop the >16 MiB buffer rather than retaining
			// it in st.scrubBuf.
			rep, err := st.Scrub(context.Background())
			if err != nil || rep.Segments < 2 || rep.Bytes < 38<<20 || len(rep.Findings) != 0 {
				t.Fatalf("Scrub = (%+v, %v), want >= 38 MiB across >= 2 segments clean", rep, err)
			}
			st.scrubSem <- struct{}{}
			scrubCap := cap(st.scrubBuf)
			<-st.scrubSem
			if scrubCap > maxRetainedScanBuf {
				t.Fatalf("st.scrubBuf retained %d bytes > maxRetainedScanBuf (%d)", scrubCap, maxRetainedScanBuf)
			}

			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			// 3. Reopen: parallel streaming walkSealed + scanFinal (including
			// active segment 3's 18 MiB single record > replayChunk) + admitLimit bypass.
			st2, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			if wlo, whi, ok := st2.ix.cache.window(2); !ok || wlo != 15 || whi != 15 {
				_ = st2.Close()
				t.Fatalf("reopened stream 2 cache window = [%d, %d] ok=%v, want [15, 15]", wlo, whi, ok)
			}
			all2, err := st2.Entries(2, 1, 16, math.MaxInt64)
			if err != nil || len(all2) != 15 {
				_ = st2.Close()
				t.Fatalf("reopened Entries(2, 1, 16) = (%d, %v), want 15", len(all2), err)
			}
			if string(all2[0].Payload) != "small-head" || !bytes.Equal(all2[1].Payload, midBuf) || string(all2[14].Payload) != "small-tail" {
				_ = st2.Close()
				t.Fatal("head/mid/tail mismatch after multi-chunk replay")
			}
			for idx := uint64(3); idx <= 12; idx++ {
				binary.LittleEndian.PutUint64(bigBuf[0:8], idx)
				if !bytes.Equal(all2[idx-1].Payload, bigBuf) {
					_ = st2.Close()
					t.Fatalf("entry %d 2 MiB payload mismatch after multi-chunk replay", idx)
				}
			}
			for _, idx := range []uint64{13, 14} {
				binary.LittleEndian.PutUint64(hugeBuf[0:8], idx)
				if !bytes.Equal(all2[idx-1].Payload, hugeBuf) {
					_ = st2.Close()
					t.Fatalf("entry %d 18 MiB payload mismatch after replay", idx)
				}
			}
			if err := st2.Close(); err != nil {
				t.Fatalf("close 2: %v", err)
			}

			// 4. Corrupt a byte deep inside chunk 3 (~10 MiB offset) of sealed segment 1:
			// streaming walkSealed must refuse Open!
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			f, err := os.OpenFile(segs[0], os.O_RDWR, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			corruptOff := int64(10 << 20)
			var one [1]byte
			if _, err := f.ReadAt(one[:], corruptOff); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			one[0] ^= 0xff
			if _, err := f.WriteAt(one[:], corruptOff); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			_ = f.Close()
			if _, err := Open(context.Background(), dir, opts); err == nil {
				t.Fatal("streaming walkSealed accepted corruption at 10 MiB offset")
			}
		})
	}
}

// A legal floor-straddling rewind (Append([3..10]) when floor == 5) must never
// admit already-compacted [3..5] into entryCache or trigger dropRange's back-evict
// branch on a subsequent SetFloor(6).
func TestFloorStraddlingRewindPreservesHotTail(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 64 << 10,
		CacheBytes:  64 << 10,
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	var initial []Entry
	for i := uint64(1); i <= 10; i++ {
		initial = append(initial, ent(i, 1, []byte(fmt.Sprintf("e1-%d", i))))
	}
	if err := st.Append(1, initial, nil, Durable); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := st.SetFloor(1, 5, nil); err != nil {
		t.Fatalf("setfloor 5: %v", err)
	}
	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != 6 || whi != 10 {
		t.Fatalf("window after SetFloor(5) = [%d, %d] ok=%v, want [6, 10]", wlo, whi, ok)
	}

	// Floor-straddling rewind starting at 3 <= floor (5): [3..5] are already
	// compacted and must NOT enter entryCache; [6..10] at epoch 2 must be hot.
	var rw []Entry
	for i := uint64(3); i <= 10; i++ {
		rw = append(rw, ent(i, 2, []byte(fmt.Sprintf("e2-%d", i))))
	}
	if err := st.Append(1, rw, nil, Durable); err != nil {
		t.Fatalf("straddling rewind: %v", err)
	}
	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != 6 || whi != 10 {
		t.Fatalf("window after straddling rewind = [%d, %d] ok=%v, want [6, 10]", wlo, whi, ok)
	}

	// Raise floor to 6: must popFront index 6 and keep [7..10] hot in cache!
	if err := st.SetFloor(1, 6, nil); err != nil {
		t.Fatalf("setfloor 6: %v", err)
	}
	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != 7 || whi != 10 {
		t.Fatalf("window after SetFloor(6) = [%d, %d] ok=%v, want [7, 10]", wlo, whi, ok)
	}
	scansBefore := st.Metrics().ColdScans
	ents, err := st.Entries(1, 7, 11, math.MaxInt64)
	if err != nil || len(ents) != 4 {
		t.Fatalf("Entries(1, 7, 11) = (%d, %v), want 4", len(ents), err)
	}
	if st.Metrics().ColdScans != scansBefore {
		t.Fatal("SetFloor(6) after straddling rewind evicted hot [7..10] tail")
	}
	for k, e := range ents {
		wantIdx := uint64(7 + k)
		if e.Index != wantIdx || e.Epoch != 2 || string(e.Payload) != fmt.Sprintf("e2-%d", wantIdx) {
			t.Fatalf("entry %d = %+v", k, e)
		}
	}
}

// The cache honors its byte budget: with a tiny budget the head of the
// log is evicted (reads fall through to the cold path and stay correct)
// while accounting never exceeds the budget.
func TestCacheBudget(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: 8 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	const n = 64
	for i := uint64(1); i <= n; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 512))}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	c := st.ix.cache
	c.mu.Lock()
	used, budget := c.used, c.budget
	c.mu.Unlock()
	if used > budget {
		t.Fatalf("cache over budget: %d > %d", used, budget)
	}
	if _, ok := c.get(1, 1); ok {
		t.Fatalf("head entry survived a full budget of newer insertions")
	}
	if _, ok := c.get(1, n); !ok {
		t.Fatalf("tail entry not resident")
	}
	// Head reads still correct via the cold path.
	es, err := st.Entries(1, 1, 9, math.MaxInt64)
	if err != nil || len(es) != 8 || es[0].Payload[0] != 1 {
		t.Fatalf("cold fallback for evicted head: %d entries, err %v", len(es), err)
	}

	// A rewind reclaims the superseded tail's budget immediately: those
	// entries are unreachable (reads stop at the new last; re-covering
	// appends re-put), so leaving them charged would just crowd out live
	// tail entries until FIFO eviction caught up.
	c.mu.Lock()
	usedBefore := c.used
	c.mu.Unlock()
	if err := st.Append(1, []Entry{ent(50, 2, []byte{9})}, cellOf(2, 1, 50), Durable); err != nil {
		t.Fatalf("rewind: %v", err)
	}
	c.mu.Lock()
	usedAfter := c.used
	c.mu.Unlock()
	if usedAfter >= usedBefore {
		t.Fatalf("rewind did not reclaim superseded budget: %d -> %d", usedBefore, usedAfter)
	}
}
