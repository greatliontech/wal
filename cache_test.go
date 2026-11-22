package wal

import (
	"bytes"
	"container/list"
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
// serveRange feed, and the charged bytes.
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
			// serveRange must feed exactly the model's contiguous hit run
			// from lo, and a declining take must stop the feed AND report
			// stopped with the declined index as next (the flag is what
			// spares the caller a redundant cold run).
			if last[s] > 0 {
				lo := rapid.Uint64Range(1, last[s]).Draw(rt, "srlo")
				// hi ranges below, at, and past the window end so the
				// clamp to the requested range is under the model too.
				srHi := rapid.Uint64Range(lo+1, last[s]+2).Draw(rt, "srhi")
				limit := rapid.SampledFrom([]int{0, 1, 2, 3, 1 << 30}).Draw(rt, "srlimit")
				var fed []Entry
				next, stopped := ring.serveRange(s, lo, srHi, func(e Entry) bool {
					if len(fed) == limit {
						return false
					}
					fed = append(fed, e)
					return true
				})
				mhits := 0
				for i := lo; i < srHi; i++ {
					if _, hit := model.get(s, i); !hit {
						break
					}
					mhits++
				}
				wantFed := min(mhits, limit)
				if len(fed) != wantFed {
					rt.Fatalf("serveRange fed %d from %d, want %d (run %d, limit %d)", len(fed), lo, wantFed, mhits, limit)
				}
				if wantStop := mhits > limit; stopped != wantStop {
					rt.Fatalf("serveRange stopped=%v, want %v (run %d, limit %d)", stopped, wantStop, mhits, limit)
				}
				if next != lo+uint64(len(fed)) {
					rt.Fatalf("serveRange next %d after %d fed from %d", next, len(fed), lo)
				}
				for k, e := range fed {
					me, hit := model.get(s, lo+uint64(k))
					if !hit || me.Index != e.Index || me.Epoch != e.Epoch {
						rt.Fatalf("serveRange fed idx %d diverges from model", e.Index)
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
