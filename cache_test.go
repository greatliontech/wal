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
	"reflect"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"pgregory.net/rapid"
)

type fatalLogger interface {
	Helper()
	Fatalf(string, ...any)
}

// auditCacheRetainedBytes walks every reachable structure, ring slot, and
// payload backing slice inside c independently of c.used and verifies:
//   - c.used == c.usedBytes() and 0 <= c.used <= max(c.budget, 0)
//   - active min-heap and intrusive idle FIFO list partition c.streams
//   - unused ring slots hold zero residual Payload or cacheSlab pointers
//   - every non-empty Payload subslice lies strictly inside its tracked
//     cacheSlab.buf capacity (no hidden backing arrays behind capped subslices)
//   - distinct cacheSlabs have non-overlapping backing memory and exact refcounts
//   - sum of unique full backing capacities equals c.used to the exact byte.
func auditCacheRetainedBytes(tb fatalLogger, c *entryCache) int64 {
	tb.Helper()
	if gotAtomic := c.usedBytes(); gotAtomic != c.used {
		tb.Fatalf("usedAtomic %d != used %d", gotAtomic, c.used)
	}
	if c.used < 0 {
		tb.Fatalf("negative cache used: %d", c.used)
	}
	effBudget := max(c.budget, 0)
	if c.used > effBudget {
		tb.Fatalf("cache used %d exceeds budget %d", c.used, effBudget)
	}
	if len(c.streams) > c.mapPeak {
		tb.Fatalf("len(streams)=%d exceeds mapPeak=%d", len(c.streams), c.mapPeak)
	}
	if len(c.streams) == 0 {
		if c.mapPeak != 0 || cap(c.active) != 0 || c.idleHead != nil || c.idleTail != nil || c.nFreeSlabs != 0 || c.used != 0 {
			tb.Fatalf("empty cache retains table slack: mapPeak=%d cap(active)=%d idle=(%v,%v) freeSlabs=%d used=%d",
				c.mapPeak, cap(c.active), c.idleHead != nil, c.idleTail != nil, c.nFreeSlabs, c.used)
		}
	}

	// Verify active min-heap invariants.
	if cap(c.active) > 0 && (cap(c.active)&(cap(c.active)-1)) != 0 {
		tb.Fatalf("cap(active)=%d is not a power of two", cap(c.active))
	}
	seenActive := make(map[*streamCache]bool, len(c.active))
	for i, sc := range c.active {
		if sc == nil {
			tb.Fatalf("active[%d] is nil", i)
		}
		if sc.heapIdx != i {
			tb.Fatalf("stream %d heapIdx=%d at active[%d]", sc.stream, sc.heapIdx, i)
		}
		if sc.n <= 0 || sc.onIdle {
			tb.Fatalf("stream %d in active heap with n=%d onIdle=%v", sc.stream, sc.n, sc.onIdle)
		}
		if c.streams[sc.stream] != sc {
			tb.Fatalf("active stream %d missing from c.streams", sc.stream)
		}
		if i > 0 {
			parent := (i - 1) / 2
			if sc.at(0).stamp < c.active[parent].at(0).stamp {
				tb.Fatalf("min-heap order violated at %d (stamp %d < parent %d)",
					i, sc.at(0).stamp, c.active[parent].at(0).stamp)
			}
		}
		seenActive[sc] = true
	}

	// Verify intrusive idle FIFO doubly-linked list forward and backward.
	seenIdle := make(map[*streamCache]bool)
	var prev *streamCache
	for cur := c.idleHead; cur != nil; cur = cur.idleNext {
		if cur.idlePrev != prev {
			tb.Fatalf("idle list prev mismatch on stream %d", cur.stream)
		}
		if !cur.onIdle || cur.n != 0 || cur.heapIdx != -1 {
			tb.Fatalf("invalid idle stream %d: onIdle=%v n=%d heapIdx=%d",
				cur.stream, cur.onIdle, cur.n, cur.heapIdx)
		}
		if c.streams[cur.stream] != cur {
			tb.Fatalf("idle stream %d missing from c.streams", cur.stream)
		}
		if seenIdle[cur] {
			tb.Fatalf("cycle in idle list at stream %d", cur.stream)
		}
		if cur.idleNext != nil && cur.curSlab != nil {
			tb.Fatalf("non-tail idle stream %d retained curSlab (cap=%d)", cur.stream, cap(cur.curSlab.buf))
		}
		seenIdle[cur] = true
		prev = cur
	}
	if prev != c.idleTail {
		tb.Fatalf("idleTail=%v != last walked node=%v", c.idleTail, prev)
	}

	wantRefs := make(map[*cacheSlab]int)
	var total int64
	total += int64(cap(c.active)) * ptrBytes
	total += int64(c.mapPeak) * streamMapSlotBytes

	for id, sc := range c.streams {
		if sc == nil || sc.stream != id {
			tb.Fatalf("corrupt streams entry %d -> %+v", id, sc)
		}
		total += streamCacheBytes
		if sc.n == 0 {
			if !seenIdle[sc] || seenActive[sc] {
				tb.Fatalf("empty stream %d not partitioned into idle list", id)
			}
		} else {
			if !seenActive[sc] || seenIdle[sc] {
				tb.Fatalf("non-empty stream %d (n=%d) not partitioned into active heap", id, sc.n)
			}
		}
		if len(sc.slots) != cap(sc.slots) {
			tb.Fatalf("stream %d len(slots)=%d != cap(slots)=%d", id, len(sc.slots), cap(sc.slots))
		}
		if cap(sc.slots) > 0 && (cap(sc.slots)&(cap(sc.slots)-1)) != 0 {
			tb.Fatalf("stream %d cap(slots)=%d is not a power of two", id, cap(sc.slots))
		}
		if sc.n > len(sc.slots) {
			tb.Fatalf("stream %d n=%d > len(slots)=%d", id, sc.n, len(sc.slots))
		}
		total += int64(cap(sc.slots)) * cacheSlotBytes

		livePhys := make([]bool, len(sc.slots))
		for i := 0; i < sc.n; i++ {
			phys := (sc.head + i) & (len(sc.slots) - 1)
			livePhys[phys] = true
			slot := sc.slots[phys]
			wantIdx := sc.base + uint64(i)
			if slot.e.Index != wantIdx {
				tb.Fatalf("stream %d pos %d: index=%d, want %d", id, i, slot.e.Index, wantIdx)
			}
			if len(slot.e.Payload) == 0 {
				if slot.e.Payload != nil || slot.slab != nil {
					tb.Fatalf("stream %d idx %d: empty payload retained non-nil slice/slab", id, wantIdx)
				}
				continue
			}
			if slot.slab == nil || cap(slot.slab.buf) == 0 {
				tb.Fatalf("stream %d idx %d: non-empty payload has nil/zero cacheSlab", id, wantIdx)
			}
			fullSlab := slot.slab.buf[:cap(slot.slab.buf)]
			slabStart := uintptr(unsafe.Pointer(unsafe.SliceData(fullSlab)))
			slabEnd := slabStart + uintptr(cap(slot.slab.buf))
			payStart := uintptr(unsafe.Pointer(unsafe.SliceData(slot.e.Payload)))
			payEnd := payStart + uintptr(cap(slot.e.Payload))
			if payStart < slabStart || payEnd > slabEnd {
				tb.Fatalf("stream %d idx %d: payload [%#x,%#x) escapes tracked slab [%#x,%#x)",
					id, wantIdx, payStart, payEnd, slabStart, slabEnd)
			}
			wantRefs[slot.slab]++
		}
		for phys, isLive := range livePhys {
			if isLive {
				continue
			}
			s := sc.slots[phys]
			if s.e.Payload != nil || s.slab != nil || s.e.Index != 0 || s.e.Epoch != 0 || s.stamp != 0 {
				tb.Fatalf("stream %d dead ring slot %d retained residual state: %+v", id, phys, s)
			}
		}
		if sc.curSlab != nil {
			if cap(sc.curSlab.buf) == 0 {
				tb.Fatalf("stream %d curSlab has zero capacity", id)
			}
			wantRefs[sc.curSlab]++
		}
	}

	type addrSpan struct {
		start uintptr
		end   uintptr
		slab  *cacheSlab
	}
	spans := make([]addrSpan, 0, len(wantRefs))
	for slab, refs := range wantRefs {
		if int(slab.refs) != refs {
			tb.Fatalf("cacheSlab %p refs=%d, want %d", slab, slab.refs, refs)
		}
		total += cacheSlabBytes + int64(cap(slab.buf))
		full := slab.buf[:cap(slab.buf)]
		st := uintptr(unsafe.Pointer(unsafe.SliceData(full)))
		spans = append(spans, addrSpan{start: st, end: st + uintptr(cap(slab.buf)), slab: slab})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			tb.Fatalf("distinct cacheSlabs %p and %p alias overlapping backing arrays [%#x,%#x) vs [%#x,%#x)",
				spans[i-1].slab, spans[i].slab, spans[i-1].start, spans[i-1].end, spans[i].start, spans[i].end)
		}
	}

	if c.nFreeSlabs < 0 || c.nFreeSlabs > len(c.freeSlabs) {
		tb.Fatalf("invalid nFreeSlabs=%d (cap=%d)", c.nFreeSlabs, len(c.freeSlabs))
	}
	seenFree := make(map[*cacheSlab]bool, c.nFreeSlabs)
	for i := range c.freeSlabs {
		slab := c.freeSlabs[i]
		if i < c.nFreeSlabs {
			if slab == nil {
				tb.Fatalf("freeSlabs[%d] is nil (< nFreeSlabs=%d)", i, c.nFreeSlabs)
			}
			if slab.buf != nil || cap(slab.buf) != 0 || slab.refs != 0 || slab.poolable {
				tb.Fatalf("freeSlabs[%d] retained state: len=%d cap=%d refs=%d poolable=%v",
					i, len(slab.buf), cap(slab.buf), slab.refs, slab.poolable)
			}
			if wantRefs[slab] > 0 {
				tb.Fatalf("freeSlabs[%d] (%p) is simultaneously referenced by %d live slots", i, slab, wantRefs[slab])
			}
			if seenFree[slab] {
				tb.Fatalf("duplicate pointer %p in freeSlabs[%d]", slab, i)
			}
			seenFree[slab] = true
			total += cacheSlabBytes
		} else if slab != nil {
			tb.Fatalf("freeSlabs[%d] = %p past nFreeSlabs=%d", i, slab, c.nFreeSlabs)
		}
	}

	if total != c.used {
		tb.Fatalf("audited retained backing bytes %d != c.used %d", total, c.used)
	}
	return total
}

// modelEntryCache is a keyed global-FIFO reference oracle (insertion-ordered
// doubly-linked list + per-(stream, index) map, with zero wrap-around ring
// arithmetic and zero binary min-heap) against which entryCache is checked for
// observational equivalence under retained-capacity accounting.
type modelEntryCache struct {
	budget     int64
	used       int64
	ll         *list.List
	byKey      map[cacheKey]*list.Element
	streams    map[uint64]*modelCacheStream
	mapPeak    int
	activeCap  int
	idleOrder  []uint64
	nFreeSlabs int
}

type cacheKey struct{ stream, idx uint64 }

type modelSlab struct {
	capBytes int
	usedLen  int
	refs     int
	poolable bool
}

type modelCacheStream struct {
	count       int
	ringCap     int
	curSlab     *modelSlab
	slabGrowCap int
}

type modelEnt struct {
	key  cacheKey
	e    Entry
	slab *modelSlab
}

func newModelEntryCache(budget int64) *modelEntryCache {
	if budget < 0 {
		budget = 0
	}
	return &modelEntryCache{
		budget:  budget,
		ll:      list.New(),
		byKey:   map[cacheKey]*list.Element{},
		streams: map[uint64]*modelCacheStream{},
	}
}

func (c *modelEntryCache) activeCount() int {
	n := 0
	for _, ms := range c.streams {
		if ms.count > 0 {
			n++
		}
	}
	return n
}

func (c *modelEntryCache) baseIdleRingCap() int {
	if c.budget < warmCacheThreshold {
		return 0
	}
	return defaultIdleRingCap
}

func (c *modelEntryCache) warmRingCap() int {
	base := c.baseIdleRingCap()
	if c.budget < 64<<10 {
		return base
	}
	n := max(len(c.streams), 1)
	if n > 64 {
		return base
	}
	maxSlots := int(c.budget / (8 * int64(n*n) * cacheSlotBytes))
	if maxSlots <= base {
		return base
	}
	return max(prevPow2(maxSlots), base)
}

func (c *modelEntryCache) trimWarmRings() {
	warmCap := c.warmRingCap()
	for _, id := range c.idleOrder {
		if ms := c.streams[id]; ms != nil && ms.ringCap > warmCap {
			c.setRingCap(ms, warmCap)
		}
	}
	minAct := max(warmCap, 1)
	for _, ms := range c.streams {
		if ms.count > 0 && ms.ringCap > minAct && ms.count*4 <= ms.ringCap {
			c.setRingCap(ms, max(nextPow2(ms.count*2), minAct))
		}
	}
}

func (c *modelEntryCache) newSlab(capBytes int) *modelSlab {
	if c.nFreeSlabs > 0 {
		c.nFreeSlabs--
		c.used -= cacheSlabBytes
	}
	return &modelSlab{capBytes: capBytes, poolable: true}
}

func (c *modelEntryCache) drainFreeSlabs() {
	if c.nFreeSlabs > 0 {
		c.used -= int64(c.nFreeSlabs) * cacheSlabBytes
		c.nFreeSlabs = 0
	}
}

func (c *modelEntryCache) retainSlab(s *modelSlab) {
	if s == nil {
		return
	}
	if s.refs == 0 {
		c.used += cacheSlabBytes + int64(s.capBytes)
	}
	s.refs++
}

func (c *modelEntryCache) releaseSlab(s *modelSlab) {
	if s == nil {
		return
	}
	s.refs--
	if s.refs == 0 {
		capBytes := int64(s.capBytes)
		if s.poolable && c.budget >= warmCacheThreshold && c.nFreeSlabs < maxFreeCacheSlabs && c.used-capBytes <= c.budget {
			c.used -= capBytes
			c.nFreeSlabs++
			return
		}
		c.used -= cacheSlabBytes + capBytes
	}
}

func (c *modelEntryCache) setCurSlab(ms *modelCacheStream, next *modelSlab) {
	if ms.curSlab == next {
		return
	}
	if next != nil {
		c.retainSlab(next)
	}
	if ms.curSlab != nil {
		c.releaseSlab(ms.curSlab)
	}
	ms.curSlab = next
}

func (c *modelEntryCache) setRingCap(ms *modelCacheStream, next int) {
	if ms.ringCap == next {
		return
	}
	c.used += int64(next-ms.ringCap) * cacheSlotBytes
	ms.ringCap = next
}

func (c *modelEntryCache) touchActiveGrow(prevActive int) {
	cur := c.activeCount()
	if cur > prevActive && cur > c.activeCap {
		next := max(c.activeCap*2, 1)
		for next < cur {
			next *= 2
		}
		c.used += int64(next-c.activeCap) * ptrBytes
		c.activeCap = next
	}
}

func (c *modelEntryCache) compactActive() {
	wantCap := nextPow2(c.activeCount())
	if c.activeCap <= wantCap {
		return
	}
	c.used -= int64(c.activeCap-wantCap) * ptrBytes
	c.activeCap = wantCap
}

func (c *modelEntryCache) compactMap() {
	if c.mapPeak != len(c.streams) {
		c.used -= int64(c.mapPeak-len(c.streams)) * streamMapSlotBytes
		c.mapPeak = len(c.streams)
	}
}

func (c *modelEntryCache) maybeCompactTables() {
	if len(c.streams) == 0 {
		c.drainFreeSlabs()
		c.compactActive()
		c.compactMap()
		return
	}
	if c.activeCap > 16 && c.activeCount()*4 <= c.activeCap {
		c.compactActive()
	}
	if c.mapPeak > 16 && len(c.streams)*4 <= c.mapPeak {
		c.compactMap()
	}
}

func (c *modelEntryCache) linkIdle(stream uint64) {
	if n := len(c.idleOrder); n > 0 && c.idleOrder[n-1] == stream {
		return
	}
	for i, id := range c.idleOrder {
		if id == stream {
			c.idleOrder = append(c.idleOrder[:i], c.idleOrder[i+1:]...)
			break
		}
	}
	if n := len(c.idleOrder); n > 0 {
		if prev := c.streams[c.idleOrder[n-1]]; prev != nil && prev.curSlab != nil {
			c.setCurSlab(prev, nil)
		}
	}
	c.idleOrder = append(c.idleOrder, stream)
}

func (c *modelEntryCache) unlinkIdle(stream uint64) {
	for i, id := range c.idleOrder {
		if id == stream {
			c.idleOrder = append(c.idleOrder[:i], c.idleOrder[i+1:]...)
			return
		}
	}
}

func (c *modelEntryCache) removeElem(el *list.Element) {
	me := el.Value.(*modelEnt)
	c.ll.Remove(el)
	delete(c.byKey, me.key)
	c.releaseSlab(me.slab)
	if ms := c.streams[me.key.stream]; ms != nil {
		ms.count--
	}
}

func (c *modelEntryCache) drainStreamEntries(stream uint64) {
	for el := c.ll.Front(); el != nil; {
		next := el.Next()
		if el.Value.(*modelEnt).key.stream == stream {
			c.removeElem(el)
		}
		el = next
	}
}

func (c *modelEntryCache) deleteStream(stream uint64) {
	c.drainStreamEntries(stream)
	c.unlinkIdle(stream)
	ms := c.streams[stream]
	if ms == nil {
		return
	}
	c.setCurSlab(ms, nil)
	c.setRingCap(ms, 0)
	delete(c.streams, stream)
	c.used -= streamCacheBytes
}

func (c *modelEntryCache) reconcileStream(stream uint64, prevActive int) {
	ms := c.streams[stream]
	if ms == nil {
		return
	}
	if ms.count == 0 {
		if ms.curSlab != nil && (c.budget < warmCacheThreshold || ms.curSlab.usedLen == ms.curSlab.capBytes) {
			c.setCurSlab(ms, nil)
		}
		idleCap := c.warmRingCap()
		if ms.ringCap > idleCap {
			c.setRingCap(ms, idleCap)
		}
		c.linkIdle(stream)
		return
	}
	c.unlinkIdle(stream)
	c.touchActiveGrow(prevActive)
	minCap := max(c.warmRingCap(), 1)
	if ms.ringCap > minCap && ms.count*4 <= ms.ringCap {
		c.setRingCap(ms, max(nextPow2(ms.count*2), minCap))
	}
}

func (c *modelEntryCache) enforceBudget() {
	if c.used <= c.budget {
		c.maybeCompactTables()
		return
	}
	for c.used > c.budget && c.nFreeSlabs > 0 {
		c.nFreeSlabs--
		c.used -= cacheSlabBytes
	}
	baseIdle := c.baseIdleRingCap()
	for _, id := range c.idleOrder {
		if c.used <= c.budget {
			break
		}
		if ms := c.streams[id]; ms != nil {
			if ms.curSlab != nil {
				c.setCurSlab(ms, nil)
			}
			if c.used > c.budget && ms.ringCap > baseIdle {
				c.setRingCap(ms, baseIdle)
			}
		}
	}
	if c.used > c.budget {
		minAct := max(baseIdle, 1)
		for _, ms := range c.streams {
			if ms.count > 0 && ms.ringCap > minAct && ms.count*4 <= ms.ringCap {
				c.setRingCap(ms, max(nextPow2(ms.count*2), minAct))
			}
		}
	}
	if c.used > c.budget {
		if c.budget < warmCacheThreshold || c.activeCount()*2 <= c.activeCap {
			c.compactActive()
		}
		if c.budget < warmCacheThreshold || len(c.streams)*2 <= c.mapPeak {
			c.compactMap()
		}
	}
	evictedIdle := false
	for c.used > c.budget && len(c.idleOrder) > 0 {
		c.deleteStream(c.idleOrder[0])
		evictedIdle = true
	}
	if evictedIdle && c.used > c.budget {
		if c.budget < warmCacheThreshold || len(c.streams)*2 <= c.mapPeak {
			c.compactMap()
		}
	}
	for c.used > c.budget && c.ll.Front() != nil {
		frontEl := c.ll.Front()
		victimID := frontEl.Value.(*modelEnt).key.stream
		ms := c.streams[victimID]
		if ms.curSlab != nil && ms.curSlab.refs == 1 {
			c.setCurSlab(ms, nil)
			if c.used <= c.budget {
				break
			}
		}
		if c.budget < 64<<10 {
			if tight := nextPow2(ms.count); tight < ms.ringCap {
				c.setRingCap(ms, tight)
				if c.used <= c.budget {
					break
				}
			}
		}
		c.removeElem(frontEl)
		if c.used > c.budget && ms.curSlab != nil && ms.curSlab.refs == 1 {
			c.setCurSlab(ms, nil)
		}
		if ms.count == 0 {
			c.deleteStream(victimID)
			if c.used > c.budget && c.budget < warmCacheThreshold {
				c.compactActive()
				c.compactMap()
			}
			continue
		}
		if c.budget < 64<<10 || ms.count*4 <= ms.ringCap {
			minCap := 1
			if c.budget >= 64<<10 {
				minCap = defaultIdleRingCap
			}
			if target := max(nextPow2(ms.count), minCap); target < ms.ringCap {
				c.setRingCap(ms, target)
			}
		}
	}
	if len(c.streams) == 0 {
		c.drainFreeSlabs()
	}
	if c.used > c.budget || len(c.streams) == 0 {
		c.compactActive()
		c.compactMap()
	} else {
		c.maybeCompactTables()
	}
}

func (c *modelEntryCache) streamBounds(stream uint64) (lo, hi uint64, count int) {
	for el := c.ll.Front(); el != nil; el = el.Next() {
		me := el.Value.(*modelEnt)
		if me.key.stream != stream {
			continue
		}
		if count == 0 || me.key.idx < lo {
			lo = me.key.idx
		}
		if count == 0 || me.key.idx > hi {
			hi = me.key.idx
		}
		count++
	}
	return lo, hi, count
}

func (c *modelEntryCache) put(stream uint64, ents []Entry) {
	c.putInternal(stream, ents, nil)
}

func (c *modelEntryCache) putPreDetached(stream uint64, ents []Entry, preSlabs []*modelSlab) {
	c.putInternal(stream, ents, preSlabs)
}

func (c *modelEntryCache) putInternal(stream uint64, ents []Entry, preSlabs []*modelSlab) {
	if len(ents) == 0 || c.budget <= 0 {
		return
	}
	prevActive := c.activeCount()
	if batchCacheCost(ents, c.budget) > cacheAdmitLimit(c.budget) {
		if c.streams[stream] != nil {
			c.drainStreamEntries(stream)
			c.reconcileStream(stream, prevActive)
			c.enforceBudget()
		}
		return
	}
	ms := c.streams[stream]
	if ms == nil {
		ms = &modelCacheStream{}
		c.streams[stream] = ms
		c.used += streamCacheBytes
		if len(c.streams) > c.mapPeak {
			c.used += int64(len(c.streams)-c.mapPeak) * streamMapSlotBytes
			c.mapPeak = len(c.streams)
		}
		c.trimWarmRings()
	}
	if lo, _, cnt := c.streamBounds(stream); cnt > 0 && (ents[0].Index < lo || ents[0].Index-lo != uint64(cnt)) {
		c.drainStreamEntries(stream)
		if ms.curSlab != nil && ms.curSlab.usedLen == ms.curSlab.capBytes {
			c.setCurSlab(ms, nil)
		}
		minCap := max(nextPow2(len(ents)), c.baseIdleRingCap())
		if ms.ringCap > minCap {
			c.setRingCap(ms, minCap)
		}
	}
	if isContigEntries(ents) {
		if wantN := ms.count + len(ents); wantN > ms.ringCap {
			minCap := max(c.baseIdleRingCap(), 1)
			c.setRingCap(ms, max(nextPow2(wantN), minCap))
		}
	}

	chunkLim := streamSlabChunkCap(c.budget)
	slabBytes := 0
	if preSlabs == nil {
		for i := range ents {
			slabBytes += len(ents[i].Payload)
		}
	}
	useCurSlab := preSlabs == nil && slabBytes > 0 && chunkLim > 0 && slabBytes <= inlineCacheSlabLimit
	if useCurSlab {
		if ms.curSlab == nil || ms.curSlab.capBytes-ms.curSlab.usedLen < slabBytes {
			prevCap := ms.slabGrowCap
			if ms.curSlab != nil && ms.curSlab.capBytes > prevCap {
				prevCap = ms.curSlab.capBytes
			}
			nextCap := min(max(prevCap*2, 512), chunkLim)
			nextCap = max(nextCap, max(nextPow2(slabBytes), slabBytes))
			nextCap = min(nextCap, chunkLim)
			nextCap = max(nextCap, slabBytes)
			ms.slabGrowCap = min(nextCap, chunkLim)
			c.setCurSlab(ms, c.newSlab(nextCap))
		}
		ms.curSlab.usedLen += slabBytes
	}

	var (
		chunkSlab *modelSlab
		chunkEnd  int
	)
	for i, e := range ents {
		if lo, _, cnt := c.streamBounds(stream); cnt > 0 && (e.Index < lo || e.Index-lo != uint64(cnt)) {
			c.drainStreamEntries(stream)
		}
		var slotSlab *modelSlab
		if preSlabs != nil {
			slotSlab = preSlabs[i]
		} else if useCurSlab {
			if len(e.Payload) > 0 {
				slotSlab = ms.curSlab
			}
		} else if slabBytes > 0 {
			if n := len(e.Payload); n > 0 {
				if chunkLim <= 0 || n > chunkLim {
					slotSlab = c.newSlab(n)
					slotSlab.usedLen = n
				} else {
					if i >= chunkEnd {
						run := n
						j := i + 1
						for j < len(ents) {
							if ents[j].Index != ents[j-1].Index+1 {
								break
							}
							nj := len(ents[j].Payload)
							if nj > 0 && run+nj > chunkLim {
								break
							}
							run += nj
							j++
						}
						chunkSlab = c.newSlab(run)
						chunkSlab.usedLen = run
						chunkEnd = j
					}
					slotSlab = chunkSlab
				}
			}
		}
		eCopy := Entry{Index: e.Index, Epoch: e.Epoch, Tag: e.Tag}
		if len(e.Payload) > 0 {
			eCopy.Payload = bytes.Clone(e.Payload)
		}
		if ms.count == ms.ringCap {
			minCap := max(c.baseIdleRingCap(), 1)
			c.setRingCap(ms, max(2*ms.ringCap, minCap))
		}
		c.retainSlab(slotSlab)
		k := cacheKey{stream, eCopy.Index}
		c.byKey[k] = c.ll.PushBack(&modelEnt{key: k, e: eCopy, slab: slotSlab})
		ms.count++
	}
	if ms.curSlab != nil && ms.curSlab.usedLen == ms.curSlab.capBytes {
		c.setCurSlab(ms, nil)
	}
	c.reconcileStream(stream, prevActive)
	c.enforceBudget()
}

func (c *modelEntryCache) clearWindow(stream uint64) {
	if c.budget <= 0 {
		return
	}
	if c.streams[stream] == nil {
		return
	}
	prevActive := c.activeCount()
	c.drainStreamEntries(stream)
	c.reconcileStream(stream, prevActive)
	c.enforceBudget()
}

func (c *modelEntryCache) get(stream, idx uint64) (Entry, bool) {
	el, ok := c.byKey[cacheKey{stream, idx}]
	if !ok {
		return Entry{}, false
	}
	return el.Value.(*modelEnt).e, true
}

func (c *modelEntryCache) dropRange(stream, lo, hi uint64) {
	if c.budget <= 0 {
		return
	}
	ms := c.streams[stream]
	if ms == nil || ms.count == 0 {
		return
	}
	wlo, whi, _ := c.streamBounds(stream)
	if hi < wlo || lo > whi {
		return
	}
	prevActive := c.activeCount()
	dropHi := hi
	if lo > wlo {
		dropHi = whi
	}
	for i := max(lo, wlo); i <= min(dropHi, whi); i++ {
		if el, ok := c.byKey[cacheKey{stream, i}]; ok {
			c.removeElem(el)
		}
	}
	c.reconcileStream(stream, prevActive)
	c.enforceBudget()
}

func (c *modelEntryCache) drop(stream uint64) {
	if c.budget <= 0 || c.streams[stream] == nil {
		return
	}
	c.deleteStream(stream)
	c.maybeCompactTables()
	c.enforceBudget()
}

// TestCacheGapPutRestartsWindow pins the replay-fill gap shape: the replay fold
// tolerates an index gap a later floor record legitimizes (a reclaimed middle
// segment), so put can see a forward jump with no pre-drop. The window must
// restart at the jump — never represent a hole — and release all dropped slot
// references cleanly.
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
	auditCacheRetainedBytes(t, c)
	c.put(1, ents(15, 20)) // reclaimed-segment jump: no drop preceded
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
	gotUsed := auditCacheRetainedBytes(t, c)
	fresh := newEntryCache(1 << 20)
	fresh.put(1, ents(15, 20))
	wantUsed := auditCacheRetainedBytes(t, fresh)
	if gotUsed != wantUsed {
		t.Fatalf("used %d after window restart, want fresh window charge %d", gotUsed, wantUsed)
	}
}

func packModelPreDetached(ents []Entry, arena **modelSlab, chunkCap int) []*modelSlab {
	slabsOut := make([]*modelSlab, 0, len(ents))
	slabBytes := 0
	for i := range ents {
		slabBytes += len(ents[i].Payload)
	}
	if slabBytes == 0 {
		for range ents {
			slabsOut = append(slabsOut, nil)
		}
		return slabsOut
	}
	if chunkCap <= 0 {
		for i := range ents {
			n := len(ents[i].Payload)
			if n == 0 {
				slabsOut = append(slabsOut, nil)
				continue
			}
			slabsOut = append(slabsOut, &modelSlab{capBytes: n, usedLen: n})
		}
		return slabsOut
	}
	if arena != nil && slabBytes <= inlineCacheSlabLimit {
		cur := *arena
		if cur == nil || cur.capBytes-cur.usedLen < slabBytes {
			alloc := max(chunkCap, slabBytes)
			cur = &modelSlab{capBytes: alloc}
			*arena = cur
		}
		cur.usedLen += slabBytes
		for i := range ents {
			if len(ents[i].Payload) == 0 {
				slabsOut = append(slabsOut, nil)
			} else {
				slabsOut = append(slabsOut, cur)
			}
		}
		return slabsOut
	}
	for i := 0; i < len(ents); {
		n0 := len(ents[i].Payload)
		if n0 == 0 {
			slabsOut = append(slabsOut, nil)
			i++
			continue
		}
		if n0 > chunkCap {
			slabsOut = append(slabsOut, &modelSlab{capBytes: n0, usedLen: n0})
			i++
			continue
		}
		runBytes := n0
		j := i + 1
		for j < len(ents) {
			nj := len(ents[j].Payload)
			if nj > 0 && runBytes+nj > chunkCap {
				break
			}
			runBytes += nj
			j++
		}
		sl := &modelSlab{capBytes: runBytes, usedLen: runBytes}
		for k := i; k < j; k++ {
			if len(ents[k].Payload) == 0 {
				slabsOut = append(slabsOut, nil)
			} else {
				slabsOut = append(slabsOut, sl)
			}
		}
		i = j
	}
	return slabsOut
}

// TestCacheRingEqualsGlobalFIFO drives the ring cache and the keyed-FIFO model
// through random caller-shaped operation sequences across disabled, tiny,
// small, and warm budgets and demands exact observational equality plus exact
// physical backing-capacity audit invariants after every step.
func TestCacheRingEqualsGlobalFIFO(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		budget := rapid.OneOf(
			rapid.Int64Range(0, 512),
			rapid.Int64Range(513, 8<<10),
			rapid.Int64Range(16<<10, 48<<10),
			rapid.Int64Range(64<<10, 256<<10),
		).Draw(rt, "budget")
		ring := newEntryCache(budget)
		model := newModelEntryCache(budget)
		streams := []uint64{1, 2, 7, 11}
		if rapid.Bool().Draw(rt, "manyStreams") {
			streams = make([]uint64, 24)
			for i := range streams {
				streams[i] = uint64(i + 1)
			}
		}
		last := map[uint64]uint64{}
		floor := map[uint64]uint64{}
		chunkCap := streamSlabChunkCap(budget)
		var sharedRingArena *cacheSlab
		var sharedModelArena *modelSlab

		mkEnts := func(lo uint64, cnt int) []Entry {
			ents := make([]Entry, cnt)
			for i := range ents {
				pl := rapid.OneOf(
					rapid.IntRange(0, 256),
					rapid.IntRange(257, 6<<10),
				).Draw(rt, "plen")
				ents[i] = Entry{
					Index:   lo + uint64(i),
					Epoch:   uint64(rapid.IntRange(1, 5).Draw(rt, "epoch")),
					Payload: bytes.Repeat([]byte{byte(lo + uint64(i))}, pl),
				}
			}
			return ents
		}

		check := func(s uint64) {
			auditCacheRetainedBytes(rt, ring)
			if ring.used != model.used {
				rt.Fatalf("stream %d (budget=%d): ring.used=%d != model.used=%d", s, budget, ring.used, model.used)
			}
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
			if last[s] > 0 {
				lo := rapid.Uint64Range(1, last[s]).Draw(rt, "srlo")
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
			switch rapid.IntRange(0, 6).Draw(rt, "op") {
			case 0: // append (contiguous or with an internal replay-gap jump)
				lo := last[s] + 1
				cnt := rapid.OneOf(
					rapid.IntRange(1, 4),
					rapid.IntRange(9, 20),
				).Draw(rt, "cnt")
				ents := mkEnts(lo, cnt)
				if cnt >= 2 && rapid.IntRange(0, 6).Draw(rt, "gap") == 0 {
					jump := uint64(rapid.IntRange(2, 5).Draw(rt, "jump"))
					for k := cnt / 2; k < cnt; k++ {
						ents[k].Index += jump
					}
				}
				ring.put(s, ents)
				model.put(s, ents)
				last[s] = ents[len(ents)-1].Index
			case 1: // rewind: pre-drop superseded suffix, re-put
				if last[s] <= floor[s] {
					continue
				}
				lo := rapid.Uint64Range(floor[s]+1, last[s]).Draw(rt, "rwlo")
				ring.dropRange(s, lo, last[s])
				model.dropRange(s, lo, last[s])
				cnt := rapid.IntRange(1, 3).Draw(rt, "rwcnt")
				ents := mkEnts(lo, cnt)
				ring.put(s, ents)
				model.put(s, ents)
				last[s] = lo + uint64(cnt) - 1
			case 2: // floor raise: prefix drop (empties window when nf == last)
				if last[s] <= floor[s] {
					continue
				}
				nf := rapid.Uint64Range(floor[s], last[s]).Draw(rt, "floor")
				ring.dropRange(s, floor[s]+1, nf)
				model.dropRange(s, floor[s]+1, nf)
				floor[s] = nf
			case 3: // full live-window drop without stream removal
				ring.dropRange(s, floor[s]+1, last[s])
				model.dropRange(s, floor[s]+1, last[s])
				last[s], floor[s] = 0, 0
			case 4: // stream removal (drop)
				ring.drop(s)
				model.drop(s)
				last[s], floor[s] = 0, 0
			case 5: // clearWindow (retaining reusable container)
				ring.clearWindow(s)
				model.clearWindow(s)
			case 6: // putPreDetached (sharing non-poolable replay arena across ops)
				lo := last[s] + 1
				cnt := rapid.IntRange(1, 4).Draw(rt, "pdcnt")
				ents := mkEnts(lo, cnt)
				ringEnts := append([]Entry(nil), ents...)
				ringSlabs := packDetachedPayloads(ringEnts, nil, &sharedRingArena, chunkCap)
				modelSlabs := packModelPreDetached(ents, &sharedModelArena, chunkCap)
				ring.putPreDetached(s, ringEnts, ringSlabs)
				model.putPreDetached(s, ents, modelSlabs)
				last[s] = ents[len(ents)-1].Index
			}
			check(s)
		}
		for _, s := range streams {
			check(s)
		}
	})
}

// A floor raise that empties the window on a warm-budgeted cache keeps the
// stream's reusable container and ring, charges that reusable backing capacity
// honestly in used, refills at 0 allocs/op, evicts idle containers before live
// peer entries under budget pressure, and releases everything to 0 on drop.
func TestCacheFloorDropKeepsContainer(t *testing.T) {
	c := newEntryCache(1 << 20)
	ents := []Entry{{Index: 1, Epoch: 1, Payload: []byte{1}}, {Index: 2, Epoch: 1, Payload: []byte{2}}}
	c.put(1, ents)
	sc := c.streams[1]
	auditCacheRetainedBytes(t, c)

	c.dropRange(1, 1, 2) // floor raise over the whole window
	kept := c.streams[1]
	usedIdle := auditCacheRetainedBytes(t, c)
	if kept != sc {
		t.Fatal("floor drop discarded the hot stream's reusable container")
	}
	wantIdleMin := streamCacheBytes + streamMapSlotBytes + int64(defaultIdleRingCap)*cacheSlotBytes
	if usedIdle < wantIdleMin {
		t.Fatalf("emptied reusable container under-charged: used=%d, want >= %d", usedIdle, wantIdleMin)
	}

	// Refilling within the warm ring and bump slab performs zero allocations.
	allocs := exactAllocsPerOp(50, func() {
		c.put(1, ents)
		c.dropRange(1, 1, 2)
	})
	if allocs != 0 {
		t.Fatalf("warm floor-drop refill allocated %.4f Mallocs/op, want 0", allocs)
	}
	c.put(1, ents)
	if _, ok := c.get(1, 2); !ok {
		t.Fatal("refill after floor drop missed")
	}
	auditCacheRetainedBytes(t, c)

	// Idle container eviction precedes live peer eviction when budget fills:
	// fill peer streams until remaining budget headroom is smaller than one
	// new empty-payload stream container (624 B), so admitting one more stream
	// is satisfied purely by evicting stream 10's idle container while leaving
	// oldest live stream 20 resident.
	const tightBudget = 32 << 10
	ct := newEntryCache(tightBudget)
	ct.put(10, []Entry{{Index: 1, Epoch: 1, Payload: bytes.Repeat([]byte{0xaa}, 256)}})
	ct.dropRange(10, 1, 1) // stream 10 is now idle (n == 0)
	if ct.streams[10] == nil {
		t.Fatal("expected stream 10 idle container before pressure")
	}
	ct.put(20, []Entry{{Index: 1, Epoch: 1, Payload: bytes.Repeat([]byte{0xbb}, 256)}}) // stream 20 is oldest live
	for s := uint64(21); s <= 80 && ct.streams[10] != nil; s++ {
		ct.put(s, []Entry{{Index: 1, Epoch: 1}})
		auditCacheRetainedBytes(t, ct)
	}
	if ct.streams[10] != nil {
		t.Fatal("expected budget pressure to evict idle stream 10 container")
	}
	if _, ok := ct.get(20, 1); !ok {
		t.Fatal("live peer stream 20 was evicted before or alongside idle container")
	}

	// Pooled free cacheSlab headers are reclaimed before live entries when
	// budget fills with zero idle stream containers.
	cf := newEntryCache(tightBudget)
	cf.put(20, []Entry{{Index: 1, Epoch: 1, Payload: bytes.Repeat([]byte{0xcc}, 512)}})
	var big10 []Entry
	for i := uint64(1); i <= 16; i++ {
		big10 = append(big10, Entry{Index: i, Epoch: 1, Payload: bytes.Repeat([]byte{0xdd}, 1024)})
	}
	cf.put(10, big10)
	cf.drop(10)
	freeBefore := cf.nFreeSlabs
	if freeBefore < 8 {
		t.Fatalf("expected >= 8 pooled free slabs after dropping multi-chunk stream, got %d", freeBefore)
	}
	for s := uint64(21); s <= 90 && cf.nFreeSlabs == freeBefore; s++ {
		cf.put(s, []Entry{{Index: 1, Epoch: 1}})
		auditCacheRetainedBytes(t, cf)
	}
	if cf.nFreeSlabs >= freeBefore {
		t.Fatalf("expected budget pressure to pop freeSlabs (%d -> %d)", freeBefore, cf.nFreeSlabs)
	}
	if _, ok := cf.get(20, 1); !ok {
		t.Fatal("live peer stream 20 was evicted instead of reclaiming pooled freeSlabs")
	}

	// Removal drops the container and resets retained bytes to 0.
	c.drop(1)
	_, still := c.streams[1]
	usedAfterDrop := auditCacheRetainedBytes(t, c)
	if still || usedAfterDrop != 0 {
		t.Fatalf("drop left container=%v used=%d", still, usedAfterDrop)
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
			auditCacheRetainedBytes(t, st.ix.cache)
			scansMid := st.Metrics().ColdScans
			if s1Mid, merr := st.Entries(1, 1, 17, math.MaxInt64); merr != nil || len(s1Mid) != 16 || st.Metrics().ColdScans != scansMid {
				t.Fatalf("256 KiB batch evicted peer stream 1 (err=%v len=%d coldDelta=%d)", merr, len(s1Mid), st.Metrics().ColdScans-scansMid)
			}

			// Append 10 x 2 MiB batches (~20.25 MiB in segment 1), then an 18 MiB
			// single record (rotates into segment 2), then a second 18 MiB single
			// record (rotates into active segment 3, sealing segment 2 with an
			// >16 MiB single record).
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

			scansBefore := st.Metrics().ColdScans
			s1Ents, err := st.Entries(1, 1, 17, math.MaxInt64)
			if err != nil || len(s1Ents) != 16 {
				t.Fatalf("Entries(1) = (%d, %v), want 16", len(s1Ents), err)
			}
			if gotScans := st.Metrics().ColdScans; gotScans != scansBefore {
				t.Fatalf("peer stream 1 went cold (%d scans): oversized batches on stream 2 wiped peer cache", gotScans-scansBefore)
			}

			if err := st.Append(2, []Entry{ent(15, 1, []byte("small-tail"))}, nil, Durable); err != nil {
				t.Fatalf("s2 tail: %v", err)
			}
			if wlo, whi, ok := st.ix.cache.window(2); !ok || wlo != 15 || whi != 15 {
				t.Fatalf("stream 2 cache window = [%d, %d] ok=%v, want [15, 15]", wlo, whi, ok)
			}
			auditCacheRetainedBytes(t, st.ix.cache)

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

			st2, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			auditCacheRetainedBytes(t, st2.ix.cache)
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
// admit already-compacted [3..5] into entryCache or trigger dropRange's
// back-evict branch on a subsequent SetFloor(6).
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
	auditCacheRetainedBytes(t, st.ix.cache)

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
	auditCacheRetainedBytes(t, st.ix.cache)

	if err := st.SetFloor(1, 6, nil); err != nil {
		t.Fatalf("setfloor 6: %v", err)
	}
	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != 7 || whi != 10 {
		t.Fatalf("window after SetFloor(6) = [%d, %d] ok=%v, want [7, 10]", wlo, whi, ok)
	}
	auditCacheRetainedBytes(t, st.ix.cache)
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

// The cache honors its hard retained-capacity byte budget: with a small budget
// the head of the log is evicted (reads fall through to the cold path and stay
// correct) while retained backing capacity never exceeds the budget.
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
	used := auditCacheRetainedBytes(t, c)
	m := st.Metrics()
	if m.CacheBytes != used || m.CacheBytes > m.CacheBudget {
		t.Fatalf("Metrics cache %d/%d disagrees with audited %d", m.CacheBytes, m.CacheBudget, used)
	}
	if _, ok := c.get(1, 1); ok {
		t.Fatalf("head entry survived a full budget of newer insertions")
	}
	if _, ok := c.get(1, n); !ok {
		t.Fatalf("tail entry not resident")
	}
	es, err := st.Entries(1, 1, 9, math.MaxInt64)
	if err != nil || len(es) != 8 || es[0].Payload[0] != 1 {
		t.Fatalf("cold fallback for evicted head: %d entries, err %v", len(es), err)
	}

	usedBefore := auditCacheRetainedBytes(t, c)
	if err := st.Append(1, []Entry{ent(50, 2, []byte{9})}, cellOf(2, 1, 50), Durable); err != nil {
		t.Fatalf("rewind: %v", err)
	}
	usedAfter := auditCacheRetainedBytes(t, c)
	if usedAfter >= usedBefore {
		t.Fatalf("rewind did not reclaim superseded budget: %d -> %d", usedBefore, usedAfter)
	}
}

func assertPointerFreeType(t *testing.T, typ reflect.Type) {
	t.Helper()
	switch typ.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		return
	case reflect.Array:
		assertPointerFreeType(t, typ.Elem())
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			assertPointerFreeType(t, typ.Field(i).Type)
		}
	default:
		t.Fatalf("type %v contains GC-scanned kind %v", typ, typ.Kind())
	}
}

// REQ-wal-metrics & REQ-wal-config-scale-free: Options.CacheBytes is a hard
// store-wide retained-capacity ceiling across single-survivor batch slabs,
// emptied multi-thousand-slot rings, shared replay arenas, tiny budgets, many
// idle streams, and concurrent lock-free index.mu.RLock readers.
func TestCacheRetainedCapacityRegimes(t *testing.T) {
	if got := unsafe.Sizeof(segOp{}); got != 72 {
		t.Fatalf("sizeof(segOp) = %d, want 72", got)
	}
	assertPointerFreeType(t, reflect.TypeFor[segOp]())

	t.Run("slab-1MiB-batch-single-survivor-64-streams", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{
			SegmentSize: 16 << 20,
			CacheBytes:  16 << 20,
			PoolDepth:   2,
		}))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		runtime.GC()
		runtime.GC()
		var memBase runtime.MemStats
		runtime.ReadMemStats(&memBase)

		pay8k := make([]byte, 8<<10)
		batch := make([]Entry, 128) // 128 * 8 KiB = 1 MiB per stream (64 MiB total written)
		for s := uint64(1); s <= 64; s++ {
			for i := range batch {
				pay8k[0] = byte(s)
				pay8k[1] = byte(i + 1)
				batch[i] = Entry{Index: uint64(i + 1), Epoch: 1, Payload: pay8k}
			}
			if err := st.Append(s, batch, nil, Durable); err != nil {
				t.Fatalf("append s=%d: %v", s, err)
			}
			if err := st.SetFloor(s, 127, nil); err != nil {
				t.Fatalf("setfloor s=%d: %v", s, err)
			}
			used := auditCacheRetainedBytes(t, st.ix.cache)
			if m := st.Metrics(); m.CacheBytes != used || m.CacheBytes > 16<<20 {
				t.Fatalf("stream %d Metrics().CacheBytes=%d audited=%d budget=%d", s, m.CacheBytes, used, m.CacheBudget)
			}
		}

		// All 64 surviving 8 KiB tail entries fit inside 64 * 64 KiB (~4.1 MiB << 16 MiB)
		// and serve 100% hot without pinning 64 MiB of uncompacted 1 MiB batch slabs.
		used := auditCacheRetainedBytes(t, st.ix.cache)
		if used > 5<<20 {
			t.Fatalf("64 single-survivor 8 KiB entries retained %d bytes, want <= 5 MiB", used)
		}
		scans0 := st.Metrics().ColdScans
		for s := uint64(1); s <= 64; s++ {
			es, err := st.Entries(s, 128, 129, math.MaxInt64)
			if err != nil || len(es) != 1 || es[0].Payload[0] != byte(s) || es[0].Payload[1] != 128 {
				t.Fatalf("Entries(s=%d, 128) = (%d, %v)", s, len(es), err)
			}
		}
		if got := st.Metrics().ColdScans - scans0; got != 0 {
			t.Fatalf("expected 0 cold scans for 64 hot survivors, got %d", got)
		}

		runtime.GC()
		runtime.GC()
		var memAfter runtime.MemStats
		runtime.ReadMemStats(&memAfter)
		var heapDelta int64
		if memAfter.HeapAlloc > memBase.HeapAlloc {
			heapDelta = int64(memAfter.HeapAlloc - memBase.HeapAlloc)
		}
		if heapDelta > 16<<20 {
			t.Fatalf("live HeapAlloc delta %d bytes (> 16 MiB) indicates uncollected compacted payload slabs", heapDelta)
		}
	})

	t.Run("empty-8192-slot-rings-64-streams", func(t *testing.T) {
		c := newEntryCache(8 << 20)
		batch := make([]Entry, 64)
		for s := uint64(1); s <= 64; s++ {
			for base := uint64(0); base < 4500; base += uint64(len(batch)) {
				for k := range batch {
					batch[k] = Entry{Index: base + uint64(k) + 1, Epoch: 1, Payload: []byte{byte(s)}}
				}
				c.put(s, batch)
			}
			// Ring reached 8,192 slots while holding 4,544 entries; now compact to empty.
			c.dropRange(s, 1, 5000)
			auditCacheRetainedBytes(t, c)
		}
		used := auditCacheRetainedBytes(t, c)
		if used > 128<<10 {
			t.Fatalf("64 emptied large rings retained %d bytes, want <= 128 KiB", used)
		}
	})

	t.Run("replay-shared-arenas-and-tiny-budgets", func(t *testing.T) {
		dir := testStoreDir(t)
		baseOpts := testOptions(Options{SegmentSize: 32 << 10, CacheBytes: 512 << 10})
		st, err := Open(context.Background(), dir, baseOpts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		// Interleave 8 streams across >= 4 sealed segments + active segment with
		// small arena-packed records, multi-entry batches, floors, installs, and
		// stream removal + recreation from index 1.
		nextIdx := make([]uint64, 9)
		for s := uint64(1); s <= 8; s++ {
			nextIdx[s] = 1
		}
		for round := 1; round <= 24; round++ {
			for s := uint64(1); s <= 8; s++ {
				idx := nextIdx[s]
				nextIdx[s]++
				pl := bytes.Repeat([]byte{byte(s*17 + idx)}, 96+(round*19)%300)
				if err := st.Append(s, []Entry{ent(idx, 1, pl)}, cellOf(1, s, idx), Durable); err != nil {
					t.Fatalf("append r=%d s=%d: %v", round, s, err)
				}
			}
			if round == 12 {
				for s := uint64(1); s <= 4; s++ {
					if err := st.SetFloor(s, 10, []byte("f10")); err != nil {
						t.Fatal(err)
					}
				}
				if err := st.Remove(8); err != nil {
					t.Fatal(err)
				}
				nextIdx[8] = 1
			}
		}
		if err := st.Install(7, 40, 2, []byte("inst40")); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(7, []Entry{ent(41, 2, bytes.Repeat([]byte{0x77}, 512))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		for _, budget := range []int64{-1, 1, 64, 240, 1100, 16 << 10, 128 << 10, 1 << 20} {
			st2, err := Open(context.Background(), dir, testOptions(Options{
				SegmentSize: 32 << 10,
				CacheBytes:  budget,
			}))
			if err != nil {
				t.Fatalf("reopen budget=%d: %v", budget, err)
			}
			used := auditCacheRetainedBytes(t, st2.ix.cache)
			m := st2.Metrics()
			if m.CacheBytes != used || m.CacheBytes > m.CacheBudget {
				_ = st2.Close()
				t.Fatalf("reopen budget=%d Metrics=%d/%d audited=%d", budget, m.CacheBytes, m.CacheBudget, used)
			}
			// Verify hot/cold reads remain intact under every budget.
			ents1, err := st2.Entries(1, 11, 25, math.MaxInt64)
			if err != nil || len(ents1) != 14 {
				_ = st2.Close()
				t.Fatalf("budget=%d Entries(1, 11, 25) = (%d, %v)", budget, len(ents1), err)
			}
			if err := st2.Close(); err != nil {
				t.Fatalf("close budget=%d: %v", budget, err)
			}
		}
	})

	t.Run("many-idle-streams-and-concurrent-lockfree-readers", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{
			SegmentSize: 1 << 20,
			CacheBytes:  64 << 10,
		}))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		for s := uint64(1); s <= 8; s++ {
			var seed []Entry
			for i := uint64(1); i <= 16; i++ {
				seed = append(seed, ent(i, 3, []byte(fmt.Sprintf("hot-%d-%d", s, i))))
			}
			if err := st.Append(s, seed, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}

		stop := make(chan struct{})
		var rwg sync.WaitGroup
		var readErr atomic.Pointer[error]
		for r := uint64(1); r <= 8; r++ {
			rwg.Add(1)
			go func(stream uint64) {
				defer rwg.Done()
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					idx := uint64(i%16) + 1
					ep, err := st.Epoch(stream, idx)
					if err != nil || ep != 3 {
						e := fmt.Errorf("Epoch(%d,%d)=(%d,%v)", stream, idx, ep, err)
						readErr.CompareAndSwap(nil, &e)
						return
					}
					es, err := st.Entries(stream, idx, min(idx+4, 17), math.MaxInt64)
					if err != nil || len(es) == 0 {
						e := fmt.Errorf("Entries(%d,%d)=(%d,%v)", stream, idx, len(es), err)
						readErr.CompareAndSwap(nil, &e)
						return
					}
					m := st.Metrics()
					if m.CacheBytes < 0 || m.CacheBytes > m.CacheBudget {
						e := fmt.Errorf("Metrics cache %d > %d", m.CacheBytes, m.CacheBudget)
						readErr.CompareAndSwap(nil, &e)
						return
					}
				}
			}(r)
		}

		// Churn 256 transient streams through Append -> SetFloor (emptied idle)
		// while readers hammer Epoch, Entries, and Metrics concurrently.
		for s := uint64(100); s < 356; s++ {
			if err := st.Append(s, []Entry{
				ent(1, 1, bytes.Repeat([]byte{byte(s)}, 128)),
				ent(2, 1, bytes.Repeat([]byte{byte(s + 1)}, 128)),
			}, nil, Durable); err != nil {
				close(stop)
				rwg.Wait()
				t.Fatal(err)
			}
			if err := st.SetFloor(s, 2, nil); err != nil {
				close(stop)
				rwg.Wait()
				t.Fatal(err)
			}
		}

		close(stop)
		rwg.Wait()
		if ep := readErr.Load(); ep != nil {
			t.Fatal(*ep)
		}
		used := auditCacheRetainedBytes(t, st.ix.cache)
		if used > 64<<10 {
			t.Fatalf("audited cache %d > 64 KiB budget", used)
		}
	})
}

func exactAllocsPerOp(runs int, fn func()) float64 {
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for range runs {
		fn()
	}
	runtime.ReadMemStats(&m1)
	return float64(m1.Mallocs-m0.Mallocs) / float64(runs)
}

func TestCacheSharedPreDetachedArenaAndFreeSlabSaturation(t *testing.T) {
	// 1. Multi-sealed Open replay (nSealed >= 2) where scanSealed packs multiple
	// segOps into one shared non-poolable payArena and intervening rewind,
	// SetFloor, Install, and Remove operations drop payArena.refs 1 -> 0 before
	// subsequent segOps in the same payArena are admitted, followed by live
	// post-Open appends exercising freeSlabs without aliasing payArena.
	dir := testStoreDir(t)
	opts := testOptions(Options{SegmentSize: 32 << 10, CacheBytes: 16 << 20})
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Sealed segment 1: shared payArena records separated by 1 -> 0 ref drops.
	if err := st.Append(1, []Entry{ent(1, 1, []byte("old-1"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(1, []Entry{ent(1, 2, []byte("rewound-1"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFloor(1, 1, []byte("f1")); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(2, []Entry{ent(1, 1, []byte("drop-by-install"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Install(2, 5, 2, []byte("inst5")); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(3, []Entry{ent(1, 1, []byte("drop-by-remove"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(3); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(4, []Entry{ent(1, 1, []byte("survivor-seg1"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	// Force >= 2 sealed segments so Open takes parallel scanSealed + applyOp.
	pad := bytes.Repeat([]byte{0x42}, 8<<10)
	for i := uint64(2); i <= 12; i++ {
		if err := st.Append(4, []Entry{ent(i, 1, pad)}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	usedOpen := auditCacheRetainedBytes(t, st2.ix.cache)
	if m := st2.Metrics(); m.CacheBytes != usedOpen {
		t.Fatalf("post-reopen Metrics().CacheBytes=%d != audited %d", m.CacheBytes, usedOpen)
	}
	// Drive post-Open live appends + floor drops to exercise freeSlabs recycling.
	for i := uint64(2); i <= 20; i++ {
		if err := st2.Append(1, []Entry{ent(i, 2, bytes.Repeat([]byte{byte(i)}, 512))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := st2.SetFloor(1, 10, nil); err != nil {
		t.Fatal(err)
	}
	usedLive := auditCacheRetainedBytes(t, st2.ix.cache)
	if m := st2.Metrics(); m.CacheBytes != usedLive {
		t.Fatalf("post-live Metrics().CacheBytes=%d != audited %d", m.CacheBytes, usedLive)
	}
	es4, err := st2.Entries(4, 1, 2, math.MaxInt64)
	if err != nil || len(es4) != 1 || string(es4[0].Payload) != "survivor-seg1" {
		t.Fatalf("Entries(4, 1, 2) = (%+v, %v)", es4, err)
	}

	// 2. Non-contiguous index jump inside a single multi-KiB put and putPreDetached.
	cg := newEntryCache(16 << 20)
	mg := newModelEntryCache(16 << 20)
	gapBatch := []Entry{
		ent(1, 1, bytes.Repeat([]byte{0x11}, 3000)),
		ent(2, 1, bytes.Repeat([]byte{0x22}, 3000)),
		ent(7, 1, bytes.Repeat([]byte{0x77}, 3000)),
		ent(8, 1, bytes.Repeat([]byte{0x88}, 3000)),
	}
	cg.put(1, gapBatch)
	mg.put(1, gapBatch)
	if auditCacheRetainedBytes(t, cg) != mg.used {
		t.Fatalf("non-contiguous put used=%d != model=%d", cg.used, mg.used)
	}
	if wlo, whi, ok := cg.window(1); !ok || wlo != 7 || whi != 8 {
		t.Fatalf("non-contiguous put window=[%d,%d] ok=%v, want [7,8]", wlo, whi, ok)
	}

	var preArena *cacheSlab
	var modArena *modelSlab
	pdEnts := []Entry{
		ent(1, 1, []byte("pre-gap")),
		ent(9, 1, []byte("post-gap")),
	}
	pdRingEnts := append([]Entry(nil), pdEnts...)
	pdRingSlabs := packDetachedPayloads(pdRingEnts, nil, &preArena, 64<<10)
	pdModSlabs := packModelPreDetached(pdEnts, &modArena, 64<<10)
	cg.putPreDetached(2, pdRingEnts, pdRingSlabs)
	mg.putPreDetached(2, pdEnts, pdModSlabs)
	if auditCacheRetainedBytes(t, cg) != mg.used {
		t.Fatalf("non-contiguous putPreDetached used=%d != model=%d", cg.used, mg.used)
	}

	// 3. Saturate freeSlabs past maxFreeCacheSlabs (runs under -race as well):
	// hold 16 * 34 = 544 (> 512) slabs live simultaneously across streams 1..16,
	// then drop all 16 streams so releaseSlab exercises both pool admission and
	// saturation overflow.
	cs := newEntryCache(64 << 20)
	ms := newModelEntryCache(64 << 20)
	cs.put(99, []Entry{ent(1, 1, []byte("anchor"))})
	ms.put(99, []Entry{ent(1, 1, []byte("anchor"))})
	pay65k := bytes.Repeat([]byte{0xee}, 65<<10) // > maxStreamSlabCap -> 1 slab per entry
	satBatch := make([]Entry, 0, 34)
	for i := uint64(1); i <= 34; i++ {
		satBatch = append(satBatch, ent(i, 1, pay65k))
	}
	for s := uint64(1); s <= 16; s++ {
		cs.put(s, satBatch)
		ms.put(s, satBatch)
	}
	for s := uint64(1); s <= 16; s++ {
		cs.drop(s)
		ms.drop(s)
	}
	if cs.nFreeSlabs != maxFreeCacheSlabs {
		t.Fatalf("nFreeSlabs = %d, want saturation at %d", cs.nFreeSlabs, maxFreeCacheSlabs)
	}
	if auditCacheRetainedBytes(t, cs) != ms.used {
		t.Fatalf("saturated freeSlabs used=%d != model=%d", cs.used, ms.used)
	}
	cs.drop(99)
	ms.drop(99)
	if auditCacheRetainedBytes(t, cs) != 0 || ms.used != 0 {
		t.Fatalf("empty cache after saturation retained cs=%d ms=%d", cs.used, ms.used)
	}

	// 4. Crossing 512 -> 513 -> 600 active streams under tight budget keeps
	// c.active power-of-two without compactActive expansion or table thrashing.
	const boundary512Budget = 330_900
	cb512 := newEntryCache(boundary512Budget)
	mb512 := newModelEntryCache(boundary512Budget)
	for s := uint64(1); s <= 520; s++ {
		e := []Entry{{Index: 1, Epoch: 1}}
		cb512.put(s, e)
		mb512.put(s, e)
		if s >= 510 {
			if auditCacheRetainedBytes(t, cb512) != mb512.used {
				t.Fatalf("stream %d active-512 boundary used=%d != model=%d", s, cb512.used, mb512.used)
			}
		}
	}
	nextS := uint64(521)
	var oneEnt [1]Entry
	oneEnt[0] = Entry{Index: 1, Epoch: 1}
	if !raceEnabled {
		// Only &streamCache{} + 8-slot ring + SwissTable group splits (< 1/op),
		// never rebuilding the 512-entry map or 1024-slot active slice per op.
		got := exactAllocsPerOp(80, func() {
			cb512.put(nextS, oneEnt[:])
			nextS++
		})
		if got > 3.5 {
			t.Fatalf("active-512 steady-state churn allocated %.2f Mallocs/op, want <= 3.5", got)
		}
		for s := uint64(521); s < nextS; s++ {
			mb512.put(s, oneEnt[:])
		}
	} else {
		for s := uint64(521); s <= 600; s++ {
			cb512.put(s, oneEnt[:])
			mb512.put(s, oneEnt[:])
		}
	}
	if auditCacheRetainedBytes(t, cb512) != mb512.used {
		t.Fatalf("post-600 active-512 boundary used=%d != model=%d", cb512.used, mb512.used)
	}
	if cap(cb512.active) != 1024 {
		t.Fatalf("cap(cb512.active) = %d after 600 active streams, want 1024", cap(cb512.active))
	}
}

func TestCacheSteadyStateAppendZeroAllocs(t *testing.T) {
	if streamCacheBytes != 96 {
		t.Fatalf("sizeof(streamCache) = %d, want 96", streamCacheBytes)
	}
	if cacheSlabBytes != 32 {
		t.Fatalf("sizeof(cacheSlab) = %d, want 32", cacheSlabBytes)
	}
	if raceEnabled {
		t.Skip("exact Mallocs assertions require non-race build")
	}

	// 1. Steady-state 512B and 4KiB single-entry appends — both within budget
	// and when 100% cache-full (continuous FIFO eviction on every append, where
	// victim == appending stream) — must remember exponential curSlab doubling
	// across exact fills, preserve active curSlab bump cursors while referenced
	// by live slots (refs > 1), and recycle cacheSlab headers.
	for _, tc := range []struct {
		paySize  int
		maxAlloc float64
	}{
		{512, 0.02},
		{4 << 10, 0.08},
	} {
		c := newEntryCache(1 << 20)
		pay := bytes.Repeat([]byte{0x5a}, tc.paySize)
		var entBuf [1]Entry
		entBuf[0] = Entry{Epoch: 1, Payload: pay}
		next := uint64(1)
		// Fill the entire 1 MiB budget (> 2048 * 512B / > 256 * 4KiB) so every
		// subsequent append triggers enforceBudget() FIFO eviction.
		warmCount := (1 << 20) / tc.paySize
		for range warmCount + 64 {
			entBuf[0].Index = next
			next++
			c.put(1, entBuf[:])
		}
		auditCacheRetainedBytes(t, c)
		if _, ok := c.get(1, 1); ok {
			t.Fatalf("paySize=%d expected head entry 1 evicted once 1 MiB cache is full", tc.paySize)
		}

		allocs := exactAllocsPerOp(512, func() {
			entBuf[0].Index = next
			next++
			c.put(1, entBuf[:])
		})
		auditCacheRetainedBytes(t, c)
		if allocs > tc.maxAlloc {
			t.Fatalf("paySize=%d cache-full steady-state put allocated %.4f Mallocs/op, want <= %.2f", tc.paySize, allocs, tc.maxAlloc)
		}
	}

	// 2. Steady-state 64x512B (32 KiB) multi-entry batch appends with periodic
	// full-window SetFloor compaction must pack inline without slice-copy
	// scratch, recycle cacheSlab headers, and retain the warm ring within budget
	// (exact ~1.000 Mallocs/op for the single 32 KiB payload backing slice).
	cb := newEntryCache(16 << 20)
	pay512 := bytes.Repeat([]byte{0xa5}, 512)
	batch := make([]Entry, 64)
	next := uint64(1)
	stepBatch := func() {
		for j := range batch {
			batch[j] = Entry{Index: next, Epoch: 1, Payload: pay512}
			next++
		}
		cb.put(1, batch)
	}
	for range 600 {
		stepBatch()
	}
	cb.dropRange(1, 1, next-1)
	auditCacheRetainedBytes(t, cb)
	if got := len(cb.streams[1].slots); got < 16384 {
		t.Fatalf("warm single-stream ring shrank to %d slots across full-window floor drop, want >= 16384", got)
	}

	var iter int
	batchAllocs := exactAllocsPerOp(512, func() {
		iter++
		if iter%128 == 0 {
			cb.dropRange(1, 1, next-1)
		}
		stepBatch()
	})
	auditCacheRetainedBytes(t, cb)
	if batchAllocs > 1.02 {
		t.Fatalf("64x512B batch put allocated %.4f Mallocs/op, want <= 1.02", batchAllocs)
	}

	// 3. Active-segment Scrub oversize probe reuses scrubBuf without escaping a
	// per-pass 1-byte buffer (exact 4.00 stdlib OpenFile allocations for 1 segment).
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, Options{
		SegmentSize:   64 << 10,
		UnsafeNoFsync: true,
		FS:            OSFS(),
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Append(1, []Entry{ent(1, 1, pay512)}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := st.Scrub(context.Background()); err != nil {
		t.Fatalf("warm scrub: %v", err)
	}
	scrubAllocs := exactAllocsPerOp(20, func() {
		if _, err := st.Scrub(context.Background()); err != nil {
			t.Fatalf("scrub: %v", err)
		}
	})
	if scrubAllocs > 4.05 {
		t.Fatalf("warm single-segment Scrub allocated %.2f Mallocs/op, want <= 4.05", scrubAllocs)
	}
}
