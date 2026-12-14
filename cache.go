package wal

import (
	"math"
	"math/bits"
	"sync/atomic"
	"unsafe"
)

// entryCache is the hard-budgeted store-wide cache of recently appended
// entries — the hot tail a replication or subscription consumer reads back
// immediately.
//
// Concurrency: callers synchronize reads (get, window, serveRangeInto) under a
// shared lock and mutations (put, putPreDetached, clearWindow, dropRange, drop)
// under an exclusive lock — provided in Store by index.mu — so concurrent hot
// Epoch and Entries readers execute completely lock-free inside entryCache
// without contending on a cache-global mutex. Store.Metrics reads the current
// retained byte charge lock-free via usedAtomic.
//
// Residency & eviction: a stream's resident set is always one contiguous
// suffix ending at the stream's last index (appends are gap-checked, rewinds
// pre-drop the superseded suffix before re-putting, floor raises drop a
// prefix, eviction pops the oldest, and oversized batches clear only that
// stream's prior window), so each stream keeps a power-of-two circular ring
// window. Eviction is global FIFO from the oldest insertion across streams
// (each put batch takes a monotone insertion stamp, and the victim is the
// stream whose window front carries the minimum stamp), preceded by reclaiming
// idle reusable containers and unreferenced bump slabs so empty rings never
// crowd out live tail entries. Cold scans never fill the cache.
//
// Retained-capacity accounting: Options.CacheBytes caps the cache's total
// retained storage after every mutation, and Metrics().CacheBytes reports that
// exact charge. Every cache-controlled allocation is counted at its full
// backing capacity once: reference-counted payload slabs (cap(buf) + header
// while referenced by at least one live slot or active bump cursor; when refs
// reaches zero, buf is released immediately and up to maxFreeCacheSlabs
// recycled 32-byte headers remain charged in freeSlabs until reused or drained
// under budget pressure), full ring backing slices
// (cap(slots) * sizeof(cacheSlot), including unused slots and shrinking when
// sparse or emptied), per-stream container structs (active and idle reusable
// containers alike), min-heap slice capacity, and stream-map slot peak.
type entryCache struct {
	budget       int64
	used         int64
	usedAtomic   atomic.Int64
	clock        uint64 // monotone insertion stamp, one per put batch
	streams      map[uint64]*streamCache
	mapPeak      int            // peak len(streams) since creation or last map compaction
	active       []*streamCache // min-heap of non-empty streams ordered by sc.at(0).stamp
	idleHead     *streamCache   // oldest emptied container kept warm for reuse
	idleTail     *streamCache   // newest emptied container kept warm for reuse
	freeSlabs    [maxFreeCacheSlabs]*cacheSlab
	nFreeSlabs   int
	initSlabs    [64]cacheSlab
	initSlabUsed int
}

// cacheSlab is a reference-counted write-once payload backing allocation. Its
// full capacity (sizeof(cacheSlab) + cap(buf)) is charged to entryCache.used
// while refs > 0 (one ref per resident cacheSlot pointing into buf, plus one
// ref while pinned as a streamCache.curSlab bump cursor) and uncharged when
// refs drops to 0. Slabs allocated inside entryCache (poolable == true) recycle
// their 32-byte struct header through entryCache.freeSlabs once refs reaches 0;
// pre-detached replay slabs (poolable == false) may be shared across pending
// replay operations before admission and therefore never zero buf or enter
// freeSlabs on intermediate 1 -> 0 transitions.
type cacheSlab struct {
	buf      []byte
	refs     int32
	poolable bool
}

// cacheSlot is one resident entry in a streamCache ring, paired with the
// reference-counted payload slab backing e.Payload (nil when len(e.Payload)==0)
// and the insertion stamp of the put batch that admitted it.
type cacheSlot struct {
	e     Entry
	slab  *cacheSlab
	stamp uint64
}

// streamCache is one stream's resident window: the contiguous index range
// [base, base+n) in a wrap-around power-of-two ring. Contiguity is structural
// — a hole is unrepresentable, and any drop intersecting the middle over-drops
// to the window's end instead (safe because the cache is read-transparent and
// dropped entries cold-read from segments).
type streamCache struct {
	stream      uint64
	base        uint64
	head        int
	n           int
	heapIdx     int // index in entryCache.active, or -1 when n == 0
	idlePrev    *streamCache
	idleNext    *streamCache
	slots       []cacheSlot // ring storage (len == cap, 0 or a power of two)
	curSlab     *cacheSlab  // optional write-once bump slab for small live appends
	slabGrowCap uint32      // sticky doubling cursor for curSlab across exact fills
	onIdle      bool
}

const (
	inlineCacheSlabLimit = 4 << 10
	maxStreamSlabCap     = 64 << 10
	defaultIdleRingCap   = 8
	warmCacheThreshold   = 16 << 10
	maxFreeCacheSlabs    = 512

	ptrBytes           = int64(unsafe.Sizeof((*streamCache)(nil)))
	streamCacheBytes   = int64(unsafe.Sizeof(streamCache{}))
	cacheSlotBytes     = int64(unsafe.Sizeof(cacheSlot{}))
	cacheSlabBytes     = int64(unsafe.Sizeof(cacheSlab{}))
	streamMapSlotBytes = int64(24)
)

func nextPow2(n int) int {
	if n <= 1 {
		return max(n, 0)
	}
	return 1 << bits.Len(uint(n-1))
}

func prevPow2(n int) int {
	if n <= 1 {
		return max(n, 0)
	}
	return 1 << (bits.Len(uint(n)) - 1)
}

func newEntryCache(budget int64) *entryCache {
	if budget < 0 {
		budget = 0
	}
	return &entryCache{
		budget:  budget,
		streams: map[uint64]*streamCache{},
	}
}

func (c *entryCache) usedBytes() int64 {
	return c.usedAtomic.Load()
}

func (c *entryCache) publishUsed() {
	c.usedAtomic.Store(c.used)
}

// streamSlabChunkCap returns the maximum shared payload-slab capacity for a
// cache with the given budget. Below warmCacheThreshold (16 KiB), cross-entry
// bump coalescing is disabled so individual entries release their exact backing
// slices immediately upon eviction or compaction.
func streamSlabChunkCap(budget int64) int {
	if budget < warmCacheThreshold {
		return 0
	}
	return int(min(int64(maxStreamSlabCap), budget/16))
}

// cacheAdmitLimit computes the maximum single-batch retained-capacity charge
// admitted into a cache with the given byte budget. For production budgets
// (>= 512 KiB, e.g. the 16 MiB default), a single batch exceeding budget/8
// bypasses admission rather than evicting peer streams' hot tails. For smaller
// budgets (< 512 KiB), batches up to min(budget, 64 KiB) are admitted while
// batches exceeding that bound bypass cleanly.
func cacheAdmitLimit(budget int64) int64 {
	if budget <= 0 {
		return 0
	}
	return max(budget/8, min(budget, 64<<10))
}

// batchCacheCost returns the standalone retained-capacity byte charge required
// to hold ents in an otherwise empty entryCache with the given budget.
func batchCacheCost(ents []Entry, budget int64) int64 {
	if len(ents) == 0 {
		return 0
	}
	ringCap := nextPow2(len(ents))
	if budget >= warmCacheThreshold && ringCap < defaultIdleRingCap {
		ringCap = defaultIdleRingCap
	}
	total := streamCacheBytes + streamMapSlotBytes + ptrBytes + int64(ringCap)*cacheSlotBytes
	chunkLim := streamSlabChunkCap(budget)
	if chunkLim == 0 {
		for i := range ents {
			if n := len(ents[i].Payload); n > 0 {
				add := cacheSlabBytes + int64(n)
				if math.MaxInt64-total < add {
					return math.MaxInt64
				}
				total += add
			}
		}
		return total
	}
	var slabBytes int64
	for i := range ents {
		n := int64(len(ents[i].Payload))
		if math.MaxInt64-slabBytes < n {
			return math.MaxInt64
		}
		slabBytes += n
	}
	if slabBytes == 0 {
		return total
	}
	if slabBytes <= inlineCacheSlabLimit {
		slabCap := min(max(int64(nextPow2(int(slabBytes))), 512), int64(chunkLim))
		slabCap = max(slabCap, slabBytes)
		add := cacheSlabBytes + slabCap
		if math.MaxInt64-total < add {
			return math.MaxInt64
		}
		return total + add
	}
	var run int64
	for i := range ents {
		n := int64(len(ents[i].Payload))
		if n == 0 {
			continue
		}
		if run > 0 && run+n > int64(chunkLim) {
			add := cacheSlabBytes + run
			if math.MaxInt64-total < add {
				return math.MaxInt64
			}
			total += add
			run = 0
		}
		if n > int64(chunkLim) {
			add := cacheSlabBytes + n
			if math.MaxInt64-total < add {
				return math.MaxInt64
			}
			total += add
		} else {
			run += n
		}
	}
	if run > 0 {
		add := cacheSlabBytes + run
		if math.MaxInt64-total < add {
			return math.MaxInt64
		}
		total += add
	}
	return total
}

// packDetachedPayloads detaches all non-empty Payload slices in ents into
// bounded reference-counted cacheSlabs (reusing *arena for small batches up to
// inlineCacheSlabLimit when chunkCap > 0) and appends the corresponding
// *cacheSlab per entry to slabsOut. Returned slabs start with refs == 0 and are
// charged once admitted via putPreDetached.
func packDetachedPayloads(ents []Entry, slabsOut []*cacheSlab, arena **cacheSlab, chunkCap int) []*cacheSlab {
	slabBytes := 0
	for i := range ents {
		slabBytes += len(ents[i].Payload)
	}
	if slabBytes == 0 {
		for i := range ents {
			ents[i].Payload = nil
			slabsOut = append(slabsOut, nil)
		}
		return slabsOut
	}
	if chunkCap <= 0 {
		for i := range ents {
			n := len(ents[i].Payload)
			if n == 0 {
				ents[i].Payload = nil
				slabsOut = append(slabsOut, nil)
				continue
			}
			buf := make([]byte, n)
			copy(buf, ents[i].Payload)
			ents[i].Payload = buf[:n:n]
			slabsOut = append(slabsOut, &cacheSlab{buf: buf})
		}
		return slabsOut
	}
	if arena != nil && slabBytes <= inlineCacheSlabLimit {
		cur := *arena
		if cur == nil || cap(cur.buf)-len(cur.buf) < slabBytes {
			alloc := max(chunkCap, slabBytes)
			cur = &cacheSlab{buf: make([]byte, 0, alloc)}
			*arena = cur
		}
		off := len(cur.buf)
		cur.buf = cur.buf[:off+slabBytes]
		dst := cur.buf[off : off+slabBytes : off+slabBytes]
		pos := 0
		for i := range ents {
			n := len(ents[i].Payload)
			if n == 0 {
				ents[i].Payload = nil
				slabsOut = append(slabsOut, nil)
				continue
			}
			copy(dst[pos:pos+n], ents[i].Payload)
			ents[i].Payload = dst[pos : pos+n : pos+n]
			pos += n
			slabsOut = append(slabsOut, cur)
		}
		return slabsOut
	}
	i := 0
	for i < len(ents) {
		n0 := len(ents[i].Payload)
		if n0 == 0 {
			ents[i].Payload = nil
			slabsOut = append(slabsOut, nil)
			i++
			continue
		}
		if n0 > chunkCap {
			buf := make([]byte, n0)
			copy(buf, ents[i].Payload)
			ents[i].Payload = buf[:n0:n0]
			slabsOut = append(slabsOut, &cacheSlab{buf: buf})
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
		buf := make([]byte, runBytes)
		slab := &cacheSlab{buf: buf}
		pos := 0
		for k := i; k < j; k++ {
			nk := len(ents[k].Payload)
			if nk == 0 {
				ents[k].Payload = nil
				slabsOut = append(slabsOut, nil)
				continue
			}
			copy(buf[pos:pos+nk], ents[k].Payload)
			ents[k].Payload = buf[pos : pos+nk : pos+nk]
			pos += nk
			slabsOut = append(slabsOut, slab)
		}
		i = j
	}
	return slabsOut
}

func isContigEntries(ents []Entry) bool {
	for i := 1; i < len(ents); i++ {
		if ents[i].Index != ents[i-1].Index+1 {
			return false
		}
	}
	return true
}

func (c *entryCache) newSlab(buf []byte) *cacheSlab {
	if c.nFreeSlabs > 0 {
		c.nFreeSlabs--
		slab := c.freeSlabs[c.nFreeSlabs]
		c.freeSlabs[c.nFreeSlabs] = nil
		c.used -= cacheSlabBytes
		slab.buf = buf
		slab.poolable = true
		return slab
	}
	if c.initSlabUsed < len(c.initSlabs) {
		slab := &c.initSlabs[c.initSlabUsed]
		c.initSlabUsed++
		slab.buf = buf
		slab.poolable = true
		return slab
	}
	return &cacheSlab{buf: buf, poolable: true}
}

func (c *entryCache) popFreeSlab() {
	if c.nFreeSlabs <= 0 {
		return
	}
	c.nFreeSlabs--
	c.freeSlabs[c.nFreeSlabs] = nil
	c.used -= cacheSlabBytes
}

func (c *entryCache) drainFreeSlabs() {
	if c.nFreeSlabs <= 0 {
		return
	}
	clear(c.freeSlabs[:c.nFreeSlabs])
	c.used -= int64(c.nFreeSlabs) * cacheSlabBytes
	c.nFreeSlabs = 0
}

func (c *entryCache) retainSlab(slab *cacheSlab) {
	if slab == nil {
		return
	}
	if slab.refs == 0 {
		c.used += cacheSlabBytes + int64(cap(slab.buf))
	}
	slab.refs++
}

func (c *entryCache) releaseSlab(slab *cacheSlab) {
	if slab == nil {
		return
	}
	slab.refs--
	if slab.refs == 0 {
		capBytes := int64(cap(slab.buf))
		if slab.poolable {
			*slab = cacheSlab{}
			if c.budget >= warmCacheThreshold && c.nFreeSlabs < len(c.freeSlabs) && c.used-capBytes <= c.budget {
				c.used -= capBytes
				c.freeSlabs[c.nFreeSlabs] = slab
				c.nFreeSlabs++
				return
			}
		}
		c.used -= cacheSlabBytes + capBytes
	}
}

func (c *entryCache) setCurSlab(sc *streamCache, next *cacheSlab) {
	if sc.curSlab == next {
		return
	}
	if next != nil {
		c.retainSlab(next)
	}
	if sc.curSlab != nil {
		c.releaseSlab(sc.curSlab)
	}
	sc.curSlab = next
}

func (c *entryCache) baseIdleRingCap() int {
	if c.budget < warmCacheThreshold {
		return 0
	}
	return defaultIdleRingCap
}

// warmRingCap returns the per-stream warm ring-slot floor below which
// reconcileStream avoids eager downsizing while within budget. Reserving at
// most budget/(8*N^2) bytes per stream bounds total warm ring slack across N
// streams by budget/(8*N), eliminating ring-reallocation churn on bursty
// floor-compaction cycles while scaling down to defaultIdleRingCap as stream
// count grows. Under budget pressure, enforceBudget trims warm ring slack down
// to baseIdleRingCap before evicting idle containers or live entries.
func (c *entryCache) warmRingCap() int {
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

func (c *entryCache) trimWarmRings() {
	warmCap := c.warmRingCap()
	for cur := c.idleHead; cur != nil; cur = cur.idleNext {
		if len(cur.slots) > warmCap {
			c.resizeSlots(cur, warmCap)
		}
	}
	minAct := max(warmCap, 1)
	for _, act := range c.active {
		if len(act.slots) > minAct && act.n*4 <= len(act.slots) {
			c.resizeSlots(act, max(nextPow2(act.n*2), minAct))
		}
	}
}

func (c *entryCache) linkIdleTail(sc *streamCache) {
	if sc.onIdle {
		if c.idleTail == sc {
			return
		}
		c.unlinkIdle(sc)
	}
	if c.idleTail != nil && c.idleTail.curSlab != nil {
		c.setCurSlab(c.idleTail, nil)
	}
	sc.onIdle = true
	sc.idlePrev = c.idleTail
	sc.idleNext = nil
	if c.idleTail != nil {
		c.idleTail.idleNext = sc
	} else {
		c.idleHead = sc
	}
	c.idleTail = sc
}

func (c *entryCache) unlinkIdle(sc *streamCache) {
	if !sc.onIdle {
		return
	}
	if sc.idlePrev != nil {
		sc.idlePrev.idleNext = sc.idleNext
	} else {
		c.idleHead = sc.idleNext
	}
	if sc.idleNext != nil {
		sc.idleNext.idlePrev = sc.idlePrev
	} else {
		c.idleTail = sc.idlePrev
	}
	sc.idlePrev = nil
	sc.idleNext = nil
	sc.onIdle = false
}

func (sc *streamCache) at(i int) *cacheSlot {
	return &sc.slots[(sc.head+i)&(len(sc.slots)-1)]
}

func (c *entryCache) resizeSlots(sc *streamCache, newCap int) {
	oldCap := cap(sc.slots)
	if newCap == oldCap {
		return
	}
	if newCap == 0 {
		sc.slots = nil
		sc.head = 0
	} else {
		next := make([]cacheSlot, newCap)
		for i := range sc.n {
			next[i] = *sc.at(i)
		}
		sc.slots = next
		sc.head = 0
	}
	c.used += int64(newCap-oldCap) * cacheSlotBytes
}

func (c *entryCache) pushSlot(sc *streamCache, s cacheSlot) {
	if sc.n == len(sc.slots) {
		minCap := max(c.baseIdleRingCap(), 1)
		c.resizeSlots(sc, max(2*len(sc.slots), minCap))
	}
	*sc.at(sc.n) = s
	sc.n++
}

// popFront removes the window's oldest entry, clearing its slot so no Payload
// or cacheSlab reference remains reachable in unused ring storage.
func (sc *streamCache) popFront() cacheSlot {
	s := sc.at(0)
	out := *s
	*s = cacheSlot{}
	sc.head = (sc.head + 1) & (len(sc.slots) - 1)
	sc.n--
	if sc.n == 0 {
		sc.head = 0
		sc.base = 0
	} else {
		sc.base++
	}
	return out
}

func (sc *streamCache) popBack() cacheSlot {
	s := sc.at(sc.n - 1)
	out := *s
	*s = cacheSlot{}
	sc.n--
	if sc.n == 0 {
		sc.head = 0
		sc.base = 0
	}
	return out
}

func (c *entryCache) drainWindowSlots(sc *streamCache) {
	for sc.n > 0 {
		slot := sc.popFront()
		c.releaseSlab(slot.slab)
	}
}

func (c *entryCache) compactActive() {
	oldCap := cap(c.active)
	wantCap := nextPow2(len(c.active))
	if oldCap <= wantCap {
		return
	}
	if len(c.active) == 0 {
		c.active = nil
	} else {
		shrunk := make([]*streamCache, len(c.active), wantCap)
		copy(shrunk, c.active)
		c.active = shrunk
	}
	c.used -= int64(oldCap-cap(c.active)) * ptrBytes
}

func (c *entryCache) compactMap() {
	if c.mapPeak == len(c.streams) {
		return
	}
	if len(c.streams) == 0 {
		c.streams = map[uint64]*streamCache{}
	} else {
		rebuilt := make(map[uint64]*streamCache, len(c.streams))
		for k, v := range c.streams {
			rebuilt[k] = v
		}
		c.streams = rebuilt
	}
	c.used -= int64(c.mapPeak-len(c.streams)) * streamMapSlotBytes
	c.mapPeak = len(c.streams)
}

func (c *entryCache) maybeCompactTables() {
	if len(c.streams) == 0 {
		c.drainFreeSlabs()
		c.compactActive()
		c.compactMap()
		return
	}
	if cap(c.active) > 16 && len(c.active)*4 <= cap(c.active) {
		c.compactActive()
	}
	if c.mapPeak > 16 && len(c.streams)*4 <= c.mapPeak {
		c.compactMap()
	}
}

func (c *entryCache) deleteStreamCache(sc *streamCache) {
	c.drainWindowSlots(sc)
	c.unlinkIdle(sc)
	if sc.heapIdx >= 0 {
		c.heapRemove(sc.heapIdx)
	}
	c.setCurSlab(sc, nil)
	c.resizeSlots(sc, 0)
	delete(c.streams, sc.stream)
	c.used -= streamCacheBytes
}

// reconcileStream synchronizes sc's heap/idle membership and ring/bump-slab
// sizing after any window mutation.
func (c *entryCache) reconcileStream(sc *streamCache) {
	if sc.n == 0 {
		if sc.heapIdx >= 0 {
			c.heapRemove(sc.heapIdx)
		}
		if sc.curSlab != nil && (c.budget < warmCacheThreshold || len(sc.curSlab.buf) == cap(sc.curSlab.buf)) {
			c.setCurSlab(sc, nil)
		}
		idleCap := c.warmRingCap()
		if len(sc.slots) > idleCap {
			c.resizeSlots(sc, idleCap)
		}
		c.linkIdleTail(sc)
		return
	}
	c.unlinkIdle(sc)
	c.syncHeap(sc)
	minCap := max(c.warmRingCap(), 1)
	if len(sc.slots) > minCap && sc.n*4 <= len(sc.slots) {
		c.resizeSlots(sc, max(nextPow2(sc.n*2), minCap))
	}
}

func (c *entryCache) enforceBudget() {
	if c.used <= c.budget {
		c.maybeCompactTables()
		return
	}
	// 1. Reclaim pooled slab headers, idle bump-slab cursors, warm ring slack,
	// and table slack before evicting any idle container or live entry.
	for c.used > c.budget && c.nFreeSlabs > 0 {
		c.popFreeSlab()
	}
	baseIdle := c.baseIdleRingCap()
	for sc := c.idleHead; sc != nil && c.used > c.budget; sc = sc.idleNext {
		if sc.curSlab != nil {
			c.setCurSlab(sc, nil)
		}
		if c.used > c.budget && len(sc.slots) > baseIdle {
			c.resizeSlots(sc, baseIdle)
		}
	}
	if c.used > c.budget {
		minAct := max(baseIdle, 1)
		for _, sc := range c.active {
			if len(sc.slots) > minAct && sc.n*4 <= len(sc.slots) {
				c.resizeSlots(sc, max(nextPow2(sc.n*2), minAct))
			}
		}
	}
	if c.used > c.budget {
		if c.budget < warmCacheThreshold || len(c.active)*2 <= cap(c.active) {
			c.compactActive()
		}
		if c.budget < warmCacheThreshold || len(c.streams)*2 <= c.mapPeak {
			c.compactMap()
		}
	}
	// 2. Evict idle (sc.n == 0) containers in FIFO order before live entries.
	evictedIdle := false
	for c.used > c.budget && c.idleHead != nil {
		c.deleteStreamCache(c.idleHead)
		evictedIdle = true
	}
	if evictedIdle && c.used > c.budget {
		if c.budget < warmCacheThreshold || len(c.streams)*2 <= c.mapPeak {
			c.compactMap()
		}
	}
	// 3. Evict oldest live entries globally by insertion stamp (FIFO across streams).
	for c.used > c.budget && len(c.active) > 0 {
		victim := c.active[0]
		if victim.curSlab != nil && victim.curSlab.refs == 1 {
			c.setCurSlab(victim, nil)
			if c.used <= c.budget {
				break
			}
		}
		if c.budget < 64<<10 {
			if tight := nextPow2(victim.n); tight < len(victim.slots) {
				c.resizeSlots(victim, tight)
				if c.used <= c.budget {
					break
				}
			}
		}
		frontStamp := victim.at(0).stamp
		slot := victim.popFront()
		c.releaseSlab(slot.slab)
		if c.used > c.budget && victim.curSlab != nil && victim.curSlab.refs == 1 {
			c.setCurSlab(victim, nil)
		}
		if victim.n == 0 {
			c.deleteStreamCache(victim)
			if c.used > c.budget && c.budget < warmCacheThreshold {
				c.compactActive()
				c.compactMap()
			}
			continue
		}
		if c.budget < 64<<10 || victim.n*4 <= len(victim.slots) {
			minCap := 1
			if c.budget >= 64<<10 {
				minCap = defaultIdleRingCap
			}
			if target := max(nextPow2(victim.n), minCap); target < len(victim.slots) {
				c.resizeSlots(victim, target)
			}
		}
		if victim.at(0).stamp != frontStamp {
			c.heapFix(0)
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

func (c *entryCache) heapSwap(i, j int) {
	c.active[i], c.active[j] = c.active[j], c.active[i]
	c.active[i].heapIdx = i
	c.active[j].heapIdx = j
}

func (c *entryCache) heapUp(i int) bool {
	moved := false
	for i > 0 {
		parent := (i - 1) / 2
		if c.active[i].at(0).stamp >= c.active[parent].at(0).stamp {
			break
		}
		c.heapSwap(i, parent)
		i = parent
		moved = true
	}
	return moved
}

func (c *entryCache) heapDown(i int) {
	n := len(c.active)
	for {
		left := 2*i + 1
		if left >= n {
			return
		}
		smallest := left
		if right := left + 1; right < n && c.active[right].at(0).stamp < c.active[left].at(0).stamp {
			smallest = right
		}
		if c.active[i].at(0).stamp <= c.active[smallest].at(0).stamp {
			return
		}
		c.heapSwap(i, smallest)
		i = smallest
	}
}

func (c *entryCache) heapPush(sc *streamCache) {
	sc.heapIdx = len(c.active)
	if len(c.active) == cap(c.active) {
		oldCap := cap(c.active)
		nextCap := max(oldCap*2, 1)
		grown := make([]*streamCache, len(c.active), nextCap)
		copy(grown, c.active)
		c.active = grown
		c.used += int64(nextCap-oldCap) * ptrBytes
	}
	c.active = append(c.active, sc)
	c.heapUp(sc.heapIdx)
}

func (c *entryCache) heapFix(i int) {
	if !c.heapUp(i) {
		c.heapDown(i)
	}
}

func (c *entryCache) heapRemove(i int) {
	last := len(c.active) - 1
	removed := c.active[i]
	if i != last {
		c.heapSwap(i, last)
	}
	c.active[last] = nil
	c.active = c.active[:last]
	removed.heapIdx = -1
	if i < len(c.active) {
		c.heapFix(i)
	}
}

func (c *entryCache) syncHeap(sc *streamCache) {
	if sc.n == 0 {
		if sc.heapIdx >= 0 {
			c.heapRemove(sc.heapIdx)
		}
		return
	}
	if sc.heapIdx < 0 {
		c.heapPush(sc)
	} else {
		c.heapFix(sc.heapIdx)
	}
}

func (c *entryCache) getOrCreateStream(stream uint64) *streamCache {
	if sc := c.streams[stream]; sc != nil {
		return sc
	}
	sc := &streamCache{stream: stream, heapIdx: -1}
	c.streams[stream] = sc
	c.used += streamCacheBytes
	if len(c.streams) > c.mapPeak {
		c.used += int64(len(c.streams)-c.mapPeak) * streamMapSlotBytes
		c.mapPeak = len(c.streams)
	}
	c.trimWarmRings()
	return sc
}

func (c *entryCache) put(stream uint64, ents []Entry) {
	c.putInternal(stream, ents, nil)
}

func (c *entryCache) putPreDetached(stream uint64, ents []Entry, slabs []*cacheSlab) {
	c.putInternal(stream, ents, slabs)
}

func (c *entryCache) putInternal(stream uint64, ents []Entry, preSlabs []*cacheSlab) {
	if len(ents) == 0 || c.budget <= 0 {
		return
	}
	if batchCacheCost(ents, c.budget) > cacheAdmitLimit(c.budget) {
		// Bypass admission for oversized batches: clear only this stream's
		// prior window so the next small append starts a fresh contiguous
		// suffix without evicting peer streams' hot tails. Never rewind a
		// published cacheSlab.buf[:0] in place: concurrent Entries readers
		// snapshot Payload slice headers under ix.mu.RLock and copy/detach
		// those bytes after ix.mu.RUnlock, so published slab bytes remain
		// strictly write-once until GC.
		if sc := c.streams[stream]; sc != nil {
			c.drainWindowSlots(sc)
			c.reconcileStream(sc)
			c.enforceBudget()
			c.publishUsed()
		}
		return
	}

	sc := c.getOrCreateStream(stream)
	if sc.n > 0 && (ents[0].Index < sc.base || ents[0].Index-sc.base != uint64(sc.n)) {
		c.drainWindowSlots(sc)
		if sc.curSlab != nil && len(sc.curSlab.buf) == cap(sc.curSlab.buf) {
			c.setCurSlab(sc, nil)
		}
		minCap := max(nextPow2(len(ents)), c.baseIdleRingCap())
		if len(sc.slots) > minCap {
			c.resizeSlots(sc, minCap)
		}
	}
	if isContigEntries(ents) {
		if wantN := sc.n + len(ents); wantN > len(sc.slots) {
			minCap := max(c.baseIdleRingCap(), 1)
			c.resizeSlots(sc, max(nextPow2(wantN), minCap))
		}
	}

	chunkLim := streamSlabChunkCap(c.budget)
	slabBytes := 0
	if preSlabs == nil {
		for i := range ents {
			slabBytes += len(ents[i].Payload)
		}
	}

	var useCurSlab bool
	var curDst []byte
	if preSlabs == nil && slabBytes > 0 && chunkLim > 0 && slabBytes <= inlineCacheSlabLimit {
		useCurSlab = true
		if sc.curSlab == nil || cap(sc.curSlab.buf)-len(sc.curSlab.buf) < slabBytes {
			prevCap := int(sc.slabGrowCap)
			if sc.curSlab != nil && cap(sc.curSlab.buf) > prevCap {
				prevCap = cap(sc.curSlab.buf)
			}
			nextCap := min(max(prevCap*2, 512), chunkLim)
			nextCap = max(nextCap, max(nextPow2(slabBytes), slabBytes))
			nextCap = min(nextCap, chunkLim)
			nextCap = max(nextCap, slabBytes)
			sc.slabGrowCap = uint32(min(nextCap, chunkLim))
			c.setCurSlab(sc, c.newSlab(make([]byte, 0, nextCap)))
		}
		off := len(sc.curSlab.buf)
		sc.curSlab.buf = sc.curSlab.buf[:off+slabBytes]
		curDst = sc.curSlab.buf[off : off+slabBytes : off+slabBytes]
	}

	stamp := c.clock
	c.clock++
	curPos := 0
	var (
		chunkSlab *cacheSlab
		chunkBuf  []byte
		chunkPos  int
		chunkEnd  int
	)
	for i, e := range ents {
		if sc.n > 0 && (e.Index < sc.base || e.Index-sc.base != uint64(sc.n)) {
			// Replay can hand a single batch or consecutive batches an index
			// jump legitimized by a later floor record; restart the window
			// rather than ever representing a hole. Drain before allocating a
			// fresh chunkSlab for e so draining prior slots never drops the
			// newly assigned chunkSlab's refcount to zero.
			c.drainWindowSlots(sc)
		}
		if sc.n == 0 {
			sc.base = e.Index
		}

		var slotSlab *cacheSlab
		if preSlabs != nil {
			slotSlab = preSlabs[i]
		} else if useCurSlab {
			if n := len(e.Payload); n > 0 {
				copy(curDst[curPos:curPos+n], e.Payload)
				e.Payload = curDst[curPos : curPos+n : curPos+n]
				curPos += n
				slotSlab = sc.curSlab
			} else {
				e.Payload = nil
			}
		} else if slabBytes > 0 {
			if n := len(e.Payload); n == 0 {
				e.Payload = nil
			} else if chunkLim <= 0 || n > chunkLim {
				buf := make([]byte, n)
				copy(buf, e.Payload)
				e.Payload = buf[:n:n]
				slotSlab = c.newSlab(buf)
			} else {
				if i >= chunkEnd {
					runBytes := n
					j := i + 1
					for j < len(ents) {
						if ents[j].Index != ents[j-1].Index+1 {
							break
						}
						nj := len(ents[j].Payload)
						if nj > 0 && runBytes+nj > chunkLim {
							break
						}
						runBytes += nj
						j++
					}
					chunkBuf = make([]byte, runBytes)
					chunkSlab = c.newSlab(chunkBuf)
					chunkPos = 0
					chunkEnd = j
				}
				copy(chunkBuf[chunkPos:chunkPos+n], e.Payload)
				e.Payload = chunkBuf[chunkPos : chunkPos+n : chunkPos+n]
				chunkPos += n
				slotSlab = chunkSlab
			}
		} else {
			e.Payload = nil
		}

		c.retainSlab(slotSlab)
		c.pushSlot(sc, cacheSlot{e: e, slab: slotSlab, stamp: stamp})
	}
	if sc.curSlab != nil && len(sc.curSlab.buf) == cap(sc.curSlab.buf) {
		c.setCurSlab(sc, nil)
	}
	c.reconcileStream(sc)
	c.enforceBudget()
	c.publishUsed()
}

// clearWindow empties stream's resident window while keeping its container
// reusable when within budget.
func (c *entryCache) clearWindow(stream uint64) {
	if c.budget <= 0 {
		return
	}
	sc := c.streams[stream]
	if sc == nil {
		return
	}
	c.drainWindowSlots(sc)
	c.reconcileStream(sc)
	c.enforceBudget()
	c.publishUsed()
}

func (c *entryCache) get(stream, idx uint64) (Entry, bool) {
	if c.budget <= 0 {
		return Entry{}, false
	}
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 || idx < sc.base || idx-sc.base >= uint64(sc.n) {
		return Entry{}, false
	}
	return sc.at(int(idx - sc.base)).e, true
}

// window reports the stream's resident range [wlo, whi] — what a reader can
// plan its cold runs around.
func (c *entryCache) window(stream uint64) (wlo, whi uint64, ok bool) {
	if c.budget <= 0 {
		return 0, 0, false
	}
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 {
		return 0, 0, false
	}
	return sc.base, sc.base + uint64(sc.n-1), true
}

// serveRangeInto appends resident entries in [lo, hi) into out, respecting
// maxBytes (always taking the first entry when out is empty). Caller holds
// index.mu.RLock (or exclusive access in unit tests) while snapshotting the
// Entry headers and detaches Payload slices into caller-owned storage after
// releasing index.mu.RLock before returning them to external callers.
func (c *entryCache) serveRangeInto(stream, lo, hi uint64, maxBytes int64, size *int64, out []Entry) (newOut []Entry, slabBytes int, next uint64, stopped bool) {
	if c.budget <= 0 || lo >= hi {
		return out, 0, lo, false
	}
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 || lo < sc.base || lo-sc.base >= uint64(sc.n) {
		return out, 0, lo, false
	}
	startOff := lo - sc.base
	avail := uint64(sc.n) - startOff
	count := int(min(hi-lo, avail))
	mask := len(sc.slots) - 1
	pos := (sc.head + int(startOff)) & mask
	sz := *size
	for k := 0; k < count; k++ {
		e := sc.slots[pos].e
		s := entStoredSize(e)
		if len(out) != 0 && sz+s > maxBytes {
			*size = sz
			return out, slabBytes, lo + uint64(k), true
		}
		slabBytes += len(e.Payload)
		out = append(out, e)
		sz += s
		pos = (pos + 1) & mask
	}
	*size = sz
	return out, slabBytes, lo + uint64(count), false
}

// dropRange evicts [lo, hi] for the stream. The range always meets the window
// as a prefix or suffix (floor raises and full drops from below, rewinds from
// above) — a middle intersection over-drops to the window's end, preserving
// contiguity.
func (c *entryCache) dropRange(stream, lo, hi uint64) {
	if c.budget <= 0 {
		return
	}
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 {
		return
	}
	whi := sc.base + uint64(sc.n-1)
	if hi < sc.base || lo > whi {
		return
	}
	if lo <= sc.base {
		for sc.n > 0 && sc.base <= hi {
			slot := sc.popFront()
			c.releaseSlab(slot.slab)
		}
	} else {
		for sc.n > 0 && sc.base+uint64(sc.n-1) >= lo {
			slot := sc.popBack()
			c.releaseSlab(slot.slab)
		}
	}
	c.reconcileStream(sc)
	c.enforceBudget()
	c.publishUsed()
}

// drop releases a stream's cache entirely — removal's path, where the stream
// is retired and its container must not linger.
func (c *entryCache) drop(stream uint64) {
	if c.budget <= 0 {
		return
	}
	sc := c.streams[stream]
	if sc == nil {
		return
	}
	c.deleteStreamCache(sc)
	c.maybeCompactTables()
	c.enforceBudget()
	c.publishUsed()
}
