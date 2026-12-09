package wal

import (
	"math"
	"sync"
)

// entryCache is the byte-bounded cache of recently appended entries — the
// hot tail a replication or subscription consumer reads back immediately. A
// stream's resident set is always one contiguous suffix ending at the
// stream's last index (appends are gap-checked, rewinds pre-drop the
// superseded suffix before re-putting, floor raises drop a prefix, eviction
// pops the oldest, and oversized batches clear only that stream's prior
// window), so each stream keeps a ring window — index arithmetic instead of
// a per-entry keyed map, and no per-entry heap nodes. Eviction is global
// FIFO from the oldest insertion across streams (each put batch takes an
// insertion stamp, and the victim is the stream whose window front carries the
// minimum stamp), so the recent tail stays resident wherever it is and a
// catch-up scan's cold reads never enter (cold scans do not fill the cache:
// reloading a retention's worth of entries is what the bounded cache exists
// to avoid). Replay fills the tail-most budget-worth of segments' entries
// (segment.go) within the per-batch admission limit.
type entryCache struct {
	mu      sync.Mutex
	budget  int64
	used    int64
	clock   uint64 // insertion stamp, one per put batch
	streams map[uint64]*streamCache
	active  []*streamCache // min-heap of non-empty streams ordered by sc.at(0).stamp
}

// cacheSlot is one resident entry: the entry, its budget charge, and the
// insertion stamp of the put batch that admitted it.
type cacheSlot struct {
	e     Entry
	cost  int64
	stamp uint64
}

// streamCache is one stream's resident window: the contiguous index
// range [base, base+n) in a wrap-around ring. Contiguity is structural —
// the window is (base, count), so a hole is unrepresentable, and any drop
// that would puncture the middle over-drops to the window's end instead
// (safe: the cache is read-transparent, a dropped entry cold-reads).
type streamCache struct {
	stream  uint64
	heapIdx int         // index in entryCache.active, or -1 when n == 0
	base    uint64      // index of the entry at ring position head
	head    int         // ring offset of the window's oldest entry
	n       int         // resident count
	slots   []cacheSlot // ring storage (len is a power of two)
	slab    []byte      // chunked payload arena for small live appends
}

const (
	inlineCacheSlabLimit = 4 << 10
	maxStreamSlabCap     = 64 << 10
)

// cacheEntOverhead approximates the per-entry bookkeeping cost added to
// the stored size when charging the budget (ring slot plus amortized
// ring slack and per-stream state).
const cacheEntOverhead = 96

func newEntryCache(budget int64) *entryCache {
	return &entryCache{
		budget:  budget,
		streams: map[uint64]*streamCache{},
	}
}

// cacheAdmitLimit computes the maximum single-batch cache charge admitted
// into a cache with the given byte budget. For production budgets (>= 512 KiB,
// e.g. the 16 MiB default), a single batch exceeding budget/8 bypasses
// admission rather than evicting peer streams' hot tails. For small budgets
// (< 512 KiB), batches up to min(budget, 64 KiB) are admitted while batches
// exceeding the budget bypass cleanly.
func cacheAdmitLimit(budget int64) int64 {
	if budget <= 0 {
		return 0
	}
	return max(budget/8, min(budget, 64<<10))
}

func batchCacheCost(ents []Entry) int64 {
	var total int64
	for _, e := range ents {
		cost := entStoredSize(e) + cacheEntOverhead
		if math.MaxInt64-total < cost {
			return math.MaxInt64
		}
		total += cost
	}
	return total
}

func (sc *streamCache) at(i int) *cacheSlot {
	return &sc.slots[(sc.head+i)&(len(sc.slots)-1)]
}

func (sc *streamCache) pushBack(s cacheSlot) {
	if sc.n == len(sc.slots) {
		grown := make([]cacheSlot, max(2*len(sc.slots), 8))
		for i := range sc.n {
			grown[i] = *sc.at(i)
		}
		sc.head, sc.slots = 0, grown
	}
	*sc.at(sc.n) = s
	sc.n++
}

// popFront removes the window's oldest entry, returning it for
// uncharging. Slots are cleared on removal: a retained Payload
// reference would hold memory the budget no longer counts.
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

func (c *entryCache) put(stream uint64, ents []Entry) {
	c.putWithDetach(stream, ents, false)
}

func (c *entryCache) putDetached(stream uint64, ents []Entry) {
	c.putWithDetach(stream, ents, true)
}

func (c *entryCache) putWithDetach(stream uint64, ents []Entry, alreadyDetached bool) {
	if len(ents) == 0 || c.budget <= 0 {
		return
	}
	if batchCacheCost(ents) > cacheAdmitLimit(c.budget) {
		// Bypass admission for oversized batches: clear only this stream's
		// prior window so the next small append starts a fresh contiguous
		// suffix without evicting other streams' hot tails. Never rewind
		// sc.slab[:0] in place: concurrent Entries readers detach payloads
		// after releasing c.mu and ix.mu.RLock, so published slab bytes
		// remain strictly write-once until GC.
		c.mu.Lock()
		if sc := c.streams[stream]; sc != nil {
			for sc.n > 0 {
				c.used -= sc.popFront().cost
			}
			if len(sc.slab) == cap(sc.slab) {
				sc.slab = nil
			}
			c.syncHeap(sc)
		}
		c.mu.Unlock()
		return
	}
	var slab []byte
	slabBytes := 0
	if !alreadyDetached {
		for i := range ents {
			slabBytes += len(ents[i].Payload)
		}
		if slabBytes > inlineCacheSlabLimit {
			slab = make([]byte, slabBytes)
			pos := 0
			for i := range ents {
				pos += copy(slab[pos:], ents[i].Payload)
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.streams[stream]
	if sc == nil {
		sc = &streamCache{stream: stream, heapIdx: -1}
		c.streams[stream] = sc
	}
	if sc.n > 0 && (ents[0].Index < sc.base || ents[0].Index-sc.base != uint64(sc.n)) {
		for sc.n > 0 {
			c.used -= sc.popFront().cost
		}
		if len(sc.slab) == cap(sc.slab) {
			sc.slab = nil
		}
	}
	if !alreadyDetached && slabBytes > 0 && slab == nil {
		if cap(sc.slab)-len(sc.slab) < slabBytes {
			maxCap := min(maxStreamSlabCap, int(max(c.budget/8, inlineCacheSlabLimit)))
			nextCap := min(max(cap(sc.slab)*2, 512), maxCap)
			nextCap = max(nextCap, slabBytes)
			sc.slab = make([]byte, 0, nextCap)
		}
		off := len(sc.slab)
		sc.slab = sc.slab[:off+slabBytes]
		slab = sc.slab[off : off+slabBytes : off+slabBytes]
		pos := 0
		for i := range ents {
			pos += copy(slab[pos:], ents[i].Payload)
		}
	}
	stamp := c.clock
	c.clock++
	slabPos := 0
	for _, e := range ents {
		if !alreadyDetached {
			if n := len(e.Payload); n > 0 {
				e.Payload = slab[slabPos : slabPos+n : slabPos+n]
				slabPos += n
			} else {
				e.Payload = nil
			}
		}
		if sc.n > 0 && (e.Index < sc.base || e.Index-sc.base != uint64(sc.n)) {
			// Not the window's next index: restart the window rather
			// than ever representing a hole. Live appends cannot get
			// here (checkAppend forbids gaps and rewinds pre-drop), but
			// REPLAY can: the fold tolerates a gap a later floor
			// record legitimizes (noteAppend's doc), so a reclaimed
			// middle segment hands this cache fill a forward jump.
			for sc.n > 0 {
				c.used -= sc.popFront().cost
			}
		}
		if sc.n == 0 {
			sc.base = e.Index
		}
		cost := entStoredSize(e) + cacheEntOverhead
		sc.pushBack(cacheSlot{e: e, cost: cost, stamp: stamp})
		c.used += cost
	}
	c.syncHeap(sc)
	for c.used > c.budget && c.evictOldest() {
	}
}

// clearWindow empties stream's resident window while keeping its container
// allocated for subsequent small appends.
func (c *entryCache) clearWindow(stream uint64) {
	if c.budget <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if sc := c.streams[stream]; sc != nil {
		for sc.n > 0 {
			c.used -= sc.popFront().cost
		}
		if len(sc.slab) == cap(sc.slab) {
			sc.slab = nil
		}
		c.syncHeap(sc)
	}
}

// evictOldest pops entries from the stream whose window front carries
// the minimum insertion stamp — global FIFO across streams — draining
// that front batch (or stopping early at budget). Returns false when
// nothing is resident. Called with mu held.
func (c *entryCache) evictOldest() bool {
	if len(c.active) == 0 {
		return false
	}
	victim := c.active[0]
	front := victim.at(0).stamp
	for victim.n > 0 && victim.at(0).stamp == front && c.used > c.budget {
		c.used -= victim.popFront().cost
	}
	if victim.n == 0 {
		victim.slab = nil
		c.heapRemove(0)
		delete(c.streams, victim.stream)
	} else {
		c.heapFix(0)
	}
	return true
}

func (c *entryCache) get(stream, idx uint64) (Entry, bool) {
	if c.budget <= 0 {
		return Entry{}, false
	}
	c.mu.Lock()
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 || idx < sc.base || idx-sc.base >= uint64(sc.n) {
		c.mu.Unlock()
		return Entry{}, false
	}
	e := sc.at(int(idx - sc.base)).e
	c.mu.Unlock()
	return e, true
}

// window reports the stream's resident range [wlo, whi] — what a reader
// can plan its cold runs around.
func (c *entryCache) window(stream uint64) (wlo, whi uint64, ok bool) {
	if c.budget <= 0 {
		return 0, 0, false
	}
	c.mu.Lock()
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 {
		c.mu.Unlock()
		return 0, 0, false
	}
	wlo, whi = sc.base, sc.base+uint64(sc.n-1)
	c.mu.Unlock()
	return wlo, whi, true
}

// serveRangeInto appends resident entries in [lo, hi) into out under one lock
// acquisition, respecting maxBytes (always taking the first entry when out is
// empty). Returns the grown out slice, total payload bytes appended, next
// unserved index, and whether maxBytes stopped collection.
func (c *entryCache) serveRangeInto(stream, lo, hi uint64, maxBytes int64, size *int64, out []Entry) (newOut []Entry, slabBytes int, next uint64, stopped bool) {
	if c.budget <= 0 || lo >= hi {
		return out, 0, lo, false
	}
	c.mu.Lock()
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 || lo < sc.base || lo-sc.base >= uint64(sc.n) {
		c.mu.Unlock()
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
			c.mu.Unlock()
			return out, slabBytes, lo + uint64(k), true
		}
		slabBytes += len(e.Payload)
		out = append(out, e)
		sz += s
		pos = (pos + 1) & mask
	}
	*size = sz
	c.mu.Unlock()
	return out, slabBytes, lo + uint64(count), false
}

// dropRange evicts [lo, hi] for the stream. The range always meets the
// window as a prefix or suffix (floor raises and full drops from below,
// rewinds from above) — a middle intersection over-drops to the window's
// end, preserving contiguity.
func (c *entryCache) dropRange(stream, lo, hi uint64) {
	if c.budget <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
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
			c.used -= sc.popFront().cost
		}
	} else {
		for sc.n > 0 && sc.base+uint64(sc.n-1) >= lo {
			c.used -= sc.popBack().cost
		}
	}
	if sc.n == 0 && len(sc.slab) == cap(sc.slab) {
		sc.slab = nil
	}
	c.syncHeap(sc)
	// An emptied window KEEPS its streamCache: a floor raise empties
	// the window of a stream that is still hot, and deleting here
	// made every floor cycle pay a fresh container and ring backing
	// (measured: +110 B/op on the floor-reclaim path). Cold streams
	// leave via eviction and removal, which mean cold.
}

// drop releases a stream's cache entirely — removal's path, where
// the stream IS cold and the container must not linger.
func (c *entryCache) drop(stream uint64) {
	if c.budget <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.streams[stream]
	if sc == nil {
		return
	}
	for sc.n > 0 {
		c.used -= sc.popFront().cost
	}
	sc.slab = nil
	c.syncHeap(sc)
	delete(c.streams, stream)
}
