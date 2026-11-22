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
// insertion stamp; the victim is the stream whose window front carries the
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
// the window is (base, count), so a hole is unrepresentable; any drop
// that would puncture the middle over-drops to the window's end instead
// (safe: the cache is read-transparent, a dropped entry cold-reads).
type streamCache struct {
	base  uint64      // index of the entry at ring position head
	head  int         // ring offset of the window's oldest entry
	n     int         // resident count
	slots []cacheSlot // ring storage; len is a power of two
}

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
// admission rather than evicting peer streams' hot tails; for small budgets
// (< 512 KiB), batches up to min(budget, 64 KiB) are admitted while batches
// exceeding the budget bypass cleanly.
func cacheAdmitLimit(budget int64) int64 {
	if budget <= 0 {
		return 0
	}
	return max(budget/8, min(budget, 64<<10))
}

func (c *entryCache) admitLimit() int64 {
	return cacheAdmitLimit(c.budget)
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
	sc.base++
	if sc.n == 0 {
		sc.head = 0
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
	}
	return out
}

func (c *entryCache) put(stream uint64, ents []Entry) {
	if len(ents) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.budget <= 0 {
		return // disabled: nothing would survive the eviction loop
	}
	if batchCacheCost(ents) > cacheAdmitLimit(c.budget) {
		// Bypass admission for oversized batches: clear only this stream's
		// prior window so the next small append starts a fresh contiguous
		// suffix without evicting other streams' hot tails.
		if sc := c.streams[stream]; sc != nil {
			for sc.n > 0 {
				c.used -= sc.popFront().cost
			}
		}
		return
	}
	sc := c.streams[stream]
	if sc == nil {
		sc = &streamCache{}
		c.streams[stream] = sc
	}
	stamp := c.clock
	c.clock++
	for _, e := range ents {
		if sc.n > 0 && e.Index != sc.base+uint64(sc.n) {
			// Not the window's next index: restart the window rather
			// than ever representing a hole. Live appends cannot get
			// here (checkAppend forbids gaps; rewinds pre-drop), but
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
	for c.used > c.budget && c.evictOldest() {
	}
}

// clearWindow empties stream's resident window while keeping its container
// allocated for subsequent small appends.
func (c *entryCache) clearWindow(stream uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sc := c.streams[stream]; sc != nil {
		for sc.n > 0 {
			c.used -= sc.popFront().cost
		}
	}
}

// evictOldest pops entries from the stream whose window front carries
// the minimum insertion stamp — global FIFO across streams — draining
// that front batch (or stopping early at budget). Returns false when
// nothing is resident. Called with mu held.
func (c *entryCache) evictOldest() bool {
	var victim *streamCache
	var vkey uint64
	for k, sc := range c.streams {
		if sc.n == 0 {
			continue
		}
		if victim == nil || sc.at(0).stamp < victim.at(0).stamp {
			victim, vkey = sc, k
		}
	}
	if victim == nil {
		return false
	}
	front := victim.at(0).stamp
	for victim.n > 0 && victim.at(0).stamp == front && c.used > c.budget {
		c.used -= victim.popFront().cost
	}
	if victim.n == 0 {
		delete(c.streams, vkey)
	}
	return true
}

func (c *entryCache) get(stream, idx uint64) (Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.streams[stream]
	if sc == nil || idx < sc.base || idx >= sc.base+uint64(sc.n) {
		return Entry{}, false
	}
	return sc.at(int(idx - sc.base)).e, true
}

// window reports the stream's resident range [wlo, whi] — what a reader
// can plan its cold runs around.
func (c *entryCache) window(stream uint64) (wlo, whi uint64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 {
		return 0, 0, false
	}
	return sc.base, sc.base + uint64(sc.n) - 1, true
}

// serveRange feeds resident entries [lo, hi) to take under one lock
// acquisition, in index order, until the range ends, the window ends,
// or take declines. Returns the next unserved index and whether take
// stopped the collection.
func (c *entryCache) serveRange(stream, lo, hi uint64, take func(Entry) bool) (next uint64, stopped bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.streams[stream]
	if sc == nil || lo < sc.base || lo >= sc.base+uint64(sc.n) {
		return lo, false
	}
	end := min(hi, sc.base+uint64(sc.n))
	for i := lo; i < end; i++ {
		if !take(sc.at(int(i - sc.base)).e) {
			return i, true
		}
	}
	return end, false
}

// dropRange evicts [lo, hi] for the stream. The range always meets the
// window as a prefix or suffix (floor raises and full drops from below,
// rewinds from above); a middle intersection over-drops to the window's
// end, preserving contiguity.
func (c *entryCache) dropRange(stream, lo, hi uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.streams[stream]
	if sc == nil || sc.n == 0 {
		return
	}
	whi := sc.base + uint64(sc.n) - 1
	if hi < sc.base || lo > whi {
		return
	}
	if lo <= sc.base {
		for sc.n > 0 && sc.base <= hi {
			c.used -= sc.popFront().cost
		}
	} else {
		for sc.n > 0 && sc.base+uint64(sc.n)-1 >= lo {
			c.used -= sc.popBack().cost
		}
	}
	// An emptied window KEEPS its streamCache: a floor raise empties
	// the window of a stream that is still hot, and deleting here
	// made every floor cycle pay a fresh container and ring backing
	// (measured: +110 B/op on the floor-reclaim path). Cold streams
	// leave via eviction and removal, which mean cold.
}

// drop releases a stream's cache entirely — removal's path, where
// the stream IS cold and the container must not linger.
func (c *entryCache) drop(stream uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.streams[stream]
	if sc == nil {
		return
	}
	for sc.n > 0 {
		c.used -= sc.popFront().cost
	}
	delete(c.streams, stream)
}
