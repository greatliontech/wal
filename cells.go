package wal

import "sync"

// cells is the live per-stream cell registry: the current value, its
// committed revision, and the next monotone revision allocator.
//
// Revision allocation (allocRev) is separated from value publication
// (publish): an append allocates its monotone revision before writing the
// segment record, while publish exposes (value, rev) only once the record
// write succeeds (under index.mu together with any accompanying entries).
// Concurrent CellOf and pin-refresh reads therefore never observe a torn
// (old value, new revision) pair or a phantom cell from a failed or
// rejected write.
type cellSlot struct {
	val     Cell
	rev     uint64
	nextRev uint64
	present bool
}

type cells struct {
	mu           sync.RWMutex
	entries      map[uint64]cellSlot
	presentCount int
}

func newCells() *cells {
	return &cells{
		entries: map[uint64]cellSlot{},
	}
}

// allocRev reserves the next monotone cell revision for stream without
// mutating the published (val, rev) pair.
func (c *cells) allocRev(stream uint64) uint64 {
	c.mu.Lock()
	slot := c.entries[stream]
	slot.nextRev++
	c.entries[stream] = slot
	c.mu.Unlock()
	return slot.nextRev
}

// publish commits (v, rev) once its record write has succeeded.
func (c *cells) publish(stream uint64, v Cell, rev uint64) {
	c.mu.Lock()
	slot := c.entries[stream]
	if !slot.present || rev >= slot.rev {
		if !slot.present {
			slot.present = true
			c.presentCount++
		}
		slot.val = v
		slot.rev = rev
	}
	if rev > slot.nextRev {
		slot.nextRev = rev
	}
	c.entries[stream] = slot
	c.mu.Unlock()
}

// withRev returns the stored cell and its revision (for pin-refresh
// re-emission).
func (c *cells) withRev(stream uint64) (Cell, uint64, bool) {
	c.mu.RLock()
	slot := c.entries[stream]
	c.mu.RUnlock()
	if !slot.present {
		return Cell{}, 0, false
	}
	return slot.val, slot.rev, true
}

func (c *cells) get(stream uint64) (Cell, bool) {
	c.mu.RLock()
	slot := c.entries[stream]
	c.mu.RUnlock()
	if !slot.present {
		return Cell{}, false
	}
	return slot.val, true
}

// set seeds a replayed cell (open path) or applies a value under an
// explicit revision.
func (c *cells) set(stream uint64, v Cell, rev uint64) {
	c.mu.Lock()
	slot := c.entries[stream]
	if !slot.present {
		slot.present = true
		c.presentCount++
	}
	slot.val = v
	slot.rev = rev
	if rev > slot.nextRev {
		slot.nextRev = rev
	}
	c.entries[stream] = slot
	c.mu.Unlock()
}

func (c *cells) remove(stream uint64) {
	c.mu.Lock()
	if slot, ok := c.entries[stream]; ok {
		if slot.present {
			c.presentCount--
		}
		delete(c.entries, stream)
	}
	c.mu.Unlock()
}
