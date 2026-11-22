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
type cells struct {
	mu      sync.RWMutex
	val     map[uint64]Cell
	rev     map[uint64]uint64
	nextRev map[uint64]uint64
}

func newCells() *cells {
	return &cells{
		val:     map[uint64]Cell{},
		rev:     map[uint64]uint64{},
		nextRev: map[uint64]uint64{},
	}
}

// allocRev reserves the next monotone cell revision for stream without
// mutating the published (val, rev) pair.
func (c *cells) allocRev(stream uint64) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextRev[stream]++
	return c.nextRev[stream]
}

// publish commits (v, rev) once its record write has succeeded.
func (c *cells) publish(stream uint64, v Cell, rev uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if rev >= c.rev[stream] {
		c.val[stream] = v
		c.rev[stream] = rev
	}
	if rev > c.nextRev[stream] {
		c.nextRev[stream] = rev
	}
}

// withRev returns the stored cell and its revision (for pin-refresh
// re-emission).
func (c *cells) withRev(stream uint64) (Cell, uint64, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.val[stream]
	if !ok {
		return Cell{}, 0, false
	}
	return v, c.rev[stream], true
}

func (c *cells) get(stream uint64) (Cell, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.val[stream]
	return v, ok
}

// set seeds a replayed cell (open path) or applies a value under an
// explicit revision.
func (c *cells) set(stream uint64, v Cell, rev uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.val[stream] = v
	c.rev[stream] = rev
	if rev > c.nextRev[stream] {
		c.nextRev[stream] = rev
	}
}

func (c *cells) remove(stream uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.val, stream)
	delete(c.rev, stream)
	delete(c.nextRev, stream)
}

func (c *cells) appendStreams(dst []uint64) []uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for s := range c.val {
		dst = append(dst, s)
	}
	return dst
}
