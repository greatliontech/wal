package wal

import "time"

// Metrics is the store's named observability surface (docs/specs/wal.md
// §9). Each field maps to one instrument — name and kind in the field
// comment, all under the wal.* namespace; the exporter wiring belongs to
// the consumer, this pins names and semantics.
//
// The flush counter's meaning: Flushes counts PHYSICAL flush syscalls the
// store issued — fdatasync on segment fds, fsync on directory fds, the
// warm-fill flush. An elided flush (UnsafeNoFsync) is not a flush.
//
// Counter identities that hold unconditionally (rotation legs are counted
// at the rotation's success point — a failed, poisoning rotation counts
// nowhere) and are test-pinned: Rotations == Recycles + PrewarmServed +
// WarmStalls; CacheBytes <= CacheBudget; Segments/PoolDepth match the
// files on disk.
type Metrics struct {
	// wal.flushes (counter): physical flush syscalls issued.
	Flushes int64
	// wal.appends (counter): records written (Append, SetFloor,
	// Remove and pin-refresh records all count — one record each).
	Appends uint64
	// wal.bytes_written (counter): logical record bytes handed to
	// the log (not device write amplification).
	BytesWritten int64
	// wal.live_bytes (gauge): logical record bytes not yet
	// reclaimed (retention + slop; files are preallocated, so this is
	// content, not file size).
	LiveBytes int64
	// wal.segments (gauge): segment files in service (sealed +
	// active).
	Segments int
	// wal.pool_depth (gauge): recycled files awaiting reuse.
	PoolDepth int
	// wal.rotations (counter): segments brought into service
	// by rotation (an adopted segment re-enters service uncounted —
	// no segment was provisioned).
	Rotations int64
	// wal.recycles (counter): rotations served from the pool.
	Recycles int64
	// wal.prewarm_served (counter): rotations served by the
	// pipelined spare.
	PrewarmServed int64
	// wal.warm_stalls (counter): rotations that paid the inline
	// zero-fill stall (neither pool nor spare could serve).
	WarmStalls int64
	// wal.flush_duration_ema (gauge): EMA (alpha=1/8) of observed
	// flush duration — the adaptive sync window's input.
	FlushEMA time.Duration
	// wal.flush_in_flight_age (gauge): time without a flush
	// completion while flushes are in flight (zero when idle) —
	// completion-fed instruments cannot see a wedge while it wedges;
	// this no-progress clock can.
	FlushInFlightAge time.Duration
	// wal.last_wave (gauge): appends covered by the most recent
	// flush (group-commit wave size).
	LastWave uint64
	// wal.cold_scans (counter): read-path segment scans (cache
	// misses that went to disk).
	ColdScans int64
	// wal.cache_bytes (gauge) / wal.cache_budget (gauge):
	// entry-cache occupancy and its configured bound.
	CacheBytes  int64
	CacheBudget int64
	// wal.scrubs (counter): completed scrub passes;
	// wal.scrub_bytes (counter): record bytes the scrub
	// verified clean; wal.scrub_findings (counter): verified
	// integrity refutations (REQ-wal-scrub — dead-segment reports and
	// the latching finding alike).
	Scrubs        int64
	ScrubBytes    int64
	ScrubFindings int64
	// wal.poisoned (gauge, 0/1) with the latched cause: the store
	// has failed permanently and every operation errors
	// (docs/specs/wal.md §8).
	Poisoned    bool
	PoisonCause error
}

// Metrics snapshots the surface. Counters are monotone for the store's
// lifetime; gauges are instantaneous.
func (w *Store) Metrics() Metrics {
	s := w.seg
	m := Metrics{
		Flushes:       s.fsyncs.Load(),
		Appends:       s.writeSeq.Load(),
		BytesWritten:  s.bytes.Load(),
		LiveBytes:     s.liveBytes.Load(),
		Rotations:     s.rotations.Load(),
		Recycles:      s.recycles.Load(),
		PrewarmServed: s.prewarmed.Load(),
		WarmStalls:    s.inlineWarms.Load(),
		FlushEMA:      time.Duration(s.flushEMA.Load()),
		LastWave:      s.lastBatch.Load(),
		ColdScans:     w.ix.coldScans.Load(),
		Scrubs:        s.scrubs.Load(),
		ScrubBytes:    s.scrubBytes.Load(),
		ScrubFindings: s.scrubFindings.Load(),
		PoisonCause:   s.poisonErr(),
	}
	if since := s.flushSince.Load(); since != 0 {
		m.FlushInFlightAge = time.Since(walEpoch) - time.Duration(since)
	}
	m.Poisoned = m.PoisonCause != nil
	s.mu.Lock()
	m.Segments = len(s.sealed)
	// A rotation that poisoned after its seal leaves the active meta as
	// the last SEALED meta (the replacement never arrived); counting the
	// active slot then would double-count that segment.
	if s.f != nil && (len(s.sealed) == 0 || s.sealed[len(s.sealed)-1] != s.active) {
		m.Segments++
	}
	m.PoolDepth = len(s.pool)
	s.mu.Unlock()
	c := w.ix.cache
	c.mu.Lock()
	m.CacheBytes, m.CacheBudget = c.used, c.budget
	c.mu.Unlock()
	return m
}

// FlushSignal reads the flush instruments alone — the count of
// physical flushes, the duration EMA, and the age of the oldest
// in-flight flush (zero when none) — without the full Metrics
// snapshot's locks: the trio is the input to latency-sensitive
// consumers that sample on a tight cadence; the in-flight age is
// what makes a flush stalled ACROSS sampling intervals visible while
// it stalls.
func (w *Store) FlushSignal() (flushes int64, ema, stalled time.Duration) {
	s := w.seg
	if since := s.flushSince.Load(); since != 0 {
		stalled = time.Since(walEpoch) - time.Duration(since)
	}
	return s.fsyncs.Load(), time.Duration(s.flushEMA.Load()), stalled
}
