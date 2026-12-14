package wal

import "time"

// Metrics is the store's named observability surface. Each field maps to one
// instrument — name and kind in the field comment, all under the wal.*
// namespace. The exporter wiring belongs to the consumer, while this type pins
// names and semantics.
//
// Flushes counts each segment Datasync (including warm-fill) and directory
// Sync issued to the filesystem once it returns, including errors. NoSyncFS
// answers these calls; UnsafeNoFsync skips them entirely.
//
// Counter identities that hold unconditionally (rotation legs are counted
// at the rotation's success point — a failed, poisoning rotation counts
// nowhere) and are test-pinned: Rotations == Recycles + PrewarmServed +
// WarmStalls, CacheBytes <= CacheBudget, and Segments/PoolDepth match the
// files on disk.
type Metrics struct {
	// wal.flushes (counter): flush calls returned, successful or failed.
	Flushes int64
	// wal.appends (counter): post-open records written (Append, AppendAsync,
	// SetFloor, Install, Seal, Remove, and pin-refresh records all count —
	// one record each; open-time adoption marks are excluded).
	Appends uint64
	// wal.bytes_written (counter): logical record bytes handed to
	// the log (not device write amplification).
	BytesWritten int64
	// wal.live_bytes (gauge): logical record bytes not yet
	// reclaimed (retention + slop — files are preallocated, so this is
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
	// wal.flush_duration_ema (gauge): EMA (alpha=1/8) of successful
	// wave Datasync durations in either mode, excluding segment seals.
	FlushEMA time.Duration
	// wal.flush_in_flight_age (gauge): time without a flush
	// completion while flushes are in flight (zero when idle) —
	// completion-fed instruments cannot see a wedge while it wedges,
	// whereas this no-progress clock can.
	FlushInFlightAge time.Duration
	// wal.last_wave (gauge): records newly covered by the most recent
	// flush wave.
	LastWave uint64
	// wal.cold_scans (counter): read-path segment scans (cache
	// misses that went to disk).
	ColdScans int64
	// wal.cache_bytes (gauge) / wal.cache_budget (gauge):
	// store-wide retained entry-cache capacity (full payload slabs, ring
	// backing slices, reusable idle containers, and cache bookkeeping) and its
	// configured hard bound (0 when caching is disabled).
	CacheBytes  int64
	CacheBudget int64
	// wal.scrubs (counter): completed scrub passes.
	// wal.scrub_bytes (counter): record bytes the scrub
	// verified clean. wal.scrub_findings (counter): verified
	// integrity refutations (dead-segment reports and
	// the latching finding alike).
	Scrubs        int64
	ScrubBytes    int64
	ScrubFindings int64
	// wal.reclaim_failures (counter) / wal.reclaim_error_active (gauge, 0/1)
	// with the most recent original cause: retryable post-commit segment-to-pool
	// rename or segment-unlink cleanup failures (immediate and deferred passes
	// alike). ReclaimFailures and LastReclaimError persist for the store's
	// lifetime (including after a successful retry and after Close), while
	// ReclaimErrorActive clears once a subsequent pass resolves the blocked
	// cleanup. Reader-pin deferral is not a failure.
	ReclaimFailures    int64
	ReclaimErrorActive bool
	LastReclaimError   error
	// wal.poisoned (gauge, 0/1) with the latched cause: the store
	// has failed permanently and every operation errors.
	Poisoned    bool
	PoisonCause error
}

// Metrics snapshots the surface. Counters are monotone for the store's
// lifetime, while gauges are instantaneous.
func (w *Store) Metrics() Metrics {
	w.checkInit()
	s := w.seg
	m := Metrics{
		Flushes:          s.fsyncs.Load(),
		Appends:          s.writeSeq.Load(),
		BytesWritten:     s.bytes.Load(),
		LiveBytes:        s.liveBytes.Load(),
		FlushEMA:         time.Duration(s.flushEMA.Load()),
		FlushInFlightAge: s.flushInFlightAge(),
		LastWave:         s.lastBatch.Load(),
		ColdScans:        w.ix.coldScans.Load(),
		Scrubs:           s.scrubs.Load(),
		ScrubBytes:       s.scrubBytes.Load(),
		ScrubFindings:    s.scrubFindings.Load(),
		PoisonCause:      s.poisonErr(),
	}
	m.Poisoned = m.PoisonCause != nil
	s.reclaimMetricsInto(&m)
	s.mu.Lock()
	m.Rotations = s.rotations.Load()
	m.Recycles = s.recycles.Load()
	m.PrewarmServed = s.prewarmed.Load()
	m.WarmStalls = s.inlineWarms.Load()
	m.Segments = len(s.sealed)
	// A rotation that poisoned after its seal leaves the active meta as
	// the last SEALED meta (the replacement never arrived) — counting the
	// active slot then would double-count that segment.
	if s.f != nil && (len(s.sealed) == 0 || s.sealed[len(s.sealed)-1] != s.active) {
		m.Segments++
	}
	m.PoolDepth = len(s.pool)
	s.mu.Unlock()
	c := w.ix.cache
	m.CacheBytes, m.CacheBudget = c.usedBytes(), c.budget
	return m
}

// FlushSignal reads Metrics.Flushes, the wave latency EMA and the time
// without a completion while flushes are in flight (zero when idle),
// without the full Metrics snapshot's locks.
func (w *Store) FlushSignal() (flushes int64, ema, stalled time.Duration) {
	w.checkInit()
	s := w.seg
	return s.fsyncs.Load(), time.Duration(s.flushEMA.Load()), s.flushInFlightAge()
}
