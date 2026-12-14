package wal

import (
	"errors"
	"io/fs"
)

// pinReport names the streams whose stale latest-cell/floor records are
// the SOLE blockers of the reclamation prefix (floors satisfied). The
// caller re-emits fresh pin records for them: without that, one idle
// stream pins its last segment forever and the prefix rule then halts ALL
// reclamation behind it.
type pinReport struct {
	blockerSeq   int
	cellStreams  []uint64
	floorStreams []uint64
	sealStreams  []uint64
}

func (r *pinReport) empty() bool {
	return len(r.cellStreams) == 0 && len(r.floorStreams) == 0 && len(r.sealStreams) == 0
}

func (r *pinReport) reset() {
	r.blockerSeq = 0
	r.cellStreams = r.cellStreams[:0]
	r.floorStreams = r.floorStreams[:0]
	r.sealStreams = r.sealStreams[:0]
}

const maxRetainedPinReportCap = 8192

func (r *pinReport) resetForPool() {
	r.blockerSeq = 0
	if cap(r.cellStreams) > maxRetainedPinReportCap {
		r.cellStreams = nil
	} else {
		r.cellStreams = r.cellStreams[:0]
	}
	if cap(r.floorStreams) > maxRetainedPinReportCap {
		r.floorStreams = nil
	} else {
		r.floorStreams = r.floorStreams[:0]
	}
	if cap(r.sealStreams) > maxRetainedPinReportCap {
		r.sealStreams = nil
	} else {
		r.sealStreams = r.sealStreams[:0]
	}
}

func (s *segments) recordReclaimFailure(err error) {
	s.reclaimErrMu.Lock()
	s.reclaimFailures++
	s.reclaimErrActive = true
	s.lastReclaimErr = err
	s.reclaimErrMu.Unlock()
}

func (s *segments) clearReclaimError() {
	s.reclaimErrMu.Lock()
	s.reclaimErrActive = false
	s.reclaimErrMu.Unlock()
}

func (s *segments) reclaimMetricsInto(m *Metrics) {
	s.reclaimErrMu.Lock()
	m.ReclaimFailures = s.reclaimFailures
	m.ReclaimErrorActive = s.reclaimErrActive
	m.LastReclaimError = s.lastReclaimErr
	s.reclaimErrMu.Unlock()
}

func (s *segments) ensureDeferredReclaim(wakeCh chan struct{}) {
	if wakeCh == nil {
		return
	}
	s.sy.mu.Lock()
	if s.sy.closing || s.sy.err != nil || s.sy.deferReclaimOn {
		s.sy.mu.Unlock()
		return
	}
	s.sy.deferReclaimOn = true
	s.deferReclaimStop = make(chan struct{})
	s.deferReclaimDone = make(chan struct{})
	s.sy.mu.Unlock()
	go s.deferredReclaimLoop(wakeCh)
}

func (s *segments) deferredReclaimLoop(wake <-chan struct{}) {
	defer close(s.deferReclaimDone)
	for {
		select {
		case <-s.deferReclaimStop:
			return
		case <-wake:
		}
		if s.closed.Load() || s.sy.poisoned.Load() {
			return
		}
		if s.deferReclaimFn != nil {
			s.deferReclaimFn()
		}
		if s.deferReclaimHook != nil {
			s.deferReclaimHook()
		}
	}
}

// removeDeletable reclaims the deletable unpinned prefix: evaluate the
// deletable sealed prefix (force-flushing pending metadata up to target when
// mustSync is true, or judging strictly against already flush-covered state on
// an unsolicited deferred-pin retry), defer any suffix blocked behind an active
// cold-read or ScanLive pin to automatic background retry as pins drain, and
// rename unpinned victims into the bounded recycle pool (overflow is removed)
// behind one directory fsync. Post-commit rename/remove failures sync any
// completed prefix of directory mutations and report through Metrics rather
// than failing a committed write.
func (s *segments) removeDeletable(report *pinReport, mustSync bool) (int64, int, error) {
	report.reset()
	s.mu.Lock()
	if !mustSync {
		if err := s.poisonErr(); err != nil {
			s.mu.Unlock()
			return 0, 0, err
		}
		if s.f == nil || s.closed.Load() {
			s.mu.Unlock()
			return 0, 0, ErrClosed
		}
	}
	target := s.writeSeq.Load()
	hasWork := false
	maxSealedSeq := 0
	if len(s.sealed) > 0 {
		maxSealedSeq = s.sealed[len(s.sealed)-1].seq
		if mustSync {
			hasWork = true
		} else {
			hasWork = s.deletableDurableLocked(s.sealed[0]) || floorsSatisfied(s.sealed[0], s.streams)
		}
	}
	s.mu.Unlock()

	if mustSync {
		// The pre-judgment flush is NOT reclamation-only cover: it is the
		// acked SetFloor's own durability (the floor record is
		// durable-class — a crash after the ack must not regress the
		// floor), which the reclamation's never-die-before-the-record
		// rule also rides. A judge-first reordering that skips this
		// flush on non-reclaiming passes was tried and REFUTED by the
		// crash-schedule suite (an acked floor regressed across a crash), so
		// the per-advance flush is the durable ack's price, not overhead.
		if err := s.sync(target); err != nil {
			return 0, 0, err
		}
	}
	if s.reclaimGate != nil {
		s.reclaimGate()
	}
	if !hasWork {
		return 0, 0, nil
	}

	var (
		deferred bool
		wakeCh   chan struct{}
	)
	defer func() {
		if deferred {
			s.ensureDeferredReclaim(wakeCh)
		}
	}()

	s.reclaimMu.Lock()
	defer s.reclaimMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.poisonErr(); err != nil {
		return 0, 0, err
	}
	if s.f == nil || s.closed.Load() {
		return 0, 0, ErrClosed
	}
	if len(s.sealed) == 0 {
		s.clearReclaimError()
		return 0, maxSealedSeq, nil
	}
	if mustSync {
		// If a concurrent Append/AppendAsync moved a blocking metadata pin past a
		// sealed prefix segment while Phase 1 was syncing (for example, a Lazy
		// cell write or in-flight AppendAsync that does not run reclaim itself),
		// flush up to the current writeSeq so Phase 2 reclaims that newly
		// unblocked segment rather than stranding it with an empty pinReport.
		for {
			needCatchupSync := false
			for _, m := range s.sealed {
				if m.seq > maxSealedSeq || !deletableLive(m, s.streams) {
					break
				}
				if !s.deletableDurableLocked(m) {
					needCatchupSync = true
				}
			}
			if !needCatchupSync {
				break
			}
			catchupTarget := s.writeSeq.Load()
			s.mu.Unlock()
			err := s.sync(catchupTarget)
			s.mu.Lock()
			if err != nil {
				return 0, 0, err
			}
			if perr := s.poisonErr(); perr != nil {
				return 0, 0, perr
			}
			if s.f == nil || s.closed.Load() {
				return 0, 0, ErrClosed
			}
			if len(s.sealed) == 0 {
				s.clearReclaimError()
				return 0, maxSealedSeq, nil
			}
		}
	}
	victimCount := 0
	for _, m := range s.sealed {
		if s.deletableDurableLocked(m) {
			victimCount++
			continue
		}
		// Pin-refresh report: only when floors are satisfied (entries dead)
		// and pins are the sole blockers on the current head blocker past the
		// durably deletable prefix, judged against LIVE state (a refresh never
		// deletes m directly, and the retry pass syncs its own fresh target).
		if floorsSatisfied(m, s.streams) {
			for g, ss := range m.streams {
				if !ss.cell && !ss.floor && !ss.seal {
					continue
				}
				live := s.streams[g]
				if live == nil {
					continue
				}
				if ss.cell && live.cur.cellSeg == m.seq {
					report.cellStreams = append(report.cellStreams, g)
				}
				if ss.floor && live.cur.floorSeg == m.seq {
					report.floorStreams = append(report.floorStreams, g)
				}
				if ss.seal && live.cur.sealSeg == m.seq {
					report.sealStreams = append(report.sealStreams, g)
				}
			}
			if !report.empty() {
				report.blockerSeq = m.seq
			}
		}
		break
	}
	if victimCount == 0 {
		return 0, maxSealedSeq, nil
	}
	var (
		unpinnedCount int
		filesToClose  []File
	)
	unpinnedCount, deferred, wakeCh, filesToClose = s.readPins.fenceUnpinnedPrefix(s.sealed[:victimCount])
	s.readPins.closeDetachedFiles(filesToClose)
	if unpinnedCount == 0 {
		return 0, maxSealedSeq, nil
	}

	var (
		reclaimed  int64
		cleanupErr error
	)
	n := 0
	for ; n < unpinnedCount; n++ {
		m := s.sealed[n]
		if len(s.pool) < s.poolDepth {
			dst := poolFilePath(s.dir, m.seq)
			switch err := s.fs.Rename(m.path, dst); {
			case errors.Is(err, fs.ErrNotExist):
				// Source vanished (out-of-spec external deletion):
				// tolerated, but the pool must not gain a phantom entry a
				// rotation would poison on.
			case err != nil:
				cleanupErr = err
			default:
				s.pool = append(s.pool, dst)
			}
		} else if err := s.fs.Remove(m.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			cleanupErr = err
		}
		if cleanupErr != nil {
			break
		}
		for g, ss := range m.streams {
			// The tombstone is gone with its segment, and every record it
			// killed was in the (now reclaimed) prefix — even when the
			// file itself went to the recycle pool, its records are dead.
			// Clearing the spent seq (and dropping an all-zero entry)
			// bounds the map by live streams plus unreclaimed removals.
			if !ss.tomb {
				continue
			}
			if st := s.streams[g]; st != nil && st.cur.tombSeg == m.seq {
				st.cur.tombSeg = 0
				synced := s.syncedMirror.Load()
				st.pruneFlushed(synced)
				if st.cur == (coreStreamState{}) && !st.hasUnflushed(synced) {
					delete(s.streams, g)
				}
			}
		}
		reclaimed += m.size
		s.liveBytes.Add(-m.size)
	}
	s.sealed = s.sealed[n:]
	if cleanupErr != nil {
		s.recordReclaimFailure(cleanupErr)
		report.reset()
	}
	if n > 0 {
		// Rename/remove persistence must be all-or-prefix: the dir fsync
		// makes the completed batch (including any partial prefix completed
		// before a mid-batch rename/unlink failure) durable, while for a crash
		// BEFORE it this leans on journaled-metadata ordering (ext4/xfs
		// persist same-dir renames in order) — a stated model assumption. A
		// dirf fsync failure poisons (errseq applies to directories too).
		if err := s.syncDir(s.dirf); err != nil {
			s.poison(err)
			report.reset()
			return reclaimed, maxSealedSeq, err
		}
	}
	if cleanupErr == nil {
		s.clearReclaimError()
	}
	return reclaimed, maxSealedSeq, nil
}

// deletable: a segment is reclaimable when every stream's records in it
// are dead — entries at or below the stream's floor, and neither its
// newest cell nor newest floor record lives here. A stream whose
// tombstone lives in a STRICTLY newer segment is exempt from every check:
// its records here are dead, and the stream's floor and pins no longer
// exist. Strictly newer keeps a recreated life honest — records a revived
// stream wrote into the tombstone's own segment (after it, by same-stream
// ordering) re-added meta there and must be judged normally.
func effectiveMaxIdx(seq int, maxIdx uint64, st coreStreamState) uint64 {
	if st.lastSeg > seq && st.lastIdx > 0 && st.lastIdx < maxIdx {
		return st.lastIdx
	}
	return maxIdx
}

func streamEntriesBlockCore(seq int, ss segStream, lp *coreStreamState) bool {
	if ss.maxIdx == 0 {
		return false
	}
	var st coreStreamState
	if lp != nil {
		if lp.tombSeg > seq {
			return false
		}
		st = *lp
	}
	return st.floor < effectiveMaxIdx(seq, ss.maxIdx, st)
}

func streamEntriesBlockSegment(seq int, ss segStream, lp *streamState) bool {
	if lp == nil {
		return streamEntriesBlockCore(seq, ss, nil)
	}
	return streamEntriesBlockCore(seq, ss, &lp.cur)
}

func streamBlocksCore(seq int, ss segStream, lp *coreStreamState) bool {
	if lp != nil && lp.tombSeg > seq {
		return false // a later tombstone killed every record here
	}
	if streamEntriesBlockCore(seq, ss, lp) {
		return true
	}
	if lp == nil {
		return ss.cell || ss.floor || ss.seal
	}
	if ss.cell && lp.cellSeg == seq {
		return true
	}
	if ss.floor && lp.floorSeg == seq {
		return true
	}
	if ss.seal && lp.sealSeg == seq {
		return true
	}
	return false
}

func streamBlocksSegment(seq int, ss segStream, lp *streamState) bool {
	if lp == nil {
		return streamBlocksCore(seq, ss, nil)
	}
	return streamBlocksCore(seq, ss, &lp.cur)
}

func streamBlocksDurable(seq int, ss segStream, lp *streamState, synced uint64) bool {
	if lp == nil {
		return streamBlocksCore(seq, ss, nil)
	}
	if streamBlocksCore(seq, ss, &lp.cur) {
		return true
	}
	if lp.prevSeq > synced && streamBlocksCore(seq, ss, &lp.prev) {
		return true
	}
	for i := range lp.pend {
		if lp.pend[i].wseq > synced && streamBlocksCore(seq, ss, &lp.pend[i].state) {
			return true
		}
	}
	return false
}

func deletableLive(m *segMeta, live map[uint64]*streamState) bool {
	for g, ss := range m.streams {
		if streamBlocksSegment(m.seq, ss, live[g]) {
			return false
		}
	}
	return true
}

// deletableDurableLocked reports whether m is fully dead with respect to both
// live in-memory state and all not-yet-flushed pin/floor transitions. Caller
// holds s.mu.
func (s *segments) deletableDurableLocked(m *segMeta) bool {
	synced := s.syncedMirror.Load()
	for g, ss := range m.streams {
		if streamBlocksDurable(m.seq, ss, s.streams[g], synced) {
			return false
		}
	}
	return true
}

// floorsSatisfied reports whether every stream's entries in m sit at or
// below the live floors (after accounting for shrinking rewinds), or are
// tombstone-dead (the entry-content half of deletability, which the pin-refresh
// report uses to tell "blocked by pins alone" from "entries still live").
func floorsSatisfied(m *segMeta, live map[uint64]*streamState) bool {
	for g, ss := range m.streams {
		if ss.maxIdx == 0 {
			continue
		}
		if streamEntriesBlockSegment(m.seq, ss, live[g]) {
			return false
		}
	}
	return true
}

func (s *segments) minInServiceSeq() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sealed) > 0 {
		return s.sealed[0].seq
	}
	if s.active != nil {
		return s.active.seq
	}
	return s.seq
}

// reclaimBlockers reports len(s.sealed) and appends into dst[:0] the sorted
// ascending IDs of all non-tombstoned streams whose non-superseded entries in
// s.sealed[0] exceed their published floor in ix. Streams pinning s.sealed[0]
// solely via metadata pins (cell, floor, install, seal) are excluded.
func (s *segments) reclaimBlockers(dst []uint64, ix *index) ([]uint64, int, error) {
	for {
		if err := s.readErr(); err != nil {
			return nil, 0, err
		}
		s.mu.Lock()
		if s.f == nil || s.closed.Load() {
			s.mu.Unlock()
			if err := s.poisonErr(); err != nil {
				return nil, 0, err
			}
			return nil, 0, ErrClosed
		}
		sealedN := len(s.sealed)
		if sealedN == 0 {
			s.mu.Unlock()
			return dst[:0], 0, nil
		}
		m := s.sealed[0]
		s.mu.Unlock()

		out := ix.filterReclaimBlockers(m, dst[:0])

		s.mu.Lock()
		if s.f == nil || s.closed.Load() {
			s.mu.Unlock()
			if err := s.poisonErr(); err != nil {
				return nil, 0, err
			}
			return nil, 0, ErrClosed
		}
		sameHead := len(s.sealed) == sealedN && s.sealed[0] == m
		s.mu.Unlock()
		if !sameHead {
			continue
		}
		sortUint64s(out, &s.sortScratch)
		return out, sealedN, nil
	}
}
