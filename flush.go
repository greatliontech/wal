package wal

import (
	"container/heap"
	"runtime"
	"time"
)

// completion is one async append's outstanding durability wait.
type completion struct {
	seq uint64
	ch  chan error // buffered (cap 1): fired under sy.mu, never blocks
}

// compHeap is a min-heap by seq (container/heap).
type compHeap []completion

func (h compHeap) Len() int           { return len(h) }
func (h compHeap) Less(i, j int) bool { return h[i].seq < h[j].seq }
func (h compHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *compHeap) Push(x any)        { *h = append(*h, x.(completion)) }
func (h *compHeap) Pop() any          { old := *h; n := len(old); c := old[n-1]; *h = old[:n-1]; return c }

// fireCompsLocked resolves every outstanding completion the current
// watermark covers, in watermark order. Called with sy.mu held.
func (s *segments) fireCompsLocked() {
	sy := &s.sy
	for len(sy.comps) > 0 && sy.comps[0].seq <= sy.synced {
		heap.Pop(&sy.comps).(completion).ch <- nil
	}
}

// failCompsLocked resolves EVERY outstanding completion with err —
// the poison latch's async surface (the original error) and close's loud
// refusal. Resolution is in seq order (heap pops) — unclaimed by the
// contract, kept deterministic. Called with sy.mu held.
func (s *segments) failCompsLocked(err error) {
	sy := &s.sy
	for len(sy.comps) > 0 {
		heap.Pop(&sy.comps).(completion).ch <- err
	}
}

// registerCompletion returns a channel resolving when every write at
// or below seq is durable (nil), the store poisons (the original
// error), or an out-of-contract submission straddled Close after
// shutdown began (ErrClosed). Already-covered seqs resolve immediately.
func (s *segments) registerCompletion(seq uint64) <-chan error {
	ch := make(chan error, 1)
	sy := &s.sy
	sy.mu.Lock()
	switch {
	case sy.err != nil:
		ch <- sy.err
	case sy.ackedBeforeClose >= seq:
		ch <- nil
	case sy.closing:
		ch <- ErrClosed
	default:
		if seq > sy.demand {
			sy.demand = seq
		}
		heap.Push(&sy.comps, completion{seq: seq, ch: ch})
		if !s.pipe && !sy.compDriverOn {
			sy.compDriverOn = true
			s.compDriverDone = make(chan struct{})
			go s.compDriver()
		}
		// Wake the flush driver — pipe mode's flusher or the
		// wave-mode driver, both of which wait on work.
		sy.work.Signal()
	}
	sy.mu.Unlock()
	return ch
}

// compDriver is wave mode's completion waiter: it participates in
// the ordinary wave-leadership protocol (sy.syncing) on behalf of
// async appends, leading flushes while completions are outstanding
// and blocking when caught up. Pipe mode never starts it.
func (s *segments) compDriver() {
	defer close(s.compDriverDone)
	sy := &s.sy
	sy.mu.Lock()
	for {
		if sy.closing || sy.err != nil {
			sy.mu.Unlock()
			return
		}
		if len(sy.comps) == 0 || sy.comps[0].seq <= sy.synced {
			sy.work.Wait()
			continue
		}
		if sy.syncing {
			// A sync() waiter leads, and its publish fires our heap.
			sy.cond.Wait()
			continue
		}
		demand := sy.comps[0].seq
		sy.syncing = true
		sy.mu.Unlock()
		ok := s.leadOneWave(demand)
		sy.mu.Lock()
		sy.syncing = false
		sy.cond.Broadcast()
		if !ok {
			sy.mu.Unlock()
			return
		}
	}
}

// waveFormation lets the forming wave close before the leader
// captures: while writeSeq still advances, fellow appenders are
// mid-write, and capturing now would split the wave — the classic
// group-commit shape is one leader flushing its own record while the
// other N-1 arrivals form the NEXT wave, two flushes where one
// covers all N. The clock is arrival stability inside a hard bound:
// the spin ends once polls stop observing growth, and the whole
// formation is bounded by a fraction of the observed flush duration
// (wave-formation windows are bounded by
// observed flush activity, never by later arrivals), with an
// iteration cap as the deterministic-scheduler backstop. The spin runs
// only when concurrency is evident — pending or recent waves above
// one — so single-stream workloads never enter it.
// The residual: one lone append arriving just after a burst dies
// (lastBatch still > 1) pays one quiet window — bounded well under
// the flush it precedes — before lastBatch falls back to 1 and the
// skip resumes.
func (s *segments) waveFormation() {
	s.runWaveFormation()
}

func (s *segments) runWaveFormation() (polls int, byDeadline bool) {
	if s.pipe || s.sy.poisoned.Load() || s.closed.Load() {
		return 0, false
	}
	// Read synced first: a rotation can publish a seal during formation,
	// and writeSeq must be at least as high as the sampled watermark.
	base := s.synced()
	if pending := s.writeSeq.Load() - base; pending <= 1 && s.lastBatch.Load() <= 1 {
		return 0, false
	}
	// Measured curve (8-group lockstep, ~5ms device flush): the
	// deadline divisor is flat across EMA/4..EMA/16 (0.129-0.130
	// flushes/op) — the quiet window below does the closing, whereas the
	// deadline is the fast-device and trickle bound.
	limit := time.Duration(s.flushEMA.Load()) / 8
	if limit <= 0 {
		return 0, false // no observation yet: first flush runs eager
	}
	if limit > 500*time.Microsecond {
		limit = 500 * time.Microsecond
	}
	// TWO exits, one per world. The wall-clock deadline (the
	// EMA-derived limit) bounds latency: on hardware the window is
	// a fraction of observed flush duration, fast devices and
	// continuous trickles included. The poll cap is the
	// scheduler-independence backstop: a runnable spinner starves a
	// deterministic scheduler's virtual clock, so a clock-only exit
	// never fires there (the DST wedge this loop once caused) — the
	// iteration bound terminates unconditionally under any
	// scheduler. Polls are Gosched steps, never sleeps (sleep
	// granularity overshoots the wake stagger, measured +14-17% on
	// the concurrent arms). Stability closes after quietPolls
	// growth-free polls — sized to cover the post-broadcast wake
	// stagger (calibration: 128/512/2048 all sit on the 0.128-0.130
	// flushes/op plateau at the 8-group lockstep probe, and 512 is
	// mid-plateau).
	deadline := time.Now().Add(limit)
	const quietPolls, capPolls = 512, 16384
	prev := s.writeSeq.Load()
	quiet := 0
	for n := 0; n < capPolls; n++ {
		runtime.Gosched()
		if s.sy.poisoned.Load() || s.closed.Load() {
			return n + 1, false
		}
		if !time.Now().Before(deadline) {
			return n + 1, true
		}
		cur := s.writeSeq.Load()
		if cur == prev {
			if quiet++; quiet >= quietPolls {
				return n + 1, false
			}
			continue
		}
		prev, quiet = cur, 0
	}
	return capPolls, false
}

func (s *segments) synced() uint64 {
	s.sy.mu.Lock()
	defer s.sy.mu.Unlock()
	return s.sy.synced
}

// publishFlush credits a successful barrier only if poison hasn't already
// failed the outstanding completions. A wave covers its captured target,
// not writes that arrived during the flush; only waves update lastBatch so
// segment seals never skew wave/pipe batching hysteresis.
func (s *segments) publishFlush(target uint64, isWave bool) error {
	sy := &s.sy
	sy.mu.Lock()
	defer sy.mu.Unlock()
	if sy.err != nil {
		return sy.err
	}
	if target > sy.synced {
		if isWave {
			s.lastBatch.Store(target - sy.synced)
		}
		sy.synced = target
		if !sy.closing {
			sy.ackedBeforeClose = target
		}
		s.syncedMirror.Store(target)
		sy.cond.Broadcast()
	}
	s.fireCompsLocked()
	return nil
}

// leadOneWave runs one capture-fsync-publish cycle for a wave leader or
// the pipe-mode flusher. If an intervening rotation seal already covered
// demand before capture, it returns true without issuing a redundant flush.
// Returns false on poison or a released file.
func (s *segments) leadOneWave(demand uint64) bool {
	if s.sy.poisoned.Load() {
		return false
	}
	if demand > 0 && s.syncedMirror.Load() >= demand {
		return true
	}
	s.waveFormation()
	if demand > 0 && s.syncedMirror.Load() >= demand {
		return true
	}
	s.mu.Lock()
	// A synchronous leader can reach capture after Close released the
	// file. Close already failed outstanding waits; sync returns ErrClosed.
	if s.sy.poisoned.Load() || s.f == nil {
		s.mu.Unlock()
		return false
	}
	target := s.writeSeq.Load()
	if (demand > 0 && s.syncedMirror.Load() >= demand) || target <= s.syncedMirror.Load() {
		s.mu.Unlock()
		return true
	}
	f := s.f
	s.flushRefs.Add(1)
	defer s.flushRefs.Done()
	s.mu.Unlock()
	if s.flushGate != nil {
		s.flushGate()
	}
	t0 := time.Now()
	if err := s.syncFile(f); err != nil {
		s.poison(err)
		return false
	}
	if !s.unsafeNoFsync {
		d := time.Since(t0).Nanoseconds()
		if d < 1 {
			// Clamp sub-tick durations (e.g. Windows coarse clock ticks
			// over NoSyncFS) to 1ns so FlushEMA distinguishes "observed a
			// flush" (> 0) from "no flush observed yet" (0) while keeping
			// waveFormation's d/8 window at 0.
			d = 1
		}
		prev := s.flushEMA.Load()
		if prev == 0 {
			s.flushEMA.Store(d)
		} else {
			s.flushEMA.Store(prev - prev/8 + d/8)
		}
	}
	return s.publishFlush(target, true) == nil
}

// sync blocks until every write at or below seq is durable. Wave mode is
// the leader protocol, whereas pipe mode only waits while the flusher leads.
func (s *segments) sync(seq uint64) error {
	sy := &s.sy
	sy.mu.Lock()
	for {
		if sy.err != nil {
			err := sy.err
			sy.mu.Unlock()
			return err
		}
		if sy.ackedBeforeClose >= seq {
			sy.mu.Unlock()
			return nil
		}
		if sy.closing {
			sy.mu.Unlock()
			return ErrClosed
		}
		if seq > sy.demand {
			sy.demand = seq
		}
		if s.pipe {
			sy.work.Signal() // wake the flusher in case it is idle
			sy.cond.Wait()   // woken by a wave or seal publishing progress
			continue
		}
		if sy.syncing {
			sy.cond.Wait()
			continue
		}
		sy.syncing = true
		sy.mu.Unlock()
		if !s.leadOneWave(seq) {
			sy.mu.Lock()
			sy.syncing = false
			err := sy.err
			if err == nil && sy.closing {
				err = ErrClosed
			}
			sy.cond.Broadcast()
			sy.mu.Unlock()
			return err
		}
		sy.mu.Lock()
		sy.syncing = false
		sy.cond.Broadcast()
	}
}

// flusherLoop is pipe mode's dedicated syncer: as long as unsynced durable
// demands exist it issues fdatasyncs back-to-back — no leader handoff, no
// rendezvous — and blocks (work-driven, not free-running) when caught up.
func (s *segments) flusherLoop() {
	defer close(s.flusherDone)
	sy := &s.sy
	for {
		sy.mu.Lock()
		var demand, pending uint64
		for {
			if sy.closing || sy.err != nil {
				sy.mu.Unlock()
				return
			}
			// writeSeq is atomic precisely so this check never takes s.mu
			// while holding sy.mu (write/rotate poison in the other order).
			if sy.demand > sy.synced {
				demand = sy.demand
				if w := s.writeSeq.Load(); w > sy.synced {
					pending = w - sy.synced
				} else {
					pending = 1
				}
				break
			}
			sy.work.Wait()
		}
		sy.mu.Unlock()
		// The batching window: eager back-to-back flushing was measured
		// as a regression — it shrinks the batch per flush. Waiting a
		// window after detecting pending work lets a batch accumulate
		// before the fsync. Adaptive mode tracks the measured optimum
		// (flush duration / 3) via the flush EMA, and the wait is
		// growth-clocked: it ends one step after arrivals stop instead
		// of always sleeping the full window. Close is delayed by at
		// most one window, which is bounded and benign.
		if w := s.window(); shouldWaitWindow(pending, s.lastBatch.Load(), w) {
			s.windowedWait(w)
		}
		if !s.leadOneWave(demand) {
			return
		}
	}
}

// windowedWait sleeps toward the window in scheduler-granularity
// steps, ending one step after a step observes no growth: a burst
// that lands quickly flushes quickly, while arrivals with gaps under one
// step sustain the window and slower ones count as stopped. The flusher
// is a dedicated goroutine at millisecond scale — sleep steps, never
// a spin.
func (s *segments) windowedWait(w time.Duration) {
	deadline := time.Now().Add(w)
	step := w / 16
	if step < 50*time.Microsecond {
		step = 50 * time.Microsecond
	}
	prev := s.writeSeq.Load()
	for {
		if s.closed.Load() || s.sy.poisoned.Load() {
			return
		}
		time.Sleep(step)
		if s.closed.Load() || s.sy.poisoned.Load() {
			return
		}
		cur := s.writeSeq.Load()
		if cur == prev || !time.Now().Before(deadline) {
			return
		}
		prev = cur
	}
}

// window resolves the pipe-mode batching window per Options.SyncWindow:
// fixed (>0), eager (<0), or adaptive (0): EMA(flush)/3 in [100µs, 2ms].
func (s *segments) window() time.Duration {
	switch {
	case s.syncWindow > 0:
		return s.syncWindow
	case s.syncWindow < 0:
		return 0
	}
	w := time.Duration(s.flushEMA.Load()) / 3
	switch {
	case w == 0:
		return 0 // no observation yet: first flush runs eager
	case w < 100*time.Microsecond:
		return 100 * time.Microsecond
	case w > 2*time.Millisecond:
		return 2 * time.Millisecond
	}
	return w
}

// shouldWaitWindow gates the batching window on BOTH signals, OR'd:
//   - live pending > 1: a burst hitting an idle store engages the window
//     immediately (no slow start)
//   - previous flush's batch > 1: sustained load keeps the window on even
//     though the queue is momentarily 1 right after a flush releases its
//     waiters — the window's purpose is waiting so the queue CAN fill,
//     which a live-only gate defeats.
//
// The gate exists because an IDLE time.Sleep floors at ~1ms regardless of
// the requested microseconds (Go timer granularity, whereas under load the busy
// scheduler services timers near-requested), so an ungated window adds a
// ~1ms latency floor to a quiet store's lone appends. Residual cost of
// the OR-gate: the first lone append after a busy period pays one window
// (lastBatch still >1) — bounded to one append per busy-to-idle
// transition.
func shouldWaitWindow(pending, lastBatch uint64, w time.Duration) bool {
	return w > 0 && (pending > 1 || lastBatch > 1)
}

// syncFile and syncDir bracket every flush issued to the filesystem,
// including warm-fill. UnsafeNoFsync bypasses both the call and its count.
func (s *segments) syncFile(f File) error {
	if s.unsafeNoFsync {
		return nil
	}
	s.flushBegin()
	err := f.Datasync()
	s.flushEnd()
	return err
}

func (s *segments) syncDir(d Dir) error {
	if s.unsafeNoFsync {
		return nil
	}
	s.flushBegin()
	err := d.Sync()
	s.flushEnd()
	return err
}

const (
	flushCountBits = 5
	flushCountMask = (1 << flushCountBits) - 1
	flushTimeShift = 4 // 16ns ticks: 59 + 4 = 63 bits covers the entire time.Duration range (~292y)
)

func (s *segments) sinceEpochTicks() uint64 {
	return uint64(max(int64(time.Since(s.epoch)), 0)) >> flushTimeShift
}

func (s *segments) flushInFlightAge() time.Duration {
	state := s.flushState.Load()
	if state == 0 {
		return 0
	}
	nowTicks := s.sinceEpochTicks()
	startTicks := state >> flushCountBits
	if nowTicks <= startTicks {
		return 0
	}
	return time.Duration((nowTicks - startTicks) << flushTimeShift)
}

func (s *segments) flushBegin() {
	for {
		old := s.flushState.Load()
		cnt := (old & flushCountMask) + 1
		if cnt > flushCountMask {
			panic("wal: flushState in-flight counter overflow")
		}
		since := old >> flushCountBits
		if cnt == 1 {
			since = s.sinceEpochTicks()
		}
		if s.flushState.CompareAndSwap(old, (since<<flushCountBits)|cnt) {
			return
		}
	}
}

func (s *segments) flushEnd() {
	for {
		old := s.flushState.Load()
		if old&flushCountMask == 0 {
			panic("wal: flushState in-flight counter underflow")
		}
		cnt := (old & flushCountMask) - 1
		var next uint64
		if cnt > 0 {
			// A completion with work still outstanding is progress: reset the
			// no-progress clock atomically with the remaining in-flight count.
			next = (s.sinceEpochTicks() << flushCountBits) | cnt
		}
		if s.flushState.CompareAndSwap(old, next) {
			break
		}
	}
	// Count issued calls on return, regardless of the durability verdict.
	s.fsyncs.Add(1)
}
