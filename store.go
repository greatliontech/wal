package wal

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// Store is the shared multi-stream log. Write calls for DIFFERENT streams may
// run concurrently, write calls for the SAME stream must be externally
// serialized over each operation's serialized region, and reads are
// linearizable and fully concurrent with all operations on the same
// stream and on other streams.
type Store struct {
	seg *segments
	cl  *cells
	ix  *index

	// refreshMu excludes pin-refresh re-emission (SetFloor's reclamation
	// pass) from racing a Remove: a refresh that read a stream's cell
	// before the tombstone but wrote its record after it would land the
	// record PAST the tombstone in file order — replay would resurrect a
	// removed stream's cell and the touch would re-pin its segment
	// forever. Under the mutex a refresh either finishes its write first
	// (the tombstone follows and kills it) or starts after the removal
	// (the cell lookup misses and it skips). Same-stream Append/SetFloor
	// vs Remove needs no exclusion — that is the store contract's caller
	// serialization, whereas pin-refresh is the one CROSS-stream writer of
	// stream-tagged records.
	refreshMu sync.Mutex

	// streamOps traps violations of the same-stream caller-serialization
	// contract: at most one same-stream WRITE operation in flight
	// (Append, Install, SetFloor, Seal, Remove — reads stay
	// concurrent, and pin-refresh's sanctioned cross-stream record
	// writes ride refreshMu, never a foreign stream's token). An
	// observed overlap is a caller bug whose behavior the contract
	// leaves undefined — the trap makes it loud instead of a silent
	// record-stream/live-state divergence. Best-effort by nature:
	// the token cannot observe every interleaving, only overlapping
	// op lifetimes.
	streamOps sync.Map // stream -> *atomic.Bool

	// syncGate is a test seam: called (when non-nil) between an Append or
	// AppendAsync record write and its sync/completion registration — the
	// window in which a straddling Close can begin, which sy.ackedBeforeClose
	// and sy.closing harden to a loud ErrClosed even when Close's final flush
	// persists the record's bytes.
	syncGate func()

	// submitGate is a test seam: called (when non-nil) at the head of
	// an append's submit, INSIDE the stream's serialized region — the
	// window in which a same-stream operation must trip the overlap trap.
	submitGate func()

	// refreshGate is a test seam: called (when non-nil) between a
	// refresh's pin-snapshot read and its record write — cell, floor,
	// and install paths alike — inside refreshMu. It parks a refresh
	// in exactly the read-done/write-pending window: the window the
	// mutex makes unobservable to Remove, and the window in which a
	// racing floor raise makes the pending re-emission stale (the
	// pins' own index gates carry that case).
	refreshGate   func()
	refreshSlab   []byte
	refreshItems  []batchRecord
	pinReportPool sync.Pool

	// scrubSem serializes scrub passes while allowing callers waiting on an
	// active pass to abort promptly on context cancellation. scrubCancel and
	// scrubDone govern Options.ScrubEvery's background cadence so the loop
	// aborts and drains before segments release.
	scrubSem     chan struct{}
	scrubRan     atomic.Bool
	scrubBuf     []byte
	scrubTargets []scrubTarget
	scrubCancel  context.CancelFunc
	scrubDone    chan struct{}

	// scrubVerdictGate is a test seam: called (when non-nil) after a
	// segment's walk refuted it and before the verdict takes the
	// lock — the window in which reclamation can retire the segment,
	// which the verdict's still-in-service re-check must honor.
	scrubVerdictGate func(path string)
}

func (w *Store) checkInit() {
	if w == nil || w.seg == nil {
		panic("wal: nil or uninitialized Store")
	}
}

// enterStreamOp takes stream's write-op token, panicking on overlap, and
// the caller releases it at the op's exit with Store(false) — returned
// as the token itself, not a closure, so a `defer w.enterStreamOp(...).Store(false)`
// costs no allocation.
func (w *Store) enterStreamOp(stream uint64, op string) *atomic.Bool {
	// Load-first: after a stream's first op the token lives in the
	// read-only map, and the hot path pays one lock-free hit.
	v, ok := w.streamOps.Load(stream)
	if !ok {
		v, _ = w.streamOps.LoadOrStore(stream, new(atomic.Bool))
	}
	b := v.(*atomic.Bool)
	if !b.CompareAndSwap(false, true) {
		panic(fmt.Sprintf("wal: concurrent same-stream %s on stream %d — same-stream write operations must be serialized by the caller", op, stream))
	}
	return b
}

// Open opens (or replays) the store in dir. When resuming the final
// segment in place, it flushes the adoption mark before returning in
// durable mode and fails if that flush fails.
func Open(ctx context.Context, dir string, o Options) (*Store, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	seg, cellsRS, ix, err := open(ctx, dir, o)
	if err != nil {
		return nil, err
	}
	cl := newCells()
	for stream, rc := range cellsRS {
		cl.set(stream, rc.cell, rc.rev)
	}
	ix.seg = seg
	ix.cl = cl
	w := &Store{
		seg:      seg,
		cl:       cl,
		ix:       ix,
		scrubSem: make(chan struct{}, 1),
	}
	seg.deferReclaimFn = w.reclaimDeferred
	if o.ScrubEvery > 0 {
		scrubCtx, scrubCancel := context.WithCancel(context.Background())
		w.scrubCancel = scrubCancel
		w.scrubDone = make(chan struct{})
		go w.scrubLoop(scrubCtx, o.ScrubEvery)
	}
	return w, nil
}

// Inspect replays the WAL directory in dir strictly read-only — issuing only a
// read-only OpenDir (listing direct child names literally via ReadNames and
// closing immediately without locking or syncing) and OpenRead on the
// filesystem seam, without creating directories, opening writable handles,
// acquiring exclusive directory locks, removing residue or spare files, or
// issuing device flushes. Only Options.FS, Options.EncryptionKey, and
// Options.SegmentSize (0 inherits the store's persisted segment size; a
// non-zero value must match any surviving segment's persisted size or Inspect
// returns ErrSegmentSizeMismatch) are consulted.
//
// Inspect returns an error wrapping fs.ErrNotExist when dir does not exist, an
// error when dir cannot be opened as a directory (for example, a regular file
// path), ErrInvalidKey on encryption key length, key, or mode mismatch against
// a surviving segment, ErrSegmentSizeMismatch when a non-zero
// Options.SegmentSize disagrees with a valid surviving store, and the same
// refusal errors as Open on format-version or corruption violations (wrapping
// ErrCorrupt). Otherwise Summary.Streams maps each live stream to its recovered
// metadata (empty when no surviving segments or live streams exist) and
// Summary.TornTail reports whether the final .seg file fell to rotation-crash
// residue (including when it is the sole .seg file) or stopped at non-zero
// bytes rather than EOF or the zeroed-tail sentinel.
func Inspect(ctx context.Context, dir string, o Options) (Summary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return inspect(ctx, dir, o)
}

// appendSubmit is the shared submit stage of Append and AppendAsync:
// the record written and indexed under the stream's serialized
// region. Returns the record's flush seq, with needsFlush false for a
// Lazy append.
func (w *Store) appendSubmit(stream uint64, ents []Entry, cell *Cell, class Class) (seq uint64, needsFlush bool, err error) {
	defer w.enterStreamOp(stream, "append").Store(false)
	if w.submitGate != nil {
		w.submitGate()
	}
	if err := w.seg.poisonErr(); err != nil {
		return 0, false, err
	}
	if w.seg.isClosed() {
		return 0, false, ErrClosed
	}
	if class != Durable && class != Lazy {
		return 0, false, fmt.Errorf("wal: invalid append class %d", class)
	}
	if class == Lazy && len(ents) > 0 {
		return 0, false, fmt.Errorf("wal: lazy appends may not carry entries")
	}
	if w.ix.isSealed(stream) {
		return 0, false, ErrSealed
	}
	if err := w.ix.checkAppend(stream, ents); err != nil {
		return 0, false, err
	}
	wireLen, ok := appendWireLen(ents, cell != nil, w.seg.cipher != nil)
	if !ok || wireLen > w.seg.maxRecordWireLen() {
		return 0, false, ErrRecordTooLarge
	}
	t := writeTouch{stream: stream, hasCell: cell != nil}
	if len(ents) > 0 {
		t.lastIdx = ents[len(ents)-1].Index
	}
	var rev uint64
	if cell != nil {
		rev = w.cl.allocRev(stream)
		t.cellRev = rev
	}
	seq, loc, err := w.seg.writeAppend(int(wireLen), stream, ents, cell, rev, t)
	if err != nil {
		return 0, false, err
	}
	if len(ents) > 0 || cell != nil {
		w.ix.commitAppend(stream, ents, loc, cell, rev, true, false)
	}
	return seq, class != Lazy, nil
}

// Append appends entries and optionally the stream's cell, as one record.
// A Durable append returns only after the record is flush-covered, while a Lazy
// append may ride unflushed until the next durable barrier and is legal only
// cell-only.
func (w *Store) Append(stream uint64, ents []Entry, cell *Cell, class Class) error {
	w.checkInit()
	seq, needsFlush, err := w.appendSubmit(stream, ents, cell, class)
	if err != nil || !needsFlush {
		return err
	}
	if w.syncGate != nil {
		w.syncGate()
	}
	return w.seg.sync(seq)
}

// AppendAsync is Append's durable submit stage: at return the record is
// written and indexed, and the stream's serialized region is over — the flush
// wait is the store's own. AppendAsync is always durable; use Append(..., Lazy)
// for lazy cell-only writes. The returned channel resolves exactly once: nil
// when the record is flush-covered (including by Close's final flush after an
// accepted return), the poison latch's ORIGINAL error if the store poisons, or
// ErrClosed if an out-of-contract submission raced concurrently with Close.
func (w *Store) AppendAsync(stream uint64, ents []Entry, cell *Cell) (seq uint64, done <-chan error, err error) {
	w.checkInit()
	seq, _, err = w.appendSubmit(stream, ents, cell, Durable)
	if err != nil {
		return 0, nil, err
	}
	if w.syncGate != nil {
		w.syncGate()
	}
	return seq, w.seg.registerCompletion(seq), nil
}

// FlushEMA reports the latency EMA of successful wave Datasync calls in
// nanoseconds, lock-free. Both sync modes sample waves, not segment seals.
// It is zero before the first sample and throughout UnsafeNoFsync mode.
func (w *Store) FlushEMA() int64 {
	w.checkInit()
	return w.seg.flushEMA.Load()
}

// DurableSeq reports the store's durable flush watermark, lock-free:
// every write whose AppendAsync seq is at or below it is
// flush-covered. It advances only on flush SUCCESS (waves, segment seals,
// and a clean final Close flush) — poison and a failed close never advance it.
func (w *Store) DurableSeq() uint64 {
	w.checkInit()
	return w.seg.syncedMirror.Load()
}

// Poisoned reports the store's poison latch, lock-free. Sticky: once
// set it never clears.
func (w *Store) Poisoned() bool {
	w.checkInit()
	return w.seg.sy.poisoned.Load()
}

// Install applies a snapshot installation: one atomic record raises the floor
// to index with the supplied epoch — past last is legal, the entry need not
// exist — and retains meta verbatim as the stream's floor metadata until a
// later floor raise or removal. The state cell is untouched.
func (w *Store) Install(stream, index, epoch uint64, meta []byte) error {
	w.checkInit()
	defer w.enterStreamOp(stream, "install").Store(false)
	if err := w.seg.poisonErr(); err != nil {
		return err
	}
	if w.seg.isClosed() {
		return ErrClosed
	}
	if index == 0 || index == ^uint64(0) {
		return fmt.Errorf("wal: install index must be in [1, math.MaxUint64)")
	}
	if w.ix.isSealed(stream) {
		return ErrSealed
	}
	floor, _, _ := w.ix.bounds(stream)
	if index <= floor {
		return ErrCompacted
	}
	wireLen, ok := floorWireLen(len(meta), w.seg.cipher != nil)
	if !ok || wireLen > w.seg.maxRecordWireLen() {
		return ErrRecordTooLarge
	}
	seq, _, err := w.seg.writeSized(int(wireLen), func(buf []byte) []byte {
		return installPayload(buf, stream, index, epoch, meta)
	}, writeTouch{stream: stream, floorIdx: index})
	if err != nil {
		return err
	}
	w.ix.noteInstall(stream, index, epoch, meta)
	if err := w.seg.sync(seq); err != nil {
		return err
	}
	return w.reclaim()
}

// FloorMeta serves the stream's newest floor metadata — the recovery
// summary carried by the floor-raising record that set the current
// floor, installation or SetFloor alike (a copy — the store's own
// bytes are never handed out). ok reports whether any floor-raising
// record exists, distinguishing an empty metadata payload from no
// metadata at all.
func (w *Store) FloorMeta(stream uint64) (meta []byte, ok bool, err error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return nil, false, err
	}
	_, _, meta, _, ok = w.ix.floorMeta(stream)
	return meta, ok, nil
}

// SetFloor raises the stream's floor to index: at or below the current floor
// reports ErrCompacted, while above the last entry panics as a caller contract
// violation. Raising the floor triggers prefix segment reclamation.
func (w *Store) SetFloor(stream uint64, index uint64, meta []byte) error {
	w.checkInit()
	defer w.enterStreamOp(stream, "set-floor").Store(false)
	if err := w.seg.poisonErr(); err != nil {
		return err
	}
	if w.seg.isClosed() {
		return ErrClosed
	}
	floor, _, last := w.ix.bounds(stream)
	if index <= floor {
		return ErrCompacted
	}
	if index > last {
		panic(fmt.Sprintf("wal: floor %d is out of bound last(%d)", index, last))
	}
	wireLen, ok := floorWireLen(len(meta), w.seg.cipher != nil)
	if !ok || wireLen > w.seg.maxRecordWireLen() {
		return ErrRecordTooLarge
	}
	// Resolve the floor epoch BEFORE pruning: the entry at index must
	// still be readable for the durable record (replay seeds reads at the
	// floor from it).
	epoch, err := w.ix.epoch(stream, index)
	if err != nil {
		return err
	}
	if _, _, err := w.seg.writeSized(int(wireLen), func(buf []byte) []byte {
		return floorPayload(buf, stream, index, epoch, meta)
	}, writeTouch{stream: stream, floorIdx: index}); err != nil {
		return err
	}
	w.ix.noteFloor(stream, index, epoch, meta)
	return w.reclaim()
}

// reclaim runs prefix segment reclamation (force-syncing pending metadata
// first). If the oldest non-deletable sealed segment's entry floors are
// satisfied and only stale metadata pins block reclamation, fresh pin records
// are re-emitted into the active segment and reclamation continues across any
// stacked idle-pinned prefix segments that were already sealed at entry.
func (w *Store) reclaim() error {
	return w.reclaimLoop(true)
}

func (w *Store) reclaimDeferred() {
	_ = w.reclaimLoop(false)
}

func (w *Store) reclaimLoop(mustSync bool) error {
	var rep *pinReport
	if v := w.pinReportPool.Get(); v != nil {
		rep = v.(*pinReport)
	} else {
		rep = new(pinReport)
	}
	defer func() {
		rep.resetForPool()
		w.pinReportPool.Put(rep)
	}()
	initMaxSealedSeq := 0
	prevBlockerSeq := 0
	for attempt := 0; ; attempt++ {
		reclaimed, maxSealedSeq, err := w.seg.removeDeletable(rep, mustSync)
		if attempt == 0 {
			initMaxSealedSeq = maxSealedSeq
		}
		if reclaimed > 0 {
			w.ix.pruneTombSegs(w.seg.minInServiceSeq() - 1)
		}
		if err != nil {
			return err
		}
		if rep.empty() || rep.blockerSeq <= prevBlockerSeq || rep.blockerSeq > initMaxSealedSeq {
			return nil
		}
		prevBlockerSeq = rep.blockerSeq
		if err := w.refreshPins(*rep); err != nil {
			if errors.Is(err, ErrSequenceExhausted) {
				return nil
			}
			return err
		}
		mustSync = true
	}
}

// refreshPins re-emits fresh pin records for the streams a blocked
// removeDeletable pass reported, serializing all payloads under refreshMu
// outside segments.mu and issuing coalesced segment writes via writeBatch.
// Held under refreshMu: see the field doc — this is the one writer of
// ANOTHER stream's records, and it must not interleave with that stream's
// Remove.
func (w *Store) refreshPins(rep pinReport) error {
	w.refreshMu.Lock()
	defer w.refreshMu.Unlock()
	nTotal := len(rep.cellStreams) + len(rep.floorStreams) + len(rep.sealStreams)
	if nTotal == 0 {
		return nil
	}
	var rawSlab []byte
	if cap(w.refreshSlab) >= nTotal*64 {
		rawSlab = w.refreshSlab[:0]
	} else {
		rawSlab = make([]byte, 0, nTotal*64)
	}
	var items []batchRecord
	if cap(w.refreshItems) >= nTotal {
		items = w.refreshItems[:0]
	} else {
		items = make([]batchRecord, 0, nTotal)
	}
	defer func() {
		if cap(rawSlab) <= maxRetainedScratch {
			w.refreshSlab = rawSlab[:0]
		} else {
			w.refreshSlab = nil
		}
		if cap(items) <= 4096 {
			w.refreshItems = items[:0]
		} else {
			w.refreshItems = nil
		}
	}()
	for _, rg := range rep.cellStreams {
		// Re-emit the stored cell AT ITS STORED REVISION: a real append
		// racing this refresh carries an allocated revision+1 and wins
		// replay regardless of file order (record.go).
		cell, rev, ok := w.cl.withRev(rg)
		if !ok {
			continue // removed since the report — the tombstone unpinned it
		}
		if w.refreshGate != nil {
			w.refreshGate()
		}
		off := len(rawSlab)
		rawSlab = appendPayload(rawSlab, rg, nil, &cell, rev)
		items = append(items, batchRecord{
			off: off,
			end: len(rawSlab),
			t:   writeTouch{stream: rg, hasCell: true, cellRev: rev},
		})
	}
	for _, rg := range rep.floorStreams {
		// The atomic summary snapshot, preserving whether the authoritative
		// summary came from Install or SetFloor — absent means removed since
		// the report (a tombstoned stream reads as never-written).
		idx, epoch, meta, isInstall, ok := w.ix.floorMeta(rg)
		if !ok {
			continue
		}
		if w.refreshGate != nil {
			w.refreshGate()
		}
		off := len(rawSlab)
		if isInstall {
			rawSlab = installPayload(rawSlab, rg, idx, epoch, meta)
		} else {
			rawSlab = floorPayload(rawSlab, rg, idx, epoch, meta)
		}
		items = append(items, batchRecord{
			off: off,
			end: len(rawSlab),
			t:   writeTouch{stream: rg, floorIdx: idx},
		})
	}
	for _, rg := range rep.sealStreams {
		if !w.ix.isSealed(rg) {
			continue // removed since the report — the tombstone unpinned it
		}
		off := len(rawSlab)
		rawSlab = sealPayload(rawSlab, rg)
		items = append(items, batchRecord{
			off: off,
			end: len(rawSlab),
			t:   writeTouch{stream: rg, seal: true},
		})
	}
	return w.seg.writeBatch(rawSlab, items)
}

// Seal durably fences the stream: the seal record is flush-covered before
// Seal acks, and every subsequent Append or Install fails with ErrSealed,
// across restarts, until the stream is removed. Reads, SetFloor, and Remove
// stay legal. Sealing an already-sealed stream is a no-op, and sealing a
// never-written stream fences the id preemptively.
func (w *Store) Seal(stream uint64) error {
	w.checkInit()
	defer w.enterStreamOp(stream, "seal").Store(false)
	if err := w.seg.poisonErr(); err != nil {
		return err
	}
	if w.seg.isClosed() {
		return ErrClosed
	}
	if w.ix.isSealed(stream) {
		return nil
	}
	seq, _, err := w.seg.writeSized(controlWireLen(w.seg.cipher != nil), func(buf []byte) []byte {
		return sealPayload(buf, stream)
	}, writeTouch{stream: stream, seal: true})
	if err != nil {
		return err
	}
	w.ix.noteSeal(stream)
	return w.seg.sync(seq)
}

// Remove writes a durable tombstone for the stream and erases its live
// state: the stream stops pinning segments, replay drops its prior
// records, and it reads as never-written. The closing reclamation pass
// reclaims whatever the removal unblocked.
func (w *Store) Remove(stream uint64) error {
	w.checkInit()
	tok := w.enterStreamOp(stream, "remove")
	retireToken := false
	defer func() {
		if retireToken {
			// Delete the map entry so ephemeral stream IDs do not accumulate
			// in streamOps while keeping tok == true so any concurrent racer
			// that loaded tok before Delete still traps with a panic.
			w.streamOps.Delete(stream)
			return
		}
		tok.Store(false)
	}()
	if err := w.seg.poisonErr(); err != nil {
		return err
	}
	if w.seg.isClosed() {
		return ErrClosed
	}
	w.refreshMu.Lock()
	seq, loc, err := w.seg.writeSized(controlWireLen(w.seg.cipher != nil), func(buf []byte) []byte {
		return tombstonePayload(buf, stream)
	}, writeTouch{stream: stream, tombstone: true})
	if err == nil {
		w.ix.removeStream(stream, loc.seg)
		retireToken = true
	}
	w.refreshMu.Unlock()
	if err != nil {
		return err
	}
	if err := w.seg.sync(seq); err != nil {
		return err
	}
	return w.reclaim()
}

// First returns the stream's first readable index (floor+1).
func (w *Store) First(stream uint64) (uint64, error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return 0, err
	}
	return w.ix.firstIndex(stream), nil
}

// Last returns the stream's last index (the floor itself when no entries
// remain above it, or 0 for a never-written stream).
func (w *Store) Last(stream uint64) (uint64, error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return 0, err
	}
	return w.ix.lastIndex(stream), nil
}

// Epoch returns the epoch at index i (the floor answers from the floor
// record, below it returns ErrCompacted, and above last returns ErrUnavailable).
func (w *Store) Epoch(stream, i uint64) (uint64, error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return 0, err
	}
	return w.ix.epoch(stream, i)
}

// Entries returns entries [lo, hi) with maxBytes accounted at each
// entry's persisted size, with the first entry always included.
func (w *Store) Entries(stream, lo, hi uint64, maxBytes int64) ([]Entry, error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return nil, err
	}
	return w.ix.entries(stream, lo, hi, maxBytes)
}

// CellOf returns the stream's cell. A poisoned store errors: it must
// never serve a cell whose backing record may be phantom.
func (w *Store) CellOf(stream uint64) (Cell, bool, error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return Cell{}, false, err
	}
	c, ok := w.ix.cellOf(stream)
	return c, ok, nil
}

// Sealed reports whether the stream is fenced — the read-side view of the
// fence, so a consumer need not probe with a side-effect-bearing Append.
func (w *Store) Sealed(stream uint64) (bool, error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return false, err
	}
	return w.ix.isSealed(stream), nil
}

// Streams returns the sorted ascending slice of all live (non-tombstoned)
// stream identifiers currently holding any live state across entries, floor,
// installation, state cell, or active/preemptive seal.
func (w *Store) Streams() ([]uint64, error) {
	w.checkInit()
	if err := w.seg.readErr(); err != nil {
		return nil, err
	}
	return w.ix.streamsList(), nil
}

// ScanLive captures an atomic point-in-time snapshot of all streams' live
// entry ranges above their floors and delivers every live entry (floor, last]
// in strictly ascending Index order per stream in a single sequential pass
// across the referenced segments. Entry payloads are detached from internal
// scan buffers. If ctx is canceled or fn returns a non-nil error, scanning
// stops immediately and returns that error.
func (w *Store) ScanLive(ctx context.Context, fn func(stream uint64, ents []Entry) error) error {
	w.checkInit()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := w.seg.readErr(); err != nil {
		return err
	}
	return w.ix.scanLive(ctx, fn)
}

// ReclaimBlockers reports the current count of sealed segments and appends
// into dst[:0] the sorted ascending IDs of all non-tombstoned streams whose
// non-superseded entries in the oldest sealed segment exceed their current
// floor. Streams referencing the oldest sealed segment solely through stale
// metadata pins are excluded.
func (w *Store) ReclaimBlockers(dst []uint64) (streams []uint64, sealedSegments int, err error) {
	w.checkInit()
	return w.seg.reclaimBlockers(dst, w.ix)
}

// Stats snapshots the coarse accounting surface.
func (w *Store) Stats() Stats {
	w.checkInit()
	var st Stats
	w.seg.statsInto(&st)
	return st
}

// Close flushes any not-yet-flushed records (draining accepted AppendAsync
// completions in per-stream order via final flush coverage, and making lazy
// cell writes durable — except under UnsafeNoFsync) and releases the store. On
// a poisoned store Close does NOT flush — it releases what it can and returns
// the latched cause; if Close's final flush fails, Close latches poison and
// resolves pending completions with the original flush error.
func (w *Store) Close() error {
	w.checkInit()
	driver, deferReclaim := w.seg.beginClose()
	if deferReclaim {
		<-w.seg.deferReclaimDone
	}
	if w.scrubCancel != nil {
		w.scrubCancel()
		<-w.scrubDone
	}
	if w.scrubRan.Load() {
		w.scrubSem <- struct{}{}
		w.scrubBuf = nil
		w.scrubTargets = nil
		<-w.scrubSem
	}
	return w.seg.close(driver)
}
