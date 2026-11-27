package wal

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// Store is the shared multi-stream log. Concurrency contract
// (docs/specs/wal.md §7): write calls for DIFFERENT streams may run
// concurrently; write calls for the SAME stream must be externally
// serialized over each operation's serialized region; reads are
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
	// serialization; pin-refresh is the one CROSS-stream writer of
	// stream-tagged records.
	refreshMu sync.Mutex

	// streamOps traps violations of the §7 caller-serialization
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

	// syncGate is a test seam: called (when non-nil) between an
	// Append's record write and its durability wave — the window in
	// which a §7-breaching Close can complete, which the sync-stage
	// guard (leadOneWave's nil-file wave failure) hardens to a loud
	// ErrClosed.
	syncGate func()

	// submitGate is a test seam: called (when non-nil) at the head of
	// an append's submit, INSIDE the stream's serialized region — the
	// window in which a same-stream operation must trip the §7 trap.
	submitGate func()

	// refreshGate is a test seam: called (when non-nil) between a
	// refresh's pin-snapshot read and its record write — cell, floor,
	// and install paths alike — inside refreshMu. It parks a refresh
	// in exactly the read-done/write-pending window: the window the
	// mutex makes unobservable to Remove, and the window in which a
	// racing floor raise makes the pending re-emission stale (the
	// pins' own index gates carry that case).
	refreshGate  func()
	refreshSlab  []byte
	refreshItems []batchRecord

	// scrubMu serializes scrub passes (REQ-wal-scrub); scrubStop and
	// scrubDone are the background cadence's lifecycle
	// (Options.ScrubEvery) — the loop stops before the segments
	// release, so a pass never reads released state. closeOnce keeps
	// a sequential double Close from re-closing the stop channel.
	scrubMu      sync.Mutex
	scrubBuf     []byte
	scrubTargets []scrubTarget
	scrubStop    chan struct{}
	scrubDone    chan struct{}
	closeOnce    sync.Once

	// scrubVerdictGate is a test seam: called (when non-nil) after a
	// segment's walk refuted it and before the verdict takes the
	// lock — the window in which reclamation can retire the segment,
	// which the verdict's still-in-service re-check must honor
	// (REQ-wal-scrub: reclaimed mid-pass is judged by neither side).
	scrubVerdictGate func(path string)
}

// enterStreamOp takes stream's write-op token, panicking on overlap
// (the §7 trap above); the caller releases it at the op's exit with
// Store(false) — returned as the token itself, not a closure, so a
// `defer w.enterStreamOp(...).Store(false)` costs no allocation (the
// deferred call's receiver is evaluated at the defer statement).
func (w *Store) enterStreamOp(stream uint64, op string) *atomic.Bool {
	// Load-first: after a stream's first op the token lives in the
	// read-only map, and the hot path pays one lock-free hit.
	v, ok := w.streamOps.Load(stream)
	if !ok {
		v, _ = w.streamOps.LoadOrStore(stream, new(atomic.Bool))
	}
	b := v.(*atomic.Bool)
	if !b.CompareAndSwap(false, true) {
		panic(fmt.Sprintf("wal: concurrent same-stream %s on stream %d — same-stream write operations are caller-serialized (docs/specs/wal.md §7)", op, stream))
	}
	return b
}

// Open opens (or replays) the store in dir.
func Open(dir string, o Options) (*Store, error) {
	seg, cellsRS, ix, err := open(dir, o)
	if err != nil {
		return nil, err
	}
	cl := newCells()
	for stream, rc := range cellsRS {
		cl.set(stream, rc.cell, rc.rev)
	}
	ix.seg = seg
	ix.cl = cl
	w := &Store{seg: seg, cl: cl, ix: ix}
	if o.ScrubEvery > 0 {
		w.scrubStop = make(chan struct{})
		w.scrubDone = make(chan struct{})
		go w.scrubLoop(o.ScrubEvery)
	}
	return w, nil
}

// Inspect replays the WAL directory in dir strictly read-only — issuing only a
// read-only OpenDir probe (closed immediately without locking or syncing),
// Glob, and OpenRead on the filesystem seam, without creating directories,
// opening writable handles, acquiring exclusive directory locks, removing
// residue or spare files, or issuing device flushes (docs/specs/wal.md §5.1,
// REQ-wal-inspect). Only Options.FS, Options.EncryptionKey, and
// Options.SegmentSize (optional buffer-sizing hint; 0 uses the default bounded
// scan window) are consulted.
//
// Inspect returns an error wrapping fs.ErrNotExist when dir does not exist, an
// error when dir cannot be opened as a directory (for example, a regular file
// path), ErrInvalidKey on encryption key or mode mismatch against a surviving
// segment, and the same refusal errors as Open on format-version or corruption
// violations. Otherwise Summary.Streams maps each live stream to its recovered
// metadata (empty when no surviving segments or live streams exist) and
// Summary.TornTail reports whether the final .seg file fell to rotation-crash
// residue (including when it is the sole .seg file) or stopped at non-zero
// bytes rather than EOF or the zeroed-tail sentinel.
func Inspect(dir string, o Options) (Summary, error) {
	return inspect(dir, o)
}

// appendSubmit is the shared submit stage of Append and AppendAsync:
// the record written and indexed under the stream's serialized
// region. Returns the record's flush seq; needsFlush is false for a
// Lazy append (it rides unsynced until the next durable barrier — a
// crash may lose it, docs/specs/wal.md §4.2).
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
	if class == Lazy && len(ents) > 0 {
		return 0, false, fmt.Errorf("wal: lazy appends may not carry entries")
	}
	// The seal fence (REQ-wal-seal): a sealed stream refuses the whole Append
	// surface — entries and cells, either class — until removal. No
	// TOCTOU under the §7 contract: same-stream write calls are
	// caller-serialized, so Seal cannot race this check.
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
		w.ix.commitAppend(stream, ents, loc, cell, rev, true)
	}
	return seq, class != Lazy, nil
}

// Append appends entries and optionally the stream's cell, as one record
// (docs/specs/wal.md §2). A Durable append returns only after the record
// is flush-covered; a Lazy append may ride unflushed until the next
// durable barrier and is legal only cell-only. The caller is a flush
// WAITER: in wave mode it participates in wave leadership itself
// (the completion protocol is the one place Append and AppendAsync
// differ — the submit stage is one body).
func (w *Store) Append(stream uint64, ents []Entry, cell *Cell, class Class) error {
	seq, needsFlush, err := w.appendSubmit(stream, ents, cell, class)
	if err != nil || !needsFlush {
		return err
	}
	if w.syncGate != nil {
		w.syncGate()
	}
	return w.seg.sync(seq)
}

// AppendAsync is Append's submit stage: at return the record is
// written and indexed, and the stream's serialized region (§7) is
// over — the flush wait is the store's own. The returned channel
// resolves exactly once: nil when the record is flush-covered, the
// poison latch's ORIGINAL error if the store poisons
// (REQ-wal-poison-latch), or ErrClosed if the store closes over the
// outstanding wait (a §7 caller breach made loud). Completions
// resolve in submission order per stream — the durable watermark is
// monotone and same-stream submits are caller-serialized, so a
// resolved completion covers every earlier submit of its stream.
// seq is the record's flush sequence: DurableSeq() >= seq is the
// lock-free already-durable fast check (zero for a no-flush append,
// which resolves immediately). Submit-stage refusals (seal fence,
// index refusal, ErrRecordTooLarge, write error) return err with no
// channel.
func (w *Store) AppendAsync(stream uint64, ents []Entry, cell *Cell, class Class) (seq uint64, done <-chan error, err error) {
	seq, needsFlush, err := w.appendSubmit(stream, ents, cell, class)
	if err != nil {
		return 0, nil, err
	}
	if !needsFlush {
		d := make(chan error, 1)
		d <- nil
		return 0, d, nil
	}
	if w.syncGate != nil {
		w.syncGate()
	}
	return seq, w.seg.registerCompletion(seq), nil
}

// FlushEMA reports the store's observed flush-duration EMA in
// nanoseconds (zero before the first flush), lock-free — the
// caller's medium-adaptive submit gates on it (a µs-class medium
// flushes inline; a ms-class one pipelines).
func (w *Store) FlushEMA() int64 { return w.seg.flushEMA.Load() }

// DurableSeq reports the store's durable flush watermark, lock-free:
// every write whose AppendAsync seq is at or below it is
// flush-covered. It advances only on flush SUCCESS — poison and
// close never advance it; their completions surface through the
// channels alone. A caller acknowledging on the watermark instead
// of the channel therefore checks Poisoned too: a clear latch makes
// the watermark verdict equivalent to the channel's.
func (w *Store) DurableSeq() uint64 { return w.seg.syncedMirror.Load() }

// Poisoned reports the store's poison latch, lock-free. Sticky: once
// set it never clears (REQ-wal-poison-latch).
func (w *Store) Poisoned() bool { return w.seg.sy.poisoned.Load() }

// Install applies a snapshot installation (REQ-wal-install): one
// atomic record raises the floor to index with the supplied epoch —
// past last is legal, the entry need not exist — replaces the
// stream's entries with the empty suffix above index, and retains
// meta verbatim as the stream's floor metadata (one fold with
// SetFloor's — the newest floor-raising record's metadata is the
// recovery summary FloorMeta serves) until a later floor raise or
// removal. The state cell is untouched.
func (w *Store) Install(stream, index, epoch uint64, meta []byte) error {
	defer w.enterStreamOp(stream, "install").Store(false)
	// The poison gate precedes every state answer (REQ-wal-poison-latch):
	// a phantom-advanced floor after a failed sync must surface the
	// latched error, never an already-compacted verdict.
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
	}, writeTouch{stream: stream, instIdx: index})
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
// bytes are never handed out); ok reports whether any floor-raising
// record exists, distinguishing an empty metadata payload from no
// metadata at all.
func (w *Store) FloorMeta(stream uint64) (meta []byte, ok bool, err error) {
	if err := w.seg.poisonErr(); err != nil {
		return nil, false, err
	}
	_, _, meta, ok = w.ix.floorMeta(stream)
	return meta, ok, nil
}

// SetFloor raises the stream's floor to index (docs/specs/wal.md §2):
// at or below the current floor reports ErrCompacted; above the last
// entry is a caller contract violation. The epoch at the floor is
// resolved from the store's own entries and carried in the floor
// record alongside meta — the caller's recovery summary at the floor,
// retained and served back by FloorMeta exactly as an installation's
// metadata is: recovery state whose log context is reclaimed must
// ride the record that reclaims it. Raising the floor triggers
// reclamation.
func (w *Store) SetFloor(stream uint64, index uint64, meta []byte) error {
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
// first). If the oldest sealed segment's entry floors are satisfied and only
// stale metadata pins block reclamation, fresh pin records are re-emitted
// into the active segment and reclamation retries once.
func (w *Store) reclaim() error {
	for attempt := 0; ; attempt++ {
		_, rep, err := w.seg.removeDeletable()
		if err != nil {
			return err
		}
		if attempt > 0 || (len(rep.cellStreams) == 0 && len(rep.floorStreams) == 0 && len(rep.sealStreams) == 0 && len(rep.instStreams) == 0) {
			return nil
		}
		if err := w.refreshPins(rep); err != nil {
			return err
		}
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
	nTotal := len(rep.cellStreams) + len(rep.floorStreams) + len(rep.instStreams) + len(rep.sealStreams)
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
			continue // removed since the report; the tombstone unpinned it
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
		// The atomic summary triple, never a torn pairing of a fresh
		// bounds read with older metadata; absent means removed since
		// the report — a tombstoned stream reads as never-written.
		idx, epoch, meta, ok := w.ix.floorMeta(rg)
		if !ok {
			continue
		}
		if w.refreshGate != nil {
			w.refreshGate()
		}
		off := len(rawSlab)
		rawSlab = floorPayload(rawSlab, rg, idx, epoch, meta)
		items = append(items, batchRecord{
			off: off,
			end: len(rawSlab),
			t:   writeTouch{stream: rg, floorIdx: idx},
		})
	}
	for _, rg := range rep.instStreams {
		idx, epoch, meta, ok := w.ix.floorMeta(rg)
		if !ok {
			continue
		}
		if w.refreshGate != nil {
			w.refreshGate()
		}
		off := len(rawSlab)
		rawSlab = installPayload(rawSlab, rg, idx, epoch, meta)
		items = append(items, batchRecord{
			off: off,
			end: len(rawSlab),
			t:   writeTouch{stream: rg, instIdx: idx},
		})
	}
	for _, rg := range rep.sealStreams {
		if !w.ix.isSealed(rg) {
			continue // removed since the report; the tombstone unpinned it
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

// Seal durably fences the stream (docs/specs/wal.md §2, REQ-wal-seal): the
// seal record is flush-covered before Seal acks, and every subsequent
// Append — entries or cell, either class — fails with ErrSealed, across
// restarts, until the stream is removed. Reads, SetFloor, and Remove
// stay legal: a fenced stream can still be drained, compacted, and
// retired. Sealing an already-sealed stream is a no-op; sealing a
// never-written stream fences the id preemptively.
func (w *Store) Seal(stream uint64) error {
	defer w.enterStreamOp(stream, "seal").Store(false)
	// The poison gate must precede the no-op check: a Seal whose flush
	// failed leaves sealSeg set in memory with a possibly-phantom record
	// — a retry hitting the no-op path would ack a fence the crash image
	// may not carry (REQ-wal-seal, §8).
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
	// Always flush: an unflushed seal would silently un-fence the stream
	// at the next crash — the fencing half of chain-rebind must hold
	// durably once acked.
	return w.seg.sync(seq)
}

// Remove writes a durable tombstone for the stream and erases its live
// state: the stream stops pinning segments, replay drops its prior
// records, and it reads as never-written. The closing reclamation pass
// reclaims whatever the removal unblocked.
func (w *Store) Remove(stream uint64) error {
	defer w.enterStreamOp(stream, "remove").Store(false)
	if err := w.seg.poisonErr(); err != nil {
		return err
	}
	w.refreshMu.Lock()
	seq, _, err := w.seg.writeSized(controlWireLen(w.seg.cipher != nil), func(buf []byte) []byte {
		return tombstonePayload(buf, stream)
	}, writeTouch{stream: stream, tombstone: true})
	if err == nil {
		w.ix.removeStream(stream)
	}
	w.refreshMu.Unlock()
	if err != nil {
		return err
	}
	// Always flush: a lost tombstone silently resurrects the stream on
	// reopen (removal is not reconstructible the way a lazy cell is).
	if err := w.seg.sync(seq); err != nil {
		return err
	}
	return w.reclaim()
}

// First returns the stream's first readable index (floor+1).
func (w *Store) First(stream uint64) (uint64, error) {
	if err := w.seg.poisonErr(); err != nil {
		return 0, err
	}
	return w.ix.firstIndex(stream), nil
}

// Last returns the stream's last index (the floor itself when no entries
// remain above it; 0 for a never-written stream).
func (w *Store) Last(stream uint64) (uint64, error) {
	if err := w.seg.poisonErr(); err != nil {
		return 0, err
	}
	return w.ix.lastIndex(stream), nil
}

// Epoch returns the epoch at index i (the floor answers from the floor
// record; below it ErrCompacted, above last ErrUnavailable).
func (w *Store) Epoch(stream, i uint64) (uint64, error) {
	if err := w.seg.poisonErr(); err != nil {
		return 0, err
	}
	return w.ix.epoch(stream, i)
}

// Entries returns entries [lo, hi) with maxBytes accounted at each
// entry's persisted size; the first entry is always included.
func (w *Store) Entries(stream, lo, hi uint64, maxBytes int64) ([]Entry, error) {
	if err := w.seg.poisonErr(); err != nil {
		return nil, err
	}
	return w.ix.entries(stream, lo, hi, maxBytes)
}

// CellOf returns the stream's cell. A poisoned store errors: it must
// never serve a cell whose backing record may be phantom.
func (w *Store) CellOf(stream uint64) (Cell, bool, error) {
	if err := w.seg.poisonErr(); err != nil {
		return Cell{}, false, err
	}
	c, ok := w.ix.cellOf(stream)
	return c, ok, nil
}

// Sealed reports whether the stream is fenced (docs/specs/wal.md §2,
// REQ-wal-seal) — the read-side view of the fence, so a consumer need
// not probe with a side-effect-bearing Append.
func (w *Store) Sealed(stream uint64) (bool, error) {
	if err := w.seg.poisonErr(); err != nil {
		return false, err
	}
	return w.ix.isSealed(stream), nil
}

// Streams returns the sorted ascending slice of all live (non-tombstoned)
// stream identifiers currently holding any live state across entries, floor,
// installation, state cell, or active/preemptive seal (docs/specs/wal.md §2,
// REQ-wal-reads).
func (w *Store) Streams() ([]uint64, error) {
	if err := w.seg.poisonErr(); err != nil {
		return nil, err
	}
	return w.ix.streamsList(), nil
}

// ScanLive captures an atomic point-in-time snapshot of all streams' live
// entry ranges above their floors and delivers every live entry (floor, last]
// in strictly ascending Index order per stream in a single sequential pass
// across the referenced segments (docs/specs/wal.md §2, REQ-wal-reads).
// Entry payloads are detached from internal scan buffers; if fn returns a
// non-nil error, scanning stops immediately and returns that error.
func (w *Store) ScanLive(fn func(stream uint64, ents []Entry) error) error {
	if err := w.seg.poisonErr(); err != nil {
		return err
	}
	return w.ix.scanLive(fn)
}

// ReclaimBlockers reports the current count of sealed segments and appends
// into dst[:0] the sorted ascending IDs of all non-tombstoned streams whose
// non-superseded entries in the oldest sealed segment exceed their current
// floor (docs/specs/wal.md §6.1, REQ-wal-reclaim-blockers). Streams
// referencing the oldest sealed segment solely through stale metadata pins
// are excluded.
func (w *Store) ReclaimBlockers(dst []uint64) (streams []uint64, sealedSegments int, err error) {
	return w.seg.reclaimBlockers(dst)
}

// Stats snapshots the coarse accounting surface.
func (w *Store) Stats() Stats {
	var st Stats
	w.seg.statsInto(&st)
	return st
}

// Close flushes any not-yet-flushed records (a clean Close therefore
// makes lazy cell writes durable — except under UnsafeNoFsync) and
// releases the store. On a poisoned store Close does NOT flush — it
// releases what it can and returns the latched cause (docs/specs/wal.md
// §8). Close is under the §7 caller contract: no call may still be in
// flight when it begins.
func (w *Store) Close() error {
	w.closeOnce.Do(func() {
		if w.scrubStop != nil {
			close(w.scrubStop)
			<-w.scrubDone
		}
	})
	w.scrubMu.Lock()
	defer w.scrubMu.Unlock()
	err := w.seg.close()
	w.scrubBuf = nil
	w.scrubTargets = nil
	return err
}
