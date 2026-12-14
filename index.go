package wal

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/zeebo/xxh3"
)

// index is the store's read-side state: entries live in the segments and
// are read back on demand, while memory holds only (a) provider ranges — the
// authoritative map from index ranges to the record runs that provide
// them — with sparse offset samples, and (b) the byte-bounded cache of
// recently appended entries. Memory is bounded metadata: O(ranges +
// samples + cache budget + per-stream scalars) — ranges grow with segment
// and rewind counts, samples with retained bytes / sampleEvery.
//
// The fold problem a cold read must solve: a record containing index i is
// not necessarily authoritative — a later rewind record may supersede it.
// Resolving that at read time would mean scanning forward indefinitely, so
// the fold is resolved at WRITE time instead: every append cuts the ranges
// it supersedes, and a rewind always starts a NEW range even within the
// same segment — so the records inside one range carry strictly ascending,
// non-overlapping index runs, and a scan from the nearest sample meets
// exactly one record containing i. Samples carry the digest-chain seed and
// per-segment record ordinal at their offset, so a cold read verifies the
// chain (and AEAD AAD when encrypted) from the sample forward without
// replaying the segment from its epoch.
//
// Read/write concurrency: same-stream writes are caller-serialized, while
// reads are fully concurrent with all operations on the same stream and on
// other streams:
//   - index.mu coordinates atomic transitions across streamIdx, entryCache,
//     cells, and stream seals (entryCache is guarded directly by index.mu;
//     lock order: index.mu -> {cells.mu, segReadPins.mu}).
//   - Each stream carries a store-wide monotone generation (streamIdx.gen)
//     advanced on creation, rewind, Install, and Remove so multi-step
//     hybrid cold+cached reads detect concurrent log replacement and retry
//     against a fresh consistent snapshot rather than splicing entries
//     across a rewind or recreation boundary.
//   - Cold reads plan their provider spans and pin every referenced segment
//     (segReadPins.tryAcquire) before releasing index.mu.RLock(); prefix
//     reclamation (removeDeletable) fences condemned segments against new cold
//     pins, reclaims only the unpinned prefix strictly ahead of the lowest
//     active reader pin, and defers any pinned suffix to automatic background
//     retry as blocking pins drain.

// streamIdx is one stream's whole index state: a single map lookup
// per operation where the one-map-per-field shape cost six to eight.
type streamIdx struct {
	prov        []provRange
	gen         uint64 // monotone stream generation (creation, rewind, install)
	floor       uint64 // the epoch-carrying floor index
	floorEpoch  uint64
	last        uint64
	lastEpoch   uint64 // epoch at last — consumers probe it constantly, and without the scalar every post-restart probe is a cold scan
	metaIdx     uint64 // index of the floor metadata below — the fold's order-independence key
	metaEpoch   uint64 // that record's own epoch (refresh re-emits the original triple, not current bounds)
	meta        []byte // newest floor metadata — the recovery summary at the floor, carried by every floor-raising record (floor and install alike), copied rather than borrowed
	metaSet     bool   // meta presence: an EMPTY summary is present, not absent
	metaInstall bool   // true iff the authoritative summary came from Install rather than SetFloor
}

type coldScratch struct {
	buf  []byte
	ents []Entry
	xsc  xaesScratch
}

type coldSpan struct {
	seg       int
	cf        *cachedReadFile
	sample    provSample
	moreStart int
	moreLen   int
	lo, hi    uint64 // [lo, hi)
}

type index struct {
	mu          sync.RWMutex
	nextGen     uint64
	streams     map[uint64]*streamIdx
	sealed      map[uint64]struct{}
	lastTombSeg map[uint64]int

	dir       string
	fs        FS
	seg       *segments
	cl        *cells
	cipher    *xaesCipher
	cache     *entryCache
	coldScans atomic.Int64
	// coldBufs amortizes cold-read scan buffers and entry parse slices:
	// the index's own state, its lifetime the store's.
	coldBufs    sync.Pool
	sortScratch sync.Pool
}

// stream returns the stream's state, creating it (mu held for write).
// Membership invariant: every creation path sets last before release,
// so presence in the map means a live bounds triple.
func (ix *index) stream(stream uint64) (st *streamIdx, existed bool) {
	st, existed = ix.streams[stream]
	if !existed {
		ix.nextGen++
		st = &streamIdx{gen: ix.nextGen}
		ix.streams[stream] = st
	}
	return st, existed
}

// sampleEvery bounds a cold read's scan span: a new offset sample is taken
// once the current one is this many bytes behind.
const sampleEvery = 32 << 10

type provSample struct {
	idx    uint64 // first entry index of the record at off
	off    int64  // record offset in the segment file
	seed   uint64 // digest-chain value seeding the record at off
	recSeq uint64 // 0-based record ordinal within seg at off
}

type provRange struct {
	seg     int
	lo, hi  uint64 // inclusive index range this range provides
	samples []provSample
}

// recLoc names a just-written record's location (segment, offset, chain
// seed, and 0-based segment record ordinal) — what noteAppend needs to
// index it.
type recLoc struct {
	seg    int
	off    int64
	seed   uint64
	recSeq uint64
}

func newIndex(dir string, cacheBytes int64, fs FS) *index {
	ix := &index{
		streams:     map[uint64]*streamIdx{},
		sealed:      map[uint64]struct{}{},
		lastTombSeg: map[uint64]int{},
		dir:         filepath.Clean(dir),
		fs:          fs,
		cache:       newEntryCache(cacheBytes),
	}
	ix.coldBufs.New = func() any {
		// Sized for a catch-up batch plus the worst-case
		// sample-to-target lead-in, so the common scans never grow.
		return &coldScratch{
			buf:  make([]byte, 0, sampleEvery+(512<<10)),
			ents: make([]Entry, 0, 64),
		}
	}
	return ix
}

func segFilePath(dir string, seq int) string {
	return segFilePathForOS(dir, seq, runtime.GOOS, byte(filepath.Separator))
}

func poolFilePath(dir string, seq int) string {
	return seqFilePathForOS(dir, seq, ".pool", runtime.GOOS, byte(filepath.Separator))
}

func segFilePathForOS(dir string, seq int, goos string, sep byte) string {
	return seqFilePathForOS(dir, seq, ".seg", goos, sep)
}

func seqFilePathForOS(dir string, seq int, suffix, goos string, sep byte) string {
	var tmp [24]byte // "%016d" + suffix (".seg" = 20B, ".pool" = 21B)
	u := uint64(seq)
	for i := 15; i >= 0; i-- {
		tmp[i] = byte('0' + u%10)
		u /= 10
	}
	n := 16 + copy(tmp[16:], suffix)
	name := tmp[:n]
	if dir == "" || dir == "." {
		return string(name)
	}
	if goos == "windows" && len(dir) == 3 && dir[1] == ':' && dir[2] == '.' {
		return dir[:2] + string(name)
	}
	if isSepForOS(dir[len(dir)-1], goos) {
		return dir + string(name)
	}
	out := make([]byte, len(dir)+1+len(name))
	copy(out, dir)
	out[len(dir)] = sep
	copy(out[len(dir)+1:], name)
	return string(out)
}

// sortUint64s sorts a in ascending order. Short slices use slices.Sort, while
// larger slices use a branch-free LSD radix sort that skips byte positions
// with no variation across elements (typically 1-2 passes for sequential
// stream IDs) using stack storage up to 256 elements and scratchPool above.
func sortUint64s(a []uint64, scratchPool *sync.Pool) {
	n := len(a)
	if n < 64 {
		slices.Sort(a)
		return
	}
	first := a[0]
	prev := first
	sorted := true
	var diff uint64
	for i := 1; i < n; i++ {
		v := a[i]
		if v < prev {
			sorted = false
		}
		prev = v
		diff |= v ^ first
	}
	if sorted || diff == 0 {
		return
	}
	var stackBuf [256]uint64
	var tmp []uint64
	var pooled *[]uint64
	if n <= len(stackBuf) {
		tmp = stackBuf[:n]
	} else if scratchPool != nil {
		if p := scratchPool.Get(); p != nil {
			pooled = p.(*[]uint64)
			if cap(*pooled) < n {
				*pooled = make([]uint64, n)
			}
			tmp = (*pooled)[:n]
		} else {
			b := make([]uint64, n)
			pooled = &b
			tmp = b
		}
		defer func() {
			if cap(*pooled) <= 65536 {
				scratchPool.Put(pooled)
			}
		}()
	} else {
		tmp = make([]uint64, n)
	}

	src, dst := a, tmp
	passes := 0
	var counts [256]int
	for shift := uint(0); shift < 64; shift += 8 {
		if (diff>>shift)&0xFF == 0 {
			continue
		}
		clear(counts[:])
		for _, v := range src {
			counts[byte(v>>shift)]++
		}
		sum := 0
		for i := range counts {
			c := counts[i]
			counts[i] = sum
			sum += c
		}
		for _, v := range src {
			b := byte(v >> shift)
			dst[counts[b]] = v
			counts[b]++
		}
		src, dst = dst, src
		passes++
	}
	if passes&1 == 1 {
		copy(a, src)
	}
}

func (ix *index) foldAppendLocked(stream uint64, ents []Entry, loc recLoc) (had bool, cut bool, prevLast uint64) {
	return ix.foldAppendRangeLocked(stream, ents[0].Index, ents[len(ents)-1].Index, ents[len(ents)-1].Epoch, loc)
}

func (ix *index) foldAppendRangeLocked(stream, lo, hi, lastEpoch uint64, loc recLoc) (had bool, cut bool, prevLast uint64) {
	st, existed := ix.stream(stream)
	had = existed
	prevLast = st.last
	rs := st.prov
	for n := len(rs); n > 0; n = len(rs) {
		r := &rs[n-1]
		if r.lo >= lo {
			rs = rs[:n-1]
			cut = true
			continue
		}
		if r.hi >= lo {
			r.hi = lo - 1
			cut = true
		}
		break
	}
	if had && lo <= prevLast {
		cut = true
	}
	if cut && had {
		ix.nextGen++
		st.gen = ix.nextGen
	}
	if n := len(rs); !cut && n > 0 && rs[n-1].seg == loc.seg && rs[n-1].hi == lo-1 {
		r := &rs[n-1]
		if loc.off-r.samples[len(r.samples)-1].off >= sampleEvery {
			r.samples = append(r.samples, provSample{idx: lo, off: loc.off, seed: loc.seed, recSeq: loc.recSeq})
		}
		r.hi = hi
	} else {
		// A rewind (cut) never extends the prior range: within one range
		// every index must resolve to a unique record, or the sample-
		// forward scan could return a superseded entry.
		rs = append(rs, provRange{
			seg: loc.seg, lo: lo, hi: hi,
			samples: []provSample{{idx: lo, off: loc.off, seed: loc.seed, recSeq: loc.recSeq}},
		})
	}
	st.prov = rs
	st.last = hi
	st.lastEpoch = lastEpoch
	return had, cut, prevLast
}

// commitAppend atomically publishes a persisted append record's entries and
// optional state cell into the index, entry cache, and cell registry under
// ix.mu so concurrent readers never observe entries without their cell, a
// cell without its entries, or displaced pre-rewind cache slots.
//
// A gap (lo > last+1) is TOLERATED here during replay, deliberately: replay
// order is not final state — a floor record in a LATER segment can
// legitimize the reclamation that removed the missing entries, so a provider-hole
// contradiction cannot be judged per record. The judgment is validate(),
// run once after the whole replay, while the live path is guarded by checkAppend
// before the record is ever written.
func (ix *index) commitAppend(stream uint64, ents []Entry, loc recLoc, cell *Cell, rev uint64) {
	ix.commitAppendWithSlabs(stream, ents, nil, loc, cell, rev)
}

func (ix *index) commitAppendWithSlabs(stream uint64, ents []Entry, preSlabs []*cacheSlab, loc recLoc, cell *Cell, rev uint64) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if len(ents) > 0 {
		lo := ents[0].Index
		had, cut, prevLast := ix.foldAppendLocked(stream, ents, loc)
		if cut && had && prevLast >= lo {
			ix.cache.dropRange(stream, lo, prevLast)
		}
		putEnts := ents
		putSlabs := preSlabs
		if st := ix.streams[stream]; st != nil && st.floor >= lo {
			// Floor-straddling or wholly-compacted replay record: never
			// admit already-compacted entries [lo..floor] into entryCache.
			if st.floor >= ents[len(ents)-1].Index {
				putEnts = nil
				putSlabs = nil
			} else {
				off := st.floor - lo + 1
				putEnts = ents[off:]
				if putSlabs != nil {
					putSlabs = putSlabs[off:]
				}
			}
		}
		if len(putEnts) > 0 {
			if putSlabs != nil {
				ix.cache.putPreDetached(stream, putEnts, putSlabs)
			} else {
				ix.cache.put(stream, putEnts)
			}
		}
	}
	if cell != nil && ix.cl != nil {
		ix.cl.publish(stream, *cell, rev)
	}
}

func (ix *index) noteAppendPreDetached(stream uint64, ents []Entry, slabs []*cacheSlab, loc recLoc) {
	ix.commitAppendWithSlabs(stream, ents, slabs, loc, nil, 0)
}

// noteAppendMeta folds a non-cached replay append record into the provider
// index using only its index span and final epoch, avoiding entry-slice
// retention when the segment falls outside the cache fill window or bypasses
// cache admission.
func (ix *index) noteAppendMeta(stream, lo, hi, lastEpoch uint64, loc recLoc, clearCache bool) {
	ix.mu.Lock()
	had, cut, prevLast := ix.foldAppendRangeLocked(stream, lo, hi, lastEpoch, loc)
	if clearCache {
		ix.cache.clearWindow(stream)
	} else if cut && had && prevLast >= lo {
		ix.cache.dropRange(stream, lo, prevLast)
	}
	ix.mu.Unlock()
}

// validate is the post-replay provider-coverage contradiction judgment:
// after every segment has folded, each stream's
// live window [floor+1, last] must be contiguously provided. A hole
// means a segment lost records out from under live entries — chain-
// stopped bytes in a recycled file whose loss a later floor never
// legitimized — and the open refuses. Wholly-below-floor residue ranges
// (a post-floor straddling rewind strands them) are skipped: reads never
// dereference below the floor.
func (ix *index) validate() error {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for stream, st := range ix.streams {
		last, floor := st.last, st.floor
		if last < floor {
			return refutedf("wal: stream %d last index %d regressed below floor %d", stream, last, floor)
		}
		if last == floor {
			continue // the floor is the whole live window
		}
		next := floor + 1
		for _, r := range st.prov {
			if r.hi <= floor {
				continue // stranded below-floor residue
			}
			if r.lo > next {
				return refutedf("wal: stream %d has no provider for [%d, %d) — a segment lost records out from under live entries", stream, next, r.lo)
			}
			if r.hi+1 > next {
				next = r.hi + 1
			}
		}
		if next <= last {
			return refutedf("wal: stream %d has no provider for [%d, %d] — a segment lost records out from under live entries", stream, next, last)
		}
	}
	return nil
}

// noteFloor applies a floor-raising record: ranges wholly below it are
// pruned, while a straddling range is kept and gated by the floor at read time.
// The record's metadata folds by its own monotone index (copied: record
// payloads are borrowed), so a re-emitted or stale-ordered record can
// never displace a newer summary, whatever file order replay meets.
func (ix *index) noteFloor(stream, idx, epoch uint64, meta []byte) {
	ix.noteFloorKind(stream, idx, epoch, meta, false)
}

func (ix *index) noteInstall(stream, idx, epoch uint64, meta []byte) {
	ix.noteFloorKind(stream, idx, epoch, meta, true)
}

func (ix *index) noteFloorKind(stream, idx, epoch uint64, meta []byte, isInstall bool) {
	ix.mu.Lock()
	st, existed := ix.stream(stream)
	prevFloor := st.floor
	if idx > prevFloor {
		st.floor = idx
		st.floorEpoch = epoch
	}
	if idx >= st.metaIdx {
		st.metaIdx = idx
		st.metaEpoch = epoch
		st.meta = append([]byte(nil), meta...)
		st.metaSet = true
		st.metaInstall = isInstall
	}
	if !existed || st.last < idx {
		// Floor beyond the last known entry (install past last, or replay
		// of a floor record whose entries' segments are gone): the floor
		// IS the last.
		st.last = idx
		st.lastEpoch = epoch
		if existed {
			ix.nextGen++
			st.gen = ix.nextGen
		}
	} else if isInstall && existed {
		ix.nextGen++
		st.gen = ix.nextGen
	}
	rs := st.prov
	n := 0
	for n < len(rs) && rs[n].hi <= st.floor {
		n++
	}
	if n > 0 {
		rem := copy(rs, rs[n:])
		clear(rs[rem:])
		st.prov = rs[:rem]
	}
	floor := st.floor
	if floor > prevFloor {
		ix.cache.dropRange(stream, 0, floor)
	}
	ix.mu.Unlock()
}

// floorMeta serves the newest floor metadata and its originating record kind
// as one atomic snapshot (the refresh re-emits the exact authoritative floor or
// install record — never a torn pairing of a new floor with old metadata or the
// wrong record kind). The meta is a copy.
func (ix *index) floorMeta(stream uint64) (idx, epoch uint64, meta []byte, isInstall, ok bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	st, ok := ix.streams[stream]
	if !ok || !st.metaSet {
		return 0, 0, nil, false, false
	}
	return st.metaIdx, st.metaEpoch, append([]byte(nil), st.meta...), st.metaInstall, true
}

func (ix *index) cellOf(stream uint64) (Cell, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if ix.cl == nil {
		return Cell{}, false
	}
	return ix.cl.get(stream)
}

func (ix *index) noteSeal(stream uint64) {
	ix.mu.Lock()
	ix.sealed[stream] = struct{}{}
	ix.mu.Unlock()
}

func (ix *index) isSealed(stream uint64) bool {
	ix.mu.RLock()
	_, ok := ix.sealed[stream]
	ix.mu.RUnlock()
	return ok
}

// streamsList returns the sorted ascending deduplicated union of all live
// (non-tombstoned) stream IDs holding state in ix.streams, ix.sealed, or ix.cl.
func (ix *index) streamsList() []uint64 {
	ix.mu.RLock()
	cellCount := 0
	if ix.cl != nil {
		ix.cl.mu.RLock()
		cellCount = ix.cl.presentCount
	}
	totalCap := len(ix.streams) + len(ix.sealed) + cellCount
	if totalCap == 0 {
		if ix.cl != nil {
			ix.cl.mu.RUnlock()
		}
		ix.mu.RUnlock()
		return nil
	}
	out := make([]uint64, 0, totalCap)
	for s := range ix.streams {
		out = append(out, s)
	}
	for s := range ix.sealed {
		if _, ok := ix.streams[s]; !ok {
			out = append(out, s)
		}
	}
	if ix.cl != nil {
		if cellCount > 0 {
			for s, slot := range ix.cl.entries {
				if !slot.present {
					continue
				}
				if _, ok := ix.streams[s]; ok {
					continue
				}
				if _, ok := ix.sealed[s]; ok {
					continue
				}
				out = append(out, s)
			}
		}
		ix.cl.mu.RUnlock()
	}
	ix.mu.RUnlock()
	if len(out) == 0 {
		return nil
	}
	sortUint64s(out, &ix.sortScratch)
	return out
}

func (ix *index) removeStream(stream uint64, segSeq int) {
	ix.mu.Lock()
	delete(ix.streams, stream)
	delete(ix.sealed, stream)
	if segSeq > ix.lastTombSeg[stream] {
		ix.lastTombSeg[stream] = segSeq
	}
	ix.nextGen++
	ix.cache.drop(stream)
	if ix.cl != nil {
		ix.cl.remove(stream)
	}
	ix.mu.Unlock()
}

func (ix *index) pruneTombSegs(upToSeg int) {
	if upToSeg <= 0 {
		return
	}
	ix.mu.Lock()
	for g, seg := range ix.lastTombSeg {
		if seg <= upToSeg {
			delete(ix.lastTombSeg, g)
		}
	}
	ix.mu.Unlock()
}

// filterReclaimBlockers evaluates m's non-tombstoned entry blockers against
// the published stream bounds under ix.mu.RLock() so ReclaimBlockers
// linearizes at the identical point as First, Last, and Streams.
func (ix *index) filterReclaimBlockers(m *segMeta, dst []uint64) []uint64 {
	ix.mu.RLock()
	out := dst[:0]
	hasTombs := len(ix.lastTombSeg) > 0
	for g, ss := range m.streams {
		maxIdx := ss.maxIdx
		if maxIdx == 0 && !ss.tomb {
			continue
		}
		if hasTombs && ix.lastTombSeg[g] > m.seq {
			continue
		}
		st := ix.streams[g]
		if st == nil {
			continue
		}
		if maxIdx == 0 {
			// An in-flight Remove wrote a tombstone into m before m rotated,
			// but has not yet published ix.removeStream(g, m.seq): derive g's
			// live entry bound in m from the published provider ranges so
			// ReclaimBlockers agrees with First/Last/Streams.
			for _, pr := range st.prov {
				if pr.seg == m.seq && pr.hi > maxIdx {
					maxIdx = pr.hi
				}
			}
			if maxIdx == 0 {
				continue
			}
		}
		if st.floor < min(maxIdx, st.last) {
			out = append(out, g)
		}
	}
	ix.mu.RUnlock()
	return out
}

func (ix *index) bounds(stream uint64) (floor, floorEpoch, last uint64) {
	ix.mu.RLock()
	if st, ok := ix.streams[stream]; ok {
		floor, floorEpoch, last = st.floor, st.floorEpoch, st.last
	}
	ix.mu.RUnlock()
	return floor, floorEpoch, last
}

func (ix *index) firstIndex(stream uint64) uint64 {
	floor, _, _ := ix.bounds(stream)
	return floor + 1
}

func (ix *index) lastIndex(stream uint64) uint64 {
	_, _, last := ix.bounds(stream)
	return last
}

// checkAppend rejects an append outside the store contract: non-contiguous
// or out-of-domain ([1, math.MaxUint64)) entries, entries falling wholly at
// or below the floor, or opening a gap above last.
func (ix *index) checkAppend(stream uint64, ents []Entry) error {
	if len(ents) == 0 {
		return nil
	}
	if ents[0].Index == 0 {
		return fmt.Errorf("wal: append entry index must be nonzero")
	}
	for k := 1; k < len(ents); k++ {
		if ents[k-1].Index == math.MaxUint64 || ents[k].Index != ents[k-1].Index+1 {
			return fmt.Errorf("wal: non-contiguous append entries at %d -> %d", ents[k-1].Index, ents[k].Index)
		}
	}
	if ents[len(ents)-1].Index == math.MaxUint64 {
		return fmt.Errorf("wal: append entry index must be less than math.MaxUint64")
	}
	floor, _, last := ix.bounds(stream)
	if ents[len(ents)-1].Index <= floor {
		return fmt.Errorf("wal: append wholly below first index %d", floor+1)
	}
	if ents[0].Index-1 > last {
		return fmt.Errorf("wal: append gap: first %d > last+1 %d", ents[0].Index, last+1)
	}
	return nil
}

// planAndPinColdLocked resolves provider spans for [lo, hi) from st.prov
// and pins every referenced segment against reclamation before ix.mu is
// released. If a segment has already been fenced for reclamation by a
// concurrent SetFloor/Install/Remove, already-acquired pins are released
// and pinFailSeg names the fenced segment. Caller holds ix.mu.RLock().
func (ix *index) planAndPinColdLocked(stream uint64, st *streamIdx, lo, hi uint64, dst []coldSpan, moreDst []provSample) (spans []coldSpan, more []provSample, pinFailSeg int, err error) {
	spans = dst
	more = moreDst
	var rs []provRange
	if st != nil {
		rs = st.prov
	}
	for cur := lo; cur < hi; {
		ri := sort.Search(len(rs), func(k int) bool { return rs[k].hi >= cur })
		if ri == len(rs) || rs[ri].lo > cur {
			ix.releaseColdSpans(spans)
			return nil, nil, 0, refutedf("wal: no provider for stream %d index %d", stream, cur)
		}
		r := rs[ri]
		si := sort.Search(len(r.samples), func(k int) bool { return r.samples[k].idx > cur }) - 1
		spanHi := hi
		if r.hi+1 < spanHi {
			spanHi = r.hi + 1
		}
		moreStart := len(more)
		moreLen := 0
		if si+1 < len(r.samples) && r.samples[si+1].idx < spanHi {
			sj := sort.Search(len(r.samples), func(k int) bool { return r.samples[k].idx >= spanHi })
			if need := sj - (si + 1); need > 0 {
				more = append(more, r.samples[si+1:sj]...)
				moreLen = need
			}
		}
		var cf *cachedReadFile
		if ix.seg != nil {
			var ok bool
			if len(spans) == 0 && spanHi >= hi {
				cf, ok = ix.seg.readPins.tryAcquireWithFile(r.seg)
			} else {
				ok = ix.seg.readPins.tryAcquire(r.seg)
			}
			if !ok {
				ix.releaseColdSpans(spans)
				return nil, nil, r.seg, nil
			}
		}
		spans = append(spans, coldSpan{
			seg:       r.seg,
			cf:        cf,
			sample:    r.samples[si],
			moreStart: moreStart,
			moreLen:   moreLen,
			lo:        cur,
			hi:        spanHi,
		})
		cur = spanHi
	}
	return spans, more, 0, nil
}

func (ix *index) releaseColdSpans(spans []coldSpan) {
	if ix.seg == nil {
		return
	}
	for i := range spans {
		cf := spans[i].cf
		spans[i].cf = nil
		ix.seg.readPins.releaseWithFile(spans[i].seg, cf)
	}
}

// pinRetryErr handles a segReadPins.tryAcquire refusal after ix.mu.RUnlock():
// returns a terminal error if the store poisoned or began closing, and
// otherwise yields so the in-flight SetFloor/Install/Remove commits its ix
// update before the caller retries.
func (ix *index) pinRetryErr() error {
	if err := ix.seg.poisonErr(); err != nil {
		return err
	}
	if ix.seg.readPins.isClosing() {
		return ErrClosed
	}
	runtime.Gosched()
	return nil
}

// detachPayloads copies all non-empty Payload slices in ents into a single
// contiguous slab allocation and normalizes empty payloads to nil so callers
// never alias transient cold-scan buffers.
func detachPayloads(ents []Entry, slabBytes int) {
	if slabBytes > 0 {
		slab := make([]byte, slabBytes)
		copyPayloadsIntoSlab(ents, slab)
		return
	}
	for k := range ents {
		ents[k].Payload = nil
	}
}

// detachPayloadsArena detaches all non-empty Payload slices in ents, carving
// sub-slices from chunked *arena slabs (bounded by chunkCap) when slabBytes is
// within inlineCacheSlabLimit so callers keep independent, capped slices
// without paying a separate heap allocation per small record.
func detachPayloadsArena(ents []Entry, slabBytes int, arena *[]byte, chunkCap int) {
	if slabBytes <= 0 {
		for k := range ents {
			ents[k].Payload = nil
		}
		return
	}
	var slab []byte
	if slabBytes <= inlineCacheSlabLimit && chunkCap >= slabBytes {
		if len(*arena) < slabBytes {
			*arena = make([]byte, chunkCap)
		}
		slab = (*arena)[:slabBytes:slabBytes]
		*arena = (*arena)[slabBytes:]
	} else {
		slab = make([]byte, slabBytes)
	}
	copyPayloadsIntoSlab(ents, slab)
}

func copyPayloadsIntoSlab(ents []Entry, slab []byte) {
	pos := 0
	for k := range ents {
		if n := len(ents[k].Payload); n > 0 {
			copy(slab[pos:pos+n], ents[k].Payload)
			ents[k].Payload = slab[pos : pos+n : pos+n]
			pos += n
		} else {
			ents[k].Payload = nil
		}
	}
}

// epoch serves Epoch(stream, i): the floor answers with the floor
// record's epoch, below it is compacted, and above last is unavailable.
func (ix *index) epoch(stream, i uint64) (uint64, error) {
retry:
	ix.mu.RLock()
	var floor, floorEpoch, last, lastEpoch uint64
	st, ok := ix.streams[stream]
	if ok {
		floor, floorEpoch, last, lastEpoch = st.floor, st.floorEpoch, st.last, st.lastEpoch
	}
	switch {
	case i < floor:
		ix.mu.RUnlock()
		return 0, ErrCompacted
	case i == floor:
		ix.mu.RUnlock()
		return floorEpoch, nil
	case i > last:
		ix.mu.RUnlock()
		return 0, ErrUnavailable
	case i == last:
		// Consumers probe the last entry's epoch on hot paths — the scalar
		// keeps it off the cold path even right after a restart.
		ix.mu.RUnlock()
		return lastEpoch, nil
	}
	if e, hit := ix.cache.get(stream, i); hit {
		ix.mu.RUnlock()
		return e.Epoch, nil
	}
	var spanBuf [1]coldSpan
	spans, more, pinFailSeg, perr := ix.planAndPinColdLocked(stream, st, i, i+1, spanBuf[:0], nil)
	ix.mu.RUnlock()
	if pinFailSeg != 0 {
		if err := ix.pinRetryErr(); err != nil {
			return 0, err
		}
		goto retry
	}
	if perr != nil {
		return 0, perr
	}
	sp := &spans[0]
	var spMore []provSample
	if sp.moreLen > 0 {
		spMore = more[sp.moreStart : sp.moreStart+sp.moreLen]
	}
	var gotEpoch uint64
	found := false
	_, err := ix.scanRangeRecords(stream, sp.seg, &sp.cf, sp.sample, spMore, i, i+1, func(r appendRec, next uint64) (uint64, bool, error) {
		first := r.ents[0].Index
		for _, e := range r.ents {
			if e.Index < next || e.Index >= i+1 {
				continue
			}
			if e.Index > next {
				return next, false, refutedf("wal: cold read gap: want %d got %d (record first %d, stream %d)", next, e.Index, first, stream)
			}
			gotEpoch = e.Epoch
			found = true
			return next + 1, false, nil
		}
		return next, true, nil
	})
	ix.releaseColdSpans(spans)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, refutedf("wal: cold read missing index %d of stream %d", i, stream)
	}
	return gotEpoch, nil
}

// entries serves Entries(stream, lo, hi, maxBytes) as a linearizable
// logical snapshot: caller-local lo > hi panics, lo <= floor reports
// ErrCompacted, an empty stream or hi > last+1 reports ErrUnavailable, and
// maxBytes is honored with the first entry always included (accounted at the
// entry's persisted size).
func (ix *index) entries(stream, lo, hi uint64, maxBytes int64) ([]Entry, error) {
	if lo > hi {
		panic(fmt.Sprintf("wal: entries' lo(%d) > hi(%d)", lo, hi))
	}
	var (
		out     []Entry
		spanBuf [4]coldSpan
		moreBuf [16]provSample
	)
retry:
	ix.mu.RLock()
	var floor, last, snapGen uint64
	st, ok := ix.streams[stream]
	if ok {
		floor, last, snapGen = st.floor, st.last, st.gen
	}
	if lo <= floor {
		ix.mu.RUnlock()
		return nil, ErrCompacted
	}
	if last == floor || hi-1 > last {
		ix.mu.RUnlock()
		return nil, ErrUnavailable
	}
	if lo == hi {
		ix.mu.RUnlock()
		return nil, nil
	}
	if out == nil {
		capHint := hi - lo
		if maxBytes < math.MaxInt64 {
			budgetCap := uint64(max(maxBytes/entHeaderLen, 0)) + 1
			if budgetCap < capHint {
				capHint = budgetCap
			}
		}
		if capHint > 1024 {
			capHint = 1024
		}
		out = make([]Entry, 0, capHint)
	} else {
		clear(out)
		out = out[:0]
	}
	var size int64
	for cur := lo; cur < hi; {
		cacheStart := len(out)
		var (
			cacheSlabBytes int
			next           uint64
			stopped        bool
		)
		out, cacheSlabBytes, next, stopped = ix.cache.serveRangeInto(stream, cur, hi, maxBytes, &size, out)
		if stopped {
			ix.mu.RUnlock()
			detachPayloads(out[cacheStart:], cacheSlabBytes)
			return out, nil
		}
		cur = next
		if cur >= hi {
			ix.mu.RUnlock()
			detachPayloads(out[cacheStart:], cacheSlabBytes)
			return out, nil
		}
		// Cold run: read forward from cur to the cached window's start
		// (the window is a contiguous suffix), or hi, clamped to the strict
		// upper bound of entries remaining maxBytes can accept (each entry has
		// persisted size >= entHeaderLen).
		runHi := hi
		if wlo, _, cok := ix.cache.window(stream); cok && wlo > cur && wlo < hi {
			runHi = wlo
		}
		if maxBytes < math.MaxInt64 {
			var maxCold uint64
			if len(out) == 0 {
				if maxBytes < 2*entHeaderLen {
					maxCold = 1
				} else {
					maxCold = uint64(maxBytes / entHeaderLen)
				}
			} else if maxBytes >= entHeaderLen && size <= maxBytes-entHeaderLen {
				maxCold = uint64((maxBytes - size) / entHeaderLen)
			}
			if maxCold == 0 {
				ix.mu.RUnlock()
				detachPayloads(out[cacheStart:], cacheSlabBytes)
				return out, nil
			}
			if maxCold < runHi-cur {
				runHi = cur + maxCold
			}
		}
		spans, more, pinFailSeg, perr := ix.planAndPinColdLocked(stream, st, cur, runHi, spanBuf[:0], moreBuf[:0])
		ix.mu.RUnlock()
		if pinFailSeg != 0 {
			if err := ix.pinRetryErr(); err != nil {
				return nil, err
			}
			goto retry
		}
		if perr != nil {
			return nil, perr
		}
		if len(out) > cacheStart {
			detachPayloads(out[cacheStart:], cacheSlabBytes)
		}
		completed, rerr := ix.readColdSpans(stream, spans, more, maxBytes, &size, &out)
		ix.releaseColdSpans(spans)
		if rerr != nil {
			return nil, rerr
		}
		if !completed {
			return out, nil // maxBytes stopped the collection
		}
		cur = runHi
		if cur >= hi {
			return out, nil
		}
		if maxBytes < entHeaderLen || size > maxBytes-entHeaderLen {
			return out, nil
		}
		// Re-acquire ix.mu.RLock() before continuing across the cold-to-hot
		// boundary: if a concurrent rewind, Install, or Remove changed the
		// stream's generation, restart on the new consistent snapshot.
		ix.mu.RLock()
		st, ok = ix.streams[stream]
		if !ok || st.gen != snapGen {
			ix.mu.RUnlock()
			goto retry
		}
		if st.floor >= cur {
			ix.mu.RUnlock()
			return nil, ErrCompacted
		}
	}
	ix.mu.RUnlock()
	return out, nil
}

// readColdSpans reads pinned cold provider spans directly into *out,
// detaching all accepted payloads of each record into a single contiguous
// slab allocation. Returns false when maxBytes stopped collection early.
func (ix *index) readColdSpans(stream uint64, spans []coldSpan, more []provSample, maxBytes int64, size *int64, out *[]Entry) (bool, error) {
	singleSpan := len(spans) == 1
	for i := range spans {
		sp := &spans[i]
		if len(*out) > 0 && (maxBytes < entHeaderLen || *size > maxBytes-entHeaderLen) {
			return false, nil
		}
		spanHi := sp.hi
		var spMore []provSample
		if sp.moreLen > 0 {
			spMore = more[sp.moreStart : sp.moreStart+sp.moreLen]
		}
		var cfSlot **cachedReadFile
		if singleSpan && ix.seg != nil {
			cfSlot = &sp.cf
		}
		completed, err := ix.scanRangeRecords(stream, sp.seg, cfSlot, sp.sample, spMore, sp.lo, spanHi, func(r appendRec, next uint64) (uint64, bool, error) {
			first := r.ents[0].Index
			recStart := len(*out)
			slabBytes := 0
			stopped := false
			for _, e := range r.ents {
				idx := e.Index
				if idx < next || idx >= spanHi {
					continue
				}
				if idx > next {
					return next, false, refutedf("wal: cold read gap: want %d got %d (record first %d, stream %d)", next, idx, first, stream)
				}
				s := entStoredSize(e)
				if len(*out) != 0 && *size+s > maxBytes {
					stopped = true
					break
				}
				slabBytes += len(e.Payload)
				*out = append(*out, e)
				*size += s
				next++
			}
			detachPayloads((*out)[recStart:], slabBytes)
			return next, !stopped, nil
		})
		if err != nil {
			return false, err
		}
		if !completed {
			return false, nil
		}
	}
	return true, nil
}

func (ix *index) acquireSegRead(seg int) (*cachedReadFile, error) {
	if ix.seg != nil {
		return ix.seg.readPins.acquireCachedRead(ix.fs, ix.dir, seg)
	}
	f, err := ix.fs.OpenRead(segFilePath(ix.dir, seg))
	if err != nil {
		return nil, err
	}
	return &cachedReadFile{seg: seg, f: f, readers: 1, evicted: true}, nil
}

func (ix *index) releaseSegRead(cf *cachedReadFile) {
	if cf == nil {
		return
	}
	if ix.seg != nil {
		ix.seg.readPins.releaseCachedRead(cf)
		return
	}
	_ = cf.f.Close()
}

// scanRangeRecords walks one segment from a sample, chain-verifying (and AEAD
// authenticating when encrypted) each record, jumping across foreign-stream
// spans via snapshotted provSamples, sliding its buffer to stay bounded, and
// invoking visitRec on target append records for stream until [lo, spanHi) is
// satisfied or visitRec returns keepGoing == false.
func (ix *index) scanRangeRecords(stream uint64, seg int, leasedCF **cachedReadFile, sample provSample, more []provSample, lo, spanHi uint64, visitRec func(r appendRec, next uint64) (uint64, bool, error)) (bool, error) {
	ix.coldScans.Add(1)
	var cf *cachedReadFile
	if leasedCF != nil {
		cf = *leasedCF
	}
	if cf == nil {
		var err error
		cf, err = ix.acquireSegRead(seg)
		if err != nil {
			return false, err
		}
		if leasedCF != nil && ix.seg != nil {
			*leasedCF = cf
		} else {
			defer ix.releaseSegRead(cf)
		}
	}
	f := cf.f

	sc := ix.coldBufs.Get().(*coldScratch)
	defer ix.coldBufs.Put(sc)
	buf := sc.buf[:0]
	defer func() {
		clear(sc.ents)
		sc.ents = sc.ents[:0]
		if cap(buf) <= maxRetainedScanBuf {
			sc.buf = buf[:0]
		} else {
			sc.buf = nil
		}
	}()
	bufBase := sample.off // file offset of buf[0]

	// Read steps start at 64 KiB (the common short span avoids over-read)
	// and double up to replayChunk (4 MiB) only as actual file bytes arrive,
	// so a rotted untrusted u32 plen hits EOF without sizing an allocation.
	fill := func(need int) error {
		step := 64 << 10
		for len(buf) < need {
			want := need - len(buf)
			if want < 64<<10 {
				want = 64 << 10
			}
			if want > step {
				want = step
			}
			if len(buf)+want > cap(buf) {
				grow := max(cap(buf)*2, len(buf)+want)
				grow = min(grow, max(need+(64<<10), len(buf)+want))
				nb := make([]byte, len(buf), grow)
				copy(nb, buf)
				buf = nb
			}
			n, err := f.ReadAt(buf[len(buf):len(buf)+want], bufBase+int64(len(buf)))
			buf = buf[:len(buf)+n]
			if len(buf) >= need {
				return nil
			}
			if err != nil && err != io.EOF {
				return err
			}
			if n == 0 {
				return refutedf("wal: cold read past end of segment %d", seg)
			}
			if step < replayChunk {
				step *= 2
			}
		}
		return nil
	}

	seed := sample.seed
	recSeq := sample.recSeq
	off := 0
	moreIdx := 0
	next := lo
	for next < spanHi {
		if moreIdx < len(more) && more[moreIdx].idx <= next {
			cand := more[moreIdx]
			moreIdx++
			for moreIdx < len(more) && more[moreIdx].idx <= next {
				cand = more[moreIdx]
				moreIdx++
			}
			curFileOff := bufBase + int64(off)
			if cand.off > curFileOff {
				if cand.off <= bufBase+int64(len(buf)) {
					off = int(cand.off - bufBase)
				} else {
					buf = buf[:0]
					bufBase = cand.off
					off = 0
				}
				seed = cand.seed
				recSeq = cand.recSeq
			}
		}
		if off >= 256<<10 {
			rem := copy(buf, buf[off:])
			buf = buf[:rem]
			bufBase += int64(off)
			off = 0
		}
		if err := fill(off + recHdrLen); err != nil {
			return false, err
		}
		rawPlen := uint64(binary.LittleEndian.Uint32(buf[off:]))
		if rawPlen == 0 {
			return false, refutedf("wal: cold read hit end-of-log before index %d of stream %d", next, stream)
		}
		if rawPlen > uint64(math.MaxInt-recHdrLen-off) {
			return false, refutedf("wal: cold read past end of segment %d", seg)
		}
		plen := int(rawPlen)
		d := binary.LittleEndian.Uint64(buf[off+4:])
		if err := fill(off + recHdrLen + plen); err != nil {
			return false, err
		}
		recFileOff := bufBase + int64(off)
		payload := buf[off+recHdrLen : off+recHdrLen+plen]
		if xxh3.HashSeed(payload, seed) != d {
			return false, refutedf("wal: cold read chain break in segment %d at offset %d", seg, recFileOff)
		}
		if ix.cipher != nil {
			plain, aerr := ix.cipher.openRecordWithScratch(&sc.xsc, payload[:0], payload, uint64(seg), recSeq)
			if aerr != nil {
				return false, refutedf("wal: cold read authentication failed in segment %d at offset %d: %v", seg, recFileOff, aerr)
			}
			payload = plain
		}
		seed = d
		recSeq++
		off += recHdrLen + plen

		// Skip-scan: chain-verified records that can't contain the next
		// wanted index are stepped over without building their entries.
		// A record BEYOND the target (next < pfirst) is not skipped — it
		// falls through to the parse path's gap error.
		if ps, pfirst, pcount, ok := peekAppend(payload); ok &&
			(ps != stream || next >= pfirst+uint64(pcount)) {
			continue
		}
		keepGoing := true
		var perr error
		sc.ents, perr = parsePayloadInto(payload, sc.ents,
			func(r appendRec) error {
				if r.stream != stream || len(r.ents) == 0 {
					return nil
				}
				var verr error
				next, keepGoing, verr = visitRec(r, next)
				return verr
			},
			nil, nil, nil, nil,
		)
		if perr != nil {
			return false, wrapRefutation(perr)
		}
		if !keepGoing {
			return false, nil
		}
	}
	return true, nil
}

type liveRange struct {
	seg      int
	next     uint64 // next expected index in [lo, hi]
	hi       uint64 // inclusive upper bound
	startOff int64  // physical offset of sample seeding this clipped range
}

type streamScanCursor struct {
	ranges []liveRange
	idx    int
}

type segScanPlan struct {
	seg        int
	cf         *cachedReadFile
	minSample  provSample
	rangeCount int
	pinned     bool
}

// scanLive snapshots all streams' live provider ranges above their floors
// under ix.mu.RLock(), pins only the distinct referenced segments, and walks
// those segments once sequentially in ascending (seg, off) order, emitting
// only live entries [r.lo, r.hi] per stream's folded provRange cursor.
func (ix *index) scanLive(ctx context.Context, fn func(stream uint64, ents []Entry) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
retry:
	ix.mu.RLock()
	var (
		rangeArena  []liveRange
		cursorArena []streamScanCursor
		cursors     map[uint64]int // stream -> 1-based index into cursorArena
		segIdx      map[int]int    // seg -> index into plans
		plans       []segScanPlan
	)
	for stream, st := range ix.streams {
		if st.last <= st.floor {
			continue
		}
		startR := len(rangeArena)
		for _, r := range st.prov {
			if r.hi <= st.floor {
				continue
			}
			clipLo := max(r.lo, st.floor+1)
			si := sort.Search(len(r.samples), func(k int) bool { return r.samples[k].idx > clipLo }) - 1
			samp := r.samples[si]
			if rangeArena == nil {
				rangeArena = make([]liveRange, 0, max(len(ix.streams), 8))
			}
			rangeArena = append(rangeArena, liveRange{
				seg:      r.seg,
				next:     clipLo,
				hi:       r.hi,
				startOff: samp.off,
			})
			if segIdx == nil {
				segIdx = make(map[int]int, 8)
				plans = make([]segScanPlan, 0, 8)
			}
			if pi, ok := segIdx[r.seg]; !ok {
				segIdx[r.seg] = len(plans)
				plans = append(plans, segScanPlan{
					seg:        r.seg,
					minSample:  samp,
					rangeCount: 1,
				})
			} else {
				plans[pi].rangeCount++
				if samp.off < plans[pi].minSample.off {
					plans[pi].minSample = samp
				}
			}
		}
		if len(rangeArena) > startR {
			if cursors == nil {
				cursors = make(map[uint64]int, len(ix.streams))
				cursorArena = make([]streamScanCursor, 0, len(ix.streams))
			}
			cursorArena = append(cursorArena, streamScanCursor{
				ranges: rangeArena[startR:len(rangeArena):len(rangeArena)],
			})
			cursors[stream] = len(cursorArena)
		}
	}
	if len(plans) == 0 {
		ix.mu.RUnlock()
		return nil
	}
	slices.SortFunc(plans, func(a, b segScanPlan) int {
		return cmp.Compare(a.seg, b.seg)
	})
	if ix.seg != nil {
		for i := range plans {
			if !ix.seg.readPins.tryAcquire(plans[i].seg) {
				for k := 0; k < i; k++ {
					ix.seg.readPins.release(plans[k].seg)
				}
				ix.mu.RUnlock()
				if err := ix.pinRetryErr(); err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				goto retry
			}
			plans[i].pinned = true
		}
	}
	ix.mu.RUnlock()

	defer func() {
		for i := range plans {
			cf := plans[i].cf
			plans[i].cf = nil
			if ix.seg != nil && plans[i].pinned {
				plans[i].pinned = false
				ix.seg.readPins.releaseWithFile(plans[i].seg, cf)
			} else if cf != nil {
				ix.releaseSegRead(cf)
			}
		}
	}()

	sc := ix.coldBufs.Get().(*coldScratch)
	defer ix.coldBufs.Put(sc)
	buf := sc.buf[:0]
	defer func() {
		clear(sc.ents)
		sc.ents = sc.ents[:0]
		if cap(buf) <= maxRetainedScanBuf {
			sc.buf = buf[:0]
		} else {
			sc.buf = nil
		}
	}()

	initStep := 256 << 10
	if ix.seg != nil && ix.seg.maxSize < int64(initStep) {
		initStep = int(ix.seg.maxSize)
	}
	var (
		outArena []Entry
		payArena []byte
	)

	for pi := range plans {
		if err := ctx.Err(); err != nil {
			return err
		}
		plan := &plans[pi]
		seg := plan.seg
		remRanges := plan.rangeCount
		cf, err := ix.acquireSegRead(seg)
		if err != nil {
			return err
		}
		plan.cf = cf
		f := cf.f

		buf = buf[:0]
		bufBase := plan.minSample.off
		seed := plan.minSample.seed
		recSeq := plan.minSample.recSeq
		off := 0

		fill := func(need int) error {
			step := initStep
			for len(buf) < need {
				if err := ctx.Err(); err != nil {
					return err
				}
				want := need - len(buf)
				if want < initStep {
					want = initStep
				}
				if want > step {
					want = step
				}
				if len(buf)+want > cap(buf) {
					grow := max(cap(buf)*2, len(buf)+want)
					grow = min(grow, max(need+initStep, len(buf)+want))
					nb := make([]byte, len(buf), grow)
					copy(nb, buf)
					buf = nb
				}
				n, rerr := f.ReadAt(buf[len(buf):len(buf)+want], bufBase+int64(len(buf)))
				buf = buf[:len(buf)+n]
				if len(buf) >= need {
					return nil
				}
				if rerr != nil && rerr != io.EOF {
					return rerr
				}
				if n == 0 {
					return refutedf("wal: scan live past end of segment %d", seg)
				}
				if step < replayChunk {
					step = min(step*2, int(replayChunk))
				}
			}
			return nil
		}

		for remRanges > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			if off >= 256<<10 {
				rem := copy(buf, buf[off:])
				buf = buf[:rem]
				bufBase += int64(off)
				off = 0
			}
			if err := fill(off + recHdrLen); err != nil {
				return err
			}
			rawPlen := uint64(binary.LittleEndian.Uint32(buf[off:]))
			if rawPlen == 0 {
				return refutedf("wal: scan live hit end-of-log in segment %d with %d unfinished range(s)", seg, remRanges)
			}
			if rawPlen > uint64(math.MaxInt-recHdrLen-off) {
				return refutedf("wal: scan live past end of segment %d", seg)
			}
			plen := int(rawPlen)
			d := binary.LittleEndian.Uint64(buf[off+4:])
			if err := fill(off + recHdrLen + plen); err != nil {
				return err
			}
			recFileOff := bufBase + int64(off)
			payload := buf[off+recHdrLen : off+recHdrLen+plen]
			if xxh3.HashSeed(payload, seed) != d {
				return refutedf("wal: scan live chain break in segment %d at offset %d", seg, recFileOff)
			}
			if ix.cipher != nil {
				plain, aerr := ix.cipher.openRecordWithScratch(&sc.xsc, payload[:0], payload, uint64(seg), recSeq)
				if aerr != nil {
					return refutedf("wal: scan live authentication failed in segment %d at offset %d: %v", seg, recFileOff, aerr)
				}
				payload = plain
			}
			seed = d
			recSeq++
			off += recHdrLen + plen

			if ps, pfirst, pcount, ok := peekAppend(payload); ok {
				ci := cursors[ps]
				if ci == 0 {
					continue
				}
				cur := &cursorArena[ci-1]
				if cur.idx >= len(cur.ranges) {
					continue
				}
				lr := &cur.ranges[cur.idx]
				if lr.seg != seg || recFileOff < lr.startOff || lr.next >= pfirst+uint64(pcount) {
					continue
				}
			}

			var cbErr error
			var perr error
			sc.ents, perr = parsePayloadInto(payload, sc.ents,
				func(r appendRec) error {
					if len(r.ents) == 0 {
						return nil
					}
					ci := cursors[r.stream]
					if ci == 0 {
						return nil
					}
					cur := &cursorArena[ci-1]
					if cur.idx >= len(cur.ranges) {
						return nil
					}
					lr := &cur.ranges[cur.idx]
					if lr.seg != seg || recFileOff < lr.startOff {
						return nil
					}
					first := r.ents[0].Index
					startK := -1
					endK := -1
					slabBytes := 0
					for k, e := range r.ents {
						if e.Index < lr.next {
							continue
						}
						if e.Index > lr.hi {
							break
						}
						if e.Index > lr.next {
							return refutedf("wal: scan live gap: want %d got %d (record first %d, stream %d)", lr.next, e.Index, first, r.stream)
						}
						if startK < 0 {
							startK = k
						}
						endK = k + 1
						slabBytes += len(e.Payload)
						lr.next++
					}
					if lr.next > lr.hi {
						cur.idx++
						remRanges--
					}
					if startK < 0 {
						return nil
					}
					needEnts := endK - startK
					if len(outArena) < needEnts {
						outArena = make([]Entry, max(needEnts, 256))
					}
					outEnts := outArena[:needEnts:needEnts]
					outArena = outArena[needEnts:]
					copy(outEnts, r.ents[startK:endK])
					detachPayloadsArena(outEnts, slabBytes, &payArena, maxStreamSlabCap)
					if fn != nil {
						cbErr = fn(r.stream, outEnts)
					}
					return nil
				},
				nil, nil, nil, nil,
			)
			if perr != nil {
				return wrapRefutation(perr)
			}
			if cbErr != nil {
				return cbErr
			}
		}

		plan.cf = nil
		if ix.seg != nil && plan.pinned {
			plan.pinned = false
			ix.seg.readPins.releaseWithFile(seg, cf)
		} else {
			ix.releaseSegRead(cf)
		}
	}
	return nil
}
