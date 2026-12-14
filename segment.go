package wal

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zeebo/xxh3"
)

// Segment mechanics:
//
//   - Preallocation: segments are fallocated to full size at creation, so
//     fdatasync never journals a size change (a pure data flush), and
//     fresh files are zero-filled once at birth — flushing written
//     extents is measurably ~3x cheaper than unwritten ones, and the
//     zeroed tail doubles as the end-of-log sentinel.
//   - Recycling: reclaimed segment files return to a bounded pool and are
//     renamed back into service instead of created fresh.
//   - Chained digests: each record carries an XXH3-64 digest seeded by the
//     previous record's digest, with the chain rooted at
//     XXH3-64(le64(chain_seed) || le64(epoch)) from the 80-byte file header
//     (chain_seed = 64-bit CSPRNG draw per segment activation, epoch = segment
//     seq). Neither stale records from a recycled file's previous life nor
//     verbatim frame bytes copied from another WAL or life can verify under
//     the fresh root — stale-record rejection with zero per-record epoch bytes
//     and zero recycle erasure. A zeroed (preallocated) tail reads as plen==0,
//     the explicit end-of-log sentinel.
//   - Sync modes: a group-commit wave led by an appender, or "pipe" — a
//     work-driven flusher goroutine that issues fdatasyncs back-to-back
//     with no leader-handoff rendezvous between them. The flusher is not
//     free-running: it blocks when there is no unsynced write. Appenders
//     in pipe mode only enqueue-and-wait.
//
// Torn-tail recovery needs no truncation: the chain stop is
// deterministic, so repeated opens agree without mutating the file.
const (
	segMagic     = 0x4c41574e4f494c47 // "GLIONWAL"
	headerLen    = 80
	minVerHdrLen = 10 // u64 segMagic | u16 formatVer
	recHdrLen    = 12 // u32 plen | u64 chained digest
	formatVer    = 2
	walIDOff     = 16 // 16-byte store identifier (0 when unencrypted)
	keyCheckOff  = 32 // 16-byte truncated HMAC-SHA256 key commitment (0 when unencrypted)
	sealOff      = 48 // header offset of the u64 seal point (record-area end, 0 = unsealed)
	chainSeedOff = 56 // header offset of the u64 per-life CSPRNG chain seed
	segSizeOff   = 64 // header offset of the u64 immutable store segment size
	epochOff     = 72 // header offset of the u64 epoch (= filename seq, placed last so prefix tears leave old epoch intact)

	maxSegSeqUint64 uint64 = min(uint64(9_999_999_999_999_999), uint64(math.MaxInt-1))
	maxSegSeq       int    = int(maxSegSeqUint64)

	defaultPoolDepth     = 4
	defaultCacheBytes    = 16 << 20
	maxRetainedScratch   = 1 << 20   // cap on inline s.scratch retention after multi-MB writes
	maxRetainedScanBuf   = 16 << 20  // cap on retained scrub / cold-scan / replay scratch buffers
	maxReplayBufferBytes = 128 << 20 // byte budget bounding parallel sealed-segment replay
)

// Options is the store's configuration surface. Every knob is a measured-
// tradeoff choice, never an assumed deployment size.
type Options struct {
	// SegmentSize is the store's immutable preallocated segment size in bytes.
	// 0 inherits the persisted segment size when surviving segments exist and
	// defaults to DefaultSegmentSize (64 MiB) when creating a store, while
	// non-zero values must be at least MinSegmentSize (256 bytes) and match any
	// existing store's persisted segment size (or Open and Inspect fail upfront
	// with ErrSegmentSizeMismatch without mutating files).
	SegmentSize int64
	// Pipe selects the flusher-pipelined sync mode, whereas the zero value is
	// the group-commit wave. Measured across an AppendAsync pipelined workload
	// (full write grid, 6-count benchstat): wave dominates — pipe
	// loses every mem cell (+74–713%, because a µs-class flush pays the
	// flusher round trip plus its batching window per submit, and
	// callers polling DurableSeq wait on the background flusher
	// instead of leading their own wave) and the disk solo-inflight
	// cells (+37–44%). Pipe's one measured win is the high-fanout
	// concurrent-disk shape (8 streams × inflight 16: −10.5%), so reach
	// for it only there.
	Pipe bool
	// SyncWindow is pipe mode's batching window: after detecting pending
	// work the flusher waits before flushing, letting a batch accumulate.
	// 0 (default) = ADAPTIVE: the wave latency EMA (Store.FlushEMA) divided
	// by 3, clamped to [100µs, 2ms] — the measured optimum tracked without
	// tuning. >0 = fixed window. <0 = eager back-to-back (a measured
	// regression, kept for attribution). Ignored in wave mode.
	SyncWindow time.Duration
	// Prewarm keeps one warmed spare segment ready (pipelined
	// pre-creation), whereas false uses inline warming at rotation. Measured
	// (BenchmarkRotationWarm, growth workload where the pool is empty
	// and rotation must be fed by warming): inline stalls on every
	// rotation for ~20% on append ns/op, while prewarm hides all but ~2% of
	// warms at the cost of one segment's disk held warm. A live
	// recycle pool serves both settings identically — the default
	// trades that one segment only in growth phases.
	Prewarm bool
	// PoolDepth bounds the recycle pool (0 = default 4, < 0 disables pooling).
	// Measured
	// (BenchmarkReclaimPoolDepth, bursty floor jumps freeing ~17
	// segments): hit rate ~ min(depth/burst, 1) — 0.06/0.23/0.91 at
	// depths 1/4/16 — with append ns/op improving ~27% at full
	// coverage, while the pool holds depth x SegmentSize on disk even idle.
	// Size the depth at the segments a typical compaction burst
	// frees.
	PoolDepth int
	// UnsafeNoFsync elides every device flush for this store. THE STORE
	// MAKES NO DURABILITY CLAIM: a crash may lose ANY acked write. For
	// throwaway data and benchmarking only. Write/flush ERRORS still
	// poison, and this disables only the flushes themselves.
	UnsafeNoFsync bool
	// NoFullFsync opts Darwin down from F_FULLFSYNC (physical drive-cache
	// barrier) to host-buffer fsync(2) when using the built-in OSFS seam
	// (directly or wrapped in ConfinedFS). Ignored on non-Darwin platforms
	// and custom third-party FS implementations.
	NoFullFsync bool
	// FS overrides the filesystem seam (nil = the real filesystem).
	FS FS
	// CacheBytes caps the entry cache's store-wide retained capacity (the hot
	// tail served from memory, counting full payload backing slabs, ring backing
	// slices, reusable idle containers, and cache bookkeeping, while everything
	// else cold-reads from segments). 0 = default 16 MiB, and < 0 disables the
	// cache entirely (every read goes cold).
	CacheBytes int64
	// ScrubEvery runs the background integrity scrub at this cadence, where
	// <= 0 disables background scrubs while
	// the Scrub verb stays callable either way. Measured
	// (BenchmarkScrubPass, BenchmarkScrubInterference): a warm pass
	// verifies 2.7-4.3 GB/s across a 4-64-segment corpus, and durable
	// cell writes under a CONTINUOUS concurrent scrub sit within
	// noise of quiet (-2.2% median) — the write grid does not move,
	// so the cadence choice is governed by the rot-detection window
	// alone (a finding surfaced early is a re-replication
	// opportunity, whereas one surfaced at the next open is data loss). The
	// unmeasured axis is a COLD-cache pass, which is device-bound:
	// on shared or throttled media prefer cadences that keep the
	// corpus read rate well under the device's spare bandwidth.
	ScrubEvery time.Duration
	// EncryptionKey enables store-level C2SP XAES-256-GCM encryption-at-rest
	// over all record payloads. An empty slice leaves the store unencrypted
	// with zero overhead, a 32-byte slice copies the key at Open and verifies
	// key commitment against existing segments, and any other non-empty length
	// or key/mode mismatch returns ErrInvalidKey.
	EncryptionKey []byte
}

type segments struct {
	dir           string
	maxSize       int64
	pipe          bool
	syncWindow    time.Duration
	poolDepth     int
	prewarm       bool
	unsafeNoFsync bool
	cipher        *xaesCipher
	epoch         time.Time
	closed        atomic.Bool

	fs             FS
	warmBufs       sync.Pool
	oversizedPools [oversizedPoolBucketCnt]sync.Pool
	vecScratchPool sync.Pool
	sortScratch    sync.Pool

	reclaimMu    sync.Mutex  // serializes removeDeletable passes across cold-reader drain
	mu           sync.Mutex  // file writes, rotation, metadata
	scratch      []byte      // record encode buffer, reused under mu up to maxRetainedScratch
	xaesScratch  xaesScratch // XAES nonce/AAD buffer, reused under mu (see writeSized)
	hasher       xxh3.Hasher // streaming digest state, reused under mu for vectored frames
	vectoredHint atomic.Bool // whether active File supports scatter-gather writevAt
	readPins     segReadPins // fences prefix reclamation against active cold-read fds
	f            File
	dirf         Dir
	size         int64
	seq          int
	active       *segMeta
	sealed       []*segMeta
	pool         []string // recycled segment files awaiting reuse
	chain        uint64   // digest of the last record written (next record's seed)
	recCount     uint64   // 0-based ordinal of next record in active segment

	recycles    atomic.Int64
	rotations   atomic.Int64
	inlineWarms atomic.Int64
	prewarmed   atomic.Int64

	scrubs        atomic.Int64
	scrubBytes    atomic.Int64
	scrubFindings atomic.Int64

	// streams is the store-level per-stream state: the live floor and
	// the pin/tombstone locations reclamation judges against. One map,
	// one lookup per record touch. An entry whose fields are all zero is
	// removed (the spent-tombstone path), so the map is bounded by live
	// streams plus unreclaimed removals.
	streams map[uint64]*streamState

	writeSeq atomic.Uint64

	sp struct {
		mu      sync.Mutex
		cond    *sync.Cond
		file    File
		path    string
		closing bool
		done    chan struct{}
	}
	sy struct {
		mu   sync.Mutex
		cond *sync.Cond
		// work is the flusher's work-wakeup, SEPARATE from cond by
		// necessity, not taste: only the flusher waits on it, so a
		// waiter's wake-the-idle-flusher signal can never wake fellow
		// waiters. When both roles shared cond, each woken waiter
		// re-broadcast before re-waiting and two waiters kept each other
		// perpetually runnable while the flusher slept its batching
		// window — a busy-spin on real hardware (wall-clock timers still
		// fire) and a livelock under a virtual clock.
		work   *sync.Cond
		synced uint64
		// ackedBeforeClose tracks the highest seq whose covering flush
		// published before Close set closing=true. Calls caught by shutdown
		// before their covering flush completes receive ErrClosed even when
		// Close's final flush persists their bytes, whereas calls whose flush
		// already published before shutdown began still ack nil.
		ackedBeforeClose uint64
		demand           uint64
		syncing          bool
		closing          bool
		err              error
		// poisoned mirrors err != nil for the read gate's lock-free
		// fast path. WRITE ORDER IS LOAD-BEARING: the flag stores
		// INSIDE the mu critical section that set err, so any
		// goroutine that observed a poison-caused failure (its error
		// read acquired mu after the release) is ordered after the
		// flag store, and every operation sequenced after that
		// observation sees the flag — the happens-after refusal
		// contract at atomic cost on the un-poisoned path.
		poisoned atomic.Bool
		// comps holds the async appends' outstanding completions,
		// min-ordered by seq: a wave, seal, or clean final Close flush
		// fires everything the new watermark covers, in watermark order —
		// per-stream completions therefore resolve in submission order
		// (the watermark is monotone and same-stream submits are
		// caller-serialized). Poison fires the whole heap with the
		// original error.
		comps compHeap
		// compDriverOn marks the wave-mode completion driver started
		// (lazily, at the first wave-mode registration): pipe mode's
		// flusher already leads for completions, whereas wave mode's leader
		// protocol is waiter-driven and an async append has no
		// waiter — the driver is that waiter so a pending durable op makes
		// progress without future work.
		compDriverOn   bool
		deferReclaimOn bool
	}
	// syncedMirror mirrors sy.synced for lock-free fast-path reads
	// (Store.DurableSeq inline completion checks). It stores INSIDE the
	// sy.mu section that advances synced, so a reader that observes
	// a covering value is ordered after the publish.
	syncedMirror     atomic.Uint64
	flushEMA         atomic.Int64  // successful wave flush latency in ns (EMA, alpha=1/8)
	lastBatch        atomic.Uint64 // records newly covered by the most recent flush wave
	flusherDone      chan struct{}
	compDriverDone   chan struct{}
	deferReclaimStop chan struct{}
	deferReclaimDone chan struct{}
	deferReclaimFn   func()
	// flushRefs spans active fd capture through publication of the flush
	// result. Rotation and Close must see that result before issuing another
	// flush: a writeback error may be reported only once.
	flushRefs sync.WaitGroup

	// flushGate is a test seam: called (when non-nil) by a wave leader
	// between its fd capture and its flush — the window the flushRefs
	// fence exists for.
	flushGate func()

	// reclaimGate is a test seam: called (when non-nil) in removeDeletable
	// between Phase 1's sync(target) and Phase 2's reclaimMu acquisition.
	reclaimGate func()

	// deferReclaimHook is a test seam: called (when non-nil) after each
	// background deferred-reclamation retry pass completes.
	deferReclaimHook func()

	reclaimErrMu     sync.Mutex
	reclaimFailures  int64
	reclaimErrActive bool
	lastReclaimErr   error

	fsyncs    atomic.Int64
	bytes     atomic.Int64
	liveBytes atomic.Int64 // logical record bytes (files are preallocated)

	// The in-flight flush instrument: count of flush syscalls
	// currently executing, and the moment progress was last seen
	// while work is outstanding (monotonic nanos since walEpoch, or 0
	// when idle) — set at the first begin of a busy period and RESET
	// on every completion that leaves work outstanding. The age is
	// therefore "time without a completion while flushes are in
	// flight": a no-progress detector. A flush wedged across
	// observation intervals is invisible to the completion-fed count
	// and EMA — this pair lets a latency-sensitive consumer (the
	// transfer-pacing controller) see the wedge WHILE it happens.
	// Resetting on peer completions deliberately trades away the
	// exotic partial wedge (one flush stuck while others complete)
	// for overlap robustness: without the reset, a busy multi-group
	// node's continuously-overlapping flushes would pin the age to
	// the busy period's start and read as an unbounded false stall.
	// flushState packs the count of flush syscalls currently executing
	// (low flushCountBits = 5, up to 31 concurrent flushes) with 16ns
	// ticks elapsed since s.epoch when progress was last seen while work
	// is outstanding (upper 59 bits -> full 63-bit time.Duration range,
	// ~292 years, 0 as a whole word iff idle). Packing both into one
	// atomic word prevents overlapping completions from leaving a
	// non-zero timestamp on an idle store or zeroing the timestamp while
	// another flush runs.
	flushState atomic.Uint64
}

const maxCachedReadFiles = 24

type cachedReadFile struct {
	seg     int
	f       File
	readers int
	stamp   uint64
	evicted bool
}

// segReadPins coordinates cold-read segment file pins and bounded LRU cached
// read-only File handles with prefix-only segment reclamation
// (removeDeletable) and Close. Logical segment existence pins (refs) are
// decoupled from open File handle leases (cachedReadFile.readers), so
// multi-segment snapshots such as ScanLive never hold open file descriptors on
// segments they are not actively reading. Lock order: {segments.mu, index.mu}
// -> segReadPins.mu (segReadPins is a leaf).
type segReadPins struct {
	mu             sync.Mutex
	cond           *sync.Cond
	refs           map[int]int
	files          map[int]*cachedReadFile
	fileClock      uint64
	maxFiles       int
	closingFiles   int
	closing        bool
	minLiveSeq     int
	waiters        int
	minDeferredSeq int
	deferFenceSeq  int
	reclaimWake    chan struct{}
}

func (p *segReadPins) init() {
	p.cond = sync.NewCond(&p.mu)
	p.refs = map[int]int{}
	p.files = map[int]*cachedReadFile{}
}

func (p *segReadPins) tryAcquire(seg int) bool {
	p.mu.Lock()
	if p.closing || seg < p.minLiveSeq {
		p.mu.Unlock()
		return false
	}
	p.refs[seg]++
	p.mu.Unlock()
	return true
}

func (p *segReadPins) tryAcquireWithFile(seg int) (*cachedReadFile, bool) {
	p.mu.Lock()
	if p.closing || seg < p.minLiveSeq {
		p.mu.Unlock()
		return nil, false
	}
	p.refs[seg]++
	cf := p.files[seg]
	if cf != nil {
		cf.readers++
		p.fileClock++
		cf.stamp = p.fileClock
	}
	p.mu.Unlock()
	return cf, true
}

func (p *segReadPins) isClosing() bool {
	p.mu.Lock()
	c := p.closing
	p.mu.Unlock()
	return c
}

func (p *segReadPins) releaseLocked(seg int) {
	n := p.refs[seg] - 1
	if n <= 0 {
		delete(p.refs, seg)
		if p.waiters > 0 {
			p.cond.Broadcast()
		}
		if p.deferFenceSeq > 0 && !p.closing && seg < p.deferFenceSeq {
			minPin := p.minPinnedBeforeLocked(p.deferFenceSeq)
			if minPin == 0 || minPin > p.minDeferredSeq {
				p.minDeferredSeq = minPin
				if minPin == 0 {
					p.deferFenceSeq = 0
				}
				if p.reclaimWake != nil {
					select {
					case p.reclaimWake <- struct{}{}:
					default:
					}
				}
			}
		}
	} else {
		p.refs[seg] = n
	}
}

func (p *segReadPins) release(seg int) {
	p.mu.Lock()
	p.releaseLocked(seg)
	p.mu.Unlock()
}

func (p *segReadPins) releaseWithFile(seg int, cf *cachedReadFile) {
	p.mu.Lock()
	if cf != nil {
		cf.readers--
		if cf.readers == 0 && cf.evicted {
			p.mu.Unlock()
			_ = cf.f.Close()
			p.release(seg)
			return
		}
	}
	p.releaseLocked(seg)
	p.mu.Unlock()
}

// acquireCachedRead returns a leased read-only File handle for a pinned
// segment, evicting and closing any excess idle (readers == 0) LRU handles
// before opening on demand outside p.mu, and accounting for detached handles
// still mid-Close (closingFiles) so len(p.files) + p.closingFiles never
// exceeds maxCachedReadFiles. If all slots are occupied by active readers or
// in-flight closes, or the segment was fenced / store began closing while
// OpenRead was in flight, an uncached ephemeral handle (evicted == true) is
// returned so releaseCachedRead closes it immediately upon scan completion.
func (p *segReadPins) acquireCachedRead(fsys FS, dir string, seg int) (*cachedReadFile, error) {
	p.mu.Lock()
	if cf := p.files[seg]; cf != nil {
		cf.readers++
		p.fileClock++
		cf.stamp = p.fileClock
		p.mu.Unlock()
		return cf, nil
	}
	limit := p.maxFiles
	if limit <= 0 {
		limit = maxCachedReadFiles
	}
	var victimBuf [4]File
	victims := victimBuf[:0]
	if !p.closing && seg >= p.minLiveSeq {
		for len(p.files)+p.closingFiles >= limit {
			var lru *cachedReadFile
			for _, cand := range p.files {
				if cand.readers == 0 && (lru == nil || cand.stamp < lru.stamp) {
					lru = cand
				}
			}
			if lru == nil {
				break
			}
			delete(p.files, lru.seg)
			lru.evicted = true
			victims = append(victims, lru.f)
		}
		p.closingFiles += len(victims)
	}
	p.mu.Unlock()
	if len(victims) > 0 {
		p.closeDetachedFiles(victims)
	}

	f, err := fsys.OpenRead(segFilePath(dir, seg))
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.closing || seg < p.minLiveSeq {
		p.mu.Unlock()
		return &cachedReadFile{seg: seg, f: f, readers: 1, evicted: true}, nil
	}
	if existing := p.files[seg]; existing != nil {
		existing.readers++
		p.fileClock++
		existing.stamp = p.fileClock
		p.mu.Unlock()
		_ = f.Close()
		return existing, nil
	}
	limit = p.maxFiles
	if limit <= 0 {
		limit = maxCachedReadFiles
	}
	if len(p.files)+p.closingFiles < limit {
		p.fileClock++
		cf := &cachedReadFile{seg: seg, f: f, readers: 1, stamp: p.fileClock}
		p.files[seg] = cf
		p.mu.Unlock()
		return cf, nil
	}
	p.mu.Unlock()
	return &cachedReadFile{seg: seg, f: f, readers: 1, evicted: true}, nil
}

func (p *segReadPins) closeDetachedFiles(files []File) {
	if len(files) == 0 {
		return
	}
	for _, f := range files {
		_ = f.Close()
	}
	p.mu.Lock()
	p.closingFiles -= len(files)
	if p.closingFiles == 0 && p.waiters > 0 {
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}

func (p *segReadPins) releaseCachedRead(cf *cachedReadFile) {
	if cf == nil {
		return
	}
	p.mu.Lock()
	cf.readers--
	closeNow := cf.readers == 0 && cf.evicted
	p.mu.Unlock()
	if closeNow {
		_ = cf.f.Close()
	}
}

func (p *segReadPins) closeAll() {
	p.mu.Lock()
	p.closing = true
	p.minDeferredSeq = 0
	p.deferFenceSeq = 0
	for {
		for len(p.refs) > 0 || p.closingFiles > 0 {
			p.waiters++
			p.cond.Wait()
			p.waiters--
		}
		if len(p.files) == 0 {
			p.mu.Unlock()
			return
		}
		out := make([]File, 0, len(p.files))
		for seg, cf := range p.files {
			delete(p.files, seg)
			cf.evicted = true
			if cf.readers == 0 {
				out = append(out, cf.f)
			}
		}
		p.closingFiles += len(out)
		p.mu.Unlock()
		p.closeDetachedFiles(out)
		p.mu.Lock()
	}
}

func (p *segReadPins) minPinnedBeforeLocked(limitSeq int) int {
	minPin := 0
	for seg, c := range p.refs {
		if c > 0 && seg < limitSeq && (minPin == 0 || seg < minPin) {
			minPin = seg
		}
	}
	return minPin
}

func (p *segReadPins) takeFilesBeforeLocked(limitSeq int) []File {
	var out []File
	for seg, cf := range p.files {
		if seg < limitSeq {
			delete(p.files, seg)
			cf.evicted = true
			if cf.readers == 0 {
				out = append(out, cf.f)
			}
		}
	}
	p.closingFiles += len(out)
	return out
}

// fenceUnpinnedPrefix fences all candidate deletable victims against new cold
// pins (preventing reader starvation), computes the leading prefix strictly
// ahead of any active reader pin so prefix-only deletion never recycles bytes
// an active reader still references, detaches cached read handles for that
// unpinned prefix, and arms deferred retry wakeup when any victim remains
// pinned.
func (p *segReadPins) fenceUnpinnedPrefix(victims []*segMeta) (unpinnedCount int, deferred bool, wakeCh chan struct{}, filesToClose []File) {
	fullFenceSeq := victims[len(victims)-1].seq + 1
	p.mu.Lock()
	if fullFenceSeq > p.minLiveSeq {
		p.minLiveSeq = fullFenceSeq
	}
	minPin := p.minPinnedBeforeLocked(fullFenceSeq)
	if minPin == 0 {
		unpinnedCount = len(victims)
		if p.deferFenceSeq <= fullFenceSeq {
			p.minDeferredSeq = 0
			p.deferFenceSeq = 0
		} else {
			p.minDeferredSeq = p.minPinnedBeforeLocked(p.deferFenceSeq)
			if p.minDeferredSeq == 0 {
				p.deferFenceSeq = 0
				if p.reclaimWake != nil && !p.closing {
					select {
					case p.reclaimWake <- struct{}{}:
					default:
					}
				}
			}
		}
		filesToClose = p.takeFilesBeforeLocked(fullFenceSeq)
		p.mu.Unlock()
		return unpinnedCount, false, nil, filesToClose
	}
	for unpinnedCount < len(victims) && victims[unpinnedCount].seq < minPin {
		unpinnedCount++
	}
	if fullFenceSeq > p.deferFenceSeq {
		p.deferFenceSeq = fullFenceSeq
	}
	p.minDeferredSeq = p.minPinnedBeforeLocked(p.deferFenceSeq)
	if !p.closing {
		if p.reclaimWake == nil {
			p.reclaimWake = make(chan struct{}, 1)
		}
		deferred = true
		wakeCh = p.reclaimWake
	}
	if unpinnedCount > 0 {
		filesToClose = p.takeFilesBeforeLocked(victims[unpinnedCount-1].seq + 1)
	}
	p.mu.Unlock()
	return unpinnedCount, deferred, wakeCh, filesToClose
}

// segStream is one stream's footprint inside one segment — a single
// lookup per record touch on the append hot path (the previous
// one-map-per-field shape cost several).
type segStream struct {
	maxIdx uint64 // highest entry index the segment holds (0 = no entries)
	cell   bool   // segment holds an authoritative-at-write cell record for the stream
	floor  bool   // segment holds an authoritative-at-write floor or install record for the stream
	tomb   bool   // segment holds the stream's tombstone
	seal   bool   // segment holds a seal record for the stream
}

type segMeta struct {
	seq     int
	path    string
	size    int64
	streams map[uint64]segStream
}

func newSegMeta(seq int, path string) *segMeta {
	return &segMeta{seq: seq, path: path, streams: map[uint64]segStream{}}
}

// writeTouch is one record's metadata effect on its segment.
type writeTouch struct {
	stream    uint64
	lastIdx   uint64 // 0 = no entries
	hasCell   bool
	cellRev   uint64 // the cell record's revision (meaningful iff hasCell)
	floorIdx  uint64 // 0 = not a floor or install record
	tombstone bool
	seal      bool
}

// coreStreamState is one point-in-time snapshot of a stream's reclamation
// pins and live entry bounds.
type coreStreamState struct {
	floor    uint64 // live floor (0 = none), also gating the unified floor/install summary pin
	lastIdx  uint64 // current live last index (0 = none): shrinking rewinds in later segments supersede entries > lastIdx
	lastSeg  int    // seq of the segment that set lastIdx
	cellSeg  int    // seq of the segment holding the AUTHORITATIVE cell record (0 = none) — pins its segment
	cellRev  uint64 // that record's revision: the pin advances only for records at or above it
	floorSeg int    // seq of the segment holding the AUTHORITATIVE floor or install record (0 = none)
	tombSeg  int    // seq of the newest tombstone record (0 = none/spent)
	sealSeg  int    // seq of the segment holding the latest seal record (0 = unsealed)
}

type pendingStreamState struct {
	wseq  uint64
	state coreStreamState
}

// streamState is the store-level per-stream reclamation state, maintaining
// the latest in-memory state (cur) alongside any pre-transition states whose
// superseding records sit above syncedMirror (inline prev/prevSeq for the
// common single-transition case, plus pend when multiple blocking-footprint
// transitions accumulate ahead of a flush), so Scrub never judges a sealed
// segment dead before its superseding record is flush-covered and never keeps
// a stale pre-state pinned after its superseding wseq flushes.
type streamState struct {
	cur     coreStreamState
	prev    coreStreamState
	prevSeq uint64
	pend    []pendingStreamState
}

func sameBlockingState(a, b coreStreamState) bool {
	return a.floor == b.floor &&
		a.lastIdx == b.lastIdx &&
		a.lastSeg == b.lastSeg &&
		a.cellSeg == b.cellSeg &&
		a.floorSeg == b.floorSeg &&
		a.tombSeg == b.tombSeg &&
		a.sealSeg == b.sealSeg
}

func (st *streamState) pruneFlushed(synced uint64) {
	if st.prevSeq == 0 || st.prevSeq > synced {
		return
	}
	n := 0
	for n < len(st.pend) && st.pend[n].wseq <= synced {
		n++
	}
	if n < len(st.pend) {
		st.prev = st.pend[n].state
		st.prevSeq = st.pend[n].wseq
		rem := copy(st.pend, st.pend[n+1:])
		clear(st.pend[rem:])
		st.pend = st.pend[:rem]
		return
	}
	clear(st.pend)
	st.pend = st.pend[:0]
	st.prev = coreStreamState{}
	st.prevSeq = 0
}

func (st *streamState) recordPreTransition(before coreStreamState, wseq, synced uint64) {
	st.pruneFlushed(synced)
	if sameBlockingState(before, st.cur) {
		return
	}
	if st.prevSeq == 0 {
		st.prev = before
		st.prevSeq = wseq
		return
	}
	st.pend = append(st.pend, pendingStreamState{wseq: wseq, state: before})
}

func (st *streamState) hasUnflushed(synced uint64) bool {
	if st.prevSeq > synced {
		return true
	}
	return len(st.pend) > 0 && st.pend[len(st.pend)-1].wseq > synced
}

func (s *segments) stream(g uint64) *streamState {
	st := s.streams[g]
	if st == nil {
		st = &streamState{}
		s.streams[g] = st
	}
	return st
}

func sealFrame(buf []byte, start int, seed uint64) ([]byte, uint64) {
	payload := buf[start+recHdrLen:]
	d := xxh3.HashSeed(payload, seed)
	binary.LittleEndian.PutUint32(buf[start:], uint32(len(payload)))
	binary.LittleEndian.PutUint64(buf[start+4:], d)
	return buf, d
}

// sealVectoredFrame computes the chained XXH3 digest across iovs (whose first
// slice begins with the 12-byte frame header placeholder) without flattening
// entry payloads, writes [u32 bodyLen, u64 digest] into iovs[0][:recHdrLen],
// and returns the new chain digest.
func sealVectoredFrame(h *xxh3.Hasher, iovs [][]byte, bodyLen int, seed uint64) uint64 {
	h.ResetSeed(seed)
	_, _ = h.Write(iovs[0][recHdrLen:])
	for _, b := range iovs[1:] {
		_, _ = h.Write(b)
	}
	d := h.Sum64()
	binary.LittleEndian.PutUint32(iovs[0][0:4], uint32(bodyLen))
	binary.LittleEndian.PutUint64(iovs[0][4:12], d)
	return d
}

func parseEncryptionKey(key []byte) (hasKey bool, keyVal [xaesKeySize]byte, err error) {
	if len(key) == 0 {
		return false, keyVal, nil
	}
	if len(key) != xaesKeySize {
		return false, keyVal, fmt.Errorf("%w: key length %d, want 0 or %d", ErrInvalidKey, len(key), xaesKeySize)
	}
	copy(keyVal[:], key)
	return true, keyVal, nil
}

// open replays existing segments and adopts the final one as the
// active segment, or with nothing to adopt it
// starts a fresh active segment. Sealed segments scan in parallel
// (their chains are independently seeded), and folds apply strictly in
// seq order.
// Header validation splits three ways: known
// magic + known version + matching epoch is valid, known magic + UNKNOWN
// version refuses at any position (the magic is version-invariant, so
// this is a newer format's segment — an old reader must never destroy
// it), and anything else in the FINAL segment is rotation crash residue
// (created-or-renamed dirent durable, header write volatile) and is
// discarded — nothing in it was ever acked, since acks require a flush
// that would have made the header durable first.
func open(ctx context.Context, dir string, o Options) (sg *segments, cellsRS map[uint64]replayCell, ix *index, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	if dir == "" {
		return nil, nil, nil, &os.PathError{Op: "open", Path: "", Err: os.ErrNotExist}
	}
	dir = filepath.Clean(dir)
	hasKey, keyVal, kerr := parseEncryptionKey(o.EncryptionKey)
	if kerr != nil {
		return nil, nil, nil, kerr
	}
	if hasKey {
		defer clear(keyVal[:])
	}
	requestedSegSize := o.SegmentSize
	if requestedSegSize != 0 && requestedSegSize < MinSegmentSize {
		return nil, nil, nil, fmt.Errorf("wal: Options.SegmentSize (%d) must be 0 (default %d) or at least %d bytes", requestedSegSize, DefaultSegmentSize, MinSegmentSize)
	}
	o.FS = applyNoFullFsync(o.FS, o.NoFullFsync)
	if err := o.FS.MkdirAll(dir); err != nil {
		return nil, nil, nil, err
	}
	dirf, err := o.FS.OpenDir(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() {
		if err != nil {
			_ = dirf.Close()
		}
	}()
	// Single-opener exclusion, before ANY directory mutation: a
	// concurrent opener replaying against a live writer's in-flight bytes
	// would see torn state as residue and durably destroy it (the residue
	// discard and sealing rule both write). The lock dies with the
	// handle, so a crashed opener never wedges the directory.
	if err := dirf.TryLock(); err != nil {
		return nil, nil, nil, err
	}
	switch {
	case o.PoolDepth == 0:
		o.PoolDepth = defaultPoolDepth
	case o.PoolDepth < 0:
		o.PoolDepth = 0
	}
	cacheBytes := o.CacheBytes
	switch {
	case cacheBytes == 0:
		cacheBytes = defaultCacheBytes
	case cacheBytes < 0:
		cacheBytes = 0 // disabled: everything evicts immediately
	}
	ix = newIndex(dir, cacheBytes, o.FS)
	s := &segments{
		fs:            o.FS,
		dir:           dir,
		dirf:          dirf,
		maxSize:       requestedSegSize,
		pipe:          o.Pipe,
		syncWindow:    o.SyncWindow,
		poolDepth:     o.PoolDepth,
		prewarm:       o.Prewarm,
		unsafeNoFsync: o.UnsafeNoFsync,
		epoch:         time.Now().Add(-time.Nanosecond),
		streams:       map[uint64]*streamState{},
	}
	defer func() {
		if err != nil && s.cipher != nil {
			s.cipher.zero()
		}
	}()
	s.readPins.init()
	s.warmBufs.New = func() any {
		b := make([]byte, 1<<20)
		return &b
	}
	s.sy.cond = sync.NewCond(&s.sy.mu)
	s.sy.work = sync.NewCond(&s.sy.mu)
	boundaryRoot, hasBoundary, _ := confinedBoundaryRoot(o.FS)
	for p, level := filepath.Dir(s.dir), 0; ; p, level = filepath.Dir(p), level+1 {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		strictLevel := level == 0 || hasBoundary
		pf, perr := o.FS.OpenDir(p)
		if perr != nil {
			if strictLevel {
				return nil, nil, nil, perr
			}
			break
		}
		if serr := s.syncDir(pf); serr != nil {
			_ = pf.Close()
			return nil, nil, nil, serr
		}
		atBoundary := (hasBoundary && sameCleanPath(p, boundaryRoot)) || asConfinedBoundaryDir(pf)
		cerr := pf.Close()
		if strictLevel && cerr != nil {
			return nil, nil, nil, cerr
		}
		if atBoundary || cerr != nil || filepath.Dir(p) == p {
			break // reached confined root, close refused above level 0 (unconfined best-effort), or filesystem root
		}
	}
	s.sp.cond = sync.NewCond(&s.sp.mu)

	cellsRS, adopted, cipherEstablished, _, err := s.replay(ctx, ix, cacheBytes, requestedSegSize, hasKey, keyVal, false)
	if err != nil {
		return nil, nil, nil, err
	}

	if !cipherEstablished && hasKey {
		ciph, cerr := newRandomXAESCipher(keyVal)
		if cerr != nil {
			if s.f != nil {
				_ = s.f.Close()
				s.setActiveFileLocked(nil)
			}
			return nil, nil, nil, cerr
		}
		s.cipher = ciph
		ix.cipher = ciph
	}

	// Nothing adopted (empty directory, or the final segment fell to
	// the residue judgment): provision a fresh active segment.
	if !adopted {
		if err := s.rotateWithContextLocked(ctx); err != nil {
			return nil, nil, nil, err
		}
	}
	if o.Pipe {
		s.flusherDone = make(chan struct{})
		go s.flusherLoop()
	}
	if o.Prewarm {
		s.sp.done = make(chan struct{})
		go s.spareLoop()
	}
	return s, cellsRS, ix, nil
}

// inspect runs the pure read-only replay fold over dir without creating
// directories, acquiring exclusive locks, opening files writable, removing
// residue or spare files, or issuing device flushes.
func inspect(ctx context.Context, dir string, o Options) (Summary, error) {
	if err := ctx.Err(); err != nil {
		return Summary{}, err
	}
	if dir == "" {
		return Summary{}, &os.PathError{Op: "open", Path: "", Err: os.ErrNotExist}
	}
	rawDir := dir
	dir = filepath.Clean(dir)
	hasKey, keyVal, kerr := parseEncryptionKey(o.EncryptionKey)
	if kerr != nil {
		return Summary{}, kerr
	}
	if hasKey {
		defer clear(keyVal[:])
	}
	if o.SegmentSize != 0 && o.SegmentSize < MinSegmentSize {
		return Summary{}, fmt.Errorf("wal: Options.SegmentSize (%d) must be 0 or at least %d bytes", o.SegmentSize, MinSegmentSize)
	}
	fsys := o.FS
	if fsys == nil {
		fsys = osFS{}
	}
	if boundaryRoot, hasBoundary, disjoint := confinedBoundaryRoot(fsys); hasBoundary {
		if disjoint {
			return Summary{}, &os.PathError{Op: "open", Path: rawDir, Err: os.ErrPermission}
		}
		if _, ok := relStrictlyUnderRoot(boundaryRoot, dir); !ok {
			return Summary{}, &os.PathError{Op: "open", Path: rawDir, Err: os.ErrPermission}
		}
	}
	ix := newIndex(dir, 0, fsys)
	s := &segments{
		fs:      fsys,
		dir:     dir,
		maxSize: o.SegmentSize,
		epoch:   time.Now().Add(-time.Nanosecond),
		streams: map[uint64]*streamState{},
	}
	dirf, err := s.fs.OpenDir(dir)
	if err != nil {
		return Summary{}, err
	}
	s.dirf = dirf
	defer func() {
		if s.dirf != nil {
			_ = s.dirf.Close()
			s.dirf = nil
		}
		if s.cipher != nil {
			s.cipher.zero()
		}
	}()
	cellsRS, _, _, tornTail, err := s.replay(ctx, ix, 0, o.SegmentSize, hasKey, keyVal, true)
	if err != nil {
		return Summary{}, err
	}
	streams := make(map[uint64]StreamSummary, len(ix.streams)+len(ix.sealed)+len(cellsRS))
	for id, st := range ix.streams {
		ss := StreamSummary{
			Last:  st.last,
			Floor: st.floor,
		}
		if _, ok := ix.sealed[id]; ok {
			ss.Sealed = true
		}
		if rc, ok := cellsRS[id]; ok {
			ss.Cell = rc.cell
			ss.HasCell = true
		}
		streams[id] = ss
	}
	for id := range ix.sealed {
		if _, exists := streams[id]; exists {
			continue
		}
		ss := StreamSummary{Sealed: true}
		if rc, ok := cellsRS[id]; ok {
			ss.Cell = rc.cell
			ss.HasCell = true
		}
		streams[id] = ss
	}
	for id, rc := range cellsRS {
		if _, exists := streams[id]; exists {
			continue
		}
		streams[id] = StreamSummary{
			Cell:    rc.cell,
			HasCell: true,
		}
	}
	return Summary{
		Streams:  streams,
		TornTail: tornTail,
	}, nil
}

// spareLoop is the pre-warm creator: whenever no spare exists, it builds
// one (create, fallocate, zero-fill, fdatasync) and then blocks until
// rotation consumes it. Creation errors poison the spare slot only —
// rotation falls back to the inline path, which reports its own errors.
func (s *segments) spareLoop() {
	defer close(s.sp.done)
	n := 0
	for {
		s.sp.mu.Lock()
		for s.sp.file != nil && !s.sp.closing {
			s.sp.cond.Wait()
		}
		if s.sp.closing {
			s.sp.mu.Unlock()
			return
		}
		s.sp.mu.Unlock()

		n++
		path := filepath.Join(s.dir, fmt.Sprintf("%08d.spare", n))
		f, err := s.fs.Create(path)
		if err == nil {
			if err = f.Fallocate(s.maxSize); err == nil {
				err = s.warmZeroFill(nil, f, true)
			}
			if err != nil {
				_ = f.Close()
				_ = s.fs.Remove(path)
			}
		}
		s.sp.mu.Lock()
		if err == nil {
			s.sp.file, s.sp.path = f, path
		} else if !s.sp.closing {
			// Leave the slot empty, as rotation's inline fallback owns error
			// reporting. Block until the next consume attempt broadcasts
			// (one retry per rotation) instead of hot-looping on a
			// persistent error like ENOSPC.
			s.sp.cond.Wait()
		}
		if s.sp.closing {
			s.sp.mu.Unlock()
			return
		}
		s.sp.mu.Unlock()
	}
}

// takeSpare hands rotation a warmed file renamed into place, or nil.
func (s *segments) takeSpare(dst string) File {
	if !s.prewarm {
		return nil
	}
	s.sp.mu.Lock()
	defer func() {
		s.sp.cond.Broadcast() // wake the creator to build the next one
		s.sp.mu.Unlock()
	}()
	if s.sp.file == nil {
		return nil
	}
	if err := s.fs.Rename(s.sp.path, dst); err != nil {
		return nil
	}
	f := s.sp.file
	s.sp.file, s.sp.path = nil, ""
	return f
}

// writeBoundary makes an adoption mark or seal stamp durable before the
// next write can follow it in this file or in a successor segment.
func (s *segments) writeBoundary(p []byte, off int64) error {
	if _, err := s.f.WriteAt(p, off); err != nil {
		return err
	}
	return s.syncFile(s.f)
}

func (s *segments) stampSeal() error {
	var stamp [8]byte
	binary.LittleEndian.PutUint64(stamp[:], uint64(s.size))
	return s.writeBoundary(stamp[:], sealOff)
}

// waitForFlushLocked excludes new captures with s.mu. A captured wave
// publishes under sy.mu alone, so it can finish while we hold s.mu.
func (s *segments) waitForFlushLocked() error {
	s.flushRefs.Wait()
	return s.poisonErr()
}

// rotateLocked seals the active segment and brings the next one into
// service — from the recycle pool when available (rename + dir fsync),
// from the warmed spare, or freshly created and fallocated. The header
// (magic, version, epoch=seq) is written immediately, and the first record's
// sync makes it durable before anything in the file can be acked.
func (s *segments) rotateLocked() error {
	return s.rotateWithContextLocked(nil)
}

func (s *segments) rotateWithContextLocked(ctx context.Context) error {
	if s.seq >= maxSegSeq {
		return ErrSequenceExhausted
	}
	fail := func(err error) error {
		if s.f == nil {
			s.vectoredHint.Store(false)
		}
		s.poison(err)
		return err
	}
	var seedBytes [8]byte
	if _, err := rand.Read(seedBytes[:]); err != nil {
		return fail(fmt.Errorf("wal: segment chain seed: %w", err))
	}
	chainSeed := binary.LittleEndian.Uint64(seedBytes[:])
	if s.f != nil {
		if err := s.waitForFlushLocked(); err != nil {
			return err
		}
		// One flush covers the stamp and all pending records before the
		// successor's dirent fsync. With s.mu held, writeSeq is exactly
		// that prefix. Publish it before close or provisioning can fail.
		if err := s.stampSeal(); err != nil {
			return fail(err)
		}
		if target := s.writeSeq.Load(); target > s.syncedMirror.Load() {
			if err := s.publishFlush(target, false); err != nil {
				return err
			}
		} else if err := s.poisonErr(); err != nil {
			return err
		}
		err := s.f.Close()
		// Keep vectoredHint intact across successor provisioning and syncDir
		// so concurrent plain oversized writes keep building scatter-gather
		// iovecs outside s.mu; setActiveFileLocked refreshes it on the new
		// handle (and fail clears it if provisioning aborts). Record the
		// durably stamped segment in s.sealed before checking Close's error
		// so Metrics().Segments still reflects the in-service sealed file.
		s.f = nil
		s.active.size = s.size
		s.sealed = append(s.sealed, s.active)
		if err != nil {
			return fail(err)
		}
	}
	s.seq++
	path := segFilePath(s.dir, s.seq)
	var f File
	recycled := false
	// leg is which path served this rotation, counted at the SUCCESS
	// point below together with rotations, so the identity Rotations ==
	// Recycles + PrewarmServed + WarmStalls holds unconditionally — a
	// failed (poisoning) rotation counts nowhere.
	var leg *atomic.Int64
	if n := len(s.pool); n > 0 {
		recycled = true
		leg = &s.recycles
		src := s.pool[n-1]
		s.pool = s.pool[:n-1]
		if err := s.fs.Rename(src, path); err != nil {
			return fail(err)
		}
		var err error
		if f, err = s.fs.OpenWrite(path); err != nil {
			return fail(err)
		}
	} else if sf := s.takeSpare(path); sf != nil {
		f = sf
		leg = &s.prewarmed
	} else {
		leg = &s.inlineWarms
		var err error
		if f, err = s.fs.Create(path); err != nil {
			return fail(err)
		}
		if err := f.Fallocate(s.maxSize); err != nil {
			_ = f.Close()
			return fail(fmt.Errorf("wal: fallocate: %w", err))
		}
		if err := s.warmZeroFill(ctx, f, false); err != nil {
			_ = f.Close()
			return fail(fmt.Errorf("wal: warm: %w", err))
		}
	}
	if err := s.syncDir(s.dirf); err != nil {
		_ = f.Close()
		return fail(err)
	}
	var hdr [headerLen]byte
	encodeSegmentHeader(&hdr, recycled, s.cipher, chainSeed, s.maxSize, uint64(s.seq))
	if _, err := f.WriteAt(hdr[:], 0); err != nil {
		_ = f.Close()
		return fail(err)
	}
	s.setActiveFileLocked(f)
	s.size = headerLen
	s.chain = initialChainSeed(chainSeed, uint64(s.seq))
	s.recCount = 0
	s.active = newSegMeta(s.seq, path)
	s.liveBytes.Add(headerLen)
	leg.Add(1)
	s.rotations.Add(1)
	return nil
}

func (s *segments) setActiveFileLocked(f File) {
	s.f = f
	_, ok := asVectoredWriterAt(f)
	s.vectoredHint.Store(ok)
}

// warmZeroFill writes zeros across the fallocated range and flushes once,
// converting unwritten extents to written before the segment serves
// appends. The zeroed bytes are also the end-of-log sentinel (plen==0).
// A method so its flush rides the same gating and counter as
// syncFile/syncDir.
func (s *segments) warmZeroFill(ctx context.Context, f File, abortOnSpClose bool) error {
	size := s.maxSize
	zp := s.warmBufs.Get().(*[]byte)
	defer s.warmBufs.Put(zp)
	z := *zp
	for off := int64(0); off < size; off += int64(len(z)) {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if abortOnSpClose && s.closed.Load() {
			return ErrClosed
		}
		n := int64(len(z))
		if off+n > size {
			n = size - off
		}
		if _, err := f.WriteAt(z[:n], off); err != nil {
			return err
		}
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if abortOnSpClose && s.closed.Load() {
		return ErrClosed
	}
	return s.syncFile(f)
}

func (s *segments) poison(err error) {
	s.sy.mu.Lock()
	if s.sy.err == nil {
		s.sy.err = err
		s.sy.poisoned.Store(true)
	}
	s.failCompsLocked(s.sy.err)
	s.sy.cond.Broadcast()
	s.sy.work.Signal()
	s.sy.mu.Unlock()
}

func (s *segments) maxRecordWireLen() int64 {
	return min(s.maxSize-headerLen, maxFrameWireLen)
}

func (s *segments) isClosed() bool {
	return s.closed.Load()
}

// smallWriteLimit is the framed wire-length threshold (64 KiB) up to which
// records serialize inline into s.scratch under s.mu. Larger records acquire
// buffers and format payloads outside s.mu (or issue zero-copy scatter-gather
// writes when unencrypted and backed by a vectored File) so multi-MB OLAP
// batches never stall concurrent small-entry streams inside s.mu.
const (
	smallWriteLimit         = 64 << 10
	oversizedPoolMinShift   = 17 // 128 KiB
	oversizedPoolBucketCnt  = 8  // [128 KiB .. 16 MiB]
	maxPooledVectoredEnts   = 2048
	maxPooledVectoredHdrCap = 64 << 10
)

type vectoredScratch struct {
	hdr  []byte
	iovs [][]byte
}

func (s *segments) getOversizedFrameBuf(need int) (int, *[]byte, []byte) {
	shift := max(bits.Len(uint(max(need, 1)-1)), oversizedPoolMinShift)
	idx := shift - oversizedPoolMinShift
	if idx >= oversizedPoolBucketCnt {
		return -1, nil, make([]byte, recHdrLen, need)
	}
	bucketCap := 1 << shift
	if v := s.oversizedPools[idx].Get(); v != nil {
		bp := v.(*[]byte)
		if cap(*bp) >= bucketCap {
			return idx, bp, (*bp)[:recHdrLen]
		}
	}
	b := make([]byte, recHdrLen, bucketCap)
	return idx, &b, b
}

func (s *segments) putOversizedFrameBuf(idx int, bp *[]byte, buf []byte) {
	if idx < 0 || idx >= oversizedPoolBucketCnt || bp == nil {
		return
	}
	if cap(buf) != (1 << (idx + oversizedPoolMinShift)) {
		return
	}
	*bp = buf[:0]
	s.oversizedPools[idx].Put(bp)
}

// write appends one sealed record (chained digest) at the current offset
// and returns the record's location (segment, offset, chain seed) for the
// provider index.
func (s *segments) write(payload func(buf []byte) []byte, t writeTouch) (uint64, recLoc, error) {
	return s.writeSized(0, payload, t)
}

func (s *segments) precheckAndRotateLocked(wireLen int64) error {
	// The poison gate must sit on the WRITE, not only on sync: a Lazy
	// record never reaches sync, so without this a poisoned store would
	// ack a lazy append and mutate live state past the latch.
	if err := s.poisonErr(); err != nil {
		return err
	}
	// The closed gate: close() releases and nils the active file under
	// this lock, so a nil file IS the closed state — refuse loudly
	// instead of dereferencing it.
	if s.f == nil {
		return ErrClosed
	}
	if wireLen > s.maxRecordWireLen() {
		return ErrRecordTooLarge
	}
	if s.size > headerLen && wireLen > s.maxSize-s.size {
		if err := s.rotateLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (s *segments) commitRecordLocked(d uint64, wireLen int64, t writeTouch) uint64 {
	s.chain = d
	s.recCount++
	s.size += wireLen
	s.bytes.Add(wireLen)
	s.liveBytes.Add(wireLen)
	nextSeq := s.writeSeq.Load() + 1
	s.applyWriteTouchLocked(s.active, t, nextSeq)
	return s.writeSeq.Add(1)
}

func (s *segments) sealAndWriteBufLocked(buf []byte, retainScratch bool, t writeTouch) ([]byte, uint64, recLoc, error) {
	wireLen := int64(len(buf))
	if s.cipher != nil {
		wireLen += xaesOverhead
	}
	if retainScratch && cap(buf) <= maxRetainedScratch {
		s.scratch = buf[:0]
	}
	if err := s.precheckAndRotateLocked(wireLen); err != nil {
		return buf, 0, recLoc{}, err
	}
	recSeq := s.recCount
	if s.cipher != nil {
		if int64(cap(buf)) < wireLen {
			grown := make([]byte, len(buf), wireLen)
			copy(grown, buf)
			buf = grown
		}
		var cerr error
		buf, cerr = s.cipher.sealRecordWithScratch(&s.xaesScratch, buf[:recHdrLen], buf[recHdrLen:], uint64(s.active.seq), recSeq)
		if cerr != nil {
			s.poison(cerr)
			return buf, 0, recLoc{}, cerr
		}
		if retainScratch && cap(buf) <= maxRetainedScratch {
			s.scratch = buf[:0]
		}
	}
	loc := recLoc{seg: s.active.seq, off: s.size, seed: s.chain, recSeq: recSeq}
	var d uint64
	buf, d = sealFrame(buf, 0, s.chain)
	if _, err := s.f.WriteAt(buf, s.size); err != nil {
		s.poison(err)
		return buf, 0, recLoc{}, err
	}
	seq := s.commitRecordLocked(d, int64(len(buf)), t)
	return buf, seq, loc, nil
}

func (s *segments) writeSized(wireHint int, payload func(buf []byte) []byte, t writeTouch) (uint64, recLoc, error) {
	if wireHint > smallWriteLimit {
		return s.writeOversized(wireHint, payload, t)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.poisonErr(); err != nil {
		return 0, recLoc{}, err
	}
	if s.f == nil {
		return 0, recLoc{}, ErrClosed
	}
	var buf []byte
	switch {
	case wireHint > cap(s.scratch):
		s.scratch = make([]byte, recHdrLen, max(wireHint, 4<<10))
		buf = s.scratch[:recHdrLen]
	default:
		if s.scratch == nil {
			s.scratch = make([]byte, recHdrLen, 4<<10)
		}
		buf = s.scratch[:recHdrLen]
	}
	buf = payload(buf)
	_, seq, loc, err := s.sealAndWriteBufLocked(buf, true, t)
	return seq, loc, err
}

func (s *segments) writeOversized(wireHint int, payload func(buf []byte) []byte, t writeTouch) (uint64, recLoc, error) {
	idx, bp, buf := s.getOversizedFrameBuf(wireHint)
	buf = payload(buf)
	s.mu.Lock()
	buf, seq, loc, err := s.sealAndWriteBufLocked(buf, false, t)
	s.mu.Unlock()
	s.putOversizedFrameBuf(idx, bp, buf)
	return seq, loc, err
}

func (s *segments) releaseVectoredScratch(vsc *vectoredScratch) {
	if vsc == nil {
		return
	}
	clear(vsc.iovs[:cap(vsc.iovs)])
	vsc.hdr = vsc.hdr[:0]
	vsc.iovs = vsc.iovs[:0]
	s.vecScratchPool.Put(vsc)
}

// writeAppend writes one append record, keeping <= 64 KiB Raft/micro-batch
// writes on the zero-alloc s.scratch fast path, framing encrypted or
// non-vectored oversized writes outside s.mu in bounded pooled buffers, and
// issuing zero-copy scatter-gather writes via writevAt for unencrypted
// oversized batches on vectored File handles.
func (s *segments) writeAppend(wireLen int, stream uint64, ents []Entry, cell *Cell, rev uint64, t writeTouch) (uint64, recLoc, error) {
	if wireLen <= smallWriteLimit {
		return s.writeSized(wireLen, func(buf []byte) []byte {
			return appendPayload(buf, stream, ents, cell, rev)
		}, t)
	}
	if s.cipher != nil || !s.vectoredHint.Load() {
		return s.writeOversized(wireLen, func(buf []byte) []byte {
			return appendPayload(buf, stream, ents, cell, rev)
		}, t)
	}

	hdrNeed := appendHeaderOnlyLen(len(ents), cell != nil)
	iovNeed := 1 + 2*len(ents)
	var (
		hdrBuf []byte
		iovBuf [][]byte
		vsc    *vectoredScratch
	)
	if len(ents) <= maxPooledVectoredEnts && hdrNeed <= maxPooledVectoredHdrCap {
		if v := s.vecScratchPool.Get(); v != nil {
			vsc = v.(*vectoredScratch)
		} else {
			vsc = new(vectoredScratch)
		}
		if cap(vsc.hdr) < hdrNeed {
			vsc.hdr = make([]byte, 0, max(hdrNeed, 256))
		}
		if cap(vsc.iovs) < iovNeed {
			vsc.iovs = make([][]byte, 0, max(iovNeed, 8))
		}
		hdrBuf = vsc.hdr[:0]
		iovBuf = vsc.iovs[:0]
		defer s.releaseVectoredScratch(vsc)
	} else {
		hdrBuf = make([]byte, 0, hdrNeed)
		iovBuf = make([][]byte, 0, iovNeed)
	}
	iovs := buildAppendIovs(hdrBuf, iovBuf, stream, ents, cell, rev)

	s.mu.Lock()
	if err := s.precheckAndRotateLocked(int64(wireLen)); err != nil {
		s.mu.Unlock()
		return 0, recLoc{}, err
	}
	loc := recLoc{seg: s.active.seq, off: s.size, seed: s.chain, recSeq: s.recCount}
	d := sealVectoredFrame(&s.hasher, iovs, wireLen-recHdrLen, s.chain)
	var werr error
	if vf, ok := asVectoredWriterAt(s.f); ok {
		_, werr = vf.writevAt(iovs, s.size)
	} else {
		idx, bp, flat := s.getOversizedFrameBuf(wireLen)
		flat = flat[:0]
		for _, b := range iovs {
			flat = append(flat, b...)
		}
		_, werr = s.f.WriteAt(flat, s.size)
		s.putOversizedFrameBuf(idx, bp, flat)
	}
	if werr != nil {
		s.poison(werr)
		s.mu.Unlock()
		return 0, recLoc{}, werr
	}
	seq := s.commitRecordLocked(d, int64(wireLen), t)
	s.mu.Unlock()
	return seq, loc, nil
}

func applyCoreTouch(m *segMeta, cur *coreStreamState, t writeTouch) {
	ss := m.streams[t.stream]
	if t.lastIdx > 0 {
		ss.maxIdx = t.lastIdx
		cur.lastIdx = t.lastIdx
		cur.lastSeg = m.seq
	}
	if t.hasCell && t.cellRev >= cur.cellRev {
		ss.cell = true
		cur.cellRev = t.cellRev
		cur.cellSeg = m.seq
	}
	if t.floorIdx > 0 {
		if t.floorIdx > cur.lastIdx {
			cur.lastIdx = t.floorIdx
			cur.lastSeg = m.seq
		}
		if t.floorIdx >= cur.floor {
			ss.floor = true
			cur.floor = t.floorIdx
			cur.floorSeg = m.seq
		}
	}
	if t.tombstone {
		// Every earlier record of stream in this same segment is dead
		// (same-stream writes are serialized), so resetting ss to {tomb: true}
		// drops stale entry/pin flags while any post-tombstone revived writes
		// re-add meta normally.
		*cur = coreStreamState{tombSeg: m.seq}
		ss = segStream{tomb: true}
	}
	if t.seal {
		cur.sealSeg = m.seq
		ss.seal = true
	}
	m.streams[t.stream] = ss
}

func (s *segments) applyWriteTouchLocked(m *segMeta, t writeTouch, wseq uint64) {
	if t.lastIdx == 0 && !t.hasCell && t.floorIdx == 0 && !t.tombstone && !t.seal {
		return
	}
	st := s.stream(t.stream)
	before := st.cur
	applyCoreTouch(m, &st.cur, t)
	st.recordPreTransition(before, wseq, s.syncedMirror.Load())
}

type batchRecord struct {
	off int
	end int
	t   writeTouch
}

// writeBatch frames, seals, and writes multiple pre-serialized control/metadata
// payloads (pin-refresh records) under s.mu, coalescing maximal segment-fitting
// runs up to maxRetainedScratch into single WriteAt syscalls while preserving
// exact per-record framing, XXH3 chain progression, XAES (segSeq, recSeq) AAD,
// and writeTouch pin-gate monotonicity.
func (s *segments) writeBatch(rawSlab []byte, items []batchRecord) error {
	if len(items) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.poisonErr(); err != nil {
		return err
	}
	if s.f == nil || s.closed.Load() {
		return ErrClosed
	}
	encOver := int64(0)
	if s.cipher != nil {
		encOver = xaesOverhead
	}
	maxWire := s.maxRecordWireLen()
	simSeq := s.seq
	simSize := s.size
	for i := range items {
		wlen := int64(recHdrLen+(items[i].end-items[i].off)) + encOver
		if wlen > maxWire {
			return ErrRecordTooLarge
		}
		if simSize > headerLen && wlen > s.maxSize-simSize {
			if simSeq >= maxSegSeq {
				return ErrSequenceExhausted
			}
			simSeq++
			simSize = headerLen
		}
		simSize += wlen
	}
	for i := 0; i < len(items); {
		w0 := int64(recHdrLen+(items[i].end-items[i].off)) + encOver
		if s.size > headerLen && w0 > s.maxSize-s.size {
			if err := s.rotateLocked(); err != nil {
				return err
			}
		}
		subWire := w0
		j := i + 1
		for j < len(items) {
			wj := int64(recHdrLen+(items[j].end-items[j].off)) + encOver
			if wj > s.maxSize-s.size-subWire || wj > maxRetainedScratch-subWire {
				break
			}
			subWire += wj
			j++
		}
		var buf []byte
		switch {
		case subWire > maxRetainedScratch:
			buf = make([]byte, 0, subWire)
		case int(subWire) > cap(s.scratch):
			s.scratch = make([]byte, 0, max(int(subWire), 4<<10))
			buf = s.scratch[:0]
		default:
			if s.scratch == nil {
				s.scratch = make([]byte, 0, 4<<10)
			}
			buf = s.scratch[:0]
		}
		chain := s.chain
		recSeq := s.recCount
		segSeq := uint64(s.active.seq)
		for k := i; k < j; k++ {
			start := len(buf)
			buf = append(buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
			raw := rawSlab[items[k].off:items[k].end]
			if s.cipher != nil {
				var cerr error
				buf, cerr = s.cipher.sealRecordWithScratch(&s.xaesScratch, buf[:start+recHdrLen], raw, segSeq, recSeq)
				if cerr != nil {
					s.poison(cerr)
					return cerr
				}
			} else {
				buf = append(buf, raw...)
			}
			buf, chain = sealFrame(buf, start, chain)
			recSeq++
		}
		if cap(buf) <= maxRetainedScratch {
			s.scratch = buf[:0]
		}
		if _, err := s.f.WriteAt(buf, s.size); err != nil {
			s.poison(err)
			return err
		}
		s.chain = chain
		s.recCount = recSeq
		s.size += int64(len(buf))
		s.bytes.Add(int64(len(buf)))
		s.liveBytes.Add(int64(len(buf)))
		if len(s.active.streams) == 0 && j-i > 8 {
			s.active.streams = make(map[uint64]segStream, j-i)
		}
		baseSeq := s.writeSeq.Load()
		for k := i; k < j; k++ {
			s.applyWriteTouchLocked(s.active, items[k].t, baseSeq+uint64(k-i+1))
		}
		s.writeSeq.Add(uint64(j - i))
		i = j
	}
	return nil
}

// poisonErr reports the store's poison state: a poisoned store fails every
// subsequent operation — including reads, which otherwise could serve an
// unflushed state advance whose subsequent flush failed.
func (s *segments) poisonErr() error {
	if !s.sy.poisoned.Load() {
		return nil
	}
	s.sy.mu.Lock()
	defer s.sy.mu.Unlock()
	return s.sy.err
}

// readErr reports the store's read-path refusal state: any sticky poison latch
// takes precedence, followed by ErrClosed once Close begins.
func (s *segments) readErr() error {
	if s.sy.poisoned.Load() {
		return s.poisonErr()
	}
	if s.closed.Load() {
		return ErrClosed
	}
	return nil
}

func (s *segments) statsInto(st *Stats) {
	st.Flushes += s.fsyncs.Load()
	st.BytesWritten += s.bytes.Load()
	st.LiveBytes += s.liveBytes.Load()
}

func (s *segments) beginClose() (driver, deferReclaim bool) {
	s.closed.Store(true)
	s.sy.mu.Lock()
	wasClosing := s.sy.closing
	s.sy.closing = true
	driver = s.sy.compDriverOn
	deferReclaim = s.sy.deferReclaimOn
	if deferReclaim && !wasClosing {
		close(s.deferReclaimStop)
	}
	s.sy.cond.Broadcast()
	s.sy.work.Signal()
	s.sy.mu.Unlock()
	return driver, deferReclaim
}

func (s *segments) close(driver bool) error {
	if s.pipe {
		<-s.flusherDone
	}
	if driver {
		<-s.compDriverDone
	}
	if s.prewarm {
		s.sp.mu.Lock()
		s.sp.closing = true
		s.sp.cond.Broadcast()
		s.sp.mu.Unlock()
		<-s.sp.done
		s.sp.mu.Lock()
		if s.sp.file != nil {
			_ = s.sp.file.Close()
			_ = s.fs.Remove(s.sp.path)
			s.sp.file = nil
		}
		s.sp.mu.Unlock()
	}
	s.readPins.closeAll()
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if s.cipher != nil {
			s.cipher.zero()
		}
	}()
	if perr := s.waitForFlushLocked(); perr != nil {
		// A poisoned Close must not flush-and-ack: the final flush could
		// succeed and vouch for durability the failed one already lost.
		// Release handles best-effort and return the latched cause.
		if s.f != nil {
			_ = s.f.Close()
			s.setActiveFileLocked(nil)
		}
		if s.dirf != nil {
			_ = s.dirf.Close()
			s.dirf = nil
		}
		return perr
	}
	if s.f == nil {
		s.sy.mu.Lock()
		s.failCompsLocked(ErrClosed)
		s.sy.mu.Unlock()
		if s.dirf != nil {
			err := s.dirf.Close()
			s.dirf = nil
			return err
		}
		return nil
	}
	finalTarget := s.writeSeq.Load()
	err := s.syncFile(s.f)
	if err != nil {
		s.poison(err)
		_ = s.f.Close()
		s.setActiveFileLocked(nil)
		if s.dirf != nil {
			_ = s.dirf.Close()
			s.dirf = nil
		}
		return s.poisonErr()
	}
	if finalTarget > s.syncedMirror.Load() {
		if perr := s.publishFlush(finalTarget, false); perr != nil {
			_ = s.f.Close()
			s.setActiveFileLocked(nil)
			if s.dirf != nil {
				_ = s.dirf.Close()
				s.dirf = nil
			}
			return perr
		}
	}
	if cerr := s.f.Close(); err == nil {
		err = cerr
	}
	s.setActiveFileLocked(nil)
	if s.dirf != nil {
		if cerr := s.dirf.Close(); err == nil {
			err = cerr
		}
		s.dirf = nil
	}
	return err
}
