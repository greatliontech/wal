package wal

import (
	"container/heap"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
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

// replayCell keeps the highest-REVISION cell seen during replay (not the
// last in file order): pin-refresh records re-emit older revisions and
// must never beat a newer real record they raced with (record.go).
type replayCell struct {
	cell Cell
	rev  uint64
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

// Replay's read shape: sealed segments read exactly their stamped
// record area and the final segment reads only to its chain stop —
// the fallocated zero tail is never fetched (bytes past the stamp are
// dead and never judged, and the tail past the
// final chain stop decides nothing either — the stop is definitive
// from the bytes at hand). Every segment starts with ONE speculative
// read at offset zero covering header plus prefix — cold
// random preads cost real device round-trips, so the syscall count
// per segment matches the old whole-file read for small segments and
// beats it as soon as a zero tail exists.
// replayChunk is the demand-read step (doubling per step) and the cap
// on the speculative first read, which is sized min(SegmentSize,
// replayChunk): one pread covers header and record area outright for
// segments up to the chunk, while a larger segment's zero tail still
// costs at most one chunk of over-read. Cold random preads are device
// round-trips — the count per segment is the budget.
const replayChunk = 4 << 20

// readAtFull reads len(p) bytes at off, returning the prefix actually
// present: an io.EOF-class end is a short read, never an error — the
// chain-stop and exact-stop judgments own short files — while any
// other error is a device fault that refuses the open.
func readAtFull(f File, p []byte, off int64) (int, error) {
	total := 0
	for total < len(p) {
		n, err := f.ReadAt(p[total:], off+int64(total))
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return total, nil
			}
			return total, err
		}
		if n == 0 {
			return total, nil
		}
	}
	return total, nil
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func initialChainSeed(chainSeed, epoch uint64) uint64 {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:8], chainSeed)
	binary.LittleEndian.PutUint64(b[8:16], epoch)
	return xxh3.Hash(b[:])
}

func encodeSegmentHeader(dst *[headerLen]byte, recycled bool, ciph *xaesCipher, chainSeed uint64, segSize int64, epoch uint64) {
	*dst = [headerLen]byte{}
	binary.LittleEndian.PutUint64(dst[0:8], segMagic)
	binary.LittleEndian.PutUint16(dst[8:10], formatVer)
	if recycled {
		dst[10] = 1
	}
	if ciph != nil {
		dst[11] = 1
		copy(dst[walIDOff:walIDOff+xaesWalIDSize], ciph.walID[:])
		copy(dst[keyCheckOff:keyCheckOff+xaesKeyCheckSize], ciph.keyCheck[:])
	}
	binary.LittleEndian.PutUint64(dst[chainSeedOff:segSizeOff], chainSeed)
	binary.LittleEndian.PutUint64(dst[segSizeOff:epochOff], uint64(segSize))
	binary.LittleEndian.PutUint64(dst[epochOff:headerLen], epoch)
}

type headerClass uint8

const (
	headerOK headerClass = iota
	headerResidueOrBad
	headerUnknownVersion
	headerBadSegmentSize
)

type parsedHeader struct {
	recycled  bool
	encrypted bool
	zeroIDs   bool
	sealRaw   uint64
	chainSeed uint64
	segSize   int64
	segRaw    uint64
	epoch     uint64
	rootSeed  uint64
}

// classifySegmentHeader is the single segment-header decoder and classifier
// shared across open, inspect, fill-window peeking, and online scrub:
//   - any >=10-byte prefix with segMagic and a non-zero version != formatVer
//     refuses unconditionally as headerUnknownVersion (even on short or final
//     files, before any residue discard);
//   - short headers (< 80 bytes), version 0, wrong magic, invalid flag or
//     reserved bytes, or epoch != filename seq classify as headerResidueOrBad
//     (rotation residue on a final segment, corruption on non-final segments);
//   - surviving headers whose declared segment_size lies outside
//     [MinSegmentSize, math.MaxInt64] refuse unconditionally as
//     headerBadSegmentSize.
//
// Cipher identity and unencrypted zero-IDs checks run immediately after
// classification so an encrypted store whose final segment's encrypted flag
// flipped 1 -> 0 refuses via cipher identity rather than discarding as residue.
func classifySegmentHeader(hdr []byte, seq int) (parsedHeader, headerClass, uint16) {
	if len(hdr) >= minVerHdrLen && binary.LittleEndian.Uint64(hdr[:8]) == segMagic {
		if v := binary.LittleEndian.Uint16(hdr[8:10]); v != formatVer && v != 0 {
			return parsedHeader{}, headerUnknownVersion, v
		}
	}
	if len(hdr) < headerLen ||
		binary.LittleEndian.Uint64(hdr[:8]) != segMagic ||
		binary.LittleEndian.Uint16(hdr[8:10]) != formatVer ||
		hdr[10] > 1 || hdr[11] > 1 ||
		!isAllZero(hdr[12:16]) ||
		binary.LittleEndian.Uint64(hdr[epochOff:headerLen]) != uint64(seq) {
		return parsedHeader{}, headerResidueOrBad, 0
	}
	segRaw := binary.LittleEndian.Uint64(hdr[segSizeOff:epochOff])
	if segRaw < uint64(MinSegmentSize) || segRaw > math.MaxInt64 {
		return parsedHeader{segRaw: segRaw}, headerBadSegmentSize, 0
	}
	chainSeed := binary.LittleEndian.Uint64(hdr[chainSeedOff:segSizeOff])
	epoch := uint64(seq)
	return parsedHeader{
		recycled:  hdr[10] == 1,
		encrypted: hdr[11] == 1,
		zeroIDs:   isAllZero(hdr[walIDOff:sealOff]),
		sealRaw:   binary.LittleEndian.Uint64(hdr[sealOff:chainSeedOff]),
		chainSeed: chainSeed,
		segSize:   int64(segRaw),
		segRaw:    segRaw,
		epoch:     epoch,
		rootSeed:  initialChainSeed(chainSeed, epoch),
	}, headerOK, 0
}

func establishCipherFromHeader(hdr []byte, hasKey bool, keyVal [xaesKeySize]byte, path string) (*xaesCipher, error) {
	defer clear(keyVal[:])
	encrypted := hdr[11] == 1
	switch {
	case !encrypted && hasKey:
		return nil, fmt.Errorf("%w: segment %q is unencrypted", ErrInvalidKey, path)
	case encrypted && !hasKey:
		return nil, fmt.Errorf("%w: segment %q is encrypted", ErrInvalidKey, path)
	case !encrypted && !hasKey:
		return nil, nil
	}
	ciph, err := newXAESCipher(keyVal, [xaesWalIDSize]byte(hdr[walIDOff:walIDOff+xaesWalIDSize]))
	if err != nil {
		return nil, err
	}
	if !ciph.verifyKeyCheck(hdr[keyCheckOff : keyCheckOff+xaesKeyCheckSize]) {
		ciph.zero()
		return nil, fmt.Errorf("%w: key commitment mismatch in segment %q", ErrInvalidKey, path)
	}
	return ciph, nil
}

func verifyHeaderCipher(hdr []byte, ciph *xaesCipher, path string) error {
	if ciph == nil {
		if hdr[11] != 0 {
			return refutedf("wal: segment %q carries unexpected encrypted flag", path)
		}
		return nil
	}
	if hdr[11] != 1 {
		return refutedf("wal: segment %q missing encrypted flag", path)
	}
	if [xaesWalIDSize]byte(hdr[walIDOff:walIDOff+xaesWalIDSize]) != ciph.walID {
		return refutedf("wal: segment %q store id mismatch", path)
	}
	if !ciph.verifyKeyCheck(hdr[keyCheckOff : keyCheckOff+xaesKeyCheckSize]) {
		return refutedf("wal: segment %q key commitment mismatch", path)
	}
	return nil
}

// scanFinal scans the final segment's record area to its chain stop,
// starting from the speculative prefix (initial = record-area bytes
// already read, and eof reports whether that read already hit the file's
// end) and demand-reading further chunks. A stop is definitive only
// when the buffered bytes themselves refute continuation — the zero
// sentinel, or a fully buffered frame that failed the digest — or the
// file is exhausted, whereas a stop at the buffer's edge only means the frame
// needs more bytes. tornTail reports whether unconsumed non-zero bytes
// remain at the stop rather than EOF or an all-zero frame header
// sentinel. The consumed prefix slides in place as it folds —
// replay callbacks detach anything they retain (the tail cache fill
// copies its payloads) — so scan memory rides at one chunk plus one
// partial frame, with retained bytes charged to the cache budget.
func scanFinal(ctx context.Context, f File, segEpoch, seed uint64, ciph *xaesCipher, initial []byte, eof bool, onAppend func(appendRec, int64, uint64, uint64) error, onFloor func(floorRec) error, onTombstone, onSeal func(uint64) error, onInstall func(installRec) error) (int, uint64, uint64, bool, error) {
	var (
		buf    = initial
		base   int64 // record-area offset of buf[0]
		recSeq uint64
		chunk  = int(replayChunk)
	)
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return 0, 0, 0, false, err
			}
		}
		off := base
		adj := func(r appendRec, o int64, sd, rseq uint64) error { return onAppend(r, off+o, sd, rseq) }
		valid, sd, nextSeq, err := scan(buf, segEpoch, recSeq, seed, ciph, adj, onFloor, onTombstone, onSeal, onInstall)
		if err != nil {
			return 0, 0, 0, false, wrapRefutation(err)
		}
		seed = sd
		recSeq = nextSeq
		base += int64(valid)
		rem := copy(buf, buf[valid:])
		buf = buf[:rem]
		if len(buf) >= recHdrLen {
			plen := int64(binary.LittleEndian.Uint32(buf))
			if plen == 0 || int64(len(buf)-recHdrLen) >= plen {
				// Sentinel, or a fully present frame the chain refused.
				return int(base), seed, recSeq, !isAllZero(buf[:recHdrLen]), nil
			}
			if eof {
				return int(base), seed, recSeq, true, nil
			}
			// Guard against stale previous-life bytes at the chain stop of a
			// recycled active segment (whose random u32 plen is > replayChunk
			// ~99.9% of the time): probe EOF and stream-verify the XXH3 digest
			// in replayChunk steps before allocating a multi-MB frame buffer.
			if plen > int64(chunk) {
				if int64(headerLen)+base > math.MaxInt64-recHdrLen-plen {
					return int(base), seed, recSeq, true, nil
				}
				bodyOff := int64(headerLen) + base + recHdrLen
				var tailProbe [1]byte
				pgot, perr := readAtFull(f, tailProbe[:], bodyOff+plen-1)
				if perr != nil {
					return 0, 0, 0, false, perr
				}
				if pgot == 0 {
					return int(base), seed, recSeq, true, nil
				}
				d := binary.LittleEndian.Uint64(buf[4:])
				var h xxh3.Hasher
				h.ResetSeed(seed)
				already := buf[recHdrLen:]
				_, _ = h.Write(already)
				read := int64(len(already))
				stepBuf := buf[:cap(buf)]
				if len(stepBuf) == 0 {
					stepBuf = make([]byte, int(min(plen-read, int64(chunk))))
				}
				for read < plen {
					if ctx != nil {
						if err := ctx.Err(); err != nil {
							return 0, 0, 0, false, err
						}
					}
					step := int(min(plen-read, int64(len(stepBuf))))
					got, rerr := readAtFull(f, stepBuf[:step], bodyOff+read)
					if rerr != nil {
						return 0, 0, 0, false, rerr
					}
					if got < step {
						return int(base), seed, recSeq, true, nil
					}
					_, _ = h.Write(stepBuf[:got])
					read += int64(got)
				}
				if h.Sum64() != d {
					return int(base), seed, recSeq, true, nil
				}
				// Verified oversized frame in the active segment: read, parse,
				// and fold it in a transient slice so buf stays <= replayChunk.
				if recHdrLen+plen > int64(math.MaxInt) {
					return int(base), seed, recSeq, true, nil
				}
				bigFrame := make([]byte, int(recHdrLen+plen))
				gotBig, rerr := readAtFull(f, bigFrame, int64(headerLen)+base)
				if rerr != nil {
					return 0, 0, 0, false, rerr
				}
				if gotBig < len(bigFrame) {
					return int(base), seed, recSeq, true, nil
				}
				offBig := base
				adjBig := func(r appendRec, o int64, sd, rseq uint64) error { return onAppend(r, offBig+o, sd, rseq) }
				vBig, sdBig, nextSeqBig, serr := scan(bigFrame, segEpoch, recSeq, seed, ciph, adjBig, onFloor, onTombstone, onSeal, onInstall)
				if serr != nil {
					return 0, 0, 0, false, wrapRefutation(serr)
				}
				if vBig != len(bigFrame) {
					return int(base), seed, recSeq, true, nil
				}
				seed = sdBig
				recSeq = nextSeqBig
				base += int64(vBig)
				buf = stepBuf[:0]
			}
		}
		if eof {
			return int(base), seed, recSeq, !isAllZero(buf), nil
		}
		start := len(buf)
		if cap(buf)-start < chunk {
			newCap := max(cap(buf)*2, start+chunk)
			grown := make([]byte, start+chunk, newCap)
			copy(grown, buf)
			buf = grown
		} else {
			buf = buf[:start+chunk]
		}
		got, rerr := readAtFull(f, buf[start:start+chunk], int64(headerLen)+base+int64(start))
		buf = buf[:start+got]
		if rerr != nil {
			return 0, 0, 0, false, rerr
		}
		if got < chunk {
			eof = true
		}
	}
}

// stampRegressed reports whether a verifying record frame sits at a
// sealed segment's stamp — the stamp-regression signal. The bounded
// sealed read never fetches bytes past the stamp, so a stamp rotted
// or forged DOWN to an exact record boundary would otherwise read as
// a clean seal while records that verified at seal time sit hidden
// past it. One frame decides: the chain
// digest at the stop either verifies the next frame (the chain
// continued — the stamp regressed) or refutes it (previous-life
// bytes, the zero sentinel, or a short tail — the chain genuinely
// stopped), which is exactly the whole-tail scan's verdict at one
// frame's cost. fh is the frame-header slack the area read already
// fetched (possibly short), and the payload is hashed in bounded chunks
// only when a nonzero frame actually sits at the stamp.
func stampRegressed(ctx context.Context, f File, sealPt int64, chain uint64, fh []byte, bufScratch *[]byte) (bool, error) {
	if len(fh) < recHdrLen {
		var hdrBuf [recHdrLen]byte
		n0 := copy(hdrBuf[:], fh)
		n, err := readAtFull(f, hdrBuf[n0:], sealPt+int64(n0))
		if err != nil {
			return false, err
		}
		if n0+n < recHdrLen {
			return false, nil
		}
		fh = hdrBuf[:]
	}
	plen := int64(binary.LittleEndian.Uint32(fh))
	if plen == 0 {
		return false, nil
	}
	d := binary.LittleEndian.Uint64(fh[4:])
	if bufScratch != nil && int64(cap(*bufScratch)) >= plen {
		pay := (*bufScratch)[:plen]
		got, err := readAtFull(f, pay, sealPt+recHdrLen)
		if err != nil {
			return false, err
		}
		if int64(got) < plen {
			return false, nil
		}
		return xxh3.HashSeed(pay, chain) == d, nil
	}
	// Stream-hash in replayChunk windows so a large hidden record or a
	// garbage u32 length never allocates more than replayChunk.
	chunkCap := int(min(plen, replayChunk))
	var chunk []byte
	if bufScratch != nil && cap(*bufScratch) >= chunkCap {
		chunk = (*bufScratch)[:chunkCap]
	} else {
		chunk = make([]byte, chunkCap)
	}
	h := xxh3.NewSeed(chain)
	var read int64
	for read < plen {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return false, err
			}
		}
		step := int(min(plen-read, int64(len(chunk))))
		got, err := readAtFull(f, chunk[:step], sealPt+recHdrLen+read)
		if err != nil {
			return false, err
		}
		if got < step {
			return false, nil
		}
		_, _ = h.Write(chunk[:got])
		read += int64(got)
	}
	return h.Sum64() == d, nil
}

// scan walks records in data (past the header), verifying the digest
// chain rooted at seed (and decrypting/authenticating each verified
// frame in place inside data when ciph != nil). It returns the valid length consumed, the
// final chain value, and the next 0-based record ordinal in the
// segment. plen==0 is the end-of-log sentinel (a preallocated zeroed
// tail), while a digest mismatch is a torn tail or a recycled file's previous
// life — both mean "the log ends here". A frame whose outer digest
// verifies MUST pass AEAD authentication (when encrypted) and payload
// parsing — failure is structural corruption.
func scan(data []byte, segEpoch, recSeq, seed uint64, ciph *xaesCipher, onAppend func(appendRec, int64, uint64, uint64) error, onFloor func(floorRec) error, onTombstone, onSeal func(uint64) error, onInstall func(installRec) error) (int, uint64, uint64, error) {
	off := 0
	var entsScratch []Entry
	var xsc *xaesScratch
	if ciph != nil {
		xsc = ciph.scratchPool.Get().(*xaesScratch)
		defer ciph.scratchPool.Put(xsc)
	}
	for {
		if len(data)-off < recHdrLen {
			return off, seed, recSeq, nil
		}
		plen64 := uint64(binary.LittleEndian.Uint32(data[off:]))
		if plen64 == 0 {
			return off, seed, recSeq, nil
		}
		d := binary.LittleEndian.Uint64(data[off+4:])
		if uint64(len(data)-off-recHdrLen) < plen64 {
			return off, seed, recSeq, nil
		}
		plen := int(plen64)
		payload := data[off+recHdrLen : off+recHdrLen+plen]
		if xxh3.HashSeed(payload, seed) != d {
			return off, seed, recSeq, nil
		}
		if ciph != nil {
			plain, aerr := ciph.openRecordWithScratch(xsc, payload[:0], payload, segEpoch, recSeq)
			if aerr != nil {
				return off, seed, recSeq, refutedf("wal: record authentication failed in segment %d at record %d: %v", segEpoch, recSeq, aerr)
			}
			payload = plain
		}
		recOff, recSeed, curSeq := int64(off), seed, recSeq
		var apCb func(appendRec) error
		if onAppend != nil {
			apCb = func(r appendRec) error { return onAppend(r, recOff, recSeed, curSeq) }
		}
		var err error
		entsScratch, err = parsePayloadInto(payload, entsScratch, apCb, onFloor, onTombstone, onSeal, onInstall)
		if err != nil {
			return off, seed, recSeq, wrapRefutation(err)
		}
		seed = d
		recSeq++
		off += recHdrLen + plen
	}
}

// segOp is one pointer-free (noscan, 72-byte) buffered fold operation, in
// record order within its segment: multi-segment parallel sealed scans buffer
// their folds so the apply runs strictly in seq-then-chain order while rare
// cell values and floor/install metadata live in side slices on segScan.
type segOp struct {
	kind      byte // 'a' append, 'f' floor, 't' tombstone, 's' seal, 'i' install
	hasCell   bool
	skipCache bool
	hasEnts   bool
	auxIdx    int32 // index into segScan.cells ('a' with hasCell) or segScan.metas ('f'/'i'), or -1
	entStart  int32 // slice offset into segScan.entsSlab / segScan.slabsSlab when entLen > 0
	entLen    int32
	stream    uint64
	off       int64  // record-area offset (append)
	seed      uint64 // chain seed (append) or index (floor/install)
	recSeq    uint64 // 0-based segment record ordinal (append) or epoch (floor/install)
	loIdx     uint64 // first entry index (append when hasEnts)
	hiIdx     uint64 // last entry index (append when hasEnts)
	lastEpoch uint64 // last entry epoch (append when hasEnts)
}

// segScan is one sealed segment's parallel scan result: its ordered
// fold ops (detached — nothing aliases the scan buffer), the valid
// record-area length, or the refusal that ends the open. Errors are
// judged at apply time in seq order, so refusal stays deterministic
// regardless of worker completion order.
type segScan struct {
	valid     int
	chain     uint64
	recCount  uint64
	ops       []segOp
	entsSlab  []Entry
	slabsSlab []*cacheSlab
	cells     []replayCell
	metas     [][]byte
	err       error
}

// scanSealed reads and verifies one sealed segment — speculative read,
// header judgment, stamp-bounded scan, exact-stop check, stamp-
// regression probe — buffering its folds. fill says whether entry
// payloads are retained (detached) for the cache, while without it only
// index/epoch metadata survives the scan buffer.
// refutationError marks a sealed-segment integrity VERDICT — the
// segment's verified content contradicts the format's promises (bad
// header, chain stopping short of or running past the seal stamp,
// unparseable verified payload) — as opposed to a failure to read the
// file. The scrub's latch discrimination keys on it:
// only a verified refutation can latch, whereas read errors never do.
type refutationError struct{ msg string }

func (e *refutationError) Error() string { return e.msg }

func (e *refutationError) Unwrap() error { return ErrCorrupt }

func refutedf(format string, args ...any) error {
	return &refutationError{msg: fmt.Sprintf(format, args...)}
}

func wrapRefutation(err error) error {
	if err == nil {
		return nil
	}
	var ref *refutationError
	if errors.As(err, &ref) {
		return err
	}
	return &refutationError{msg: err.Error()}
}

// walkSealed is the sealed-segment judgment shared by open's replay
// and the background scrub: header validity, the digest chain rooted at
// the seq, and the both-direction exact-stop verdict at the seal
// stamp. Verified records stream to the callbacks, and the returned
// count is the verified record-area length. Judgment failures are
// *refutationError, while anything else is a read failure or context error.
func walkSealed(ctx context.Context, fs FS, p string, seq int, maxSize int64, ciph *xaesCipher, bufScratch *[]byte,
	onAppend func(appendRec, int64, uint64, uint64) error,
	onFloor func(floorRec) error,
	onTombstone, onSeal func(uint64) error,
	onInstall func(installRec) error) (int, error) {
	valid, _, _, err := walkSegmentPrefix(ctx, fs, p, seq, maxSize, 0, true, ciph, bufScratch,
		onAppend, onFloor, onTombstone, onSeal, onInstall)
	return valid, err
}

// walkActivePrefix verifies the active segment's snapshotted written prefix
// [0, activeEnd): header validity, encryption identity, exact chain coverage
// through activeEnd, and per-record AEAD/payload validity, without probing or
// constraining concurrent appends written at or past activeEnd.
func walkActivePrefix(ctx context.Context, fs FS, p string, seq int, activeEnd, maxSize int64, ciph *xaesCipher, bufScratch *[]byte) (int, error) {
	valid, _, _, err := walkSegmentPrefix(ctx, fs, p, seq, maxSize, activeEnd, false, ciph, bufScratch,
		nil, nil, nil, nil, nil)
	return valid, err
}

func walkSegmentPrefix(ctx context.Context, fs FS, p string, seq int, maxSize, exactStop int64, sealed bool, ciph *xaesCipher, bufScratch *[]byte,
	onAppend func(appendRec, int64, uint64, uint64) error,
	onFloor func(floorRec) error,
	onTombstone, onSeal func(uint64) error,
	onInstall func(installRec) error) (int, uint64, uint64, error) {
	return walkSegmentPrefixHint(ctx, fs, p, seq, maxSize, exactStop, sealed, ciph, bufScratch, nil,
		onAppend, onFloor, onTombstone, onSeal, onInstall)
}

func walkSegmentPrefixHint(ctx context.Context, fs FS, p string, seq int, maxSize, exactStop int64, sealed bool, ciph *xaesCipher, bufScratch *[]byte,
	onRecordSpan func(int64),
	onAppend func(appendRec, int64, uint64, uint64) error,
	onFloor func(floorRec) error,
	onTombstone, onSeal func(uint64) error,
	onInstall func(installRec) error) (int, uint64, uint64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, 0, 0, err
		}
	}
	sf, err := fs.OpenRead(p)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = sf.Close() }()
	specBound := maxSize
	if sealed && specBound < int64(replayChunk) {
		specBound++
	}
	if !sealed && exactStop < specBound {
		specBound = exactStop
	}
	specCap := int(min(max(specBound, headerLen), int64(replayChunk)))
	var spec []byte
	if bufScratch != nil {
		if cap(*bufScratch) < specCap {
			*bufScratch = make([]byte, specCap)
		}
		spec = (*bufScratch)[:specCap]
	} else {
		spec = make([]byte, specCap)
	}
	sn, err := readAtFull(sf, spec, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	specEOF := sn < len(spec)
	spec = spec[:sn]
	role := "active"
	if sealed {
		role = "sealed"
	}
	pHdr, cls, badVer := classifySegmentHeader(spec[:min(sn, headerLen)], seq)
	switch cls {
	case headerUnknownVersion:
		return 0, 0, 0, refutedf("wal: segment %q carries unknown format version %d", p, badVer)
	case headerResidueOrBad:
		return 0, 0, 0, refutedf("wal: bad header in %s segment %q", role, p)
	case headerBadSegmentSize:
		return 0, 0, 0, refutedf("wal: corrupt segment size %d in %s segment %q", pHdr.segRaw, role, p)
	}
	if pHdr.segSize != maxSize {
		return 0, 0, 0, refutedf("wal: segment %q declares segment size %d, store has %d", p, pHdr.segSize, maxSize)
	}
	if int64(sn) > pHdr.segSize {
		return 0, 0, 0, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
	}
	if (!specEOF || !sealed) && int64(sn) <= pHdr.segSize && pHdr.segSize < math.MaxInt64 {
		b0 := spec[0]
		on, oerr := readAtFull(sf, spec[:1], pHdr.segSize)
		spec[0] = b0
		if oerr != nil {
			return 0, 0, 0, oerr
		}
		if on > 0 {
			return 0, 0, 0, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
		}
	}
	if verr := verifyHeaderCipher(spec[:headerLen], ciph, p); verr != nil {
		return 0, 0, 0, verr
	}
	if !pHdr.encrypted && !pHdr.zeroIDs {
		return 0, 0, 0, refutedf("wal: bad header in %s segment %q", role, p)
	}
	var sealPt, need int64
	if sealed {
		sealRaw := pHdr.sealRaw
		if sealRaw == 0 {
			return 0, 0, 0, refutedf("wal: sealed segment %q carries no seal point", p)
		}
		if sealRaw < headerLen || sealRaw > uint64(pHdr.segSize) {
			return 0, 0, 0, refutedf("wal: corrupt seal point %d in sealed segment %q", sealRaw, p)
		}
		sealPt = int64(sealRaw)
		if sealPt <= pHdr.segSize-recHdrLen {
			need = sealPt + recHdrLen
		} else {
			need = pHdr.segSize
		}
	} else {
		if exactStop < headerLen || exactStop > pHdr.segSize {
			return 0, 0, 0, refutedf("wal: corrupt active end %d in segment %q", exactStop, p)
		}
		sealPt = exactStop
		need = exactStop
	}
	var fhBuf [recHdrLen]byte
	var fh []byte
	var valid int
	var chain, recCount uint64
	if onRecordSpan != nil && (specEOF || int64(sn) >= min(need, int64(replayChunk))) {
		onRecordSpan(sealPt - headerLen)
	}

	if specEOF || int64(sn) >= need {
		if sealed && int64(sn) > sealPt {
			fh = fhBuf[:copy(fhBuf[:], spec[sealPt:min(int64(sn), need)])]
		}
		scanEnd := max(min(int64(sn), sealPt), headerLen)
		var serr error
		valid, chain, recCount, serr = scan(spec[headerLen:scanEnd], uint64(seq), 0, pHdr.rootSeed, ciph,
			onAppend, onFloor, onTombstone, onSeal, onInstall)
		if bufScratch != nil {
			if cap(spec) <= maxRetainedScanBuf {
				*bufScratch = spec[:0]
			} else {
				*bufScratch = nil
			}
		}
		if serr != nil {
			return 0, 0, 0, wrapRefutation(serr)
		}
		if int64(headerLen)+int64(valid) != sealPt {
			if sealed {
				return 0, 0, 0, refutedf("wal: corrupt record in sealed segment %q: chain stops at %d, sealed at %d", p, headerLen+valid, sealPt)
			}
			return 0, 0, 0, refutedf("wal: corrupt record in active segment %q: chain stops at %d, expected %d", p, headerLen+valid, sealPt)
		}
	} else {
		targetValid := sealPt - headerLen
		fileOff := int64(sn)
		rem0 := copy(spec, spec[headerLen:min(int64(sn), need)])
		work := spec[:rem0]
		var base int64
		var recSeq uint64
		chain = pHdr.rootSeed
		eof := false
		for base < targetValid {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					if bufScratch != nil && cap(work) > maxRetainedScanBuf {
						*bufScratch = nil
					}
					return 0, 0, 0, err
				}
			}
			availRec := int(min(int64(len(work)), targetValid-base))
			offBase := base
			var adj func(appendRec, int64, uint64, uint64) error
			if onAppend != nil {
				adj = func(r appendRec, o int64, sd, rseq uint64) error {
					return onAppend(r, offBase+o, sd, rseq)
				}
			}
			v, sd, nextSeq, serr := scan(work[:availRec], uint64(seq), recSeq, chain, ciph,
				adj, onFloor, onTombstone, onSeal, onInstall)
			if serr != nil {
				if bufScratch != nil && cap(work) > maxRetainedScanBuf {
					*bufScratch = nil
				}
				return 0, 0, 0, wrapRefutation(serr)
			}
			chain = sd
			recSeq = nextSeq
			base += int64(v)
			rem := copy(work, work[v:])
			work = work[:rem]
			if base == targetValid {
				break
			}
			availRem := min(int64(len(work)), targetValid-base)
			if availRem >= recHdrLen {
				plen := int64(binary.LittleEndian.Uint32(work))
				if plen == 0 || recHdrLen+plen > targetValid-base || availRem >= recHdrLen+plen {
					if bufScratch != nil && cap(work) > maxRetainedScanBuf {
						*bufScratch = nil
					}
					if sealed {
						return 0, 0, 0, refutedf("wal: corrupt record in sealed segment %q: chain stops at %d, sealed at %d", p, headerLen+base, sealPt)
					}
					return 0, 0, 0, refutedf("wal: corrupt record in active segment %q: chain stops at %d, expected %d", p, headerLen+base, sealPt)
				}
			}
			if eof {
				if bufScratch != nil && cap(work) > maxRetainedScanBuf {
					*bufScratch = nil
				}
				if sealed {
					return 0, 0, 0, refutedf("wal: corrupt record in sealed segment %q: chain stops at %d, sealed at %d", p, headerLen+base, sealPt)
				}
				return 0, 0, 0, refutedf("wal: corrupt record in active segment %q: chain stops at %d, expected %d", p, headerLen+base, sealPt)
			}
			want := int(min(need-fileOff, int64(replayChunk)))
			start := len(work)
			if spare := cap(work) - start; spare >= int(replayChunk)/2 && spare < want {
				want = spare
			}
			if cap(work)-start < want {
				newCap := max(cap(work)*2, start+want)
				grown := make([]byte, start+want, newCap)
				copy(grown, work)
				work = grown
			} else {
				work = work[:start+want]
			}
			got, rerr := readAtFull(sf, work[start:start+want], fileOff)
			work = work[:start+got]
			fileOff += int64(got)
			if rerr != nil {
				if bufScratch != nil && cap(work) > maxRetainedScanBuf {
					*bufScratch = nil
				}
				return 0, 0, 0, rerr
			}
			if got < want || fileOff >= need {
				eof = true
			}
		}
		if sealed && len(work) > 0 {
			fh = fhBuf[:copy(fhBuf[:], work[:min(len(work), recHdrLen)])]
		}
		if bufScratch != nil {
			if cap(work) <= maxRetainedScanBuf {
				*bufScratch = work[:0]
			} else {
				*bufScratch = nil
			}
		}
		valid = int(base)
		recCount = recSeq
	}
	if sealed {
		regressed, rerr := stampRegressed(ctx, sf, sealPt, chain, fh, bufScratch)
		if rerr != nil {
			return 0, 0, 0, rerr
		}
		if regressed {
			return 0, 0, 0, refutedf("wal: sealed segment %q carries verifying records past its seal point %d", p, sealPt)
		}
	}
	return valid, chain, recCount, nil
}

func scanSealed(ctx context.Context, fs FS, p string, seq int, maxSize int64, ciph *xaesCipher, fill bool, cacheBytes, admitLimit int64, payChunkCap int, bufScratch *[]byte, sc *segScan) *segScan {
	if sc == nil {
		sc = &segScan{}
	}
	var payArena *cacheSlab
	var recordSpan int64
	sizedFromSample := false
	pushOp := func(op segOp, curOff int64) {
		if !sizedFromSample && len(sc.ops) == 64 && recordSpan > curOff && curOff > 0 {
			sizedFromSample = true
			avg := max(curOff/64, 24)
			est := int(min(recordSpan/avg+64, 1<<20))
			if est > cap(sc.ops) {
				grown := make([]segOp, len(sc.ops), est)
				copy(grown, sc.ops)
				sc.ops = grown
			}
		}
		sc.ops = append(sc.ops, op)
	}
	valid, chain, recCount, err := walkSegmentPrefixHint(ctx, fs, p, seq, maxSize, 0, true, ciph, bufScratch,
		func(span int64) { recordSpan = span },
		func(r appendRec, off int64, seed, recSeq uint64) error {
			// Detach from the scan buffer: payloads survive only for batches
			// admitted by the tail cache, whereas non-cached segments and
			// oversized batches retain only index bounds and final epoch
			// (avoiding both entry-slice and payload allocations during Open).
			op := segOp{
				kind:    'a',
				stream:  r.stream,
				hasCell: r.hasCell,
				auxIdx:  -1,
				off:     off,
				seed:    seed,
				recSeq:  recSeq,
			}
			if r.hasCell {
				op.auxIdx = int32(len(sc.cells))
				sc.cells = append(sc.cells, replayCell{cell: r.cell, rev: r.rev})
			}
			if len(r.ents) > 0 {
				op.hasEnts = true
				op.loIdx = r.ents[0].Index
				last := r.ents[len(r.ents)-1]
				op.hiIdx = last.Index
				op.lastEpoch = last.Epoch
				canSlice := int64(len(sc.entsSlab))+int64(len(r.ents)) <= math.MaxInt32
				doDetach := fill && admitLimit > 0 && canSlice && batchCacheCost(r.ents, cacheBytes) <= admitLimit
				if fill && !doDetach {
					op.skipCache = true
				}
				if doDetach {
					base := len(sc.entsSlab)
					sc.entsSlab = append(sc.entsSlab, r.ents...)
					ents := sc.entsSlab[base:len(sc.entsSlab):len(sc.entsSlab)]
					sc.slabsSlab = packDetachedPayloads(ents, sc.slabsSlab, &payArena, payChunkCap)
					op.entStart = int32(base)
					op.entLen = int32(len(ents))
				}
			}
			pushOp(op, off)
			return nil
		},
		func(c floorRec) error {
			meta := append(make([]byte, 0, len(c.meta)), c.meta...)
			idx := int32(len(sc.metas))
			sc.metas = append(sc.metas, meta)
			pushOp(segOp{kind: 'f', stream: c.stream, auxIdx: idx, seed: c.index, recSeq: c.epoch}, 0)
			return nil
		},
		func(stream uint64) error {
			pushOp(segOp{kind: 't', auxIdx: -1, stream: stream}, 0)
			return nil
		},
		func(stream uint64) error {
			pushOp(segOp{kind: 's', auxIdx: -1, stream: stream}, 0)
			return nil
		},
		func(r installRec) error {
			meta := append(make([]byte, 0, len(r.meta)), r.meta...)
			idx := int32(len(sc.metas))
			sc.metas = append(sc.metas, meta)
			pushOp(segOp{kind: 'i', stream: r.stream, auxIdx: idx, seed: r.index, recSeq: r.epoch}, 0)
			return nil
		})
	if err != nil {
		sc.err = err
		return sc
	}
	sc.valid = valid
	sc.chain = chain
	sc.recCount = recCount
	return sc
}

func foldReplayAppendMeta(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, fill bool, cacheBytes, admitLimit int64,
	stream uint64, hasEnts bool, loIdx, hiIdx, lastEpoch uint64, ents []Entry, slabs []*cacheSlab, skipCache bool,
	hasCell bool, cell Cell, rev uint64, off int64, seed, recSeq uint64) {
	if hasEnts {
		loc := recLoc{
			seg: seq, off: headerLen + off, seed: seed, recSeq: recSeq,
		}
		if fill {
			skip := skipCache
			if slabs == nil && (admitLimit <= 0 || batchCacheCost(ents, cacheBytes) > admitLimit) {
				skip = true
			}
			if skip {
				ix.noteAppendMeta(stream, loIdx, hiIdx, lastEpoch, loc, true)
			} else if slabs != nil {
				ix.noteAppendPreDetached(stream, ents, slabs, loc)
			} else {
				ix.commitAppend(stream, ents, loc, nil, 0)
			}
		} else {
			ix.noteAppendMeta(stream, loIdx, hiIdx, lastEpoch, loc, false)
		}
	}
	if hasCell {
		cur, had := cellsRS[stream]
		if !had || rev > cur.rev {
			cellsRS[stream] = replayCell{cell: cell, rev: rev}
		}
	}
	var touch writeTouch
	touch.stream = stream
	if hasEnts {
		touch.lastIdx = hiIdx
	}
	if hasCell {
		touch.hasCell = true
		touch.cellRev = rev
	}
	if touch.lastIdx > 0 || touch.hasCell {
		applyCoreTouch(meta, &s.stream(stream).cur, touch)
	}
}

func foldReplayStreamingAppend(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, fill bool, cacheBytes, admitLimit int64, r appendRec, off int64, seed, recSeq uint64) {
	var hasEnts bool
	var loIdx, hiIdx, lastEpoch uint64
	if len(r.ents) > 0 {
		hasEnts = true
		loIdx = r.ents[0].Index
		last := r.ents[len(r.ents)-1]
		hiIdx = last.Index
		lastEpoch = last.Epoch
	}
	foldReplayAppendMeta(s, ix, cellsRS, meta, seq, fill, cacheBytes, admitLimit,
		r.stream, hasEnts, loIdx, hiIdx, lastEpoch, r.ents, nil, false,
		r.hasCell, r.cell, r.rev, off, seed, recSeq)
}

func foldReplayFloor(s *segments, ix *index, meta *segMeta, stream, index, epoch uint64, floorMeta []byte) {
	ix.noteFloor(stream, index, epoch, floorMeta)
	applyCoreTouch(meta, &s.stream(stream).cur, writeTouch{stream: stream, floorIdx: index})
}

func foldReplayTombstone(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, stream uint64) {
	ix.removeStream(stream, seq)
	delete(cellsRS, stream)
	st := s.stream(stream)
	*st = streamState{}
	applyCoreTouch(meta, &st.cur, writeTouch{stream: stream, tombstone: true})
}

func foldReplaySeal(s *segments, ix *index, meta *segMeta, stream uint64) {
	ix.noteSeal(stream)
	applyCoreTouch(meta, &s.stream(stream).cur, writeTouch{stream: stream, seal: true})
}

func foldReplayInstall(s *segments, ix *index, meta *segMeta, stream, index, epoch uint64, installMeta []byte) {
	ix.noteInstall(stream, index, epoch, installMeta)
	applyCoreTouch(meta, &s.stream(stream).cur, writeTouch{stream: stream, floorIdx: index})
}

// applyOp folds one buffered record from a parallel sealed scan into replay
// state — byte for byte the fold live writes and streaming replay perform.
func applyOp(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, fill bool, cacheBytes, admitLimit int64, sc *segScan, op segOp) {
	switch op.kind {
	case 'a':
		var (
			ents  []Entry
			slabs []*cacheSlab
			rc    replayCell
		)
		if op.entLen > 0 {
			start := int(op.entStart)
			end := start + int(op.entLen)
			ents = sc.entsSlab[start:end]
			slabs = sc.slabsSlab[start:end]
		}
		if op.hasCell {
			rc = sc.cells[op.auxIdx]
		}
		foldReplayAppendMeta(s, ix, cellsRS, meta, seq, fill, cacheBytes, admitLimit,
			op.stream, op.hasEnts, op.loIdx, op.hiIdx, op.lastEpoch, ents, slabs, op.skipCache,
			op.hasCell, rc.cell, rc.rev, op.off, op.seed, op.recSeq)
	case 'f':
		foldReplayFloor(s, ix, meta, op.stream, op.seed, op.recSeq, sc.metas[op.auxIdx])
	case 't':
		foldReplayTombstone(s, ix, cellsRS, meta, seq, op.stream)
	case 's':
		foldReplaySeal(s, ix, meta, op.stream)
	case 'i':
		foldReplayInstall(s, ix, meta, op.stream, op.seed, op.recSeq, sc.metas[op.auxIdx])
	}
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

type adoptedFinal struct {
	path     string
	seq      int
	meta     *segMeta
	valid    int
	chain    uint64
	recCount uint64
}

func probeExactPoolSize(fsys FS, path string, wantSize int64) (ok, exists bool, err error) {
	pf, oerr := fsys.OpenRead(path)
	if oerr != nil {
		if errors.Is(oerr, fs.ErrNotExist) {
			return false, false, nil
		}
		return false, false, oerr
	}
	defer func() { _ = pf.Close() }()
	var b [1]byte
	n1, rerr := readAtFull(pf, b[:], wantSize-1)
	if rerr != nil {
		return false, true, rerr
	}
	if n1 != 1 {
		return false, true, nil
	}
	if wantSize < math.MaxInt64 {
		n2, rerr2 := readAtFull(pf, b[:], wantSize)
		if rerr2 != nil {
			return false, true, rerr2
		}
		if n2 != 0 {
			return false, true, nil
		}
	}
	return true, true, nil
}

// replay scans and folds existing segments in s.dir into s, ix, and cellsRS.
// Direct child entry names are enumerated literally once through s.dirf
// (locked for Open, read-only and closed immediately after listing for Inspect);
// any listing error fails replay before acting on partial names. When readOnly
// is true (Inspect), replay performs only that read-only OpenDir/ReadNames/Close
// listing and OpenRead operations — never removing residue files, opening
// segment write handles, writing adoption marks, sealing segments, or syncing
// directory handles. On Open (!readOnly), all directory and segment mutations
// (stale-spare removal, final-residue discard, colliding/unusable/excess .pool
// cleanup, and final-segment adoption or no-room seal) are deferred until after
// all segment headers, physical sizes, chains, payloads, provider contiguity,
// SegmentSize matching, and sequence bounds have passed validation.
func (s *segments) replay(ctx context.Context, ix *index, cacheBytes, requestedSegSize int64, hasKey bool, keyVal [xaesKeySize]byte, readOnly bool) (cellsRS map[uint64]replayCell, adopted, cipherEstablished, tornTail bool, err error) {
	defer clear(keyVal[:])
	if err := ctx.Err(); err != nil {
		return nil, false, false, false, err
	}
	names, err := s.dirf.ReadNames()
	if readOnly {
		cerr := s.dirf.Close()
		s.dirf = nil
		if err == nil && cerr != nil {
			err = cerr
		}
	}
	if err != nil {
		return nil, false, false, false, err
	}
	var pool, paths, spares []string
	for _, name := range names {
		if !isValidDirEntryNameForOS(name, runtime.GOOS) {
			return nil, false, false, false, fmt.Errorf("wal: invalid directory entry name %q", name)
		}
		switch {
		case strings.HasSuffix(name, ".pool"):
			pool = append(pool, filepath.Join(s.dir, name))
		case strings.HasSuffix(name, ".seg"):
			paths = append(paths, filepath.Join(s.dir, name))
		case strings.HasSuffix(name, ".spare"):
			spares = append(spares, filepath.Join(s.dir, name))
		}
	}
	sort.Strings(pool)
	// The seq watermark MUST cover pool origins, not just .seg files: a
	// crash after the crash-residue discard durably removes the highest
	// .seg before its replacement exists, and a pool file renamed back
	// onto its own old seq would reuse its old epoch.
	poolSeqs := make([]int, len(pool))
	prevPoolSeq := 0
	for i, pp := range pool {
		pseq, perr := parseCanonicalSeqFile(pp, ".pool")
		if perr != nil || pseq <= prevPoolSeq {
			return nil, false, false, false, refutedf("wal: bad pool name %q", pp)
		}
		prevPoolSeq = pseq
		poolSeqs[i] = pseq
		if pseq > s.seq {
			s.seq = pseq
		}
	}

	sort.Strings(paths)

	// Seq parse and watermark first: canonical %016d.seg refusals are
	// deterministic, sort order matches strictly ascending seq order,
	// and the recycled-pool watermark covers every segment.
	seqs := make([]int, len(paths))
	for i, p := range paths {
		seq, serr := parseCanonicalSeqFile(p, ".seg")
		if serr != nil || (i > 0 && seq <= seqs[i-1]) {
			return nil, false, false, false, refutedf("wal: bad segment name %q", p)
		}
		seqs[i] = seq
		if seq > s.seq {
			s.seq = seq
		}
	}

	cellsRS = map[uint64]replayCell{}
	var (
		hasSurvivor        bool
		diskSegSize        int64
		finalResiduePath   string
		finalAdopt         *adoptedFinal
		lastSealedChain    uint64
		lastSealedRecCount uint64
	)

	// Sealed segments scan in parallel — every chain is independently
	// seeded by its header's (chain_seed, epoch), so verification needs
	// nothing from its neighbors and workers only read and buffer.
	// Establish store identity (diskSegSize and cipher) from paths[0]
	// first so fillFrom and worker buffers size against diskSegSize.
	nSealed := max(len(paths)-1, 0)
	if nSealed > 0 {
		sf0, oerr := s.fs.OpenRead(paths[0])
		if oerr != nil {
			return nil, false, false, false, oerr
		}
		var hdr0 [headerLen]byte
		hn0, rerr := readAtFull(sf0, hdr0[:], 0)
		if rerr != nil {
			_ = sf0.Close()
			return nil, false, false, false, rerr
		}
		pHdr0, cls0, badVer0 := classifySegmentHeader(hdr0[:hn0], seqs[0])
		switch cls0 {
		case headerUnknownVersion:
			_ = sf0.Close()
			return nil, false, false, false, refutedf("wal: segment %q carries unknown format version %d", paths[0], badVer0)
		case headerResidueOrBad:
			_ = sf0.Close()
			return nil, false, false, false, refutedf("wal: bad header in sealed segment %q", paths[0])
		case headerBadSegmentSize:
			_ = sf0.Close()
			return nil, false, false, false, refutedf("wal: corrupt segment size %d in sealed segment %q", pHdr0.segRaw, paths[0])
		}
		if pHdr0.segSize < math.MaxInt64 {
			var over0 [1]byte
			on0, oerr0 := readAtFull(sf0, over0[:], pHdr0.segSize)
			if oerr0 != nil {
				_ = sf0.Close()
				return nil, false, false, false, oerr0
			}
			if on0 > 0 {
				_ = sf0.Close()
				return nil, false, false, false, refutedf("wal: segment %q exceeds declared segment size %d", paths[0], pHdr0.segSize)
			}
		}
		_ = sf0.Close()
		ciph, cerr := establishCipherFromHeader(hdr0[:], hasKey, keyVal, paths[0])
		if cerr != nil {
			return nil, false, false, false, cerr
		}
		if !pHdr0.encrypted && !pHdr0.zeroIDs {
			return nil, false, false, false, refutedf("wal: bad header in sealed segment %q", paths[0])
		}
		s.cipher = ciph
		ix.cipher = ciph
		cipherEstablished = true
		diskSegSize = pHdr0.segSize
		s.maxSize = diskSegSize
		hasSurvivor = true
	}

	// Replay-time cache fill, bounded to the tail the budget can keep:
	// when nSealed == 0, at most one segment exists and always sits inside
	// the tail window; when nSealed > 0, s.maxSize is already diskSegSize
	// and one header peek excludes a final residue segment from occupying
	// a tail slot.
	fillFrom := 0
	if cacheBytes > 0 && nSealed > 0 {
		survivors := len(paths)
		n := len(paths)
		if pf, perr := s.fs.OpenRead(paths[n-1]); perr == nil {
			var hdr [headerLen]byte
			hn, _ := readAtFull(pf, hdr[:], 0)
			_ = pf.Close()
			pHdr, cls, _ := classifySegmentHeader(hdr[:hn], seqs[n-1])
			if cls == headerResidueOrBad || (cls == headerOK && s.cipher == nil && !pHdr.encrypted && !pHdr.zeroIDs) {
				survivors--
			}
		}
		fillFrom = survivors - int(min(cacheBytes/s.maxSize, int64(survivors))) - 1
	}

	admitLimit := cacheAdmitLimit(cacheBytes)
	payChunkCap := streamSlabChunkCap(cacheBytes)
	var singleSealedBuf []byte
	var scanBufPool sync.Pool
	if nSealed == 1 {
		// Single sealed segment: stream verified records directly into replay
		// state without spawning worker goroutines or buffering intermediate
		// segOps, reusing singleSealedBuf for the final segment below.
		fill0 := cacheBytes > 0 && 0 >= fillFrom
		meta0 := newSegMeta(seqs[0], paths[0])
		valid0, chain0, recCount0, werr := walkSegmentPrefix(ctx, s.fs, paths[0], seqs[0], s.maxSize, 0, true, s.cipher, &singleSealedBuf,
			func(r appendRec, off int64, seed, recSeq uint64) error {
				foldReplayStreamingAppend(s, ix, cellsRS, meta0, seqs[0], fill0, cacheBytes, admitLimit, r, off, seed, recSeq)
				return nil
			},
			func(c floorRec) error {
				foldReplayFloor(s, ix, meta0, c.stream, c.index, c.epoch, c.meta)
				return nil
			},
			func(stream uint64) error {
				foldReplayTombstone(s, ix, cellsRS, meta0, seqs[0], stream)
				return nil
			},
			func(stream uint64) error {
				foldReplaySeal(s, ix, meta0, stream)
				return nil
			},
			func(r installRec) error {
				foldReplayInstall(s, ix, meta0, r.stream, r.index, r.epoch, r.meta)
				return nil
			})
		if werr != nil {
			return nil, false, false, false, werr
		}
		meta0.size = int64(headerLen + valid0)
		s.liveBytes.Add(meta0.size)
		s.sealed = append(s.sealed, meta0)
		lastSealedChain = chain0
		lastSealedRecCount = recCount0
	} else if nSealed > 1 {
		scans := make([]*segScan, nSealed)
		done := make([]chan struct{}, nSealed)
		for i := range done {
			done[i] = make(chan struct{})
		}
		workers := max(runtime.GOMAXPROCS(0), 1)
		if byBytes := int(maxReplayBufferBytes / s.maxSize); byBytes < workers {
			workers = max(byBytes, 1)
		}
		window := make(chan struct{}, workers)
		var wg sync.WaitGroup
		defer wg.Wait()
		cancel := make(chan struct{})
		defer close(cancel)
		bufCap := int(replayChunk)
		if s.maxSize < int64(replayChunk) {
			bufCap = int(s.maxSize + 1)
		}
		scanBufPool.New = func() any {
			b := make([]byte, 0, bufCap)
			return &b
		}
		var segScanPool sync.Pool
		segScanPool.New = func() any { return &segScan{} }
		wg.Add(1)
		go func() { // dispatcher: admission only, while workers write their own slot
			defer wg.Done()
			for i := 0; i < nSealed; i++ {
				select {
				case <-cancel:
					return
				case <-ctx.Done():
					return
				default:
				}
				select {
				case window <- struct{}{}:
				case <-cancel:
					return
				case <-ctx.Done():
					return
				}
				select {
				case <-cancel:
					return
				case <-ctx.Done():
					return
				default:
				}
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					defer close(done[i])
					defer func() {
						if r := recover(); r != nil {
							scans[i] = &segScan{err: refutedf("wal: segment %q replay panic: %v", paths[i], r)}
						}
					}()
					bp := scanBufPool.Get().(*[]byte)
					sc := segScanPool.Get().(*segScan)
					fillSeg := cacheBytes > 0 && i >= fillFrom
					scans[i] = scanSealed(ctx, s.fs, paths[i], seqs[i], s.maxSize, s.cipher, fillSeg, cacheBytes, admitLimit, payChunkCap, bp, sc)
					if cap(*bp) <= maxRetainedScanBuf {
						*bp = (*bp)[:0]
						scanBufPool.Put(bp)
					}
				}(i)
			}
		}()
		for i := 0; i < nSealed; i++ {
			select {
			case <-done[i]:
			case <-ctx.Done():
				return nil, false, false, false, ctx.Err()
			}
			sc := scans[i]
			if sc.err != nil {
				return nil, false, false, false, sc.err
			}
			meta := newSegMeta(seqs[i], paths[i])
			fill := cacheBytes > 0 && i >= fillFrom
			for _, op := range sc.ops {
				applyOp(s, ix, cellsRS, meta, seqs[i], fill, cacheBytes, admitLimit, sc, op)
			}
			meta.size = int64(headerLen + sc.valid)
			s.liveBytes.Add(meta.size)
			s.sealed = append(s.sealed, meta)
			if i == nSealed-1 {
				lastSealedChain = sc.chain
				lastSealedRecCount = sc.recCount
			}
			scans[i] = nil // free the ops before admitting the next worker
			if cap(sc.ops) <= 262144 && cap(sc.entsSlab) <= 65536 {
				sc.ops = sc.ops[:0] // segOp is pointer-free (noscan)
				clear(sc.entsSlab)
				sc.entsSlab = sc.entsSlab[:0]
				clear(sc.slabsSlab)
				sc.slabsSlab = sc.slabsSlab[:0]
				sc.cells = sc.cells[:0]
				clear(sc.metas)
				sc.metas = sc.metas[:0]
				sc.valid = 0
				sc.chain = 0
				sc.recCount = 0
				sc.err = nil
				segScanPool.Put(sc)
			}
			<-window
		}
	}

	// The final segment runs sequentially: scan and classify strictly
	// read-only first; any residue removal or adoption write waits until
	// whole-log validation and SegmentSize matching succeed.
	if n := len(paths); n > 0 {
		if err := ctx.Err(); err != nil {
			return nil, false, false, false, err
		}
		i, p, seq := n-1, paths[n-1], seqs[n-1]
		fillCache := cacheBytes > 0 && i >= fillFrom
		sf, err := s.fs.OpenRead(p)
		if err != nil {
			return nil, false, false, false, err
		}
		specCap := int(replayChunk)
		if hasSurvivor && diskSegSize < int64(replayChunk) {
			specCap = int(diskSegSize + 1)
		}
		var spec []byte
		if nSealed == 1 && cap(singleSealedBuf) >= specCap {
			spec = singleSealedBuf[:specCap]
		} else if nSealed > 1 {
			bp := scanBufPool.Get().(*[]byte)
			if cap(*bp) >= specCap {
				spec = (*bp)[:specCap]
			}
		}
		if spec == nil {
			spec = make([]byte, specCap)
		}
		sn, err := readAtFull(sf, spec, 0)
		if err != nil {
			_ = sf.Close()
			return nil, false, false, false, err
		}
		specEOF := sn < len(spec)
		spec = spec[:sn]
		pHdr, cls, badVer := classifySegmentHeader(spec[:min(sn, headerLen)], seq)
		switch cls {
		case headerUnknownVersion:
			_ = sf.Close()
			return nil, false, false, false, refutedf("wal: segment %q carries unknown format version %d", p, badVer)
		case headerBadSegmentSize:
			_ = sf.Close()
			return nil, false, false, false, refutedf("wal: corrupt segment size %d in final segment %q", pHdr.segRaw, p)
		case headerResidueOrBad:
			_ = sf.Close()
			tornTail = true
			finalResiduePath = p
		case headerOK:
			if hasSurvivor && pHdr.segSize != diskSegSize {
				_ = sf.Close()
				return nil, false, false, false, refutedf("wal: segment %q declares segment size %d, store has %d", p, pHdr.segSize, diskSegSize)
			}
			if int64(sn) > pHdr.segSize {
				_ = sf.Close()
				return nil, false, false, false, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
			}
			if !specEOF && int64(sn) <= pHdr.segSize && pHdr.segSize < math.MaxInt64 {
				var over [1]byte
				on, oerr := readAtFull(sf, over[:], pHdr.segSize)
				if oerr != nil {
					_ = sf.Close()
					return nil, false, false, false, oerr
				}
				if on > 0 {
					_ = sf.Close()
					return nil, false, false, false, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
				}
			}
			if !cipherEstablished {
				ciph, cerr := establishCipherFromHeader(spec[:headerLen], hasKey, keyVal, p)
				if cerr != nil {
					_ = sf.Close()
					return nil, false, false, false, cerr
				}
				if !pHdr.encrypted && !pHdr.zeroIDs {
					// Unencrypted store with non-zero reserved ID bytes on its
					// final segment: rotation-crash residue / final-header rot.
					_ = sf.Close()
					tornTail = true
					finalResiduePath = p
					break
				}
				s.cipher = ciph
				ix.cipher = ciph
				cipherEstablished = true
			} else {
				if verr := verifyHeaderCipher(spec[:headerLen], s.cipher, p); verr != nil {
					_ = sf.Close()
					return nil, false, false, false, verr
				}
				if !pHdr.encrypted && !pHdr.zeroIDs {
					_ = sf.Close()
					tornTail = true
					finalResiduePath = p
					break
				}
			}
			if !hasSurvivor {
				diskSegSize = pHdr.segSize
				s.maxSize = diskSegSize
				hasSurvivor = true
			}
			meta := newSegMeta(seq, p)
			var chain, recCount uint64
			var valid int
			valid, chain, recCount, tornTail, err = scanFinal(ctx, sf, uint64(seq), pHdr.rootSeed, s.cipher, spec[headerLen:], specEOF,
				func(r appendRec, off int64, seed, recSeq uint64) error {
					foldReplayStreamingAppend(s, ix, cellsRS, meta, seq, fillCache, cacheBytes, admitLimit, r, off, seed, recSeq)
					return nil
				},
				func(c floorRec) error {
					foldReplayFloor(s, ix, meta, c.stream, c.index, c.epoch, c.meta)
					return nil
				},
				func(stream uint64) error {
					foldReplayTombstone(s, ix, cellsRS, meta, seq, stream)
					return nil
				},
				func(stream uint64) error {
					foldReplaySeal(s, ix, meta, stream)
					return nil
				},
				func(r installRec) error {
					foldReplayInstall(s, ix, meta, r.stream, r.index, r.epoch, r.meta)
					return nil
				})
			_ = sf.Close()
			if err != nil {
				return nil, false, false, false, err
			}
			if int64(headerLen)+int64(valid) > pHdr.segSize {
				return nil, false, false, false, refutedf("wal: final segment %q chain stop %d exceeds segment size %d", p, headerLen+valid, pHdr.segSize)
			}
			finalAdopt = &adoptedFinal{
				path:     p,
				seq:      seq,
				meta:     meta,
				valid:    valid,
				chain:    chain,
				recCount: recCount,
			}
		}
	}

	// The contradiction judgment, after the whole replay: every
	// stream's live window must be contiguously provided.
	if err := ix.validate(); err != nil {
		return nil, false, false, false, err
	}

	if hasSurvivor {
		if requestedSegSize > 0 && requestedSegSize != diskSegSize {
			return nil, false, false, false, fmt.Errorf("%w: requested %d, store has %d", ErrSegmentSizeMismatch, requestedSegSize, diskSegSize)
		}
		s.maxSize = diskSegSize
	} else {
		if requestedSegSize > 0 {
			s.maxSize = requestedSegSize
		} else {
			s.maxSize = DefaultSegmentSize
		}
	}

	if readOnly {
		return cellsRS, false, cipherEstablished, tornTail, nil
	}
	if finalAdopt == nil && s.seq >= maxSegSeq {
		if len(s.sealed) == 0 {
			return nil, false, false, false, ErrSequenceExhausted
		}
		// Rotation to maxSegSeq crashed before persisting maxSegSeq.seg's
		// header: once finalResiduePath is unlinked below, the preceding sealed
		// segment becomes the final .seg file on disk and is adopted in place
		// so acknowledged durable records remain recoverable.
		last := s.sealed[len(s.sealed)-1]
		s.sealed = s.sealed[:len(s.sealed)-1]
		s.liveBytes.Add(-last.size)
		finalAdopt = &adoptedFinal{
			path:     last.path,
			seq:      last.seq,
			meta:     last,
			valid:    int(last.size - headerLen),
			chain:    lastSealedChain,
			recCount: lastSealedRecCount,
		}
	}

	// Validation succeeded: apply directory cleanup and adoption mutations.
	for _, sp := range spares {
		_ = s.fs.Remove(sp)
	}

	needDirSync := false
	if finalResiduePath != "" {
		if err := s.fs.Remove(finalResiduePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, false, false, false, err
		}
		needDirSync = true
	}

	if len(pool) > 0 {
		survivingSeqs := make(map[int]struct{}, len(s.sealed)+1)
		for _, sm := range s.sealed {
			survivingSeqs[sm.seq] = struct{}{}
		}
		if finalAdopt != nil {
			survivingSeqs[finalAdopt.seq] = struct{}{}
		}
		keptRev := make([]string, 0, min(len(pool), s.poolDepth))
		for k := len(pool) - 1; k >= 0; k-- {
			pp, pseq := pool[k], poolSeqs[k]
			_, collides := survivingSeqs[pseq]
			if collides || len(keptRev) >= s.poolDepth {
				if rerr := s.fs.Remove(pp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					return nil, false, false, false, rerr
				}
				needDirSync = true
				continue
			}
			sizeOK, exists, perr := probeExactPoolSize(s.fs, pp, s.maxSize)
			if perr != nil {
				return nil, false, false, false, perr
			}
			if !exists {
				continue
			}
			if !sizeOK {
				if rerr := s.fs.Remove(pp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					return nil, false, false, false, rerr
				}
				needDirSync = true
				continue
			}
			keptRev = append(keptRev, pp)
		}
		for l, r := 0, len(keptRev)-1; l < r; l, r = l+1, r-1 {
			keptRev[l], keptRev[r] = keptRev[r], keptRev[l]
		}
		s.pool = keptRev
	}

	if needDirSync {
		if derr := s.syncDir(s.dirf); derr != nil {
			return nil, false, false, false, derr
		}
	}

	if finalAdopt != nil {
		// Adoption: the final segment IS the active segment — appends resume
		// at the chain stop under the replayed chain value. Bytes above the
		// stop were never acked, and the adoption mark below makes them dead.
		wf, werr := s.fs.OpenWrite(finalAdopt.path)
		if werr != nil {
			return nil, false, false, false, werr
		}
		s.setActiveFileLocked(wf)
		s.size = int64(headerLen + finalAdopt.valid)
		s.chain = finalAdopt.chain
		s.recCount = finalAdopt.recCount
		s.active = finalAdopt.meta
		adopted = true

		var nb [8]byte
		if _, rerr := rand.Read(nb[:]); rerr != nil {
			_ = s.f.Close()
			s.setActiveFileLocked(nil)
			return nil, false, false, false, fmt.Errorf("wal: adoption nonce: %w", rerr)
		}
		markCap := controlWireLen(s.cipher != nil)
		markBuf := adoptPayload(make([]byte, recHdrLen, markCap), binary.LittleEndian.Uint64(nb[:]))
		if s.cipher != nil {
			var serr error
			markBuf, serr = s.cipher.sealRecord(markBuf[:recHdrLen], markBuf[recHdrLen:], uint64(finalAdopt.seq), s.recCount)
			if serr != nil {
				_ = s.f.Close()
				s.setActiveFileLocked(nil)
				return nil, false, false, false, serr
			}
		}
		mark, d := sealFrame(markBuf, 0, s.chain)
		if int64(len(mark)) > s.maxSize-s.size {
			if s.seq >= maxSegSeq {
				// Terminal sequence ceiling reached with fewer bytes left than
				// the shortest legal record frame: retain the verified segment
				// active and unmarked for reads, scans, scrub, and close while
				// every future write refuses rotation with ErrSequenceExhausted.
			} else {
				// No room for the mark: seal now, exactly as rotation would —
				// stamp, flush, close — and fall through to fresh provisioning,
				// ensuring the successor's dirent fsync happens strictly after
				// this flush (rotation order).
				werr := s.stampSeal()
				cerr := s.f.Close()
				s.setActiveFileLocked(nil)
				if werr == nil {
					werr = cerr
				}
				if werr != nil {
					return nil, false, false, false, werr
				}
				s.sealed = append(s.sealed, finalAdopt.meta)
				adopted = false
			}
		} else {
			if werr := s.writeBoundary(mark, s.size); werr != nil {
				_ = s.f.Close()
				s.setActiveFileLocked(nil)
				return nil, false, false, false, werr
			}
			s.size += int64(len(mark))
			s.chain = d
			s.recCount++
			s.liveBytes.Add(int64(len(mark)))
		}
		finalAdopt.meta.size = int64(headerLen + finalAdopt.valid)
		s.liveBytes.Add(finalAdopt.meta.size)
	}
	return cellsRS, adopted, cipherEstablished, tornTail, nil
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
	if s.pipe || s.sy.poisoned.Load() || s.closed.Load() {
		return
	}
	// Read synced first: a rotation can publish a seal during formation,
	// and writeSeq must be at least as high as the sampled watermark.
	base := s.synced()
	if pending := s.writeSeq.Load() - base; pending <= 1 && s.lastBatch.Load() <= 1 {
		return
	}
	// Measured curve (8-group lockstep, ~5ms device flush): the
	// deadline divisor is flat across EMA/4..EMA/16 (0.129-0.130
	// flushes/op) — the quiet window below does the closing, whereas the
	// deadline is the fast-device and trickle bound.
	limit := time.Duration(s.flushEMA.Load()) / 8
	if limit <= 0 {
		return // no observation yet: first flush runs eager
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
		if s.sy.poisoned.Load() || s.closed.Load() || !time.Now().Before(deadline) {
			return
		}
		cur := s.writeSeq.Load()
		if cur == prev {
			if quiet++; quiet >= quietPolls {
				return
			}
			continue
		}
		prev, quiet = cur, 0
	}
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

// parseCanonicalSeqFile enforces the canonical %016d<suffix> directory naming
// contract: exactly 16 ASCII decimal digits followed by suffix, representing
// a strictly positive segment seq in [1, maxSegSeq].
func parseCanonicalSeqFile(path, suffix string) (int, error) {
	base := filepath.Base(path)
	if len(base) != 16+len(suffix) || !strings.HasSuffix(base, suffix) {
		return 0, fmt.Errorf("non-canonical name %q", base)
	}
	digits := base[:16]
	for i := 0; i < 16; i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("non-decimal digit in %q", base)
		}
	}
	u, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || u == 0 || u > maxSegSeqUint64 {
		return 0, fmt.Errorf("seq out of range in %q", base)
	}
	return int(u), nil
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
