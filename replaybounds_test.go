package wal

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// countReadFS counts bytes served through OpenRead handles — the
// replay read path. Everything else passes through.
type countReadFS struct {
	FS
	readBytes *atomic.Int64
}

func (c countReadFS) OpenRead(name string) (File, error) {
	f, err := c.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	return countReadFile{File: f, n: c.readBytes}, nil
}

type countReadFile struct {
	File
	n *atomic.Int64
}

func (c countReadFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.File.ReadAt(p, off)
	c.n.Add(int64(n))
	return n, err
}

// Replay reads only the record area, never a segment's preallocated
// zero tail (docs/specs/wal.md §5.3: bytes past the stamp are dead
// and never judged): reopening a large near-empty segment must fetch
// on the order of its live bytes, not its fallocated size.
func TestReplayReadsOnlyRecordArea(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 16 << 20
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 4<<10)
	for i := uint64(1); i <= 12; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(7, []Entry{ent(i, 1, pay)}, cellOf(i, 7, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var read atomic.Int64
	st, err = Open(dir, testOptions(Options{
		SegmentSize: segSize,
		FS:          countReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	// ~48KiB live in a 16MiB segment: the speculative read (capped at
	// one replayChunk) covers it; anything near the fallocated size
	// means the zero tail was fetched.
	if got := read.Load(); got > replayChunk+(64<<10) {
		t.Fatalf("replay read %d bytes for ~48KiB of records in a %d segment", got, segSize)
	}
	ents, err := st.Entries(7, 1, 13, 1<<30)
	if err != nil {
		t.Fatalf("entries: %v", err)
	}
	if len(ents) != 12 {
		t.Fatalf("recovered %d entries, want 12", len(ents))
	}
}

// Bounded replay must resume the digest chain across its internal
// read-chunk boundaries: records sized to straddle the speculative
// read's edge and the demand chunks' recover byte-exact.
func TestReplayRecordsStraddleChunkBoundaries(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 16 << 20
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const n, paySize = 90, 100 << 10 // ~9MiB of records in one final segment
	pay := make([]byte, paySize)
	for i := range pay {
		pay[i] = byte(i * 31)
	}
	for i := uint64(1); i <= n; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		var c *Cell
		if i%7 == 0 {
			c = cellOf(i, 1, i)
		}
		if err := st.Append(3, []Entry{ent(i, 2, pay)}, c, Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st, err = Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	first, err := st.First(3)
	if err != nil || first != 1 {
		t.Fatalf("first = %d, %v", first, err)
	}
	last, err := st.Last(3)
	if err != nil || last != n {
		t.Fatalf("last = %d, %v", last, err)
	}
	for i := uint64(1); i <= n; i++ {
		ents, err := st.Entries(3, i, i+1, 0)
		if err != nil {
			t.Fatalf("entries(%d): %v", i, err)
		}
		if len(ents) != 1 || len(ents[0].Payload) != paySize {
			t.Fatalf("entry %d: %d entries, payload %d", i, len(ents), len(ents[0].Payload))
		}
		binary.LittleEndian.PutUint64(pay, i)
		if got := ents[0].Payload; string(got) != string(pay) {
			t.Fatalf("entry %d payload diverges", i)
		}
	}
	cell, ok, err := st.CellOf(3)
	if err != nil || !ok {
		t.Fatalf("cell: %v %v", ok, err)
	}
	if cell.Words[0] != 84 { // the last i%7==0 append
		t.Fatalf("cell words = %v, want first word 84", cell.Words)
	}
}

// A healthy store with sealed segments reopens serving every stream —
// the acceptance half of the bounded sealed read: reading exactly the
// stamped record area recovers everything the stamp covers.
func TestSealedSegmentsReopenServing(t *testing.T) {
	fx := sealedSegmentFixture(t)
	st, err := Open(fx.dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	ents, err := st.Entries(1, 1, 6, 1<<20)
	if err != nil || len(ents) != 5 {
		t.Fatalf("stream 1: %d entries, %v", len(ents), err)
	}
	ents, err = st.Entries(9, 1, 2, 1<<20)
	if err != nil || len(ents) != 1 {
		t.Fatalf("stream 9: %d entries, %v", len(ents), err)
	}
}

// A sealed segment whose stamp claims an area past the file's end is
// corruption: the open refuses (chain cannot stop at the stamp), and
// the refusal allocates by bytes actually present — a garbage stamp
// never sizes a buffer.
func TestSealedSegmentOversizedStampRefused(t *testing.T) {
	fx := sealedSegmentFixture(t)
	fx.stamp(t, 1<<60)
	if _, err := Open(fx.dir, testOptions(Options{SegmentSize: 512})); err == nil {
		t.Fatal("open accepted a sealed segment stamped past its end")
	}
}

// A sealed segment truncated below its stamp lost records that
// verified at seal time: the open refuses on the exact-stop check
// alone. The cut lands on the fixture's tail-only stream, so the
// whole-replay coverage judgment stays silent — nothing else may
// refuse for this shape (REQ-wal-corruption-refusal).
func TestSealedSegmentTruncatedBelowStampRefused(t *testing.T) {
	fx := sealedSegmentFixture(t)
	if err := os.Truncate(fx.seg, fx.lastFrame); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := Open(fx.dir, testOptions(Options{SegmentSize: 512})); err == nil {
		t.Fatal("open accepted a sealed segment truncated below its stamp")
	}
}

// A stamp rotted or forged DOWN to an exact record boundary reads as
// a clean seal to the bounded scan — the record past it (which
// verified at seal time) would silently vanish. The one-frame
// continuation probe must refuse it; the hidden record belongs to the
// fixture's tail-only stream, so no other judgment can.
func TestSealedSegmentStampRegressionRefused(t *testing.T) {
	fx := sealedSegmentFixture(t)
	fx.stamp(t, uint64(fx.lastFrame))
	_, err := Open(fx.dir, testOptions(Options{SegmentSize: 512}))
	if err == nil {
		t.Fatal("open accepted a sealed segment with its stamp regressed over a verifying record")
	}
	if !strings.Contains(err.Error(), "verifying records past its seal point") {
		t.Fatalf("refusal came from the wrong guard: %v", err)
	}
}

// A sealed segment whose file ends inside the probe's frame-header
// slack (truncated just past the stamp) is a genuine chain stop — the
// probe's completing read hits end-of-file and the open serves.
func TestSealedSegmentFileEndingAtStampServes(t *testing.T) {
	fx := sealedSegmentFixture(t)
	raw, err := os.ReadFile(fx.seg)
	if err != nil {
		t.Fatalf("read seg: %v", err)
	}
	sealPt := int64(binary.LittleEndian.Uint64(raw[sealOff:]))
	if err := os.Truncate(fx.seg, sealPt+4); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	st, err := Open(fx.dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open refused a segment ending at its stamp: %v", err)
	}
	defer func() { _ = st.Close() }()
	if ents, err := st.Entries(9, 1, 2, 1<<20); err != nil || len(ents) != 1 {
		t.Fatalf("stream 9: %d entries, %v", len(ents), err)
	}
}

// A stamp regressed over a record whose payload exceeds the demand
// chunk still refuses: the probe's chunked payload hash verifies the
// hidden record across multiple reads.
func TestSealedSegmentStampRegressionRefusedLargeRecord(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 8 << 20
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	small := make([]byte, 64)
	if err := st.Append(1, []Entry{ent(1, 1, small)}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	// The tail-only stream's record: payload larger than one demand
	// chunk, so the probe must hash it across reads.
	big := make([]byte, replayChunk+(1<<20))
	for i := range big {
		big[i] = byte(i * 13)
	}
	if err := st.Append(9, []Entry{ent(1, 1, big)}, nil, Durable); err != nil {
		t.Fatalf("append big: %v", err)
	}
	// Force rotation: a record that no longer fits seals the segment.
	if err := st.Append(1, []Entry{ent(2, 1, make([]byte, 4<<20))}, nil, Durable); err != nil {
		t.Fatalf("append rotating: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) < 2 {
		t.Fatalf("want >=2 segments, have %v (%v)", segs, err)
	}
	// Regress the stamp onto the last frame's boundary (stream 9's
	// oversized record).
	last := lastFrameStart(t, segs[0], 9)
	fx := sealedFixture{dir: dir, seg: segs[0]}
	fx.stamp(t, uint64(last))
	_, err = Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err == nil {
		t.Fatal("open accepted a stamp regressed over a chunk-spanning record")
	}
	if !strings.Contains(err.Error(), "verifying records past its seal point") {
		t.Fatalf("refusal came from the wrong guard: %v", err)
	}
}

// lastFrameStart walks a sealed segment's frames to its stamp and
// returns the last frame's file offset, asserting the tail record is
// an append for wantStream (guards fixture-geometry drift) and that
// no frame overruns the stamp.
func lastFrameStart(t *testing.T, seg string, wantStream uint64) int64 {
	t.Helper()
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatalf("read seg: %v", err)
	}
	sealPt := int64(binary.LittleEndian.Uint64(raw[sealOff:]))
	if sealPt <= headerLen || sealPt > int64(len(raw)) {
		t.Fatalf("seal point %d outside file (%d)", sealPt, len(raw))
	}
	off := int64(headerLen)
	for off < sealPt {
		plen := int64(binary.LittleEndian.Uint32(raw[off:]))
		if off+recHdrLen+plen > sealPt {
			t.Fatalf("frame at %d runs past seal point %d", off, sealPt)
		}
		if off+recHdrLen+plen == sealPt {
			if kind, stream := raw[off+recHdrLen], binary.LittleEndian.Uint64(raw[off+recHdrLen+1:]); kind != kindAppend || stream != wantStream {
				t.Fatalf("tail record is kind %d stream %d, want append/%d", kind, stream, wantStream)
			}
			return off
		}
		off += recHdrLen + plen
	}
	t.Fatal("no tail frame found")
	return 0
}

// sealedFixture is a store with one sealed and one final segment,
// where the sealed segment's LAST record belongs to a stream (9)
// written nowhere else: hiding or destroying exactly that record
// creates no cross-segment coverage hole, isolating the sealed-
// segment judgments under test.
type sealedFixture struct {
	dir       string
	seg       string // the sealed segment
	lastFrame int64  // file offset of its last record frame
}

func (fx sealedFixture) stamp(t *testing.T, pt uint64) {
	t.Helper()
	f, err := os.OpenFile(fx.seg, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	defer f.Close()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], pt)
	if _, err := f.WriteAt(b[:], sealOff); err != nil {
		t.Fatalf("stamp: %v", err)
	}
}

func sealedSegmentFixture(t *testing.T) sealedFixture {
	t.Helper()
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 64)
	append1 := func(stream, idx uint64) {
		t.Helper()
		if err := st.Append(stream, []Entry{ent(idx, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append %d/%d: %v", stream, idx, err)
		}
	}
	// Three stream-1 records, then stream 9's only record — sized so
	// the next append rotates: stream 9 is the sealed segment's tail.
	append1(1, 1)
	append1(1, 2)
	append1(1, 3)
	append1(9, 1)
	append1(1, 4)
	append1(1, 5)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) < 2 {
		t.Fatalf("want >=2 segments, have %v (%v)", segs, err)
	}
	fx := sealedFixture{dir: dir, seg: segs[0]}
	fx.lastFrame = lastFrameStart(t, fx.seg, 9)
	return fx
}

// Recovery fills the entry cache with the tail it just verified: a
// catch-up read after reopen is served from memory — no segment
// bytes are fetched beyond what replay itself read.
func TestReplayFillsTailCache(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 16 << 20
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 2048)
	for i := uint64(1); i <= 64; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var read atomic.Int64
	st, err = Open(dir, testOptions(Options{
		SegmentSize: segSize,
		FS:          countReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	afterOpen := read.Load()
	ents, err := st.Entries(5, 1, 65, 1<<30)
	if err != nil || len(ents) != 64 {
		t.Fatalf("catch-up: %d entries, %v; want 64", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges from the cache", i+1)
		}
	}
	if got := read.Load(); got != afterOpen {
		t.Fatalf("catch-up read %d segment bytes after open; want 0 (cache-served)", got-afterOpen)
	}
}

// The replay fill respects the cache budget: with a budget far below
// the log, reopen still serves the whole window correctly (old
// entries via cold reads) and the cache stays within budget.
func TestReplayFillBoundedByBudget(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 1 << 20
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 32 << 10})
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 1024)
	for i := uint64(1); i <= 200; i++ { // ~210KiB, far over the 32KiB budget
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	m := st.Metrics()
	if m.CacheBytes > m.CacheBudget {
		t.Fatalf("cache %d over budget %d after replay fill", m.CacheBytes, m.CacheBudget)
	}
	ents, err := st.Entries(5, 1, 201, 1<<30)
	if err != nil || len(ents) != 200 {
		t.Fatalf("catch-up: %d entries, %v; want 200", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges across the cache/cold boundary", i+1)
		}
	}
}

// The replay fill OWNS its cached payloads: an alias into the replay
// scan buffers would pin whole read chunks behind a tiny budget,
// making the budget accounting meaningless. Measured as heap
// retention: a small budget over a large replay must not hold the
// scan buffers live.
func TestReplayFillDetachesFromScanBuffers(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 8 << 20
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 64 << 10})
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 4096)
	for i := uint64(1); i <= 3000; i++ { // ~12MiB across two segments
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	// The 64KiB cache plus index bookkeeping is far below half a
	// replay chunk; an aliased fill retains whole scan chunks, so the
	// bound is derived from replayChunk — if the chunk ever shrinks,
	// the gate shrinks with it instead of going vacuous.
	if grew := int64(after.HeapInuse) - int64(before.HeapInuse); grew > replayChunk/2 {
		t.Fatalf("reopen retains %d bytes against a 64KiB cache budget — the fill aliases replay buffers", grew)
	}
}

// A residue-discarded final segment must not occupy the fill window's
// tail slot: the crash that discarded it would otherwise also leave
// the catch-up cold in the exact scenario the fill exists for.
func TestReplayFillSurvivesResidueDiscard(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 64 << 10
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 32 << 10})
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 1024)
	i := uint64(1)
	for segCount(t, dir) < 2 { // fill past one segment so a sealed one exists
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		i++
	}
	last := i - 1
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Garbage the final segment's header: rotation-crash residue, to
	// be discarded by the reopen (§5.2).
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) != 2 {
		t.Fatalf("want 2 segments, have %v (%v)", segs, err)
	}
	f, err := os.OpenFile(segs[1], os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	if _, err := f.WriteAt(make([]byte, headerLen), 0); err != nil {
		t.Fatalf("garbage header: %v", err)
	}
	_ = f.Close()

	var read atomic.Int64
	st, err = Open(dir, testOptions(Options{
		SegmentSize: segSize, CacheBytes: 32 << 10,
		FS: countReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	recovered, err := st.Last(5)
	if err != nil || recovered >= last {
		t.Fatalf("last = %d, %v; the discarded segment's entries must be gone (had %d)", recovered, err, last)
	}
	afterOpen := read.Load()
	lo := recovered - 9
	ents, err := st.Entries(5, lo, recovered+1, 1<<30)
	if err != nil || len(ents) != 10 {
		t.Fatalf("tail read: %d entries, %v", len(ents), err)
	}
	if got := read.Load(); got != afterOpen {
		t.Fatalf("post-discard catch-up went cold: %d bytes read; the fill window skipped the surviving tail", got-afterOpen)
	}
}

// A disabled cache (CacheBytes < 0) reopens serving correctly with no
// fill: every read goes cold, and the gauges stay zero.
func TestReplayNoFillWhenCacheDisabled(t *testing.T) {
	dir := testStoreDir(t)
	o := testOptions(Options{SegmentSize: 1 << 20, CacheBytes: -1})
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 512)
	for i := uint64(1); i <= 32; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if m := st.Metrics(); m.CacheBytes != 0 || m.CacheBudget != 0 {
		t.Fatalf("disabled cache holds %d/%d after replay", m.CacheBytes, m.CacheBudget)
	}
	ents, err := st.Entries(5, 1, 33, 1<<30)
	if err != nil || len(ents) != 32 {
		t.Fatalf("cold catch-up: %d entries, %v", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges on the cold path", i+1)
		}
	}
}

// The fill covers SEALED tail segments through the parallel scan
// path, not just the adopted final: a multi-segment store within
// budget serves its whole catch-up from memory.
func TestReplayFillsSealedTailSegments(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 8 << 10
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 1 << 20})
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 512)
	i := uint64(1)
	for segCount(t, dir) < 4 {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		i++
	}
	last := i - 1
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var read atomic.Int64
	st, err = Open(dir, testOptions(Options{
		SegmentSize: segSize, CacheBytes: 1 << 20,
		FS: countReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	afterOpen := read.Load()
	ents, err := st.Entries(5, 1, last+1, 1<<30)
	if err != nil || uint64(len(ents)) != last {
		t.Fatalf("catch-up: %d entries, %v; want %d", len(ents), err, last)
	}
	for k, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(k+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges (sealed-segment fill)", k+1)
		}
	}
	if got := read.Load(); got != afterOpen {
		t.Fatalf("catch-up read %d bytes; sealed tail segments were not cache-filled", got-afterOpen)
	}
}
