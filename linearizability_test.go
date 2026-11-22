package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeebo/xxh3"
	"golang.org/x/sys/unix"
	"pgregory.net/rapid"
)

// REQ-wal-error-reading & REQ-wal-poison-latch: a poisoned store fails
// every subsequent read and write with the latched error (never reporting
// ErrCompacted or serving potentially-unflushed state), while the durable
// on-disk state survives intact and recovers cleanly on reopen.
func TestPoisonedStoreReadsPreserveOnDiskState(t *testing.T) {
	ffs := newFaultFS()
	dir := testStoreDir(t)
	opts := Options{
		SegmentSize: 4 << 10,
		FS:          ConfinedFS(os.TempDir(), ffs),
	}
	st, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	ackedCell := cellOf(3, 1, 2)
	if err := st.Append(1, []Entry{
		ent(1, 3, []byte("alpha")),
		ent(2, 3, []byte("bravo")),
	}, ackedCell, Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	if err := st.SetFloor(1, 1, []byte("floor-1")); err != nil {
		t.Fatalf("seed setfloor: %v", err)
	}
	if err := st.Seal(2); err != nil {
		t.Fatalf("seed seal: %v", err)
	}

	// Inject a flush failure on the next durable append so the store latches.
	ffs.arm("datasync", func(string) error { return errInjected })
	unackedCell := cellOf(9, 9, 9)
	if err := st.Append(1, []Entry{ent(3, 4, []byte("unacked"))}, unackedCell, Durable); !errors.Is(err, errInjected) {
		t.Fatalf("poisoning append = %v, want %v", err, errInjected)
	}
	ffs.arm("datasync", nil)

	// Every read and write verb on the poisoned handle must surface errInjected,
	// never ErrCompacted, ErrSealed, or nil.
	if _, err := st.First(1); !errors.Is(err, errInjected) {
		t.Fatalf("First on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Last(1); !errors.Is(err, errInjected) {
		t.Fatalf("Last on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Epoch(1, 2); !errors.Is(err, errInjected) {
		t.Fatalf("Epoch on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Entries(1, 2, 3, math.MaxInt64); !errors.Is(err, errInjected) {
		t.Fatalf("Entries on poisoned store = %v, want %v", err, errInjected)
	}
	if _, _, err := st.CellOf(1); !errors.Is(err, errInjected) {
		t.Fatalf("CellOf on poisoned store = %v, want %v", err, errInjected)
	}
	if _, _, err := st.FloorMeta(1); !errors.Is(err, errInjected) {
		t.Fatalf("FloorMeta on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Sealed(2); !errors.Is(err, errInjected) {
		t.Fatalf("Sealed on poisoned store = %v, want %v", err, errInjected)
	}
	if _, err := st.Streams(); !errors.Is(err, errInjected) {
		t.Fatalf("Streams on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.ScanLive(func(uint64, []Entry) error { return nil }); !errors.Is(err, errInjected) {
		t.Fatalf("ScanLive on poisoned store = %v, want %v", err, errInjected)
	}
	if _, _, err := st.ReclaimBlockers(nil); !errors.Is(err, errInjected) {
		t.Fatalf("ReclaimBlockers on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.SetFloor(1, 1, nil); !errors.Is(err, errInjected) {
		t.Fatalf("SetFloor(at floor) on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Install(1, 1, 3, nil); !errors.Is(err, errInjected) {
		t.Fatalf("Install(at floor) on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Seal(2); !errors.Is(err, errInjected) {
		t.Fatalf("Seal(already sealed) on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Remove(1); !errors.Is(err, errInjected) {
		t.Fatalf("Remove on poisoned store = %v, want %v", err, errInjected)
	}
	if err := st.Close(); !errors.Is(err, errInjected) {
		t.Fatalf("Close on poisoned store = %v, want %v", err, errInjected)
	}

	// Reopening after the transient fault clears proves the poisoned reads did
	// NOT mean data loss on disk: every acked durable record is intact.
	st2, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if first, err := st2.First(1); err != nil || first != 2 {
		t.Fatalf("reopened First(1) = (%d, %v), want 2", first, err)
	}
	last, err := st2.Last(1)
	if err != nil || (last != 2 && last != 3) {
		t.Fatalf("reopened Last(1) = (%d, %v), want 2 or 3 (in-flight write)", last, err)
	}
	ents, err := st2.Entries(1, 2, 3, math.MaxInt64)
	if err != nil || len(ents) != 1 || string(ents[0].Payload) != "bravo" {
		t.Fatalf("reopened Entries(1, 2, 3) = (%+v, %v), want bravo", ents, err)
	}
	meta, ok, err := st2.FloorMeta(1)
	if err != nil || !ok || string(meta) != "floor-1" {
		t.Fatalf("reopened FloorMeta(1) = (%q, %v, %v), want floor-1", meta, ok, err)
	}
	sealed, err := st2.Sealed(2)
	if err != nil || !sealed {
		t.Fatalf("reopened Sealed(2) = (%v, %v), want true", sealed, err)
	}
}

// REQ-wal-reads & REQ-wal-append: exhaustive bounds and contiguity matrix
// across never-written, populated, compacted, installed-empty, and removed
// streams.
func TestEntriesAndAppendBoundsMatrix(t *testing.T) {
	st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic, returned normally", name)
			}
		}()
		fn()
	}

	// Caller-local lo > hi ALWAYS panics regardless of stream state.
	for _, pair := range [][2]uint64{{1, 0}, {5, 4}, {math.MaxUint64, 0}, {math.MaxUint64, math.MaxUint64 - 1}} {
		mustPanic(fmt.Sprintf("empty stream lo=%d>hi=%d", pair[0], pair[1]), func() {
			_, _ = st.Entries(1, pair[0], pair[1], math.MaxInt64)
		})
	}

	// Never-written stream (floor=0, last=0): lo == 0 -> ErrCompacted; lo >= 1 -> ErrUnavailable.
	for _, hi := range []uint64{0, 1, 5} {
		if _, err := st.Entries(1, 0, hi, math.MaxInt64); !errors.Is(err, ErrCompacted) {
			t.Fatalf("empty Entries(0, %d) = %v, want ErrCompacted", hi, err)
		}
	}
	for _, pair := range [][2]uint64{{1, 1}, {1, 2}, {5, 10}, {1, math.MaxUint64}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("empty Entries(%d, %d) = %v, want ErrUnavailable", pair[0], pair[1], err)
		}
	}

	// Append index validation: zero index, non-contiguous, duplicate, descending.
	for _, bad := range [][]Entry{
		{ent(0, 1, []byte("zero"))},
		{ent(0, 1, nil), ent(1, 1, nil)},
		{ent(1, 1, nil), ent(3, 1, nil)},
		{ent(1, 1, nil), ent(1, 1, nil)},
		{ent(2, 1, nil), ent(1, 1, nil)},
	} {
		if err := st.Append(1, bad, cellOf(9, 9, 9), Durable); err == nil {
			t.Fatalf("Append(%+v) succeeded, want error", bad)
		}
		if _, ok, err := st.CellOf(1); err != nil || ok {
			t.Fatalf("rejected Append published phantom cell: ok=%v err=%v", ok, err)
		}
	}

	// Populate [1..7] and compact to floor=3.
	var seed []Entry
	for i := uint64(1); i <= 7; i++ {
		seed = append(seed, ent(i, 2, []byte{byte(i)}))
	}
	if err := st.Append(1, seed, cellOf(2, 1, 7), Durable); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := st.SetFloor(1, 3, []byte("m3")); err != nil {
		t.Fatalf("setfloor: %v", err)
	}

	// Compacted bounds (lo <= 3 -> ErrCompacted).
	for _, pair := range [][2]uint64{{0, 0}, {0, 8}, {3, 3}, {3, 5}, {3, 99}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrCompacted) {
			t.Fatalf("compacted Entries(%d, %d) = %v, want ErrCompacted", pair[0], pair[1], err)
		}
	}
	// Valid empty slices above floor up to last+1: [4,4) .. [8,8).
	for _, idx := range []uint64{4, 7, 8} {
		got, err := st.Entries(1, idx, idx, math.MaxInt64)
		if err != nil || len(got) != 0 {
			t.Fatalf("empty range Entries(%d, %d) = (%d, %v), want (0, nil)", idx, idx, len(got), err)
		}
	}
	// Past last+1 -> ErrUnavailable (never panics).
	for _, pair := range [][2]uint64{{4, 9}, {8, 9}, {9, 9}, {4, math.MaxUint64}, {math.MaxUint64, math.MaxUint64}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("past-last Entries(%d, %d) = %v, want ErrUnavailable", pair[0], pair[1], err)
		}
	}

	// Installed empty stream (floor=20, last=20).
	if err := st.Install(1, 20, 5, []byte("snap20")); err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := st.Entries(1, 20, 21, math.MaxInt64); !errors.Is(err, ErrCompacted) {
		t.Fatalf("installed floor Entries(20, 21) = %v, want ErrCompacted", err)
	}
	for _, pair := range [][2]uint64{{21, 21}, {21, 22}, {25, 30}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("installed empty Entries(%d, %d) = %v, want ErrUnavailable", pair[0], pair[1], err)
		}
	}
}

type hookReadFS struct {
	FS
	mu     sync.Mutex
	onRead func(name string, off int64)
}

func (h *hookReadFS) setOnRead(fn func(name string, off int64)) {
	h.mu.Lock()
	h.onRead = fn
	h.mu.Unlock()
}

func (h *hookReadFS) OpenRead(name string) (File, error) {
	f, err := h.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	return &hookReadFile{File: f, name: name, parent: h}, nil
}

type hookReadFile struct {
	File
	name   string
	parent *hookReadFS
}

func (f *hookReadFile) ReadAt(p []byte, off int64) (int, error) {
	f.parent.mu.Lock()
	fn := f.parent.onRead
	f.parent.mu.Unlock()
	if fn != nil {
		fn(f.name, off)
	}
	return f.File.ReadAt(p, off)
}

// REQ-wal-concurrency & REQ-wal-reads: a cold scan holding an open segment
// descriptor pins that segment against removeDeletable() rename/removal and
// pool recycling without blocking concurrent appends on other streams, while
// subsequent cold readers arriving after the fence receive ErrCompacted.
func TestColdReadPinnedAcrossConcurrentReclaimAndRecycle(t *testing.T) {
	dir := testStoreDir(t)
	hfs := &hookReadFS{FS: testFS()}
	st, err := Open(dir, Options{
		SegmentSize: 512,
		PoolDepth:   2,
		CacheBytes:  -1, // force every Entries call onto the cold segment path
		FS:          hfs,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Stream 1 writes [1..3] into segment 1; stream 2 rotates past segment 1.
	for i := uint64(1); i <= 3; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 64))}, nil, Durable); err != nil {
			t.Fatalf("append s1/%d: %v", i, err)
		}
	}
	// Keep stream 1 alive above segment 1 in segment 2 so SetFloor(1, 3) can
	// compact segment 1 completely.
	for i := uint64(1); i <= 6; i++ {
		if err := st.Append(2, []Entry{ent(i, 1, bytes.Repeat([]byte{0xaa}, 80))}, nil, Durable); err != nil {
			t.Fatalf("append s2/%d: %v", i, err)
		}
	}
	if err := st.Append(1, []Entry{ent(4, 1, bytes.Repeat([]byte{4}, 64))}, nil, Durable); err != nil {
		t.Fatalf("append s1/4: %v", err)
	}
	if err := st.SetFloor(2, 6, nil); err != nil {
		t.Fatalf("setfloor s2: %v", err)
	}

	segsBefore, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segsBefore)
	if len(segsBefore) < 2 {
		t.Fatalf("expected >= 2 segments, got %v", segsBefore)
	}
	seg1Base := filepath.Base(segsBefore[0])

	// Park the first cold reader inside ReadAt on segment 1. Use atomic CAS
	// rather than sync.Once so SetFloor's own epoch lookup on segment 1 passes
	// through without blocking behind the parked reader.
	readEntered := make(chan struct{})
	readRelease := make(chan struct{})
	var parked atomic.Bool
	hfs.setOnRead(func(name string, _ int64) {
		if filepath.Base(name) == seg1Base && parked.CompareAndSwap(false, true) {
			close(readEntered)
			<-readRelease
		}
	})

	type readRes struct {
		ents []Entry
		err  error
	}
	r1Done := make(chan readRes, 1)
	go func() {
		es, rerr := st.Entries(1, 1, 4, math.MaxInt64)
		r1Done <- readRes{ents: es, err: rerr}
	}()
	<-readEntered

	// Start SetFloor(1, 3): segment 1 is now deletable, so removeDeletable
	// fences segment 1 and waits on readPins without holding s.mu.
	floorDone := make(chan error, 1)
	go func() {
		floorDone <- st.SetFloor(1, 3, []byte("f3"))
	}()

	// Wait until segment 1 is fenced in readPins, proving SetFloor reached
	// fenceAndCheckDrained and parked in waitDrained.
	deadline := time.Now().Add(2 * time.Second)
	for {
		st.seg.readPins.mu.Lock()
		fenced := st.seg.readPins.minLiveSeq > 1
		st.seg.readPins.mu.Unlock()
		if fenced {
			break
		}
		if time.Now().After(deadline) {
			close(readRelease)
			t.Fatal("SetFloor did not fence segment 1")
		}
		time.Sleep(time.Millisecond)
	}

	// Segment 1 MUST still exist on disk while r1 holds its pin.
	if _, serr := os.Stat(segsBefore[0]); serr != nil {
		close(readRelease)
		t.Fatalf("segment 1 was renamed/removed while cold reader held pin: %v", serr)
	}

	// Live appends on stream 2 MUST NOT stall while removeDeletable drains r1.
	if err := st.Append(2, []Entry{ent(7, 1, []byte("unblocked"))}, nil, Durable); err != nil {
		close(readRelease)
		t.Fatalf("concurrent append blocked or failed during cold-read drain: %v", err)
	}

	// A new cold reader arriving after the fence gets ErrCompacted cleanly.
	if _, err := st.Entries(1, 1, 4, math.MaxInt64); !errors.Is(err, ErrCompacted) {
		close(readRelease)
		t.Fatalf("post-fence cold reader got %v, want ErrCompacted", err)
	}

	// Release r1: it completes with the intact pre-floor entries, and
	// SetFloor immediately finishes reclaiming segment 1 into the pool.
	hfs.setOnRead(nil)
	close(readRelease)

	res1 := <-r1Done
	if res1.err != nil || len(res1.ents) != 3 {
		t.Fatalf("pinned cold reader got (%d, %v), want 3 entries", len(res1.ents), res1.err)
	}
	for k, e := range res1.ents {
		if e.Index != uint64(k+1) || !bytes.Equal(e.Payload, bytes.Repeat([]byte{byte(k + 1)}, 64)) {
			t.Fatalf("pinned cold entry %d corrupted: %+v", k, e)
		}
	}
	if ferr := <-floorDone; ferr != nil {
		t.Fatalf("SetFloor failed: %v", ferr)
	}

	// Force rotations so the pooled segment 1 file is recycled and overwritten
	// under a new epoch; verify subsequent reads stay consistent.
	for i := uint64(8); i <= 20; i++ {
		if err := st.Append(2, []Entry{ent(i, 1, bytes.Repeat([]byte{0xbb}, 80))}, nil, Durable); err != nil {
			t.Fatalf("recycle append %d: %v", i, err)
		}
	}
	if st.Metrics().Recycles == 0 {
		t.Fatal("expected pooled segment to be recycled")
	}
	got4, err := st.Entries(1, 4, 5, math.MaxInt64)
	if err != nil || len(got4) != 1 || got4[0].Index != 4 {
		t.Fatalf("Entries(1, 4, 5) after recycle = (%+v, %v)", got4, err)
	}
}

// REQ-wal-rewind-authority & REQ-wal-concurrency: a hybrid read spanning a
// cold prefix [1..4] and a cached suffix [5..8] must never splice pre-rewind
// cold entries with post-rewind cached entries when a concurrent rewind
// replaces [4..7] inside entryCache mid-read.
func TestHybridColdToHotRewindNeverProducesChimera(t *testing.T) {
	dir := testStoreDir(t)
	hfs := &hookReadFS{FS: testFS()}
	// Each entry costs 21 + 200 + 96 = 317B. CacheBytes = 1300 holds 4 entries
	// (4 * 317 = 1268 <= 1300) AND admits the 4-entry rewind batch [4..7]
	// (1268 <= cacheAdmitLimit(1300) == 1300) so serveRange hits hot post-rewind
	// entries across the cold-to-hot seam.
	st, err := Open(dir, Options{
		SegmentSize: 64 << 10,
		CacheBytes:  1300,
		FS:          hfs,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	mkPayload := func(epoch, idx uint64) []byte {
		b := bytes.Repeat([]byte{byte(epoch)}, 200)
		binary.LittleEndian.PutUint64(b[0:8], epoch)
		binary.LittleEndian.PutUint64(b[8:16], idx)
		return b
	}
	for i := uint64(1); i <= 8; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, mkPayload(1, i))}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	wlo, whi, ok := st.ix.cache.window(1)
	if !ok || wlo != 5 || whi != 8 {
		t.Fatalf("unexpected cache window [%d, %d] ok=%v, want [5, 8]", wlo, whi, ok)
	}

	readEntered := make(chan struct{})
	readRelease := make(chan struct{})
	var parked atomic.Bool
	hfs.setOnRead(func(name string, _ int64) {
		if strings.HasSuffix(name, ".seg") && parked.CompareAndSwap(false, true) {
			close(readEntered)
			<-readRelease
		}
	})

	type res struct {
		ents []Entry
		err  error
	}
	done := make(chan res, 1)
	go func() {
		es, rerr := st.Entries(1, 1, 8, math.MaxInt64)
		done <- res{ents: es, err: rerr}
	}()
	<-readEntered

	// Rewind [4..7] at epoch 2 while the reader is mid-cold-scan on [1, 5).
	// The 4-entry batch fits within cacheAdmitLimit, keeping [4..7] hot.
	var rw []Entry
	for i := uint64(4); i <= 7; i++ {
		rw = append(rw, ent(i, 2, mkPayload(2, i)))
	}
	if err := st.Append(1, rw, cellOf(2, 1, 7), Durable); err != nil {
		close(readRelease)
		t.Fatalf("rewind: %v", err)
	}
	if rwLo, rwHi, rwOK := st.ix.cache.window(1); !rwOK || rwLo != 4 || rwHi != 7 {
		close(readRelease)
		t.Fatalf("post-rewind cache window = [%d, %d] ok=%v, want [4, 7] hot", rwLo, rwHi, rwOK)
	}

	hfs.setOnRead(nil)
	close(readRelease)

	got := <-done
	if got.err != nil || len(got.ents) != 7 {
		t.Fatalf("hybrid Entries = (%d, %v), want 7 entries", len(got.ents), got.err)
	}
	// Either pure pre-rewind (all epoch 1) or pure post-rewind (1..3 epoch 1,
	// 4..7 epoch 2). Splicing cold [1..4] with hot [5..7] leaves index 4 at
	// epoch 1 and index 7 at epoch 2.
	e4, e7 := got.ents[3].Epoch, got.ents[6].Epoch
	if e4 != e7 {
		t.Fatalf("non-linearizable epoch chimera: idx 4 has epoch %d while idx 7 has epoch %d", e4, e7)
	}
	for k, e := range got.ents {
		wantIdx := uint64(k + 1)
		wantEpoch := uint64(1)
		if e7 == 2 && wantIdx >= 4 {
			wantEpoch = 2
		}
		if e.Index != wantIdx || e.Epoch != wantEpoch || !bytes.Equal(e.Payload, mkPayload(wantEpoch, wantIdx)) {
			t.Fatalf("entry %d mismatch: got (idx=%d, epoch=%d)", k, e.Index, e.Epoch)
		}
	}
}

// REQ-wal-concurrency: same-stream multi-reader stress racing single-writer
// Append, rewind Append (shrinking and extending), SetFloor + pool recycle,
// Install, rejected ErrRecordTooLarge writes with poison-canary Cells, and
// Seal + Remove + recreate across cached, cold, and encrypted-hybrid stores.
func TestSameStreamConcurrentLinearizability(t *testing.T) {
	const canaryWord = uint64(0xdeadbeefcafebabe)

	encodePayload := func(life, epoch, idx uint64, extra int) []byte {
		b := make([]byte, 24+extra)
		binary.LittleEndian.PutUint64(b[0:8], life)
		binary.LittleEndian.PutUint64(b[8:16], epoch)
		binary.LittleEndian.PutUint64(b[16:24], idx)
		return b
	}

	for _, cfg := range []struct {
		name       string
		cacheBytes int64
		key        *[32]byte
	}{
		{name: "cached", cacheBytes: 64 << 10, key: nil},
		{name: "cold", cacheBytes: -1, key: nil},
		{name: "encrypted-hybrid", cacheBytes: 768, key: testEncKey(0x42)},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(dir, testOptions(Options{
				SegmentSize:   1024,
				PoolDepth:     2,
				CacheBytes:    cfg.cacheBytes,
				EncryptionKey: cfg.key,
			}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = st.Close() }()

			stop := make(chan struct{})
			var readerWG sync.WaitGroup
			errCh := make(chan error, 16)
			reportErr := func(err error) {
				select {
				case errCh <- err:
				default:
				}
			}

			// Background filler stream 2 churns segments and pool recycling.
			var fillerWG sync.WaitGroup
			fillerWG.Add(1)
			go func() {
				defer fillerWG.Done()
				idx := uint64(1)
				pay := bytes.Repeat([]byte{0x5a}, 120)
				for {
					select {
					case <-stop:
						return
					default:
					}
					if err := st.Append(2, []Entry{ent(idx, 1, pay)}, nil, Durable); err != nil {
						reportErr(fmt.Errorf("filler append: %w", err))
						return
					}
					if idx > 4 && idx%4 == 0 {
						if err := st.SetFloor(2, idx-2, nil); err != nil && !errors.Is(err, ErrCompacted) {
							reportErr(fmt.Errorf("filler floor: %w", err))
							return
						}
					}
					idx++
				}
			}()

			// Four concurrent same-stream readers on stream 1.
			for r := 0; r < 4; r++ {
				readerWG.Add(1)
				go func(rid int) {
					defer readerWG.Done()
					defer func() {
						if p := recover(); p != nil {
							reportErr(fmt.Errorf("reader %d panicked: %v", rid, p))
						}
					}()
					var iter int
					for {
						select {
						case <-stop:
							return
						default:
						}
						iter++
						if rid == 0 && iter%8 == 0 {
							var (
								s1Life  uint64
								s1Epoch uint64
								prevIdx = map[uint64]uint64{}
							)
							if slErr := st.ScanLive(func(stream uint64, ents []Entry) error {
								for _, e := range ents {
									if p, ok := prevIdx[stream]; ok && e.Index != p+1 {
										return fmt.Errorf("ScanLive stream %d non-contiguous %d -> %d", stream, p, e.Index)
									}
									prevIdx[stream] = e.Index
									if stream == 1 {
										if len(e.Payload) < 24 {
											return fmt.Errorf("ScanLive s1 short payload %d", len(e.Payload))
										}
										pLife := binary.LittleEndian.Uint64(e.Payload[0:8])
										pEpoch := binary.LittleEndian.Uint64(e.Payload[8:16])
										pIdx := binary.LittleEndian.Uint64(e.Payload[16:24])
										if s1Life == 0 {
											s1Life = pLife
										} else if pLife != s1Life {
											return fmt.Errorf("ScanLive spliced stream lives: %d vs %d", s1Life, pLife)
										}
										if pEpoch != e.Epoch || pIdx != e.Index || e.Epoch < s1Epoch {
											return fmt.Errorf("ScanLive s1 corrupt/regressed entry %+v", e)
										}
										s1Epoch = e.Epoch
									}
								}
								return nil
							}); slErr != nil {
								reportErr(slErr)
								return
							}
						}
						cell, cok, cerr := st.CellOf(1)
						if cerr != nil {
							reportErr(fmt.Errorf("CellOf: %w", cerr))
							return
						}
						if cok && cell.Words[0] == canaryWord {
							reportErr(fmt.Errorf("CellOf observed unpersisted canary cell %+v", cell))
							return
						}
						if _, _, fmErr := st.FloorMeta(1); fmErr != nil {
							reportErr(fmt.Errorf("FloorMeta: %w", fmErr))
							return
						}
						if _, sErr := st.Sealed(1); sErr != nil {
							reportErr(fmt.Errorf("Sealed: %w", sErr))
							return
						}
						if sList, stErr := st.Streams(); stErr != nil {
							reportErr(fmt.Errorf("Streams: %w", stErr))
							return
						} else if !slices.IsSorted(sList) || slices.Contains(sList, 999) {
							reportErr(fmt.Errorf("invalid Streams snapshot: %v", sList))
							return
						}
						if blk, sCnt, rbErr := st.ReclaimBlockers(nil); rbErr != nil {
							reportErr(fmt.Errorf("ReclaimBlockers: %w", rbErr))
							return
						} else if !slices.IsSorted(blk) || (sCnt == 0 && len(blk) != 0) {
							reportErr(fmt.Errorf("invalid ReclaimBlockers snapshot: (%v, %d)", blk, sCnt))
							return
						}
						first, fErr := st.First(1)
						if fErr != nil {
							reportErr(fmt.Errorf("First: %w", fErr))
							return
						}
						last, lErr := st.Last(1)
						if lErr != nil {
							reportErr(fmt.Errorf("Last: %w", lErr))
							return
						}
						// Deliberately probe using potentially-stale (first, last+1)
						// snapshots across concurrent rewinds, compactions, and removals.
						hi := last + 1
						if hi < first {
							hi = first
						}
						ents, eErr := st.Entries(1, first, hi, 4<<10)
						if eErr != nil {
							if !errors.Is(eErr, ErrCompacted) && !errors.Is(eErr, ErrUnavailable) {
								reportErr(fmt.Errorf("Entries(%d, %d) unexpected error: %w", first, hi, eErr))
								return
							}
						} else if len(ents) > 0 {
							life0 := binary.LittleEndian.Uint64(ents[0].Payload[0:8])
							var prevEpoch uint64
							for k, e := range ents {
								wantIdx := first + uint64(k)
								if e.Index != wantIdx {
									reportErr(fmt.Errorf("non-contiguous Entries[%d].Index=%d want %d", k, e.Index, wantIdx))
									return
								}
								if len(e.Payload) < 24 {
									reportErr(fmt.Errorf("short payload len=%d", len(e.Payload)))
									return
								}
								pLife := binary.LittleEndian.Uint64(e.Payload[0:8])
								pEpoch := binary.LittleEndian.Uint64(e.Payload[8:16])
								pIdx := binary.LittleEndian.Uint64(e.Payload[16:24])
								if pLife != life0 {
									reportErr(fmt.Errorf("Entries spliced across stream lives: %d vs %d", life0, pLife))
									return
								}
								if pEpoch != e.Epoch || pIdx != e.Index {
									reportErr(fmt.Errorf("corrupt entry payload (%d,%d) vs header (%d,%d)", pEpoch, pIdx, e.Epoch, e.Index))
									return
								}
								// Epochs within any linearizable life history are non-decreasing
								// with index because rewinds strictly bump epoch and replace the suffix.
								if e.Epoch < prevEpoch {
									reportErr(fmt.Errorf("epoch regression inside Entries slice at idx %d: %d < %d", e.Index, e.Epoch, prevEpoch))
									return
								}
								prevEpoch = e.Epoch
							}
						}
						if last >= first {
							mid := first + (last-first)/2
							if _, epErr := st.Epoch(1, mid); epErr != nil &&
								!errors.Is(epErr, ErrCompacted) && !errors.Is(epErr, ErrUnavailable) {
								reportErr(fmt.Errorf("Epoch(%d) unexpected error: %w", mid, epErr))
								return
							}
						}
					}
				}(r)
			}

			// Single-writer lifecycle on stream 1 across 6 stream lives.
			canaryCell := &Cell{Words: [5]uint64{canaryWord, 1, 2, 3, 4}}
			for life := uint64(1); life <= 6; life++ {
				epoch := uint64(1)
				var floor, last uint64
				if life%2 == 0 {
					// Start even lives via Install.
					if err := st.Install(1, 5, epoch, []byte(fmt.Sprintf("inst-%d", life))); err != nil {
						t.Fatalf("life %d install: %v", life, err)
					}
					floor, last = 5, 5
				}
				for step := 0; step < 24; step++ {
					// Interleave an oversized rejected append carrying canaryCell:
					// must return ErrRecordTooLarge and never expose canaryCell.
					if step%5 == 0 {
						oversized := []Entry{ent(last+1, epoch, make([]byte, 2048))}
						if err := st.Append(1, oversized, canaryCell, Durable); !errors.Is(err, ErrRecordTooLarge) {
							t.Fatalf("oversized append = %v, want ErrRecordTooLarge", err)
						}
					}
					// Every 4th step with >= 3 live entries performs an epoch-bumping
					// rewind (alternating between shrinking last and extending last).
					if step%4 == 3 && last >= floor+3 {
						epoch++
						rwStart := floor + 2
						rwCount := 1 // shrinks last!
						if step%8 == 7 {
							rwCount = int(last-rwStart) + 3 // extends last!
						}
						rw := make([]Entry, rwCount)
						for j := 0; j < rwCount; j++ {
							idx := rwStart + uint64(j)
							rw[j] = ent(idx, epoch, encodePayload(life, epoch, idx, 32))
						}
						newLast := rw[len(rw)-1].Index
						c := &Cell{Words: [5]uint64{life, epoch, newLast}}
						if err := st.Append(1, rw, c, Durable); err != nil {
							t.Fatalf("life %d rewind: %v", life, err)
						}
						last = newLast
						continue
					}
					// Normal batch append (2 entries).
					batch := []Entry{
						ent(last+1, epoch, encodePayload(life, epoch, last+1, 40)),
						ent(last+2, epoch, encodePayload(life, epoch, last+2, 40)),
					}
					last += 2
					c := &Cell{Words: [5]uint64{life, epoch, last}}
					if err := st.Append(1, batch, c, Durable); err != nil {
						t.Fatalf("life %d append: %v", life, err)
					}
					if last >= floor+6 {
						floor += 3
						if err := st.SetFloor(1, floor, []byte(fmt.Sprintf("f-%d-%d", life, floor))); err != nil {
							t.Fatalf("life %d setfloor: %v", life, err)
						}
					}
				}
				if err := st.Seal(1); err != nil {
					t.Fatalf("life %d seal: %v", life, err)
				}
				if err := st.Remove(1); err != nil {
					t.Fatalf("life %d remove: %v", life, err)
				}
			}

			close(stop)
			fillerWG.Wait()
			readerWG.Wait()
			select {
			case rerr := <-errCh:
				t.Fatal(rerr)
			default:
			}
		})
	}
}

// REQ-wal-record-size: exact framing ceiling across Append, AppendAsync,
// SetFloor, and Install, unencrypted and encrypted, with and without Cell,
// on both fresh and partially-filled segments, plus u32 overflow bounds.
func TestRecordTooLargeBoundaries(t *testing.T) {
	// 1. Pure wire-length arithmetic at u32 frame ceiling without 4 GiB allocs.
	const maxBody = int64(math.MaxUint32)
	if wl, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen), false); !ok || wl != maxFrameWireLen {
		t.Fatalf("exact max unencrypted floorWireLen = (%d, %v), want (%d, true)", wl, ok, maxFrameWireLen)
	}
	if _, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen)+1, false); ok {
		t.Fatal("floorWireLen accepted payload exceeding math.MaxUint32")
	}
	if wl, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen-xaesOverhead), true); !ok || wl != maxFrameWireLen {
		t.Fatalf("exact max encrypted floorWireLen = (%d, %v), want (%d, true)", wl, ok, maxFrameWireLen)
	}
	if _, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen-xaesOverhead)+1, true); ok {
		t.Fatal("encrypted floorWireLen accepted ciphertext exceeding math.MaxUint32")
	}

	// 2. End-to-end Store boundary matrix on SegmentSize = 1024 (maxWire = 960).
	const segSize = 1024
	const maxWire = segSize - headerLen // 960

	for _, enc := range []struct {
		name string
		key  *[32]byte
		over int
	}{
		{name: "plain", key: nil, over: 0},
		{name: "encrypted", key: testEncKey(0x77), over: xaesOverhead},
	} {
		for _, withCell := range []bool{false, true} {
			cellExtra := 0
			var cell *Cell
			if withCell {
				cellExtra = cellBlockLen
				cell = &Cell{Words: [5]uint64{10, 20, 30, 40, 50}}
			}
			t.Run(fmt.Sprintf("%s/cell=%v", enc.name, withCell), func(t *testing.T) {
				dir := testStoreDir(t)
				st, err := Open(dir, testOptions(Options{
					SegmentSize:   segSize,
					EncryptionKey: enc.key,
				}))
				if err != nil {
					t.Fatalf("open: %v", err)
				}

				// Seed a small entry + initial cell so s.size > headerLen: an
				// oversized rejection MUST NOT rotate the partially-filled segment
				// or overwrite the committed cell!
				seedCell := &Cell{Words: [5]uint64{1, 1, 1, 1, 1}}
				if err := st.Append(1, []Entry{ent(1, 1, []byte("seed"))}, seedCell, Durable); err != nil {
					t.Fatalf("seed: %v", err)
				}
				rotBefore := st.Metrics().Rotations
				revBefore := st.cl.nextRev[1]

				// Exact single-entry payload budget:
				// maxWire - (12 frame + 14 appendHdr + cellExtra + 21 entHdr + enc.over)
				exactAppendPayload := maxWire - (recHdrLen + appendPayloadHeaderLen + cellExtra + entHeaderLen + enc.over)

				// +1 byte over budget -> ErrRecordTooLarge on both Append and AppendAsync.
				badCell := &Cell{Words: [5]uint64{99, 99, 99, 99, 99}}
				useBadCell := cell
				if withCell {
					useBadCell = badCell
				}
				if err := st.Append(1, []Entry{ent(2, 1, make([]byte, exactAppendPayload+1))}, useBadCell, Durable); !errors.Is(err, ErrRecordTooLarge) {
					t.Fatalf("Append(+1B) = %v, want ErrRecordTooLarge", err)
				}
				if _, done, err := st.AppendAsync(1, []Entry{ent(2, 1, make([]byte, exactAppendPayload+1))}, useBadCell, Durable); !errors.Is(err, ErrRecordTooLarge) || done != nil {
					t.Fatalf("AppendAsync(+1B) = (done=%v, err=%v), want (nil, ErrRecordTooLarge)", done, err)
				}
				if st.Poisoned() {
					t.Fatal("ErrRecordTooLarge poisoned the store")
				}
				if gotRot := st.Metrics().Rotations; gotRot != rotBefore {
					t.Fatalf("ErrRecordTooLarge rotated segment: %d -> %d", rotBefore, gotRot)
				}
				if gotRev := st.cl.nextRev[1]; gotRev != revBefore {
					t.Fatalf("ErrRecordTooLarge advanced cell nextRev: %d -> %d", revBefore, gotRev)
				}
				if gotCell, ok, err := st.CellOf(1); err != nil || !ok || gotCell != *seedCell {
					t.Fatalf("CellOf after rejection = (%+v, %v, %v), want %+v", gotCell, ok, err, *seedCell)
				}

				// Exact budget -> rotates cleanly into a fresh segment and fills it to SegmentSize!
				exactBytes := bytes.Repeat([]byte{0xab}, exactAppendPayload)
				if err := st.Append(1, []Entry{ent(2, 1, exactBytes)}, cell, Durable); err != nil {
					t.Fatalf("Append(exact=%d) failed: %v", exactAppendPayload, err)
				}

				// SetFloor & Install exact vs +1B meta ceiling:
				// maxWire - (12 frame + 29 floorHdr + enc.over)
				exactMetaLen := maxWire - (recHdrLen + floorPayloadHeaderLen + enc.over)
				if err := st.SetFloor(1, 1, make([]byte, exactMetaLen+1)); !errors.Is(err, ErrRecordTooLarge) {
					t.Fatalf("SetFloor(+1B) = %v, want ErrRecordTooLarge", err)
				}
				if first, _ := st.First(1); first != 1 {
					t.Fatalf("rejected SetFloor advanced First to %d", first)
				}
				if err := st.SetFloor(1, 1, bytes.Repeat([]byte{0xcd}, exactMetaLen)); err != nil {
					t.Fatalf("SetFloor(exact=%d) failed: %v", exactMetaLen, err)
				}

				if err := st.Install(2, 10, 2, make([]byte, exactMetaLen+1)); !errors.Is(err, ErrRecordTooLarge) {
					t.Fatalf("Install(+1B) = %v, want ErrRecordTooLarge", err)
				}
				if last2, _ := st.Last(2); last2 != 0 {
					t.Fatalf("rejected Install mutated stream 2 Last=%d", last2)
				}
				if err := st.Install(2, 10, 2, bytes.Repeat([]byte{0xef}, exactMetaLen)); err != nil {
					t.Fatalf("Install(exact=%d) failed: %v", exactMetaLen, err)
				}

				// Verify no .seg file exceeded SegmentSize (REQ-wal-prealloc),
				// Scrub passes clean, and Open replays every exact-ceiling record.
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				for _, sp := range segs {
					fi, serr := os.Stat(sp)
					if serr != nil {
						t.Fatal(serr)
					}
					if fi.Size() != segSize {
						t.Fatalf("segment %s size = %d, want exact preallocated %d", sp, fi.Size(), segSize)
					}
				}
				if rep, serr := st.Scrub(); serr != nil || len(rep.Findings) != 0 {
					t.Fatalf("Scrub = (%+v, %v)", rep, serr)
				}
				if err := st.Close(); err != nil {
					t.Fatalf("close: %v", err)
				}
				st2, err := Open(dir, testOptions(Options{
					SegmentSize:   segSize,
					CacheBytes:    -1,
					EncryptionKey: enc.key,
				}))
				if err != nil {
					t.Fatalf("reopen: %v", err)
				}
				defer func() { _ = st2.Close() }()
				ents, err := st2.Entries(1, 2, 3, math.MaxInt64)
				if err != nil || len(ents) != 1 || !bytes.Equal(ents[0].Payload, exactBytes) {
					t.Fatalf("reopened exact entry mismatch: err=%v len=%d", err, len(ents))
				}
				fm, ok, err := st2.FloorMeta(2)
				if err != nil || !ok || len(fm) != exactMetaLen {
					t.Fatalf("reopened exact Install meta len=%d ok=%v err=%v, want %d", len(fm), ok, err, exactMetaLen)
				}
			})
		}
	}
}

// Multi-chunk streaming walkSealed and scanFinal (>16 MiB records and segments
// across >5 4 MiB chunks), 16 MiB Scrub buffer retention cap, 1 MiB s.scratch
// retention cap after multi-MB writes, and peer-stream cache preservation
// under both moderate (admitLimit < cost <= budget) and >budget batch bypasses.
func TestStreamingLargeSegmentCapsAndCacheAdmissionBypass(t *testing.T) {
	for _, encKey := range []*[32]byte{nil, testEncKey(0x3c)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			const (
				segSize    = 24 << 20 // > maxRetainedScanBuf (16 MiB)
				cacheBytes = 1 << 20  // admitLimit = 128 KiB
				midSize    = 256 << 10
				bigSize    = 2 << 20  // > maxRetainedScratch (1 MiB) and > cacheBytes (1 MiB)
				hugeSize   = 18 << 20 // > maxRetainedScanBuf (16 MiB) and > replayChunk (4 MiB)
			)
			opts := testOptions(Options{
				SegmentSize:   segSize,
				CacheBytes:    cacheBytes,
				EncryptionKey: encKey,
			})
			st, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			// 1. Seed peer stream 1 with hot small entries in entryCache.
			for i := uint64(1); i <= 16; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 256))}, nil, Durable); err != nil {
					t.Fatalf("seed s1/%d: %v", i, err)
				}
			}
			if err := st.Append(2, []Entry{ent(1, 1, []byte("small-head"))}, nil, Durable); err != nil {
				t.Fatalf("s2 head: %v", err)
			}
			// Exercise admitLimit < batchCost <= budget (256 KiB in 1 MiB cache):
			// without the budget/8 guard this fits inside budget and evicts peers.
			midBuf := bytes.Repeat([]byte{0x5c}, midSize)
			if err := st.Append(2, []Entry{ent(2, 1, midBuf)}, nil, Durable); err != nil {
				t.Fatalf("s2 mid: %v", err)
			}
			if _, _, ok := st.ix.cache.window(2); ok {
				t.Fatal("stream 2 cache window remained populated after >admitLimit batch")
			}
			scansMid := st.Metrics().ColdScans
			if s1Mid, merr := st.Entries(1, 1, 17, math.MaxInt64); merr != nil || len(s1Mid) != 16 || st.Metrics().ColdScans != scansMid {
				t.Fatalf("256 KiB batch evicted peer stream 1 (err=%v len=%d coldDelta=%d)", merr, len(s1Mid), st.Metrics().ColdScans-scansMid)
			}

			// Append 10 x 2 MiB batches (~20.25 MiB in segment 1), then an 18 MiB
			// single record (rotates into segment 2), then a second 18 MiB single
			// record (rotates into active segment 3, sealing segment 2 with an
			// >16 MiB single record!).
			bigBuf := make([]byte, bigSize)
			for i := range bigBuf {
				bigBuf[i] = byte(i*29 + 7)
			}
			for idx := uint64(3); idx <= 12; idx++ {
				binary.LittleEndian.PutUint64(bigBuf[0:8], idx)
				if err := st.Append(2, []Entry{ent(idx, 1, bigBuf)}, nil, Durable); err != nil {
					t.Fatalf("s2 big %d: %v", idx, err)
				}
			}
			hugeBuf := make([]byte, hugeSize)
			for i := range hugeBuf {
				hugeBuf[i] = byte(i*13 + 3)
			}
			for _, idx := range []uint64{13, 14} {
				binary.LittleEndian.PutUint64(hugeBuf[0:8], idx)
				if err := st.Append(2, []Entry{ent(idx, 1, hugeBuf)}, nil, Durable); err != nil {
					t.Fatalf("s2 huge %d: %v", idx, err)
				}
			}

			// Verify s.scratch did NOT retain the multi-MiB transient frame buffer!
			st.seg.mu.Lock()
			scratchCap := cap(st.seg.scratch)
			sealedCount := len(st.seg.sealed)
			st.seg.mu.Unlock()
			if scratchCap > maxRetainedScratch {
				t.Fatalf("s.scratch retained %d bytes > maxRetainedScratch (%d)", scratchCap, maxRetainedScratch)
			}
			if sealedCount < 2 {
				t.Fatalf("expected >= 2 sealed 24 MiB segments, got %d", sealedCount)
			}

			// Verify peer stream 1's hot tail was NOT evicted by stream 2's multi-MiB writes!
			scansBefore := st.Metrics().ColdScans
			s1Ents, err := st.Entries(1, 1, 17, math.MaxInt64)
			if err != nil || len(s1Ents) != 16 {
				t.Fatalf("Entries(1) = (%d, %v), want 16", len(s1Ents), err)
			}
			if gotScans := st.Metrics().ColdScans; gotScans != scansBefore {
				t.Fatalf("peer stream 1 went cold (%d scans): oversized batches on stream 2 wiped peer cache", gotScans-scansBefore)
			}

			// Append a small tail entry on stream 2 in active segment 3: must start
			// a fresh contiguous cached suffix [15, 15] while [1..14] stay cold.
			if err := st.Append(2, []Entry{ent(15, 1, []byte("small-tail"))}, nil, Durable); err != nil {
				t.Fatalf("s2 tail: %v", err)
			}
			if wlo, whi, ok := st.ix.cache.window(2); !ok || wlo != 15 || whi != 15 {
				t.Fatalf("stream 2 cache window = [%d, %d] ok=%v, want [15, 15]", wlo, whi, ok)
			}

			// 2. Scrub the sealed segments (including segment 2's 18 MiB single
			// record, which forces walkSealed's work buffer > maxRetainedScanBuf):
			// must stream cleanly AND drop the >16 MiB buffer rather than retaining
			// it in st.scrubBuf.
			rep, err := st.Scrub()
			if err != nil || rep.Segments < 2 || rep.Bytes < 38<<20 || len(rep.Findings) != 0 {
				t.Fatalf("Scrub = (%+v, %v), want >= 38 MiB across >= 2 segments clean", rep, err)
			}
			st.scrubMu.Lock()
			scrubCap := cap(st.scrubBuf)
			st.scrubMu.Unlock()
			if scrubCap > maxRetainedScanBuf {
				t.Fatalf("st.scrubBuf retained %d bytes > maxRetainedScanBuf (%d)", scrubCap, maxRetainedScanBuf)
			}

			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			// 3. Reopen: parallel streaming walkSealed + scanFinal (including
			// active segment 3's 18 MiB single record > replayChunk) + admitLimit bypass.
			st2, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			if wlo, whi, ok := st2.ix.cache.window(2); !ok || wlo != 15 || whi != 15 {
				_ = st2.Close()
				t.Fatalf("reopened stream 2 cache window = [%d, %d] ok=%v, want [15, 15]", wlo, whi, ok)
			}
			all2, err := st2.Entries(2, 1, 16, math.MaxInt64)
			if err != nil || len(all2) != 15 {
				_ = st2.Close()
				t.Fatalf("reopened Entries(2, 1, 16) = (%d, %v), want 15", len(all2), err)
			}
			if string(all2[0].Payload) != "small-head" || !bytes.Equal(all2[1].Payload, midBuf) || string(all2[14].Payload) != "small-tail" {
				_ = st2.Close()
				t.Fatal("head/mid/tail mismatch after multi-chunk replay")
			}
			for idx := uint64(3); idx <= 12; idx++ {
				binary.LittleEndian.PutUint64(bigBuf[0:8], idx)
				if !bytes.Equal(all2[idx-1].Payload, bigBuf) {
					_ = st2.Close()
					t.Fatalf("entry %d 2 MiB payload mismatch after multi-chunk replay", idx)
				}
			}
			for _, idx := range []uint64{13, 14} {
				binary.LittleEndian.PutUint64(hugeBuf[0:8], idx)
				if !bytes.Equal(all2[idx-1].Payload, hugeBuf) {
					_ = st2.Close()
					t.Fatalf("entry %d 18 MiB payload mismatch after replay", idx)
				}
			}
			if err := st2.Close(); err != nil {
				t.Fatalf("close 2: %v", err)
			}

			// 4. Corrupt a byte deep inside chunk 3 (~10 MiB offset) of sealed segment 1:
			// streaming walkSealed must refuse Open!
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			f, err := os.OpenFile(segs[0], os.O_RDWR, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			corruptOff := int64(10 << 20)
			var one [1]byte
			if _, err := f.ReadAt(one[:], corruptOff); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			one[0] ^= 0xff
			if _, err := f.WriteAt(one[:], corruptOff); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			_ = f.Close()
			if _, err := Open(dir, opts); err == nil {
				t.Fatal("streaming walkSealed accepted corruption at 10 MiB offset")
			}
		})
	}
}

// REQ-wal-install & REQ-wal-reclaim-safety: replay of an Install record on
// stream g != 0 must attribute segment metadata to r.stream (not stream 0),
// neither wedging prefix reclamation after stream g moves its pin nor allowing
// Remove(0) to reclaim a segment that still holds stream g's authoritative Install.
func TestInstallReopenReclamationAndZeroTombstone(t *testing.T) {
	t.Run("no-wedge-after-pin-advance", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: 1024})
		st, err := Open(dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if err := st.Install(7, 10, 1, []byte("m7-seg1")); err != nil {
			t.Fatalf("install s7: %v", err)
		}
		// Fill past segment 1 on stream 8 so segment 1 seals.
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(8, []Entry{ent(i, 1, make([]byte, 200))}, nil, Durable); err != nil {
				t.Fatalf("fill s8: %v", err)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		st, err = Open(dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st.Close() }()

		// Move stream 7's install pin to the active segment and compact stream 8:
		// segment 1 must reclaim cleanly without wedging on phantom stream 0.
		if err := st.Install(7, 20, 2, []byte("m7-active")); err != nil {
			t.Fatalf("install2 s7: %v", err)
		}
		if err := st.SetFloor(8, 6, nil); err != nil {
			t.Fatalf("setfloor s8: %v", err)
		}
		st.seg.mu.Lock()
		remSealed := len(st.seg.sealed)
		st.seg.mu.Unlock()
		if remSealed != 0 {
			t.Fatalf("sealed segments remaining = %d, want 0 (phantom stream-0 install pin wedged reclamation)", remSealed)
		}
	})

	t.Run("remove-stream-zero-preserves-live-install", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: 1024, PoolDepth: -1})
		st, err := Open(dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if err := st.Append(0, []Entry{ent(1, 1, []byte("s0"))}, nil, Durable); err != nil {
			t.Fatalf("append s0: %v", err)
		}
		if err := st.Install(7, 10, 3, []byte("m7-authoritative")); err != nil {
			t.Fatalf("install s7: %v", err)
		}
		// Rotate past segment 1 using stream 8.
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(8, []Entry{ent(i, 1, make([]byte, 200))}, nil, Durable); err != nil {
				t.Fatalf("fill s8: %v", err)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		st, err = Open(dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}

		// Append index 11 on stream 7 in the active segment, then tombstone
		// stream 0 and compact stream 8. Stream 7's Install in segment 1 must
		// remain protected (or refreshed before deletion) so reopen succeeds!
		if err := st.Append(7, []Entry{ent(11, 3, []byte("after-install"))}, nil, Durable); err != nil {
			_ = st.Close()
			t.Fatalf("append s7/11: %v", err)
		}
		if err := st.Remove(0); err != nil {
			_ = st.Close()
			t.Fatalf("remove s0: %v", err)
		}
		if err := st.SetFloor(8, 6, nil); err != nil {
			_ = st.Close()
			t.Fatalf("setfloor s8: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close 2: %v", err)
		}

		st2, err := Open(dir, opts)
		if err != nil {
			t.Fatalf("reopen after Remove(0) failed (lost Install record): %v", err)
		}
		defer func() { _ = st2.Close() }()
		if first, ferr := st2.First(7); ferr != nil || first != 11 {
			t.Fatalf("First(7) = (%d, %v), want 11", first, ferr)
		}
		if fm, ok, merr := st2.FloorMeta(7); merr != nil || !ok || string(fm) != "m7-authoritative" {
			t.Fatalf("FloorMeta(7) = (%q, %v, %v), want m7-authoritative", fm, ok, merr)
		}
		if ents, eerr := st2.Entries(7, 11, 12, math.MaxInt64); eerr != nil || len(ents) != 1 || string(ents[0].Payload) != "after-install" {
			t.Fatalf("Entries(7, 11, 12) = (%+v, %v)", ents, eerr)
		}
	})
}

// REQ-wal-reads & REQ-wal-concurrency: when a cold read's target segment is
// fenced just before ix updates, retrying from authoritative ix state must
// never return false ErrCompacted on Epoch(stream, floor) or across
// Remove -> tomb-segment reclaim -> stream recreation.
func TestColdReadPinFenceRetriesLinearizably(t *testing.T) {
	t.Run("epoch-at-floor-never-compacted", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(dir, testOptions(Options{
			SegmentSize: 512,
			CacheBytes:  -1,
		}))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		const steps = 40
		for i := uint64(1); i <= steps+4; i++ {
			if err := st.Append(1, []Entry{ent(i, 7, bytes.Repeat([]byte{byte(i)}, 120))}, nil, Durable); err != nil {
				t.Fatalf("seed %d: %v", i, err)
			}
		}

		errCh := make(chan error, 8)
		var wg sync.WaitGroup
		var target atomic.Uint64
		target.Store(1)
		stop := make(chan struct{})

		for r := 0; r < 4; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					k := target.Load()
					ep, eerr := st.Epoch(1, k)
					if eerr != nil || ep != 7 {
						select {
						case errCh <- fmt.Errorf("Epoch(1, %d) = (%d, %v), want (7, nil)", k, ep, eerr):
						default:
						}
						return
					}
				}
			}()
		}

		for k := uint64(1); k <= steps; k++ {
			target.Store(k)
			runtime.Gosched()
			// Raise floor to k, making k == floor (Epoch(1, k) remains valid!).
			if err := st.SetFloor(1, k, []byte("m")); err != nil {
				close(stop)
				wg.Wait()
				t.Fatalf("SetFloor(%d): %v", k, err)
			}
		}
		close(stop)
		wg.Wait()
		select {
		case rerr := <-errCh:
			t.Fatal(rerr)
		default:
		}
	})

	t.Run("remove-reclaim-recreate-never-compacted", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(dir, testOptions(Options{
			SegmentSize: 512,
			CacheBytes:  -1,
		}))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		stop := make(chan struct{})
		errCh := make(chan error, 8)
		var wg sync.WaitGroup

		// Stream 1 NEVER calls SetFloor or Install (floor == 0 throughout every
		// life), so neither Epoch(1, 1) nor Entries(1, 1, 2) may EVER return ErrCompacted!
		for r := 0; r < 4; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, eerr := st.Epoch(1, 1); errors.Is(eerr, ErrCompacted) {
						select {
						case errCh <- fmt.Errorf("Epoch(1, 1) returned false ErrCompacted on uncompacted stream"):
						default:
						}
						return
					}
					if _, rerr := st.Entries(1, 1, 2, 1024); errors.Is(rerr, ErrCompacted) {
						select {
						case errCh <- fmt.Errorf("Entries(1, 1, 2) returned false ErrCompacted on uncompacted stream"):
						default:
						}
						return
					}
				}
			}()
		}

		s2Idx := uint64(1)
		for life := 0; life < 25; life++ {
			for i := uint64(1); i <= 3; i++ {
				if err := st.Append(1, []Entry{ent(i, uint64(life+1), bytes.Repeat([]byte{0x33}, 120))}, nil, Durable); err != nil {
					close(stop)
					wg.Wait()
					t.Fatalf("append s1: %v", err)
				}
			}
			// Rotate via stream 2 so stream 1's segment seals.
			for j := 0; j < 4; j++ {
				if err := st.Append(2, []Entry{ent(s2Idx, 1, bytes.Repeat([]byte{0x44}, 120))}, nil, Durable); err != nil {
					close(stop)
					wg.Wait()
					t.Fatalf("append s2: %v", err)
				}
				s2Idx++
			}
			if err := st.SetFloor(2, s2Idx-1, nil); err != nil {
				close(stop)
				wg.Wait()
				t.Fatalf("floor s2: %v", err)
			}
			if err := st.Remove(1); err != nil {
				close(stop)
				wg.Wait()
				t.Fatalf("remove s1: %v", err)
			}
			// Rotate and reclaim the tombstone segment too so s.streams[1] clears.
			for j := 0; j < 4; j++ {
				if err := st.Append(2, []Entry{ent(s2Idx, 1, bytes.Repeat([]byte{0x55}, 120))}, nil, Durable); err != nil {
					close(stop)
					wg.Wait()
					t.Fatalf("append2 s2: %v", err)
				}
				s2Idx++
			}
			if err := st.SetFloor(2, s2Idx-1, nil); err != nil {
				close(stop)
				wg.Wait()
				t.Fatalf("floor2 s2: %v", err)
			}
		}

		close(stop)
		wg.Wait()
		select {
		case rerr := <-errCh:
			t.Fatal(rerr)
		default:
		}
	})
}

// REQ-wal-reads & REQ-wal-concurrency: Sealed(stream) and all other read verbs
// synchronize under ix.mu, preventing real-time order inversion across Remove
// (a reader observing Sealed(1) == false after Remove must never subsequently
// observe pre-Remove Last(1) > 0).
func TestSealedAndReadsAtomicAcrossRemove(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	for iter := 0; iter < 80; iter++ {
		if err := st.Append(1, []Entry{ent(1, 1, []byte("a")), ent(2, 1, []byte("b"))}, nil, Durable); err != nil {
			t.Fatalf("iter %d append: %v", iter, err)
		}
		if err := st.Seal(1); err != nil {
			t.Fatalf("iter %d seal: %v", iter, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, 4)
		for r := 0; r < 4; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for spin := 0; spin < 32; spin++ {
					sealed, serr := st.Sealed(1)
					if serr != nil {
						errCh <- serr
						return
					}
					if !sealed {
						// Remove has already committed in ix: subsequent Last(1)
						// MUST be 0 (never pre-Remove 2).
						last, lerr := st.Last(1)
						if lerr != nil || last != 0 {
							errCh <- fmt.Errorf("order inversion: Sealed(1)==false followed by Last(1)=(%d, %v)", last, lerr)
							return
						}
						return
					}
					runtime.Gosched()
				}
			}()
		}
		close(start)
		if err := st.Remove(1); err != nil {
			wg.Wait()
			t.Fatalf("iter %d remove: %v", iter, err)
		}
		wg.Wait()
		select {
		case rerr := <-errCh:
			t.Fatal(rerr)
		default:
		}
	}
}

// REQ-wal-append & REQ-wal-install: entry and install indices are bounded to
// [1, math.MaxUint64), preventing uint64 wraparound to 0 in First, Entries,
// cold provider planning, and post-replay validate().
func TestMaxUint64IndexRejected(t *testing.T) {
	dir := testStoreDir(t)
	opts := testOptions(Options{
		SegmentSize: 4 << 10,
		CacheBytes:  -1,
	})
	st, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	// Install at math.MaxUint64 must be rejected without mutating state.
	if err := st.Install(1, math.MaxUint64, 1, []byte("bad")); err == nil {
		t.Fatal("Install(math.MaxUint64) succeeded, want rejection")
	}
	if first, _ := st.First(1); first != 1 {
		t.Fatalf("First(1) after rejected Install = %d, want 1", first)
	}

	// Install at math.MaxUint64-2 and Append at math.MaxUint64-1 are at the
	// legal upper bound and must work across cold Epoch, Entries, and reopen.
	if err := st.Install(1, math.MaxUint64-2, 4, []byte("ok-meta")); err != nil {
		t.Fatalf("Install(MaxUint64-2): %v", err)
	}
	if err := st.Append(1, []Entry{{Index: math.MaxUint64 - 1, Epoch: 5, Payload: []byte("max-legal")}}, nil, Durable); err != nil {
		t.Fatalf("Append(MaxUint64-1): %v", err)
	}

	// Single-entry and multi-entry appends ending at math.MaxUint64 must fail.
	if err := st.Append(1, []Entry{{Index: math.MaxUint64, Epoch: 5}}, nil, Durable); err == nil {
		t.Fatal("Append(MaxUint64) succeeded, want rejection")
	}
	if err := st.Append(1, []Entry{
		{Index: math.MaxUint64 - 1, Epoch: 6},
		{Index: math.MaxUint64, Epoch: 6},
	}, nil, Durable); err == nil {
		t.Fatal("Append([MaxUint64-1, MaxUint64]) succeeded, want rejection")
	}
	if _, done, err := st.AppendAsync(1, []Entry{{Index: math.MaxUint64, Epoch: 5}}, nil, Durable); err == nil || done != nil {
		t.Fatalf("AppendAsync(MaxUint64) = (done=%v, err=%v), want rejection", done, err)
	}

	if ep, err := st.Epoch(1, math.MaxUint64-1); err != nil || ep != 5 {
		t.Fatalf("cold Epoch(MaxUint64-1) = (%d, %v), want (5, nil)", ep, err)
	}
	ents, err := st.Entries(1, math.MaxUint64-1, math.MaxUint64, math.MaxInt64)
	if err != nil || len(ents) != 1 || string(ents[0].Payload) != "max-legal" {
		t.Fatalf("cold Entries(MaxUint64-1, MaxUint64) = (%+v, %v)", ents, err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("reopen validate failed at MaxUint64-1: %v", err)
	}
	defer func() { _ = st2.Close() }()
	ents2, err := st2.Entries(1, math.MaxUint64-1, math.MaxUint64, math.MaxInt64)
	if err != nil || len(ents2) != 1 || string(ents2[0].Payload) != "max-legal" {
		t.Fatalf("reopened Entries(MaxUint64-1, MaxUint64) = (%+v, %v)", ents2, err)
	}
}

// Reopening a recycled encrypted active segment whose stale previous-life tail
// carries random u32 frame lengths (> SegmentSize and in (replayChunk, SegmentSize))
// must reject the chain stop without allocating multi-chunk frame buffers.
func TestRecycledEncryptedActiveSegmentBoundedOpen(t *testing.T) {
	const segSize = 16 << 20 // 4 * replayChunk

	for _, tc := range []struct {
		name      string
		stalePlen uint32 // 0 = natural ciphertext; >0 = planted u32 at chain stop
		maxRead   int64
	}{
		{name: "natural-ciphertext", stalePlen: 0, maxRead: segSize + (64 << 10)},
		{name: "stale-plen-past-eof", stalePlen: 100 << 20, maxRead: replayChunk + (64 << 10)},
		{name: "stale-plen-in-bounds", stalePlen: 14 << 20, maxRead: segSize + (64 << 10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			key := testEncKey(0x91)
			opts := testOptions(Options{
				SegmentSize:   segSize,
				PoolDepth:     2,
				CacheBytes:    -1,
				EncryptionKey: key,
			})
			st, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			// Fill segment 1 with ciphertext (1..15 in seg 1; 16 rotates to seg 2),
			// compact segment 1 into .pool, and rotate into recycled segment 3.
			pay := bytes.Repeat([]byte{0x7a}, 1<<20)
			for i := uint64(1); i <= 16; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
					t.Fatalf("fill s1/%d: %v", i, err)
				}
			}
			if err := st.SetFloor(1, 15, nil); err != nil {
				t.Fatalf("floor 15: %v", err)
			}
			if st.Metrics().PoolDepth < 1 {
				t.Fatalf("expected pooled segment, got PoolDepth=%d", st.Metrics().PoolDepth)
			}
			// Segment 2 already holds 1 MiB (s1/16), so 15 x 1 MiB on stream 2
			// fills segment 2 (s2/1..14) and rotates s2/15 into recycled segment 3!
			for i := uint64(1); i <= 15; i++ {
				if err := st.Append(2, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
					t.Fatalf("fill s2/%d: %v", i, err)
				}
			}
			if st.Metrics().Recycles < 1 {
				t.Fatal("expected active segment to be recycled from pool")
			}
			// Retire stream 1 and compact stream 2's sealed prefix so ONLY recycled
			// active segment 3 remains on disk (holding ~1 MiB live + ~14 MiB stale ciphertext).
			if err := st.Remove(1); err != nil {
				t.Fatalf("remove s1: %v", err)
			}
			if err := st.Append(2, []Entry{ent(16, 1, []byte("active-small"))}, nil, Durable); err != nil {
				t.Fatalf("active append: %v", err)
			}
			if err := st.SetFloor(2, 14, nil); err != nil {
				t.Fatalf("floor s2: %v", err)
			}
			st.seg.mu.Lock()
			activePath := st.seg.active.path
			activeStop := st.seg.size
			st.seg.mu.Unlock()
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			if tc.stalePlen != 0 {
				f, oerr := os.OpenFile(activePath, os.O_RDWR, 0o644)
				if oerr != nil {
					t.Fatal(oerr)
				}
				var raw [4]byte
				binary.LittleEndian.PutUint32(raw[:], tc.stalePlen)
				if _, werr := f.WriteAt(raw[:], activeStop); werr != nil {
					_ = f.Close()
					t.Fatal(werr)
				}
				_ = f.Close()
			}

			var readBytes atomic.Int64
			runtime.GC()
			var mBefore, mAfter runtime.MemStats
			runtime.ReadMemStats(&mBefore)

			st2, err := Open(dir, testOptions(Options{
				SegmentSize:   segSize,
				PoolDepth:     2,
				CacheBytes:    -1,
				EncryptionKey: key,
				FS:            countReadFS{FS: testFS(), readBytes: &readBytes},
			}))
			if err != nil {
				t.Fatalf("reopen failed: %v", err)
			}
			runtime.ReadMemStats(&mAfter)
			defer func() { _ = st2.Close() }()

			if gotRead := readBytes.Load(); gotRead > tc.maxRead {
				t.Fatalf("reopen read %d bytes > bound %d", gotRead, tc.maxRead)
			}
			// Active segment speculative read is 4 MiB + 1 sealed segment < 2 MiB:
			// TotalAlloc across Open() must stay well below segSize (16 MiB), whereas
			// growing buf to segSize allocated 8 + 16 = 24+ MiB on top of spec.
			if allocDelta := mAfter.TotalAlloc - mBefore.TotalAlloc; allocDelta > 12<<20 {
				t.Fatalf("reopen TotalAlloc delta = %d bytes (> 12 MiB), scanFinal grew oversized buffer on stale tail", allocDelta)
			}
			ents, err := st2.Entries(2, 16, 17, math.MaxInt64)
			if err != nil || len(ents) != 1 || string(ents[0].Payload) != "active-small" {
				t.Fatalf("Entries(2, 16, 17) = (%+v, %v)", ents, err)
			}
		})
	}
}

// A legal floor-straddling rewind (Append([3..10]) when floor == 5) must never
// admit already-compacted [3..5] into entryCache or trigger dropRange's back-evict
// branch on a subsequent SetFloor(6).
func TestFloorStraddlingRewindPreservesHotTail(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{
		SegmentSize: 64 << 10,
		CacheBytes:  64 << 10,
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	var initial []Entry
	for i := uint64(1); i <= 10; i++ {
		initial = append(initial, ent(i, 1, []byte(fmt.Sprintf("e1-%d", i))))
	}
	if err := st.Append(1, initial, nil, Durable); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := st.SetFloor(1, 5, nil); err != nil {
		t.Fatalf("setfloor 5: %v", err)
	}
	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != 6 || whi != 10 {
		t.Fatalf("window after SetFloor(5) = [%d, %d] ok=%v, want [6, 10]", wlo, whi, ok)
	}

	// Floor-straddling rewind starting at 3 <= floor (5): [3..5] are already
	// compacted and must NOT enter entryCache; [6..10] at epoch 2 must be hot.
	var rw []Entry
	for i := uint64(3); i <= 10; i++ {
		rw = append(rw, ent(i, 2, []byte(fmt.Sprintf("e2-%d", i))))
	}
	if err := st.Append(1, rw, nil, Durable); err != nil {
		t.Fatalf("straddling rewind: %v", err)
	}
	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != 6 || whi != 10 {
		t.Fatalf("window after straddling rewind = [%d, %d] ok=%v, want [6, 10]", wlo, whi, ok)
	}

	// Raise floor to 6: must popFront index 6 and keep [7..10] hot in cache!
	if err := st.SetFloor(1, 6, nil); err != nil {
		t.Fatalf("setfloor 6: %v", err)
	}
	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != 7 || whi != 10 {
		t.Fatalf("window after SetFloor(6) = [%d, %d] ok=%v, want [7, 10]", wlo, whi, ok)
	}
	scansBefore := st.Metrics().ColdScans
	ents, err := st.Entries(1, 7, 11, math.MaxInt64)
	if err != nil || len(ents) != 4 {
		t.Fatalf("Entries(1, 7, 11) = (%d, %v), want 4", len(ents), err)
	}
	if st.Metrics().ColdScans != scansBefore {
		t.Fatal("SetFloor(6) after straddling rewind evicted hot [7..10] tail")
	}
	for k, e := range ents {
		wantIdx := uint64(7 + k)
		if e.Index != wantIdx || e.Epoch != 2 || string(e.Payload) != fmt.Sprintf("e2-%d", wantIdx) {
			t.Fatalf("entry %d = %+v", k, e)
		}
	}
}

// REQ-wal-corruption-refusal: untrusted or corrupted segment records carrying
// wholly-below-floor appends (under enabled entryCache), non-contiguous entry
// runs, or out-of-range indices (0 or math.MaxUint64) must refuse Open and
// Scrub cleanly with an error — never panicking or wrapping uint64 bounds.
func TestCorruptReplayPayloadsRefusedWithoutPanic(t *testing.T) {
	writeRawSegment := func(t *testing.T, dir string, payloads ...[]byte) {
		t.Helper()
		const segSize = 4096
		img := make([]byte, segSize)
		binary.LittleEndian.PutUint64(img[0:8], segMagic)
		binary.LittleEndian.PutUint16(img[8:10], formatVer)
		binary.LittleEndian.PutUint64(img[epochOff:], 1)
		off := headerLen
		seed := uint64(1)
		for _, pay := range payloads {
			frame := make([]byte, recHdrLen, recHdrLen+len(pay))
			frame = append(frame, pay...)
			var d uint64
			frame, d = sealFrame(frame, 0, seed)
			copy(img[off:], frame)
			off += len(frame)
			seed = d
		}
		if err := os.WriteFile(filepath.Join(dir, "0000000000000001.seg"), img, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("wholly-below-floor-append-with-cache-enabled", func(t *testing.T) {
		dir := testStoreDir(t)
		// Chain-verified install at index 10 followed by forged append at index 5:
		// previously panicked in commitAppend (slice bounds [6:1]) when CacheBytes > 0,
		// and passed validate() when hi <= floor.
		writeRawSegment(t, dir,
			installPayload(nil, 1, 10, 2, []byte("snap10")),
			appendPayload(nil, 1, []Entry{ent(5, 1, []byte("stale"))}, nil, 0),
		)
		if _, err := Open(dir, testOptions(Options{
			SegmentSize: 4096,
			CacheBytes:  64 << 10,
		})); err == nil {
			t.Fatal("Open accepted wholly-below-floor replay append after Install(10)")
		}
	})

	t.Run("out-of-range-and-non-contiguous-payloads", func(t *testing.T) {
		badPayloads := []struct {
			name string
			pay  []byte
		}{
			{"append-idx-0", appendPayload(nil, 1, []Entry{ent(0, 1, []byte("x"))}, nil, 0)},
			{"append-idx-maxu64", appendPayload(nil, 1, []Entry{ent(math.MaxUint64, 1, []byte("x"))}, nil, 0)},
			{"append-pair-maxu64", appendPayload(nil, 1, []Entry{ent(math.MaxUint64-1, 1, nil), ent(math.MaxUint64, 1, nil)}, nil, 0)},
			{"append-gap", appendPayload(nil, 1, []Entry{ent(1, 1, nil), ent(5, 1, nil), ent(2, 1, nil)}, nil, 0)},
			{"floor-idx-0", floorPayload(nil, 1, 0, 1, nil)},
			{"floor-idx-maxu64", floorPayload(nil, 1, math.MaxUint64, 1, nil)},
			{"install-idx-0", installPayload(nil, 1, 0, 1, nil)},
			{"install-idx-maxu64", installPayload(nil, 1, math.MaxUint64, 1, nil)},
		}
		for _, tc := range badPayloads {
			if _, err := parsePayloadInto(tc.pay, nil, nil, nil, nil, nil, nil); err == nil {
				t.Fatalf("%s: scrub parsePayloadInto accepted malformed payload", tc.name)
			}
			if _, err := parsePayloadInto(tc.pay, nil,
				func(appendRec) error { return nil },
				func(floorRec) error { return nil },
				nil, nil,
				func(installRec) error { return nil },
			); err == nil {
				t.Fatalf("%s: replay parsePayloadInto accepted malformed payload", tc.name)
			}
			dir := testStoreDir(t)
			writeRawSegment(t, dir, tc.pay)
			if _, err := Open(dir, testOptions(Options{
				SegmentSize: 4096,
				CacheBytes:  64 << 10,
			})); err == nil {
				t.Fatalf("%s: Open accepted malformed segment payload", tc.name)
			}
		}

		// peekAppend must reject first == 0 and first + count > math.MaxUint64.
		if _, _, _, ok := peekAppend(appendPayload(nil, 1, []Entry{ent(0, 1, nil)}, nil, 0)); ok {
			t.Fatal("peekAppend accepted first == 0")
		}
		if _, _, _, ok := peekAppend(appendPayload(nil, 1, []Entry{ent(math.MaxUint64, 1, nil)}, nil, 0)); ok {
			t.Fatal("peekAppend accepted first == math.MaxUint64")
		}
		if _, _, _, ok := peekAppend(appendPayload(nil, 1, []Entry{ent(math.MaxUint64-1, 1, nil), ent(math.MaxUint64, 1, nil)}, nil, 0)); ok {
			t.Fatal("peekAppend accepted [MaxUint64-1, MaxUint64]")
		}
		if _, first, count, ok := peekAppend(appendPayload(nil, 1, []Entry{ent(math.MaxUint64-1, 1, nil)}, nil, 0)); !ok || first != math.MaxUint64-1 || count != 1 {
			t.Fatalf("peekAppend rejected legal MaxUint64-1: (%d, %d, %v)", first, count, ok)
		}
	})
}

type openAndReadCountFS struct {
	FS
	openReads  *atomic.Int64
	closeReads *atomic.Int64
	readBytes  *atomic.Int64
}

func (c openAndReadCountFS) OpenRead(name string) (File, error) {
	f, err := c.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	c.openReads.Add(1)
	return openAndReadCountFile{File: f, closes: c.closeReads, readBytes: c.readBytes}, nil
}

type openAndReadCountFile struct {
	File
	closes    *atomic.Int64
	readBytes *atomic.Int64
}

func (c openAndReadCountFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.File.ReadAt(p, off)
	c.readBytes.Add(int64(n))
	return n, err
}

func (c openAndReadCountFile) Close() error {
	c.closes.Add(1)
	return c.File.Close()
}

// REQ-wal-reads & REQ-wal-cold-read: cold Entries jumps across 68 MiB of
// interleaved foreign-stream records via snapshotted provSamples (reading
// O(128 KiB) and allocating < 1 MiB, verifying chain and XAES integrity at
// both samples), slides its scan buffer across multi-MB sequential reads, and
// caches per-segment read File handles until reclamation or Close.
func TestColdReadSampleJumpSlidingBufAndCachedHandles(t *testing.T) {
	for _, encKey := range []*[32]byte{nil, testEncKey(0xa5)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			var openReads, closeReads, readBytes atomic.Int64
			cfs := openAndReadCountFS{
				FS:         testFS(),
				openReads:  &openReads,
				closeReads: &closeReads,
				readBytes:  &readBytes,
			}
			const segSize = 96 << 20
			st, err := Open(dir, Options{
				SegmentSize:   segSize,
				PoolDepth:     1,
				CacheBytes:    -1,
				EncryptionKey: encKey,
				FS:            cfs,
			})
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			payA1 := bytes.Repeat([]byte{0x11}, 4<<10)
			payA2 := bytes.Repeat([]byte{0x22}, 4<<10)
			if err := st.Append(1, []Entry{ent(1, 1, payA1)}, nil, Durable); err != nil {
				_ = st.Close()
				t.Fatalf("append s1/1: %v", err)
			}
			// Interleave 68 MiB of foreign stream 2 inside the SAME segment 1!
			payB := bytes.Repeat([]byte{0xbb}, 1<<20)
			for i := uint64(1); i <= 68; i++ {
				if err := st.Append(2, []Entry{ent(i, 1, payB)}, nil, Durable); err != nil {
					_ = st.Close()
					t.Fatalf("append s2/%d: %v", i, err)
				}
			}
			if err := st.Append(1, []Entry{ent(2, 1, payA2)}, nil, Durable); err != nil {
				_ = st.Close()
				t.Fatalf("append s1/2: %v", err)
			}
			if m := st.Metrics(); m.Segments != 1 {
				_ = st.Close()
				t.Fatalf("expected all writes in segment 1, got %d segments", m.Segments)
			}

			openReads.Store(0)
			closeReads.Store(0)
			readBytes.Store(0)
			runtime.GC()
			var mBefore, mAfter runtime.MemStats
			runtime.ReadMemStats(&mBefore)

			gotA, err := st.Entries(1, 1, 3, math.MaxInt64)
			runtime.ReadMemStats(&mAfter)
			if err != nil || len(gotA) != 2 || !bytes.Equal(gotA[0].Payload, payA1) || !bytes.Equal(gotA[1].Payload, payA2) {
				_ = st.Close()
				t.Fatalf("Entries(1, 1, 3) = (len=%d, err=%v)", len(gotA), err)
			}
			// Two 64 KiB sample reads (~128 KiB), skipping all 68 MiB of stream 2!
			if rb := readBytes.Load(); rb > 192<<10 {
				_ = st.Close()
				t.Fatalf("cold jump read %d bytes, want <= 196608 (skipped 68 MiB foreign span)", rb)
			}
			if allocDelta := mAfter.TotalAlloc - mBefore.TotalAlloc; allocDelta >= 1<<20 {
				_ = st.Close()
				t.Fatalf("cold jump allocated %d bytes, want < 1 MiB", allocDelta)
			}
			if or := openReads.Load(); or != 1 {
				_ = st.Close()
				t.Fatalf("first cold read OpenRead calls = %d, want 1", or)
			}
			if cr := closeReads.Load(); cr != 0 {
				_ = st.Close()
				t.Fatalf("cached read handle closed prematurely (closes=%d)", cr)
			}

			// Second cold read on segment 1 must reuse the cached File handle (0 OpenRead calls)!
			gotA2, err := st.Entries(1, 1, 3, math.MaxInt64)
			if err != nil || len(gotA2) != 2 || !bytes.Equal(gotA2[1].Payload, payA2) {
				_ = st.Close()
				t.Fatalf("second Entries(1, 1, 3) failed: %v", err)
			}
			if or := openReads.Load(); or != 1 {
				_ = st.Close()
				t.Fatalf("second cold read issued %d OpenRead calls, want 0 additional (cached handle)", or-1)
			}

			// Sequential 20 MiB cold scan on stream 2: sliding buf must reuse a
			// ~1-2 MiB window (TotalAlloc = ~20 MiB output slabs, well below the
			// ~70 MiB of doubling scan-buffer allocations incurred without sliding).
			var mSeqBefore, mSeqAfter runtime.MemStats
			runtime.ReadMemStats(&mSeqBefore)
			gotB, err := st.Entries(2, 1, 21, math.MaxInt64)
			runtime.ReadMemStats(&mSeqAfter)
			if err != nil || len(gotB) != 20 {
				_ = st.Close()
				t.Fatalf("Entries(2, 1, 21) = (%d, %v), want 20", len(gotB), err)
			}
			if seqAlloc := mSeqAfter.TotalAlloc - mSeqBefore.TotalAlloc; seqAlloc > 28<<20 {
				_ = st.Close()
				t.Fatalf("20 MiB sequential cold scan allocated %d bytes, want <= 28 MiB (sliding buffer)", seqAlloc)
			}

			// Rotate to segment 2 (write > 28 MiB to seal segment 1) and reclaim
			// segment 1: cached read handle for segment 1 must close during removeDeletable!
			for i := uint64(69); i <= 98; i++ {
				if err := st.Append(2, []Entry{ent(i, 1, payB)}, nil, Durable); err != nil {
					_ = st.Close()
					t.Fatalf("rotate append %d: %v", i, err)
				}
			}
			if err := st.Append(1, []Entry{ent(3, 1, []byte("seg2"))}, nil, Durable); err != nil {
				_ = st.Close()
				t.Fatalf("s1/3: %v", err)
			}
			if err := st.SetFloor(1, 2, nil); err != nil {
				_ = st.Close()
				t.Fatalf("floor s1: %v", err)
			}
			if err := st.SetFloor(2, 97, nil); err != nil {
				_ = st.Close()
				t.Fatalf("floor s2: %v", err)
			}
			if closeReads.Load() != 1 {
				_ = st.Close()
				t.Fatalf("expected reclaimed segment 1 cached read File to close (closes=%d, want 1)", closeReads.Load())
			}

			// Cold-read segment 2, then Close(): Close() must close segment 2's cached read handle!
			if _, err := st.Entries(1, 3, 4, math.MaxInt64); err != nil {
				_ = st.Close()
				t.Fatalf("Entries(1, 3, 4): %v", err)
			}
			if openReads.Load() != 2 {
				_ = st.Close()
				t.Fatalf("expected 2 total OpenRead calls, got %d", openReads.Load())
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if closeReads.Load() != 2 {
				t.Fatalf("Close did not close active cached read File (closes=%d, want 2)", closeReads.Load())
			}
		})
	}
}

// REQ-wal-reads: Streams() returns the exact sorted union of non-tombstoned
// streams across entries/floor/install (ix.streams), cell-only Append (ix.cl),
// and active/preemptive Seal (ix.sealed), excluding never-written, removed,
// and rejected-write streams, and recovering orphaned sealed streams across
// restart so prefix reclamation can proceed.
func TestStreamsCompletenessAndOrphanSealRecovery(t *testing.T) {
	dir := testStoreDir(t)
	opts := testOptions(Options{SegmentSize: 1024})
	st, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	if got, err := st.Streams(); err != nil || len(got) != 0 {
		t.Fatalf("empty store Streams() = (%v, %v), want empty", got, err)
	}

	// Rejected ErrRecordTooLarge write on stream 99 must not add a phantom stream.
	if err := st.Append(99, []Entry{ent(1, 1, make([]byte, 2048))}, cellOf(9, 9, 9), Durable); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("oversized append = %v, want ErrRecordTooLarge", err)
	}
	if got, err := st.Streams(); err != nil || len(got) != 0 {
		t.Fatalf("Streams() after rejected write = (%v, %v), want empty", got, err)
	}

	// Populate all four live state dimensions out of order:
	// - stream 40: preemptive Seal only (no entries, no cell, no floor/install)
	// - stream 20: cell-only Append (no entries, no floor, no seal)
	// - stream 30: Install only (floor + meta, no entries, no cell)
	// - stream 10: entries + SetFloor
	if err := st.Seal(40); err != nil {
		t.Fatalf("seal 40: %v", err)
	}
	if err := st.Append(20, nil, cellOf(1, 20, 0), Durable); err != nil {
		t.Fatalf("cell 20: %v", err)
	}
	if err := st.Install(30, 5, 2, []byte("inst30")); err != nil {
		t.Fatalf("install 30: %v", err)
	}
	if err := st.Append(10, []Entry{ent(1, 1, []byte("a")), ent(2, 1, []byte("b"))}, nil, Durable); err != nil {
		t.Fatalf("append 10: %v", err)
	}
	if err := st.SetFloor(10, 1, []byte("f10")); err != nil {
		t.Fatalf("floor 10: %v", err)
	}

	want := []uint64{10, 20, 30, 40}
	if got, err := st.Streams(); err != nil || !slices.Equal(got, want) {
		t.Fatalf("Streams() = (%v, %v), want %v", got, err, want)
	}

	// Rotate past segment 1 on stream 10, then Close & Open (simulating crash
	// between Catalog drop + Seal(40) and Remove(40)).
	for i := uint64(3); i <= 8; i++ {
		if err := st.Append(10, []Entry{ent(i, 1, make([]byte, 180))}, nil, Durable); err != nil {
			t.Fatalf("fill 10/%d: %v", i, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st2, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if got, err := st2.Streams(); err != nil || !slices.Equal(got, want) {
		t.Fatalf("reopened Streams() = (%v, %v), want %v", got, err, want)
	}

	// Remove orphaned 40 and cell-only 20; verify Streams() drops both and
	// prefix reclamation proceeds once 10 compacts!
	if err := st2.Remove(40); err != nil {
		t.Fatalf("remove 40: %v", err)
	}
	if err := st2.Remove(20); err != nil {
		t.Fatalf("remove 20: %v", err)
	}
	if got, err := st2.Streams(); err != nil || !slices.Equal(got, []uint64{10, 30}) {
		t.Fatalf("Streams() after Remove = (%v, %v), want [10 30]", got, err)
	}
	if err := st2.SetFloor(10, 8, nil); err != nil {
		t.Fatalf("floor 10/8: %v", err)
	}
	if _, sealedN, err := st2.ReclaimBlockers(nil); err != nil || sealedN != 0 {
		t.Fatalf("expected all sealed segments reclaimed after orphan cleanup, got sealed=%d err=%v", sealedN, err)
	}
}

// REQ-wal-reclaim-blockers: ReclaimBlockers reports only non-tombstoned streams
// with uncompacted entries in s.sealed[0] (floor < maxIdx), excluding streams
// holding only metadata pins (cell, floor, install, seal) or tombstoned streams.
func TestReclaimBlockersPrecision(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1024}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	dst := make([]uint64, 3, 8)
	got, sealedN, err := st.ReclaimBlockers(dst)
	if err != nil || sealedN != 0 || len(got) != 0 || cap(got) != 8 {
		t.Fatalf("no-sealed ReclaimBlockers = (len=%d cap=%d sealed=%d err=%v), want (0, 8, 0, nil)", len(got), cap(got), sealedN, err)
	}

	// Populate segment 1 with every distinct stream category:
	// - stream 10 & stream 5: live uncompacted entries (MUST be reported)
	// - stream 20: entries that will be compacted in segment 2 (MUST NOT be reported)
	// - stream 30: cell-only pin (MUST NOT be reported)
	// - stream 40: install-only pin (MUST NOT be reported)
	// - stream 50: preemptive seal pin (MUST NOT be reported)
	// - stream 60: entries tombstoned in segment 2 then recreated (MUST NOT be reported)
	if err := st.Append(10, []Entry{ent(1, 1, []byte("ten-1")), ent(2, 1, []byte("ten-2"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(5, []Entry{ent(1, 1, []byte("five-1"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(20, []Entry{ent(1, 1, []byte("twenty"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(30, nil, cellOf(1, 30, 0), Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Install(40, 9, 1, []byte("inst40")); err != nil {
		t.Fatal(err)
	}
	if err := st.Seal(50); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(60, []Entry{ent(1, 1, []byte("sixty-old"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}

	// Force rotation into segment 2 via stream 20, then compact 20 and remove+recreate 60.
	for i := uint64(2); i <= 7; i++ {
		if err := st.Append(20, []Entry{ent(i, 1, make([]byte, 160))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetFloor(20, 7, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(60); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(60, []Entry{ent(1, 2, []byte("sixty-new"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}

	got, sealedN, err = st.ReclaimBlockers(dst)
	if err != nil || sealedN < 1 || !slices.Equal(got, []uint64{5, 10}) {
		t.Fatalf("ReclaimBlockers = (%v, sealed=%d, err=%v), want ([5 10], >=1, nil)", got, sealedN, err)
	}

	// Compact blockers 5 and 10 (move their heads to active segment first so SetFloor covers seg 1):
	if err := st.Append(5, []Entry{ent(2, 1, []byte("five-2"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(10, []Entry{ent(3, 1, []byte("ten-3"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFloor(5, 1, nil); err != nil {
		t.Fatal(err)
	}
	// Now only stream 10 blocks segment 1!
	got, _, err = st.ReclaimBlockers(dst)
	if err != nil || !slices.Equal(got, []uint64{10}) {
		t.Fatalf("ReclaimBlockers after compacting 5 = (%v, %v), want [10]", got, err)
	}
	// Compacting stream 10 refreshes stale pins (30, 40, 50) and reclaims segment 1;
	// retiring recreated stream 60 reclaims segment 2 as well!
	if err := st.SetFloor(10, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(60); err != nil {
		t.Fatal(err)
	}
	got, sealedN, err = st.ReclaimBlockers(dst)
	if err != nil || sealedN != 0 || len(got) != 0 {
		t.Fatalf("ReclaimBlockers after full prefix reclaim = (%v, %d, %v), want ([], 0, nil)", got, sealedN, err)
	}
}

// REQ-wal-pin-refresh & REQ-wal-setfloor: batched refreshPins across 2,000
// idle streams (cells, floors, installs, seals) reclaims the pinned prefix in
// coalesced writes (plain and encrypted), and subsequent SetFloor with 2,000
// idle streams narrows snap without cloning the full stream map while still
// issuing the mandatory durability flush.
func TestHighStreamCountNarrowedSnapAndBatchedRefresh(t *testing.T) {
	for _, encKey := range []*[32]byte{nil, testEncKey(0x5e)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			const segSize = 1 << 20
			opts := testOptions(Options{
				SegmentSize:   segSize,
				EncryptionKey: encKey,
			})
			st, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			// Seed 2,000 streams (500 cell-only, 500 floor, 500 install, 500 seal)
			// inside segment 1 (~240 KiB encrypted < 1 MiB).
			for g := uint64(1); g <= 500; g++ {
				if err := st.Append(g, nil, cellOf(1, g, 0), Lazy); err != nil {
					t.Fatalf("cell %d: %v", g, err)
				}
			}
			for g := uint64(501); g <= 1000; g++ {
				if err := st.Append(g, []Entry{ent(1, 1, []byte("x"))}, nil, Durable); err != nil {
					t.Fatalf("ent %d: %v", g, err)
				}
				if err := st.SetFloor(g, 1, []byte("fm")); err != nil {
					t.Fatalf("floor %d: %v", g, err)
				}
			}
			for g := uint64(1001); g <= 1500; g++ {
				if err := st.Install(g, 4, 2, []byte("im")); err != nil {
					t.Fatalf("install %d: %v", g, err)
				}
			}
			for g := uint64(1501); g <= 2000; g++ {
				if err := st.Seal(g); err != nil {
					t.Fatalf("seal %d: %v", g, err)
				}
			}

			// Rotate past segment 1 via active stream 5000 (~900 KiB pushes past 1 MiB
			// into segment 2 while leaving > 600 KiB free in segment 2 for the 2,000-stream refresh).
			fill := bytes.Repeat([]byte{0x42}, 32<<10)
			for i := uint64(1); i <= 28; i++ {
				if err := st.Append(5000, []Entry{ent(i, 1, fill)}, nil, Durable); err != nil {
					t.Fatalf("fill 5000/%d: %v", i, err)
				}
			}
			// Compact stream 5000: triggers batched refreshPins for all 2,000 idle streams!
			if err := st.SetFloor(5000, 28, nil); err != nil {
				t.Fatalf("floor 5000: %v", err)
			}
			if _, sealedN, err := st.ReclaimBlockers(nil); err != nil || sealedN != 0 {
				t.Fatalf("expected all sealed segments reclaimed after 2,000-stream refreshPins, got sealed=%d err=%v", sealedN, err)
			}

			// With len(s.sealed) == 0 and 2,001 streams in s.streams, SetFloor
			// MUST still flush durably AND allocate near-zero heap (no 2,001-entry map clone).
			for i := uint64(29); i <= 33; i++ {
				if err := st.Append(5000, []Entry{ent(i, 1, []byte("small"))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}
			flushesBefore := st.Stats().Flushes
			var mBefore, mAfter runtime.MemStats
			runtime.ReadMemStats(&mBefore)
			for f := uint64(29); f <= 33; f++ {
				if err := st.SetFloor(5000, f, nil); err != nil {
					t.Fatal(err)
				}
			}
			runtime.ReadMemStats(&mAfter)
			if gotFlushes := st.Stats().Flushes - flushesBefore; gotFlushes < 5 {
				t.Fatalf("SetFloor skipped mandatory durability flushes: got %d flushes for 5 SetFloors", gotFlushes)
			}
			// 5 clones of a 2,001-entry map[uint64]streamState (~56B value + bucket overhead)
			// would allocate > 1 MiB; narrowed snap with len(s.sealed) == 0 allocates < 32 KiB.
			if allocs := mAfter.TotalAlloc - mBefore.TotalAlloc; allocs > 256<<10 {
				t.Fatalf("5 SetFloors with 2,000 idle streams allocated %d bytes, want <= 256 KiB (narrowed snap)", allocs)
			}

			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if c, ok, err := st2.CellOf(250); err != nil || !ok || c.Words[1] != 250 {
				t.Fatalf("reopened CellOf(250) = (%+v, %v, %v)", c, ok, err)
			}
			if fm, ok, err := st2.FloorMeta(750); err != nil || !ok || string(fm) != "fm" {
				t.Fatalf("reopened FloorMeta(750) = (%q, %v, %v)", fm, ok, err)
			}
			if im, ok, err := st2.FloorMeta(1250); err != nil || !ok || string(im) != "im" {
				t.Fatalf("reopened FloorMeta(1250) = (%q, %v, %v)", im, ok, err)
			}
			if sealed, err := st2.Sealed(1750); err != nil || !sealed {
				t.Fatalf("reopened Sealed(1750) = (%v, %v)", sealed, err)
			}
		})

		// Exercise writeBatch's multi-segment split + mid-batch rotateLocked():
		// 800 streams' refreshed pins (~50-75 KiB) straddle a nearly-full 128 KiB
		// active segment, forcing writeBatch to split across a rotation boundary
		// and reset (chain, recSeq=0, segSeq) for the new segment.
		t.Run(name+"/split-batch-across-rotation", func(t *testing.T) {
			dir := testStoreDir(t)
			const segSize = 128 << 10
			opts := testOptions(Options{
				SegmentSize:   segSize,
				EncryptionKey: encKey,
			})
			st, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			for g := uint64(1); g <= 200; g++ {
				if err := st.Append(g, nil, cellOf(3, g, 0), Lazy); err != nil {
					t.Fatal(err)
				}
			}
			for g := uint64(201); g <= 400; g++ {
				if err := st.Append(g, []Entry{ent(1, 1, []byte("x"))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
				if err := st.SetFloor(g, 1, []byte("fm")); err != nil {
					t.Fatal(err)
				}
			}
			for g := uint64(401); g <= 600; g++ {
				if err := st.Install(g, 4, 2, []byte("im")); err != nil {
					t.Fatal(err)
				}
			}
			for g := uint64(601); g <= 800; g++ {
				if err := st.Seal(g); err != nil {
					t.Fatal(err)
				}
			}
			// Rotate into segment 2 and leave < 32 KiB free in segment 2 so
			// refreshing 800 streams (~50-75 KiB) MUST split across segment 2 -> 3!
			fill := bytes.Repeat([]byte{0x33}, 24<<10)
			idx := uint64(1)
			for {
				if err := st.Append(5000, []Entry{ent(idx, 1, fill)}, nil, Durable); err != nil {
					t.Fatal(err)
				}
				st.seg.mu.Lock()
				rem := segSize - st.seg.size
				sealed := len(st.seg.sealed)
				st.seg.mu.Unlock()
				if sealed >= 1 && rem < 32<<10 {
					break
				}
				idx++
			}
			rotBefore := st.Metrics().Rotations
			if err := st.SetFloor(5000, idx, nil); err != nil {
				t.Fatalf("split-batch SetFloor: %v", err)
			}
			if st.Metrics().Rotations <= rotBefore {
				t.Fatalf("expected writeBatch to rotate mid-batch (rotations stayed %d)", rotBefore)
			}
			if rep, serr := st.Scrub(); serr != nil || len(rep.Findings) != 0 {
				t.Fatalf("Scrub after split writeBatch = (%+v, %v)", rep, serr)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("reopen after split writeBatch: %v", err)
			}
			defer func() { _ = st2.Close() }()
			for _, probe := range []uint64{1, 200} {
				if c, ok, cerr := st2.CellOf(probe); cerr != nil || !ok || c.Words[1] != probe {
					t.Fatalf("CellOf(%d) = (%+v, %v, %v)", probe, c, ok, cerr)
				}
			}
			for _, probe := range []uint64{201, 400, 401, 600} {
				if _, ok, merr := st2.FloorMeta(probe); merr != nil || !ok {
					t.Fatalf("FloorMeta(%d) = (%v, %v)", probe, ok, merr)
				}
			}
			for _, probe := range []uint64{601, 800} {
				if s, serr := st2.Sealed(probe); serr != nil || !s {
					t.Fatalf("Sealed(%d) = (%v, %v)", probe, s, serr)
				}
			}
		})
	}
}

// REQ-wal-reads: ScanLive filters out wholly-superseded, partially-rewound
// same-segment, compacted, and tombstoned entries, detaches payloads, honors
// early callback error termination, and runs linearizably alongside writers.
func TestScanLiveSameSegmentRewindsEarlyStopAndConcurrency(t *testing.T) {
	for _, encKey := range []*[32]byte{nil, testEncKey(0x71)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(dir, testOptions(Options{
				SegmentSize:   64 << 10,
				CacheBytes:    -1,
				EncryptionKey: encKey,
			}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = st.Close() }()

			// Empty store -> zero callbacks, nil error.
			calls := 0
			if err := st.ScanLive(func(uint64, []Entry) error {
				calls++
				return nil
			}); err != nil || calls != 0 {
				t.Fatalf("empty ScanLive = (calls=%d, err=%v), want (0, nil)", calls, err)
			}

			mkBatch := func(lo, hi, ep uint64) []Entry {
				var out []Entry
				for i := lo; i <= hi; i++ {
					out = append(out, ent(i, ep, []byte(fmt.Sprintf("s1-i%d-e%d", i, ep))))
				}
				return out
			}

			// Same-segment rewind chain on stream 1 inside segment 1:
			// 1. [1..12] at epoch 1 (wholly superseded by step 2!)
			// 2. [1..10] at epoch 2 (entries 5..10 superseded by later rewinds!)
			// 3. [5..11] at epoch 3 (wholly superseded intermediate rewind at 5!)
			// 4. [5..8]  at epoch 4 (entries 6..8 superseded by step 5!)
			// 5. [6..9]  at epoch 5
			// 6. SetFloor(1, 2) -> straddles [1..4], leaving live:
			//    3..4 (epoch 2), 5 (epoch 4), 6..9 (epoch 5)!
			for _, b := range [][]Entry{
				mkBatch(1, 12, 1),
				mkBatch(1, 10, 2),
				mkBatch(5, 11, 3),
				mkBatch(5, 8, 4),
				mkBatch(6, 9, 5),
			} {
				if err := st.Append(1, b, nil, Durable); err != nil {
					t.Fatalf("s1 append: %v", err)
				}
			}
			if err := st.SetFloor(1, 2, []byte("f2")); err != nil {
				t.Fatalf("s1 floor: %v", err)
			}

			// Stream 2: fully compacted (last == floor) -> must emit 0 entries.
			if err := st.Append(2, []Entry{ent(1, 1, []byte("dead"))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.SetFloor(2, 1, nil); err != nil {
				t.Fatal(err)
			}
			// Stream 3: tombstoned -> must emit 0 entries.
			if err := st.Append(3, []Entry{ent(1, 1, []byte("tomb"))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Remove(3); err != nil {
				t.Fatal(err)
			}
			// Stream 4: spans segment 1 into segment 2.
			for i := uint64(1); i <= 6; i++ {
				if err := st.Append(4, []Entry{ent(i, 9, bytes.Repeat([]byte{byte(i)}, 14<<10))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}

			got := map[uint64][]Entry{}
			if err := st.ScanLive(func(stream uint64, ents []Entry) error {
				for k := range ents {
					got[stream] = append(got[stream], Entry{
						Index:   ents[k].Index,
						Epoch:   ents[k].Epoch,
						Tag:     ents[k].Tag,
						Payload: bytes.Clone(ents[k].Payload),
					})
					// Mutate the delivered slice in place to prove detachment!
					if len(ents[k].Payload) > 0 {
						ents[k].Payload[0] ^= 0xff
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("ScanLive: %v", err)
			}

			if len(got[2]) != 0 || len(got[3]) != 0 {
				t.Fatalf("ScanLive leaked compacted/tombstoned entries: s2=%d s3=%d", len(got[2]), len(got[3]))
			}
			want1, err := st.Entries(1, 3, 10, math.MaxInt64)
			if err != nil {
				t.Fatalf("Entries(1): %v", err)
			}
			if len(got[1]) != len(want1) {
				t.Fatalf("ScanLive(1) len=%d, want %d", len(got[1]), len(want1))
			}
			for i := range want1 {
				if !entryEqual(got[1][i], want1[i]) {
					t.Fatalf("ScanLive(1)[%d] = %+v, want %+v", i, got[1][i], want1[i])
				}
			}
			want4, err := st.Entries(4, 1, 7, math.MaxInt64)
			if err != nil || len(got[4]) != len(want4) {
				t.Fatalf("Entries(4) = (%d, %v), ScanLive=%d", len(want4), err, len(got[4]))
			}
			for i := range want4 {
				if !entryEqual(got[4][i], want4[i]) {
					t.Fatalf("ScanLive(4)[%d] mismatch", i)
				}
			}

			// Early stop sentinel must return verbatim AND release segment pins
			// so subsequent reclamation is unblocked!
			errStop := errors.New("stop-early")
			seenBeforeStop := 0
			if err := st.ScanLive(func(uint64, []Entry) error {
				seenBeforeStop++
				return errStop
			}); !errors.Is(err, errStop) || seenBeforeStop != 1 {
				t.Fatalf("early-stop ScanLive = (calls=%d, err=%v), want (1, errStop)", seenBeforeStop, err)
			}
			if err := st.Append(1, mkBatch(10, 13, 5), nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.SetFloor(1, 12, nil); err != nil {
				t.Fatal(err)
			}
			if err := st.SetFloor(4, 6, nil); err != nil {
				t.Fatal(err)
			}
			if _, sealedN, err := st.ReclaimBlockers(nil); err != nil || sealedN != 0 {
				t.Fatalf("early-stopped ScanLive leaked segment pin: sealed=%d err=%v", sealedN, err)
			}

			// Cross-segment cursor guard (lr.seg != seg): place stream 1's [1..4]
			// and superseded [5..10] at high offsets (> 40 KiB) in the older segment
			// followed by stream 4's live entry [2], then trigger rotation on stream 1's
			// rewind [5..8] (epoch 9) so it lands at headerLen (off=64) in the newer
			// segment (startOff=64 < recFileOff in the older segment). Without
			// lr.seg != seg, recFileOff < lr.startOff would be false and ScanLive
			// would serve stale epoch-1 bytes from the older segment!
			if err := st.Remove(1); err != nil {
				t.Fatal(err)
			}
			if err := st.Remove(4); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(4, []Entry{ent(1, 1, bytes.Repeat([]byte{0xaa}, 40<<10))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(1, mkBatch(1, 4, 1), nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(1, mkBatch(5, 10, 1), nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Append(4, []Entry{ent(2, 1, []byte("keep-seg-open-past-superseded"))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			rewindSeg2 := []Entry{
				ent(5, 9, bytes.Repeat([]byte{0x59}, 24<<10)),
				ent(6, 9, []byte("s1-i6-e9")),
				ent(7, 9, []byte("s1-i7-e9")),
				ent(8, 9, []byte("s1-i8-e9")),
			}
			if err := st.Append(1, rewindSeg2, nil, Durable); err != nil {
				t.Fatal(err)
			}
			crossGot := map[uint64][]Entry{}
			if err := st.ScanLive(func(stream uint64, ents []Entry) error {
				for k := range ents {
					crossGot[stream] = append(crossGot[stream], Entry{
						Index:   ents[k].Index,
						Epoch:   ents[k].Epoch,
						Tag:     ents[k].Tag,
						Payload: bytes.Clone(ents[k].Payload),
					})
				}
				return nil
			}); err != nil {
				t.Fatalf("cross-seg ScanLive: %v", err)
			}
			if len(crossGot[1]) != 8 || crossGot[1][4].Epoch != 9 || crossGot[1][7].Index != 8 {
				t.Fatalf("cross-seg ScanLive(1) = len %d ep4=%d, want [1..4]@ep1 + [5..8]@ep9", len(crossGot[1]), crossGot[1][4].Epoch)
			}

			// Concurrent writer + ScanLive stress on this store.
			stopConc := make(chan struct{})
			var concWG sync.WaitGroup
			concErr := make(chan error, 2)
			concWG.Add(1)
			go func() {
				defer concWG.Done()
				defer close(stopConc)
				curLast := uint64(8)
				ep := uint64(10)
				for step := 0; step < 30; step++ {
					if step%4 == 3 && curLast >= 4 {
						ep++
						if werr := st.Append(1, mkBatch(curLast-1, curLast+1, ep), nil, Durable); werr != nil {
							concErr <- werr
							return
						}
						curLast++
					} else {
						curLast++
						if werr := st.Append(1, mkBatch(curLast, curLast, ep), nil, Durable); werr != nil {
							concErr <- werr
							return
						}
					}
				}
			}()
			for {
				select {
				case <-stopConc:
					goto concDone
				default:
				}
				prev := map[uint64]uint64{}
				if serr := st.ScanLive(func(stream uint64, ents []Entry) error {
					for _, e := range ents {
						if p, ok := prev[stream]; ok && e.Index != p+1 {
							return fmt.Errorf("concurrent ScanLive gap on s%d: %d -> %d", stream, p, e.Index)
						}
						prev[stream] = e.Index
					}
					return nil
				}); serr != nil {
					concWG.Wait()
					t.Fatalf("concurrent ScanLive failed: %v", serr)
				}
			}
		concDone:
			concWG.Wait()
			select {
			case werr := <-concErr:
				t.Fatalf("concurrent writer failed: %v", werr)
			default:
			}
		})

		// REQ-wal-cold-read: ScanLive over a corrupted segment refuses with an
		// error without serving corrupt bytes, without poisoning the store, and
		// without leaking segReadPins.
		t.Run(name+"/corrupt-segment-refuses-latch-free", func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(dir, testOptions(Options{
				SegmentSize:   16 << 10,
				CacheBytes:    -1,
				EncryptionKey: encKey,
			}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = st.Close() }()
			if err := st.Append(1, []Entry{ent(1, 1, bytes.Repeat([]byte{0x55}, 512))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			st.seg.mu.Lock()
			segPath := st.seg.active.path
			st.seg.mu.Unlock()
			f, err := os.OpenFile(segPath, os.O_RDWR, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			if _, err := f.ReadAt(b[:], headerLen+recHdrLen+32); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			b[0] ^= 0xff
			if _, err := f.WriteAt(b[:], headerLen+recHdrLen+32); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			_ = f.Close()

			emitted := 0
			if err := st.ScanLive(func(uint64, []Entry) error {
				emitted++
				return nil
			}); err == nil || emitted != 0 {
				t.Fatalf("corrupt ScanLive = (emitted=%d, err=%v), want (0, non-nil)", emitted, err)
			}
			if st.Poisoned() {
				t.Fatal("cold-read corruption in ScanLive poisoned the store")
			}
			st.seg.readPins.mu.Lock()
			pinned := len(st.seg.readPins.refs)
			st.seg.readPins.mu.Unlock()
			if pinned != 0 {
				t.Fatalf("corrupt ScanLive leaked %d segment read pin(s)", pinned)
			}
		})
	}
}

// REQ-wal-reclaim-safety & REQ-wal-reclaim-blockers: when a shrinking rewind
// supersedes higher entry indices from an older sealed segment, compacting up
// to the new lower last index satisfies the older segment's floor predicate
// without wedging prefix reclamation or reporting a phantom ReclaimBlocker.
func TestShrinkingRewindUnblocksReclamationAndReclaimBlockers(t *testing.T) {
	dir := testStoreDir(t)
	opts := testOptions(Options{SegmentSize: 1024})
	st, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 6; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 160))}, nil, Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	// Shrinking rewind in active segment: replaces [1..6] with [1..2] (last = 2).
	if err := st.Append(1, []Entry{
		ent(1, 2, []byte("rw1")),
		ent(2, 2, []byte("rw2")),
	}, nil, Durable); err != nil {
		t.Fatalf("shrinking rewind: %v", err)
	}
	// Compact all remaining live entries [1..2] (floor = 2 == last):
	// must NOT report stream 1 as a blocker and MUST reclaim sealed segments!
	if err := st.SetFloor(1, 2, []byte("f2")); err != nil {
		t.Fatalf("setfloor 2: %v", err)
	}
	blockers, sealedN, err := st.ReclaimBlockers(nil)
	if err != nil || len(blockers) != 0 || sealedN != 0 {
		_ = st.Close()
		t.Fatalf("after shrinking rewind + SetFloor(2): blockers=%v sealed=%d err=%v, want ([], 0, nil)", blockers, sealedN, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if first, _ := st2.First(1); first != 3 {
		t.Fatalf("reopened First(1) = %d, want 3", first)
	}
	if last, _ := st2.Last(1); last != 2 {
		t.Fatalf("reopened Last(1) = %d, want 2", last)
	}
}

// REQ-wal-chain & REQ-wal-frame: scatter-gather frame construction
// (buildAppendIovs + sealVectoredFrame over xxh3.Hasher) produces bit-exact
// wire bytes and chained XXH3 digests matching contiguous appendPayload +
// sealFrame across all seed transitions, cell states, entry counts, and XXH3
// block-size regimes.
func TestPropVectoredFrameAndHasherBitExactParity(t *testing.T) {
	var sharedHasher xxh3.Hasher
	rapid.Check(t, func(rt *rapid.T) {
		seed := rapid.SampledFrom([]uint64{
			0,
			1,
			^uint64(0),
			rapid.Uint64().Draw(rt, "randSeed"),
		}).Draw(rt, "seed")
		stream := rapid.Uint64Range(1, 1000).Draw(rt, "stream")
		hasCell := rapid.Bool().Draw(rt, "hasCell")
		var cell *Cell
		var rev uint64
		if hasCell {
			c := Cell{Words: [5]uint64{
				rapid.Uint64().Draw(rt, "w0"),
				rapid.Uint64().Draw(rt, "w1"),
				rapid.Uint64().Draw(rt, "w2"),
				rapid.Uint64().Draw(rt, "w3"),
				rapid.Uint64().Draw(rt, "w4"),
			}}
			cell = &c
			rev = rapid.Uint64Range(1, 1<<32).Draw(rt, "rev")
		}
		nEnts := rapid.IntRange(0, 48).Draw(rt, "nEnts")
		firstIdx := rapid.Uint64Range(1, 10000).Draw(rt, "firstIdx")
		ents := make([]Entry, nEnts)
		for i := 0; i < nEnts; i++ {
			plen := rapid.SampledFrom([]int{
				0, 1, 7, 16, 17, 63, 64, 128, 129, 239, 240, 241,
				512, 1023, 1024, 1025, 1087, 1088, 1089, 2048, 4097,
			}).Draw(rt, fmt.Sprintf("plen-%d", i))
			var pl []byte
			if plen > 0 {
				pl = make([]byte, plen)
				fillByte := byte(rapid.Uint8().Draw(rt, fmt.Sprintf("fill-%d", i)))
				for k := range pl {
					pl[k] = fillByte ^ byte(k*31+i)
				}
			}
			ents[i] = Entry{
				Index:   firstIdx + uint64(i),
				Epoch:   rapid.Uint64Range(1, 100).Draw(rt, fmt.Sprintf("ep-%d", i)),
				Tag:     rapid.Uint8().Draw(rt, fmt.Sprintf("tag-%d", i)),
				Payload: pl,
			}
		}

		wireLen, ok := appendWireLen(ents, cell != nil, false)
		if !ok {
			rt.Fatalf("appendWireLen failed unexpectedly")
		}
		wantBuf := appendPayload(make([]byte, recHdrLen, wireLen), stream, ents, cell, rev)
		wantBuf, wantD := sealFrame(wantBuf, 0, seed)

		hdrBuf := make([]byte, 0, appendHeaderOnlyLen(len(ents), cell != nil))
		iovs := buildAppendIovs(hdrBuf, nil, stream, ents, cell, rev)
		for k, b := range iovs {
			if len(b) == 0 {
				rt.Fatalf("iovs[%d] is empty", k)
			}
		}
		gotD := sealVectoredFrame(&sharedHasher, iovs, int(wireLen)-recHdrLen, seed)
		if gotD != wantD {
			rt.Fatalf("digest mismatch: got %#x, want %#x (seed=%#x nEnts=%d)", gotD, wantD, seed, nEnts)
		}
		gotBuf := bytes.Join(iovs, nil)
		if !bytes.Equal(gotBuf, wantBuf) {
			rt.Fatalf("framed wire mismatch: len got=%d want=%d", len(gotBuf), len(wantBuf))
		}
	})
}

func TestWritevAtSteppedChunkingShortWritesEINTRAndErrors(t *testing.T) {
	// 1. Empty / all-zero-len slices issue zero calls.
	calls := 0
	n, err := writevAtStepped(func([][]byte, int64) (int, error) {
		calls++
		return 0, nil
	}, [][]byte{nil, {}}, 128, 4)
	if err != nil || n != 0 || calls != 0 {
		t.Fatalf("empty bufs = (%d, %v, calls=%d), want (0, nil, 0)", n, err, calls)
	}

	// 2. Chunking across maxIov (both <=8 stack splitScratch and >8 heap splitScratch),
	// interleaved empty slices, 1-byte and mid-iovec short writes, and EINTR retries
	// without mutating caller slice headers.
	for _, maxIov := range []int{3, 12} {
		orig := make([][]byte, 29)
		var want []byte
		for i := range orig {
			if i%5 == 2 {
				orig[i] = nil
				continue
			}
			b := bytes.Repeat([]byte{byte(0x20 + i)}, 13+i*3)
			orig[i] = b
			want = append(want, b...)
		}
		savedPtrs := make([]*byte, len(orig))
		savedLens := make([]int, len(orig))
		for i := range orig {
			savedLens[i] = len(orig[i])
			if len(orig[i]) > 0 {
				savedPtrs[i] = &orig[i][0]
			}
		}

		const baseOff = 64
		disk := make([]byte, baseOff+len(want)+64)
		step := 0
		gotN, err := writevAtStepped(func(chunk [][]byte, off int64) (int, error) {
			if len(chunk) > maxIov {
				t.Fatalf("chunk len %d exceeds maxIov %d", len(chunk), maxIov)
			}
			step++
			if step%4 == 1 {
				return 0, unix.EINTR
			}
			var flat []byte
			for _, c := range chunk {
				flat = append(flat, c...)
			}
			// Deterministic short writes splitting across slice boundaries:
			limit := len(flat)
			switch step % 3 {
			case 0:
				limit = min(limit, 1)
			case 1:
				limit = min(limit, max(1, len(flat)/2))
			}
			copy(disk[off:], flat[:limit])
			if step%5 == 0 {
				return limit, unix.EINTR
			}
			return limit, nil
		}, orig, baseOff, maxIov)
		if err != nil || gotN != len(want) {
			t.Fatalf("maxIov=%d writevAtStepped = (%d, %v), want (%d, nil)", maxIov, gotN, err, len(want))
		}
		if !bytes.Equal(disk[baseOff:baseOff+len(want)], want) {
			t.Fatalf("maxIov=%d disk bytes mismatch", maxIov)
		}
		for i := range orig {
			if len(orig[i]) != savedLens[i] {
				t.Fatalf("caller slice %d len mutated: %d != %d", i, len(orig[i]), savedLens[i])
			}
			if len(orig[i]) > 0 && &orig[i][0] != savedPtrs[i] {
				t.Fatalf("caller slice %d base pointer mutated", i)
			}
		}
	}

	// 3. Zero-byte progress without error -> io.ErrShortWrite.
	if _, err := writevAtStepped(func([][]byte, int64) (int, error) {
		return 0, nil
	}, [][]byte{[]byte("abc")}, 0, 4); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("(0, nil) err = %v, want io.ErrShortWrite", err)
	}

	// 4. Over-reported byte count (> remaining) -> io.ErrShortWrite.
	if _, err := writevAtStepped(func([][]byte, int64) (int, error) {
		return 10, nil
	}, [][]byte{[]byte("abc")}, 0, 4); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("over-report err = %v, want io.ErrShortWrite", err)
	}

	// 5. Partial write followed by hard error returns partial count + error.
	sentinel := errors.New("enospc")
	calls = 0
	gotN, err := writevAtStepped(func([][]byte, int64) (int, error) {
		calls++
		if calls == 1 {
			return 2, nil
		}
		return 1, sentinel
	}, [][]byte{[]byte("abcdef")}, 0, 4)
	if !errors.Is(err, sentinel) || gotN != 3 {
		t.Fatalf("partial+err = (%d, %v), want (3, sentinel)", gotN, err)
	}
}

type steppedVectoredFS struct {
	FS
	writevCalls   atomic.Int64
	writeAtCalls  atomic.Int64
	maxIov        int
	shortStep     int
	failOnWritev  atomic.Int64
	dropVecOnOpen atomic.Bool
}

type steppedVectoredFile struct {
	File
	parent *steppedVectoredFS
}

func (f *steppedVectoredFile) WriteAt(p []byte, off int64) (int, error) {
	f.parent.writeAtCalls.Add(1)
	return f.File.WriteAt(p, off)
}

func (f *steppedVectoredFile) writevAt(bufs [][]byte, off int64) (int, error) {
	callIdx := f.parent.writevCalls.Add(1)
	if failAt := f.parent.failOnWritev.Load(); failAt > 0 && callIdx >= failAt {
		return 0, errors.New("injected writevAt fault")
	}
	return writevAtStepped(func(chunk [][]byte, coff int64) (int, error) {
		var flat []byte
		for _, c := range chunk {
			flat = append(flat, c...)
		}
		if f.parent.shortStep > 0 && len(flat) > f.parent.shortStep {
			flat = flat[:f.parent.shortStep]
		}
		return f.File.WriteAt(flat, coff)
	}, bufs, off, f.parent.maxIov)
}

type plainWrapperFile struct {
	File
	parent *steppedVectoredFS
}

func (f *plainWrapperFile) WriteAt(p []byte, off int64) (int, error) {
	f.parent.writeAtCalls.Add(1)
	return f.File.WriteAt(p, off)
}

func (s *steppedVectoredFS) wrap(f File, err error) (File, error) {
	if err != nil {
		return nil, err
	}
	if s.dropVecOnOpen.Load() {
		return &plainWrapperFile{File: f, parent: s}, nil
	}
	return &steppedVectoredFile{File: f, parent: s}, nil
}

func (s *steppedVectoredFS) Create(name string) (File, error) {
	return s.wrap(s.FS.Create(name))
}

func (s *steppedVectoredFS) OpenWrite(name string) (File, error) {
	return s.wrap(s.FS.OpenWrite(name))
}

// REQ-wal-append, REQ-wal-encryption, & REQ-wal-poison-latch:
// oversized unencrypted appends issue scatter-gather writevAt across pooled
// and unpooled iovec shapes (including short writes, maxIov splits, and
// mid-call rotation fallback onto a non-vectored File), oversized
// encrypted/non-vectored appends and metadata records frame outside s.mu via
// bounded size-bucketed pools, and writevAt errors latch poison.
func TestOversizedAppendVectoredAndPooledStoreLifecycle(t *testing.T) {
	t.Run("vectored-short-writes-and-pools", func(t *testing.T) {
		vfs := &steppedVectoredFS{
			FS:        testFS(),
			maxIov:    4,
			shortStep: 40<<10 + 13,
		}
		dir := testStoreDir(t)
		opts := Options{
			SegmentSize: 32 << 20,
			CacheBytes:  -1,
			FS:          NoSyncFS(vfs), // exercises NoSyncFS -> steppedVectoredFile unwrapping!
		}
		st, err := Open(dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}

		// 1. Single-entry 256 KiB batch (pooled vectoredScratch path).
		p1 := bytes.Repeat([]byte{0xa1}, 256<<10)
		if err := st.Append(1, []Entry{ent(1, 1, p1)}, cellOf(1, 9, 1), Durable); err != nil {
			t.Fatalf("append 256KiB: %v", err)
		}
		if vfs.writevCalls.Load() != 1 {
			t.Fatalf("expected 1 writevAt call after 256KiB append, got %d", vfs.writevCalls.Load())
		}

		// 2. Multi-entry batch with mixed empty + non-empty payloads (>4 entries -> vectoredScratchPool).
		var batch2 []Entry
		for i := uint64(2); i <= 21; i++ {
			var pl []byte
			if i%3 != 0 {
				pl = bytes.Repeat([]byte{byte(i)}, 16<<10)
			}
			batch2 = append(batch2, ent(i, 1, pl))
		}
		if err := st.Append(1, batch2, nil, Durable); err != nil {
			t.Fatalf("append multi-entry: %v", err)
		}
		if vfs.writevCalls.Load() != 2 {
			t.Fatalf("expected 2 writevAt calls, got %d", vfs.writevCalls.Load())
		}

		// 3. Unpooled vectored header path (> maxPooledVectoredEnts = 2048 entries).
		batch3 := make([]Entry, 2100)
		for i := range batch3 {
			idx := uint64(22 + i)
			batch3[i] = ent(idx, 2, []byte{byte(idx), byte(idx >> 8), 0x5a, 0xa5, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc})
		}
		if err := st.Append(1, batch3, nil, Durable); err != nil {
			t.Fatalf("append 2100-entry vectored batch: %v", err)
		}
		if vfs.writevCalls.Load() != 3 {
			t.Fatalf("expected 3 writevAt calls, got %d", vfs.writevCalls.Load())
		}

		// Verify cold Entries, ScanLive, and Scrub before and after reopen.
		got1, err := st.Entries(1, 1, 2122, math.MaxInt64)
		if err != nil || len(got1) != 2121 || !bytes.Equal(got1[0].Payload, p1) {
			t.Fatalf("Entries(1) = (len=%d, err=%v)", len(got1), err)
		}
		scanCount := 0
		if err := st.ScanLive(func(_ uint64, ents []Entry) error {
			scanCount += len(ents)
			return nil
		}); err != nil || scanCount != 2121 {
			t.Fatalf("ScanLive = (count=%d, err=%v)", scanCount, err)
		}
		if rep, err := st.Scrub(); err != nil || len(rep.Findings) != 0 {
			t.Fatalf("Scrub = (%+v, %v)", rep, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}

		st2, err := Open(dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		if last, err := st2.Last(1); err != nil || last != 2121 {
			_ = st2.Close()
			t.Fatalf("reopened Last = (%d, %v), want 2121", last, err)
		}

		// 4. Mid-call rotation fallback: writeAppend enters with vectoredHint=true,
		// then precheckAndRotateLocked rotates onto a non-vectored File
		// (dropVecOnOpen=true) and flattens iovs into getOversizedFrameBuf.
		if err := st2.Append(1, []Entry{ent(2122, 2, bytes.Repeat([]byte{0xcc}, 31<<20))}, nil, Durable); err != nil {
			_ = st2.Close()
			t.Fatalf("fill near maxSize: %v", err)
		}
		vfs.dropVecOnOpen.Store(true)
		vecBeforeFallback := vfs.writevCalls.Load()
		pFallback := bytes.Repeat([]byte{0xdd}, 1<<20)
		if err := st2.Append(1, []Entry{ent(2123, 2, pFallback)}, nil, Durable); err != nil {
			_ = st2.Close()
			t.Fatalf("append across non-vectored rotation: %v", err)
		}
		if vfs.writevCalls.Load() != vecBeforeFallback {
			_ = st2.Close()
			t.Fatalf("expected non-vectored fallback to use WriteAt, writevCalls=%d->%d", vecBeforeFallback, vfs.writevCalls.Load())
		}
		gotFb, err := st2.Entries(1, 2123, 2124, math.MaxInt64)
		if err != nil || len(gotFb) != 1 || !bytes.Equal(gotFb[0].Payload, pFallback) {
			_ = st2.Close()
			t.Fatalf("fallback Entries(2123) = (len=%d, err=%v)", len(gotFb), err)
		}

		// Rotate back onto a vectored File and inject writevAt fault -> must poison (REQ-wal-poison-latch).
		vfs.dropVecOnOpen.Store(false)
		if err := st2.Append(1, []Entry{ent(2124, 2, bytes.Repeat([]byte{0xef}, 31<<20+512<<10))}, nil, Durable); err != nil {
			_ = st2.Close()
			t.Fatalf("rotate back to vectored segment: %v", err)
		}
		vfs.failOnWritev.Store(vfs.writevCalls.Load() + 1)
		werr := st2.Append(1, []Entry{ent(2125, 2, bytes.Repeat([]byte{0xee}, 128<<10))}, nil, Durable)
		if werr == nil || !st2.Poisoned() {
			_ = st2.Close()
			t.Fatalf("expected writevAt error to poison store, got err=%v poisoned=%v", werr, st2.Poisoned())
		}
		_ = st2.Close()
	})

	// 5. Encrypted and non-vectored oversized framing across pool buckets (64 KiB+1 .. >16 MiB unpooled)
	// plus oversized SetFloor / Install metadata (> 64 KiB).
	for _, encKey := range []*[32]byte{nil, testEncKey(0x88)} {
		mode := "non-vectored-plain"
		if encKey != nil {
			mode = "encrypted"
		}
		t.Run(mode, func(t *testing.T) {
			vfs := &steppedVectoredFS{FS: testFS()}
			vfs.dropVecOnOpen.Store(true)
			dir := testStoreDir(t)
			opts := Options{
				SegmentSize:   32 << 20,
				CacheBytes:    -1,
				EncryptionKey: encKey,
				FS:            vfs,
			}
			st, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			sizes := []int{
				64<<10 + 17, // bucket 0 (128 KiB)
				256 << 10,   // bucket 1 (256 KiB)
				2 << 20,     // bucket 4 (2 MiB)
				17 << 20,    // > 16 MiB unpooled path!
			}
			for i, sz := range sizes {
				idx := uint64(i + 1)
				pl := bytes.Repeat([]byte{byte(0x30 + i)}, sz)
				if err := st.Append(1, []Entry{ent(idx, 1, pl)}, nil, Durable); err != nil {
					t.Fatalf("append size %d: %v", sz, err)
				}
			}
			bigMeta := bytes.Repeat([]byte{0x77}, 96<<10)
			if err := st.SetFloor(1, 2, bigMeta); err != nil {
				t.Fatalf("oversized SetFloor: %v", err)
			}
			bigInstMeta := bytes.Repeat([]byte{0x99}, 100<<10)
			if err := st.Install(2, 50, 3, bigInstMeta); err != nil {
				t.Fatalf("oversized Install: %v", err)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			st2, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()
			gotEnts, err := st2.Entries(1, 3, 5, math.MaxInt64)
			if err != nil || len(gotEnts) != 2 || len(gotEnts[1].Payload) != 17<<20 {
				t.Fatalf("reopened Entries(1, 3, 5) = (len=%d, err=%v)", len(gotEnts), err)
			}
			if fm1, ok, err := st2.FloorMeta(1); err != nil || !ok || !bytes.Equal(fm1, bigMeta) {
				t.Fatalf("FloorMeta(1) mismatch: ok=%v err=%v", ok, err)
			}
			if fm2, ok, err := st2.FloorMeta(2); err != nil || !ok || !bytes.Equal(fm2, bigInstMeta) {
				t.Fatalf("FloorMeta(2) mismatch: ok=%v err=%v", ok, err)
			}
		})
	}
}
