package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
					for {
						select {
						case <-stop:
							return
						default:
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
