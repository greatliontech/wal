package wal

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// Cold reads must survive a reopen (empty cache) across segment rotations
// and sample boundaries: payloads are sized so one provider range spans
// several samples and the log spans several segments.
func TestColdReadAcrossSegmentsAndSamples(t *testing.T) {
	dir := testStoreDir(t)
	open := func() (*Store, error) {
		return Open(dir, testOptions(Options{SegmentSize: 128 << 10, CacheBytes: -1}))
	}
	st, err := open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const n = 120
	payload := func(i uint64) []byte {
		return bytes.Repeat([]byte{byte(i)}, 2048)
	}
	for i := uint64(1); i <= n; i++ {
		if err := st.Append(7, []Entry{ent(i, 1+i/50, payload(i))}, cellOf(1+i/50, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if st, err = open(); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()

	ents, err := st.Entries(7, 1, n+1, math.MaxInt64)
	if err != nil || len(ents) != n {
		t.Fatalf("cold Entries: %d entries, err %v", len(ents), err)
	}
	for i, e := range ents {
		want := uint64(i + 1)
		if e.Index != want || !bytes.Equal(e.Payload, payload(want)) {
			t.Fatalf("cold entry %d: index %d, payload mismatch", i, e.Index)
		}
	}
	// Random single-entry probes (the sparse-sample seek path).
	for _, i := range []uint64{1, 33, 34, 77, n} {
		epoch, err := st.Epoch(7, i)
		if err != nil || epoch != 1+i/50 {
			t.Fatalf("cold Epoch(%d): got (%d, %v) want %d", i, epoch, err, 1+i/50)
		}
	}

	// Epoch(last) is a consumer's hottest probe; the index serves it from
	// the lastEpoch scalar even on a cold (post-restart) store — never a
	// segment scan.
	scans := st.ix.coldScans.Load()
	for i := 0; i < 3; i++ {
		if epoch, err := st.Epoch(7, n); err != nil || epoch != 1+n/50 {
			t.Fatalf("Epoch(last): got (%d, %v)", epoch, err)
		}
	}
	if got := st.ix.coldScans.Load(); got != scans {
		t.Fatalf("Epoch(last) went cold: %d scans", got-scans)
	}
}

// A rewind must start a NEW provider range even within the same segment:
// extending the cut range would let a cold scan from an early sample
// return the SUPERSEDED record's entry for a rewound index. Runs cold
// (every read hits the segments) and cached (the rewind must also evict
// the superseded tail from the cache — a stale cached epoch would be
// served as current).
func TestRewindAuthority(t *testing.T) {
	for name, cacheBytes := range map[string]int64{"cold": -1, "cached": 1 << 20} {
		t.Run(name, func(t *testing.T) { testRewindAuthority(t, cacheBytes) })
	}
}

func testRewindAuthority(t *testing.T, cacheBytes int64) {
	dir := testStoreDir(t)
	open := func() (*Store, error) {
		return Open(dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: cacheBytes}))
	}
	st, err := open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	var ents []Entry
	for i := uint64(1); i <= 10; i++ {
		ents = append(ents, ent(i, 1, []byte{1, byte(i)}))
	}
	if err := st.Append(3, ents, cellOf(1, 1, 4), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	// Rewind [5..8] at epoch 2 — same segment, records back to back.
	var rw []Entry
	for i := uint64(5); i <= 8; i++ {
		rw = append(rw, ent(i, 2, []byte{2, byte(i)}))
	}
	if err := st.Append(3, rw, cellOf(2, 1, 5), Durable); err != nil {
		t.Fatalf("rewind: %v", err)
	}

	check := func(when string, st *Store) {
		if last, _ := st.Last(3); last != 8 {
			t.Fatalf("%s: last=%d want 8", when, last)
		}
		for i := uint64(1); i <= 8; i++ {
			wantEpoch, wantTag := uint64(1), byte(1)
			if i >= 5 {
				wantEpoch, wantTag = 2, 2
			}
			epoch, err := st.Epoch(3, i)
			if err != nil || epoch != wantEpoch {
				t.Fatalf("%s: Epoch(%d) got (%d,%v) want %d", when, i, epoch, err, wantEpoch)
			}
			es, err := st.Entries(3, i, i+1, math.MaxInt64)
			if err != nil || len(es) != 1 || es[0].Payload[0] != wantTag {
				t.Fatalf("%s: Entries(%d) served the superseded record (err %v)", when, i, err)
			}
		}
	}
	check("live", st)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if st, err = open(); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	check("reopened", st)
}

// A cold read chain-verifies every record it scans: silent segment
// corruption (a flipped bit under the digest) must surface as an error,
// never as a served entry (docs/specs/wal.md §5.3).
func TestColdReadDetectsCorruption(t *testing.T) {
	dir := testStoreDir(t)
	open := func() (*Store, error) {
		return Open(dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: -1}))
	}
	st, err := open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 8; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 128))}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	defer func() { _ = st.Close() }()
	// Corrupt the log AFTER the store validated it (mid-final-segment
	// corruption at open time is a torn tail and legitimately stops the
	// chain; this pins the READ-side verification): flip one payload byte
	// in an early record's data region via a separate descriptor.
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	f, err := os.OpenFile(segs[0], os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	pos := int64(headerLen + 300) // inside an early record's payload
	var b [1]byte
	if _, err := f.ReadAt(b[:], pos); err != nil {
		t.Fatalf("read: %v", err)
	}
	b[0] ^= 0x40
	if _, err := f.WriteAt(b[:], pos); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = f.Close()

	if ents, err := st.Entries(1, 1, 9, math.MaxInt64); err == nil {
		t.Fatalf("cold read served %d entries over corrupted bytes", len(ents))
	}
}

// The cache honors its byte budget: with a tiny budget the head of the
// log is evicted (reads fall through to the cold path and stay correct)
// while accounting never exceeds the budget.
func TestCacheBudget(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: 8 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	const n = 64
	for i := uint64(1); i <= n; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 512))}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	c := st.ix.cache
	c.mu.Lock()
	used, budget := c.used, c.budget
	c.mu.Unlock()
	if used > budget {
		t.Fatalf("cache over budget: %d > %d", used, budget)
	}
	if _, ok := c.get(1, 1); ok {
		t.Fatalf("head entry survived a full budget of newer insertions")
	}
	if _, ok := c.get(1, n); !ok {
		t.Fatalf("tail entry not resident")
	}
	// Head reads still correct via the cold path.
	es, err := st.Entries(1, 1, 9, math.MaxInt64)
	if err != nil || len(es) != 8 || es[0].Payload[0] != 1 {
		t.Fatalf("cold fallback for evicted head: %d entries, err %v", len(es), err)
	}

	// A rewind reclaims the superseded tail's budget immediately: those
	// entries are unreachable (reads stop at the new last; re-covering
	// appends re-put), so leaving them charged would just crowd out live
	// tail entries until FIFO eviction caught up.
	c.mu.Lock()
	usedBefore := c.used
	c.mu.Unlock()
	if err := st.Append(1, []Entry{ent(50, 2, []byte{9})}, cellOf(2, 1, 50), Durable); err != nil {
		t.Fatalf("rewind: %v", err)
	}
	c.mu.Lock()
	usedAfter := c.used
	c.mu.Unlock()
	if usedAfter >= usedBefore {
		t.Fatalf("rewind did not reclaim superseded budget: %d -> %d", usedBefore, usedAfter)
	}
}

// maxBytes always includes the first entry — the deterministic anchor for
// the accounting the conformance probe exercises randomly.
func TestEntriesMaxBytesFirstIncluded(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: -1}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Append(1, []Entry{
		ent(1, 1, bytes.Repeat([]byte{7}, 256)),
		ent(2, 1, bytes.Repeat([]byte{7}, 256)),
	}, cellOf(1, 1, 2), Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	es, err := st.Entries(1, 1, 3, 0)
	if err != nil || len(es) != 1 || es[0].Index != 1 {
		t.Fatalf("maxBytes=0 must return exactly the first entry: %d entries, err %v", len(es), err)
	}
}
