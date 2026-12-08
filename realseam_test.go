//go:build !dst

package wal

import (
	"bytes"
	"context"
	"math"
	"os"
	"runtime"
	"testing"
)

func realSeamTempDir(t *testing.T, pattern string) string {
	t.Helper()
	base := ""
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat("/var/tmp"); err == nil && fi.IsDir() {
			base = "/var/tmp"
		}
	}
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// The real seam keeps its own smoke coverage on the host OS build: one
// store lifecycle on the unwrapped filesystem — real dir-chain walk,
// real flushes — so the production passthrough is never exercised only
// through the suites' confined seam. Deliberately machine-local
// evidence on a persistent backing device (/var/tmp on Unix, never tmpfs).
func TestRealSeamSmoke(t *testing.T) {
	dir := realSeamTempDir(t, "wal-realseam-*")
	st, err := Open(context.Background(), dir, Options{SegmentSize: 4 << 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, []byte("real"))}, cellOf(1, 0, 1), Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(context.Background(), dir, Options{SegmentSize: 4 << 10})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if l, _ := st.Last(1); l != 1 {
		t.Fatalf("Last = %d, want 1", l)
	}
}

// TestRealSeamVectoredPwritevAndMaxIov exercises the unwrapped Linux osFile
// unix.Pwritev path on /var/tmp across both a single multi-MiB entry and a
// 1,200-entry batch whose 2,400 scatter-gather slices span three UIO_MAXIOV
// (1024) pwritev chunks.
func TestRealSeamVectoredPwritevAndMaxIov(t *testing.T) {
	dir := realSeamTempDir(t, "wal-realseam-vec-*")

	opts := Options{SegmentSize: 4 << 20, CacheBytes: -1}
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" && !st.seg.vectoredHint.Load() {
		_ = st.Close()
		t.Fatal("expected osFile to enable vectoredHint on linux")
	}

	bigPayload := bytes.Repeat([]byte{0x4b}, 2<<20)
	if err := st.Append(1, []Entry{ent(1, 1, bigPayload)}, cellOf(1, 7, 1), Durable); err != nil {
		_ = st.Close()
		t.Fatalf("append 2MiB: %v", err)
	}

	const multiCount = 1200 // 2,400 iovecs > pwritevMaxIov (1024)
	batch := make([]Entry, multiCount)
	for i := range batch {
		idx := uint64(2 + i)
		batch[i] = ent(idx, 1, bytes.Repeat([]byte{byte(idx)}, 96))
	}
	if err := st.Append(1, batch, nil, Durable); err != nil {
		_ = st.Close()
		t.Fatalf("append %d-entry batch: %v", multiCount, err)
	}
	// Trigger segment rotation so Segment 1 is sealed and Scrub walks it.
	tailPayload := bytes.Repeat([]byte{0x9d}, 2<<20)
	if err := st.Append(1, []Entry{ent(uint64(2+multiCount), 1, tailPayload)}, nil, Durable); err != nil {
		_ = st.Close()
		t.Fatalf("append rotation 2MiB: %v", err)
	}
	if rep, err := st.Scrub(context.Background()); err != nil || rep.Segments < 1 || len(rep.Findings) != 0 {
		_ = st.Close()
		t.Fatalf("scrub: (%+v, %v)", rep, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st2, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	totalEnts := 2 + multiCount
	ents, err := st2.Entries(1, 1, uint64(1+totalEnts), math.MaxInt64)
	if err != nil || len(ents) != totalEnts {
		t.Fatalf("reopened Entries = (len=%d, err=%v), want %d", len(ents), err, totalEnts)
	}
	if !bytes.Equal(ents[0].Payload, bigPayload) {
		t.Fatal("first 2MiB entry payload mismatch")
	}
	wantLastBatchIdx := uint64(1 + multiCount)
	if !bytes.Equal(ents[multiCount].Payload, bytes.Repeat([]byte{byte(wantLastBatchIdx)}, 96)) {
		t.Fatal("third UIO_MAXIOV chunk tail entry payload mismatch")
	}
	if !bytes.Equal(ents[totalEnts-1].Payload, tailPayload) {
		t.Fatal("rotated 2MiB tail entry payload mismatch")
	}
}
