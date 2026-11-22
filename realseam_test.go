//go:build !dst

package wal

import (
	"os"
	"testing"
)

// The real seam keeps its own smoke coverage on the host OS build: one
// store lifecycle on the unwrapped filesystem — real dir-chain walk,
// real flushes — so the production passthrough is never exercised only
// through the suites' confined seam. Deliberately machine-local
// evidence on the persistent backing device (/var/tmp, never tmpfs).
func TestRealSeamSmoke(t *testing.T) {
	dir, err := os.MkdirTemp("/var/tmp", "wal-realseam-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := Open(dir, Options{SegmentSize: 4 << 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, []byte("real"))}, cellOf(1, 0, 1), Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir, Options{SegmentSize: 4 << 10})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if l, _ := st.Last(1); l != 1 {
		t.Fatalf("Last = %d, want 1", l)
	}
}
