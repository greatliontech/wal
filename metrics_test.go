package wal

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	syncpkg "sync"
	"testing"
	"time"
)

// The in-flight flush instrument: a flush stalled inside its syscall
// is visible through FlushSignal (and the metrics gauge) WHILE it
// stalls — completion-fed instruments cannot see it — and clears
// when the flush completes.
func TestFlushSignalSeesInFlightStall(t *testing.T) {
	ffs := newFaultFS()
	entered := make(chan struct{})
	release := make(chan struct{})
	// Arm only after Open: the store's own opening flushes must not
	// hit the wedge.
	st := openFault(t, ffs, Options{SegmentSize: 1 << 20})
	if _, _, stalled := st.FlushSignal(); stalled != 0 {
		t.Fatalf("stalled = %v before any flush", stalled)
	}
	var once syncpkg.Once
	ffs.arm("datasync", func(string) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return nil
	})
	done := make(chan error, 1)
	go func() {
		done <- st.Append(1, []Entry{ent(1, 1, []byte{1})}, nil, Durable)
	}()
	<-entered
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, stalled := st.FlushSignal(); stalled > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a flush wedged inside its syscall never showed in the signal")
		}
		time.Sleep(100 * time.Microsecond)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("append: %v", err)
	}
	for {
		if _, _, stalled := st.FlushSignal(); stalled == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the in-flight age never cleared after completion")
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// The no-progress clock resets on every completion that leaves work
// outstanding: a busy period of continuously overlapping flushes
// reads as progress, never as an unbounded stall — only a true
// no-completion wedge grows the age.
func TestFlushInFlightAgeResetsOnCompletionUnderOverlap(t *testing.T) {
	st := openFault(t, newFaultFS(), Options{SegmentSize: 1 << 20})
	s := st.seg
	s.flushBegin()
	time.Sleep(60 * time.Millisecond)
	s.flushBegin() // overlap
	s.flushEnd()   // one completes; work still outstanding — progress
	if _, _, stalled := st.FlushSignal(); stalled > 30*time.Millisecond {
		t.Fatalf("stalled = %v after a completion with work outstanding — the busy period's start leaked", stalled)
	}
	s.flushEnd()
	if _, _, stalled := st.FlushSignal(); stalled != 0 {
		t.Fatalf("stalled = %v after the busy period ended, want 0", stalled)
	}
}

// The surface's wiring is pinned by relations, not by >0 checks alone: a
// counter wired to the wrong source breaks an identity even when both
// sources are nonzero (docs/specs/wal.md §9).
func TestMetricsSurface(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512, CacheBytes: -1}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	next := uint64(1)
	for i := 0; i < 60; i++ {
		if err := st.Append(1, []Entry{ent(next, 1, bytes.Repeat([]byte{7}, 32))}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
		if i%10 == 9 && next > 3 {
			if err := st.SetFloor(1, next-2, nil); err != nil {
				t.Fatalf("setfloor: %v", err)
			}
		}
	}
	// Cold reads (cache disabled): the tail above the floor. The DELTA
	// pins ColdScans' wiring — reads move it while nothing else does.
	cold0 := st.Metrics().ColdScans
	fi, _ := st.First(1)
	if _, err := st.Entries(1, fi, next, math.MaxInt64); err != nil {
		t.Fatalf("entries: %v", err)
	}

	m := st.Metrics()
	if m.ColdScans <= cold0 {
		t.Fatalf("ColdScans did not move across a cold read: %d -> %d", cold0, m.ColdScans)
	}
	// Movement: every counter this workload exercises is nonzero.
	if m.Flushes == 0 || m.Appends == 0 || m.BytesWritten == 0 || m.LiveBytes == 0 ||
		m.Rotations == 0 || m.Recycles == 0 || m.WarmStalls == 0 || m.ColdScans == 0 {
		t.Fatalf("dead counters in %+v", m)
	}
	if m.Poisoned || m.PoisonCause != nil {
		t.Fatalf("healthy store reports poison: %+v", m)
	}
	// Identities: wiring a field to the wrong source breaks these.
	if m.Rotations != m.Recycles+m.PrewarmServed+m.WarmStalls {
		t.Fatalf("rotation identity broken: %d != %d+%d+%d",
			m.Rotations, m.Recycles, m.PrewarmServed, m.WarmStalls)
	}
	if m.Flushes != st.Stats().Flushes {
		t.Fatalf("Flushes=%d diverges from the physical counter %d", m.Flushes, st.Stats().Flushes)
	}
	if m.Appends < 66 { // 60 appends + 6 floor markers; refreshes only add
		t.Fatalf("Appends=%d, workload wrote at least 66 records", m.Appends)
	}
	if m.FlushEMA <= 0 {
		t.Fatalf("FlushEMA never observed a flush: %v", m.FlushEMA)
	}
	if m.LastWave == 0 {
		t.Fatalf("LastWave never recorded a wave")
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	if m.Segments != len(segs) {
		t.Fatalf("Segments=%d, disk has %d", m.Segments, len(segs))
	}
	pool, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
	if m.PoolDepth != len(pool) {
		t.Fatalf("PoolDepth=%d, disk has %d", m.PoolDepth, len(pool))
	}
	if m.CacheBudget != 0 || m.CacheBytes != 0 {
		t.Fatalf("disabled cache reports occupancy: bytes=%d budget=%d", m.CacheBytes, m.CacheBudget)
	}
	if m.LiveBytes > m.BytesWritten {
		t.Fatalf("live %d exceeds written %d", m.LiveBytes, m.BytesWritten)
	}
	st.seg.poison(os.ErrClosed) // poison arm reuses the open store
	if pm := st.Metrics(); !pm.Poisoned || pm.PoisonCause == nil {
		t.Fatalf("poisoned store not reported: %+v", pm)
	}
}

// The cache gauges ride the same surface: occupancy is bounded by the
// budget and both report through Metrics.
func TestMetricsCacheGauges(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: 8 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	for i := uint64(1); i <= 32; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{1}, 512))}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	m := st.Metrics()
	if m.CacheBudget != 8<<10 {
		t.Fatalf("CacheBudget=%d", m.CacheBudget)
	}
	if m.CacheBytes == 0 || m.CacheBytes > m.CacheBudget {
		t.Fatalf("CacheBytes=%d outside (0, %d]", m.CacheBytes, m.CacheBudget)
	}
}

// PrewarmServed rides the rotation identity too — pinned with the spare
// pipeline actually serving (the other legs are pinned by the surface
// test's workload).
func TestMetricsPrewarmServed(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320, Prewarm: true}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	// The creator is async: wait for the first spare so a rotation is
	// deterministically served by it.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st.seg.sp.mu.Lock()
		ready := st.seg.sp.file != nil
		st.seg.sp.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("spare creator never produced a spare")
		}
		time.Sleep(time.Millisecond)
	}
	for i := uint64(1); i <= 12; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	m := st.Metrics()
	if m.PrewarmServed == 0 {
		t.Fatalf("PrewarmServed never moved: %+v", m)
	}
	if m.Rotations != m.Recycles+m.PrewarmServed+m.WarmStalls {
		t.Fatalf("rotation identity broken with prewarm: %d != %d+%d+%d",
			m.Rotations, m.Recycles, m.PrewarmServed, m.WarmStalls)
	}
}
