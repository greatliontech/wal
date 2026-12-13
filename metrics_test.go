package wal

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	syncpkg "sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"
)

// Two plain cells fit per segment. Cell 3 seals through 2 and cell 5 seals
// through 4, advancing DurableSeq without updating wave-only LastWave or
// FlushEMA. A subsequent wave covering cells 5 and 6 updates both.
func TestMetricsRotationSeal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		first    Class
		initWave uint64
	}{{"lazy-only", Lazy, 0}, {"durable-first", Durable, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := Open(context.Background(), "wal", Options{FS: newCrashFS(), SegmentSize: MinSegmentSize})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.Append(7, nil, cellOf(0, 0, 1), tc.first); err != nil {
				t.Fatal(err)
			}
			initial := st.FlushEMA()
			if tc.first == Lazy && initial != 0 || tc.first == Durable && initial <= 0 {
				t.Fatalf("first cell: FlushEMA=%d ns, want a sample only for Durable", initial)
			}
			for _, sealSeq := range []uint64{2, 4} {
				// Fill the current segment, then start the next one.
				for i := sealSeq; i <= sealSeq+1; i++ {
					if err := st.Append(7, nil, cellOf(0, 0, i), Lazy); err != nil {
						t.Fatal(err)
					}
				}
				m := st.Metrics()
				if seq := st.DurableSeq(); seq != sealSeq || m.LastWave != tc.initWave {
					t.Errorf("cell %d: DurableSeq=%d LastWave=%d, want %d and %d", sealSeq+1, seq, m.LastWave, sealSeq, tc.initWave)
				}
				_, ema, _ := st.FlushSignal()
				if m.FlushEMA != time.Duration(initial) || ema != m.FlushEMA || st.FlushEMA() != initial {
					t.Errorf("cell %d: seal changed wave EMA: Metrics=%v FlushSignal=%v FlushEMA=%d ns, want %d ns", sealSeq+1, m.FlushEMA, ema, st.FlushEMA(), initial)
				}
			}
			// A wave covers cells 5 and 6. The next seal repeats that
			// coverage; neither a quiet nor an advancing seal alters LastWave.
			if err := st.Append(7, nil, cellOf(0, 0, 6), Durable); err != nil {
				t.Fatal(err)
			}
			before := st.Metrics()
			if err := st.Append(7, nil, cellOf(0, 0, 7), Lazy); err != nil {
				t.Fatal(err)
			}
			after := st.Metrics()
			if seq := st.DurableSeq(); seq != 6 || after.Rotations != before.Rotations+1 ||
				before.LastWave != 2 || after.LastWave != 2 || after.FlushEMA != before.FlushEMA {
				t.Errorf("quiet seal: seq=%d rotations=%d→%d LastWave=%d→%d EMA=%v→%v",
					seq, before.Rotations, after.Rotations, before.LastWave, after.LastWave, before.FlushEMA, after.FlushEMA)
			}
		})
	}
}

// Count attempts independently at the FS boundary. A failed wave ends
// the run immediately; a directory failure follows a wave, the seal and
// the successor's warm-fill. A healthy run also flushes the new write
// and Close. UnsafeNoFsync bypasses the seam; NoSyncFS answers it.
func TestMetricsFlushAttempts(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fail        string
		disk        FS
		unsafe      bool
		files, dirs int64
	}{
		{"file-error", "datasync", newCrashFS(), false, 1, 0},
		{"directory-error", "sync", newCrashFS(), false, 3, 1},
		{"no-sync-fs", "", NoSyncFS(newCrashFS()), false, 5, 1},
		{"unsafe-no-fsync", "", newCrashFS(), true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := flushOrderRotatingEntry(t, false)
			fs := newFaultFS()
			fs.FS = tc.disk
			st, err := Open(context.Background(), "wal", Options{
				FS: fs, SegmentSize: MinSegmentSize, UnsafeNoFsync: tc.unsafe,
			})
			if err != nil {
				t.Fatal(err)
			}
			base := st.Stats().Flushes
			if tc.unsafe && base != 0 {
				t.Errorf("UnsafeNoFsync: open counted %d flushes", base)
			}
			// Wave mode without prewarming: all calls are synchronous.
			issued := make(map[string]int64)
			for _, op := range []string{"datasync", "sync"} {
				fs.arm(op, func(string) error {
					if n, _, _ := st.FlushSignal(); n != base+issued["datasync"]+issued["sync"] {
						t.Errorf("in-flight %s: FlushSignal=%d, want only prior calls (open=%d issued=%v)", op, n, base, issued)
					}
					issued[op]++
					if tc.fail == op && issued[op] == 1 {
						return errInjected
					}
					return nil
				})
			}
			err = st.Append(1, nil, cellOf(0, 0, 1), Durable)
			if err == nil {
				err = st.Append(2, []Entry{c}, nil, Durable)
			}
			closeErr := st.Close()
			var wantErr error
			if tc.fail != "" {
				wantErr = errInjected
			}
			stats, metrics := st.Stats(), st.Metrics()
			if !errors.Is(err, wantErr) || !errors.Is(closeErr, wantErr) || !errors.Is(metrics.PoisonCause, wantErr) {
				t.Fatalf("Append=%v Close=%v poison=%v, want %v", err, closeErr, metrics.PoisonCause, wantErr)
			}
			files, dirs := issued["datasync"], issued["sync"]
			if files != tc.files || dirs != tc.dirs {
				t.Fatalf("issued Datasync=%d Sync=%d, want %d and %d", files, dirs, tc.files, tc.dirs)
			}
			want := base + files + dirs
			signal, _, _ := st.FlushSignal()
			if stats.Flushes != want || metrics.Flushes != want || signal != want {
				t.Errorf("Flushes: Stats=%d Metrics=%d FlushSignal=%d, want %d (open=%d file=%d dir=%d)", stats.Flushes, metrics.Flushes, signal, want, base, files, dirs)
			}
		})
	}
}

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

// A zero-tick wave is distinguishable from no observation. Subsequent
// successful waves update the EMA with weight 1/8; neither the seal before
// cell 3 nor a failed wave contributes a sample.
func TestWaveLatencySamples(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st, fs, _ := openFlushOrderStore(t, Options{Pipe: mode.pipe, SyncWindow: -1})
				defer st.Close()
				for i, tc := range []struct {
					delay, want time.Duration
					fault       error
				}{
					{0, time.Nanosecond, nil},
					{8 * time.Millisecond, time.Millisecond + time.Nanosecond, nil},
					{9 * time.Millisecond, 2*time.Millisecond + time.Nanosecond, nil},
					{12 * time.Millisecond, 2*time.Millisecond + time.Nanosecond, syscall.EIO},
				} {
					fs.arm("datasync", func(string) error {
						time.Sleep(tc.delay)
						return tc.fault
					})
					err := st.Append(7, nil, cellOf(0, 0, uint64(i+1)), Durable)
					if !errors.Is(err, tc.fault) {
						t.Fatalf("wave %d: %v, want %v", i+1, err, tc.fault)
					}
					_, ema, _ := st.FlushSignal()
					if m := st.Metrics(); m.FlushEMA != tc.want || ema != tc.want || st.FlushEMA() != int64(tc.want) {
						t.Fatalf("wave %d: Metrics=%v FlushSignal=%v FlushEMA=%dns, want %v", i+1, m.FlushEMA, ema, st.FlushEMA(), tc.want)
					}
				}
			})
		})
	}
}

// Concurrent Metrics() snapshots taken mid-rotation must never observe a torn
// rotation identity (Rotations == Recycles + PrewarmServed + WarmStalls, §9).
func TestMetricsRotationIdentityConcurrent(t *testing.T) {
	st, err := Open(context.Background(), "wal", Options{
		FS:          NoSyncFS(newCrashFS()),
		SegmentSize: MinSegmentSize,
		Prewarm:     true,
		PoolDepth:   2,
		CacheBytes:  -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var stop atomic.Bool
	var wg syncpkg.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 4000 && !stop.Load(); i++ {
				m := st.Metrics()
				if m.Rotations != m.Recycles+m.PrewarmServed+m.WarmStalls {
					t.Errorf("torn rotation identity: Rotations=%d != Recycles=%d + PrewarmServed=%d + WarmStalls=%d",
						m.Rotations, m.Recycles, m.PrewarmServed, m.WarmStalls)
					return
				}
				runtime.Gosched()
			}
		}()
	}

	payload := bytes.Repeat([]byte{0x5a}, 64)
	for i := uint64(1); i <= 240; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, payload)}, nil, Durable); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("append %d: %v", i, err)
		}
		if i%6 == 0 && i > 2 {
			if err := st.SetFloor(1, i-1, nil); err != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("setfloor %d: %v", i, err)
			}
		}
	}
	stop.Store(true)
	wg.Wait()
	if m := st.Metrics(); m.Rotations == 0 || m.Recycles == 0 {
		t.Fatalf("workload failed to exercise rotations/recycles: %+v", m)
	}
}

// Overlapping flush completions must atomically clear FlushInFlightAge to 0
// when returning to idle and keep it strictly > 0 while any flush remains in
// flight, regardless of goroutine completion interleaving.
func TestFlushInFlightAgeConcurrentOverlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, err := Open(context.Background(), "wal", Options{FS: NoSyncFS(newCrashFS()), SegmentSize: MinSegmentSize})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		s := st.seg
		time.Sleep(5 * time.Millisecond)

		s.flushBegin()
		time.Sleep(10 * time.Millisecond)
		if _, _, age := st.FlushSignal(); age != 10*time.Millisecond {
			t.Fatalf("single in-flight age = %v, want 10ms", age)
		}
		s.flushBegin()
		time.Sleep(7 * time.Millisecond)
		s.flushEnd() // progress with 1 still in flight resets clock to now
		if _, _, age := st.FlushSignal(); age != 0 {
			// At the exact virtual instant of reset, elapsed since reset is 0;
			// advancing 3ms proves the clock remained armed (non-zero state).
			t.Fatalf("age immediately after overlap reset = %v, want 0", age)
		}
		time.Sleep(3 * time.Millisecond)
		if _, _, age := st.FlushSignal(); age != 3*time.Millisecond {
			t.Fatalf("remaining flush age = %v, want 3ms", age)
		}
		s.flushEnd() // returns to idle
		time.Sleep(25 * time.Millisecond)
		if _, _, age := st.FlushSignal(); age != 0 || st.Metrics().FlushInFlightAge != 0 {
			t.Fatalf("idle age leaked: FlushSignal=%v Metrics=%v, want 0", age, st.Metrics().FlushInFlightAge)
		}
	})

	// High-contention concurrent overlap stress under -race: once all workers
	// finish, flushState and FlushInFlightAge must always settle at 0.
	st, err := Open(context.Background(), "wal", Options{FS: NoSyncFS(newCrashFS()), SegmentSize: MinSegmentSize})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var active atomic.Int32
	var stop atomic.Bool
	var readers syncpkg.WaitGroup
	for r := 0; r < 2; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for i := 0; i < 4000 && !stop.Load(); i++ {
				_, _, age := st.FlushSignal()
				if age < 0 {
					t.Errorf("negative FlushInFlightAge: %v", age)
					return
				}
				runtime.Gosched()
			}
		}()
	}
	var workers syncpkg.WaitGroup
	for w := 0; w < 8; w++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := 0; i < 400; i++ {
				active.Add(1)
				st.seg.flushBegin()
				runtime.Gosched()
				st.seg.flushEnd()
				active.Add(-1)
			}
		}()
	}
	workers.Wait()
	stop.Store(true)
	readers.Wait()
	if _, _, age := st.FlushSignal(); age != 0 || st.Metrics().FlushInFlightAge != 0 || st.seg.flushState.Load() != 0 {
		t.Fatalf("post-overlap idle leak: signal=%v metrics=%v state=%#x", age, st.Metrics().FlushInFlightAge, st.seg.flushState.Load())
	}
}

// Packing flushState must cover multi-year store uptimes (full 63-bit
// time.Duration range, ~292 years) without truncating upper timestamp bits at
// 2^54 ns (~208.5 days) and reporting multi-hundred-day false stalls.
func TestFlushInFlightAgeMultiYearUptime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, err := Open(context.Background(), "wal", Options{FS: NoSyncFS(newCrashFS()), SegmentSize: MinSegmentSize})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		for _, uptime := range []time.Duration{
			250 * 24 * time.Hour,       // > 2^54 ns (~208.5 days)
			200 * 365 * 24 * time.Hour, // ~200 years
		} {
			st.seg.epoch = time.Now().Add(-uptime)
			st.seg.flushBegin()
			time.Sleep(15 * time.Millisecond)
			_, _, sigAge := st.FlushSignal()
			metAge := st.Metrics().FlushInFlightAge
			if sigAge != 15*time.Millisecond || metAge != 15*time.Millisecond {
				t.Fatalf("uptime %v: FlushSignal=%v Metrics=%v, want 15ms", uptime, sigAge, metAge)
			}
			st.seg.flushEnd()
			if _, _, idle := st.FlushSignal(); idle != 0 || st.Metrics().FlushInFlightAge != 0 {
				t.Fatalf("uptime %v: idle age leaked: %v / %v", uptime, idle, st.Metrics().FlushInFlightAge)
			}
		}
	})
}

// Differential property witness for flush coverage watermarks, wave-only
// LastWave/FlushEMA accounting, exact Flushes attempt counting (including
// faults and UnsafeNoFsync elision), and rotation identities across wave/pipe,
// plain/encrypted, and injected fault schedules.
func TestFlushWatermarkAndMetricsProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		pipe := rapid.Bool().Draw(rt, "pipe")
		encrypted := rapid.Bool().Draw(rt, "encrypted")
		unsafe := rapid.Bool().Draw(rt, "unsafe")
		poolDepth := rapid.IntRange(-1, 2).Draw(rt, "poolDepth")
		segSize := rapid.Int64Range(MinSegmentSize, 512).Draw(rt, "segSize")
		steps := rapid.IntRange(4, 16).Draw(rt, "steps")
		faultStep := rapid.IntRange(0, steps+2).Draw(rt, "faultStep") // >steps means no fault
		faultOp := rapid.SampledFrom([]string{"datasync", "sync", "close", "fallocate"}).Draw(rt, "faultOp")

		var key []byte
		if encrypted {
			key = testEncKey(0x42)
		}
		disk := newCrashFS()
		faults := newFaultFS()
		faults.FS = disk
		st, err := Open(context.Background(), "wal", Options{
			FS:            faults,
			SegmentSize:   segSize,
			Pipe:          pipe,
			SyncWindow:    -1,
			PoolDepth:     poolDepth,
			UnsafeNoFsync: unsafe,
			EncryptionKey: key,
			CacheBytes:    -1,
		})
		if err != nil {
			rt.Fatalf("Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		openFlushes := st.Stats().Flushes
		if unsafe && openFlushes != 0 {
			rt.Fatalf("UnsafeNoFsync Open counted %d flushes", openFlushes)
		}

		var issuedSyncs atomic.Int64
		var armedOp atomic.Value
		armedOp.Store("")
		var faultFired atomic.Bool
		for _, op := range []string{"datasync", "sync"} {
			op := op
			faults.arm(op, func(string) error {
				issuedSyncs.Add(1)
				if armedOp.Load().(string) == op && faultFired.CompareAndSwap(false, true) {
					return syscall.EIO
				}
				return nil
			})
		}
		faults.arm("close", func(name string) error {
			// Only fault segment closes, never directory handle close on teardown.
			if armedOp.Load().(string) == "close" && filepath.Ext(name) == ".seg" && faultFired.CompareAndSwap(false, true) {
				return syscall.EIO
			}
			return nil
		})
		faults.arm("fallocate", func(string) error {
			if armedOp.Load().(string) == "fallocate" && faultFired.CompareAndSwap(false, true) {
				return syscall.EIO
			}
			return nil
		})

		var (
			modelWriteSeq   uint64
			modelDurableSeq uint64
			modelLastWave   uint64
			modelRotations        = st.Metrics().Rotations
			modelSegBytes   int64 = headerLen
			modelSawWave    bool
			modelPoisoned   bool
			nextIdx         = map[uint64]uint64{1: 1, 2: 1}
		)
		maxPay := int(st.seg.maxRecordWireLen()) - (recHdrLen + appendPayloadHeaderLen + entHeaderLen)
		if encrypted {
			maxPay -= xaesOverhead
		}
		if maxPay < 0 {
			rt.Skip("segment too small for entry")
		}

		for step := 1; step <= steps; step++ {
			if step == faultStep {
				armedOp.Store(faultOp)
			}
			stream := rapid.Uint64Range(1, 2).Draw(rt, "stream")
			kind := rapid.IntRange(0, 2).Draw(rt, "kind") // 0=Lazy cell, 1=Durable sync, 2=Durable async
			var (
				ents    []Entry
				cell    *Cell
				class   = Durable
				wireLen int64
			)
			if kind == 0 {
				class = Lazy
				cell = cellOf(stream, uint64(step), 1)
				w, ok := appendWireLen(nil, true, encrypted)
				if !ok || w > st.seg.maxRecordWireLen() {
					continue
				}
				wireLen = w
			} else {
				hasCell := rapid.Bool().Draw(rt, "hasCell")
				lim := maxPay
				if hasCell {
					lim -= cellBlockLen
					cell = cellOf(stream, uint64(step), 2)
				}
				if lim < 0 {
					hasCell = false
					cell = nil
					lim = maxPay
				}
				plen := rapid.IntRange(0, max(lim, 0)).Draw(rt, "plen")
				ents = []Entry{ent(nextIdx[stream], 1, make([]byte, plen))}
				w, ok := appendWireLen(ents, hasCell, encrypted)
				if !ok || w > st.seg.maxRecordWireLen() {
					continue
				}
				wireLen = w
			}

			willRotate := !modelPoisoned && modelSegBytes > headerLen && modelSegBytes+wireLen > segSize
			preRotWriteSeq := modelWriteSeq

			var opErr error
			if kind == 2 {
				_, done, submitErr := st.AppendAsync(stream, ents, cell, class)
				if submitErr != nil {
					opErr = submitErr
				} else {
					opErr = <-done
				}
			} else {
				opErr = st.Append(stream, ents, cell, class)
			}

			if modelPoisoned {
				if !errors.Is(opErr, syscall.EIO) {
					rt.Fatalf("step %d on poisoned store: err=%v, want EIO", step, opErr)
				}
			} else if opErr != nil {
				if !errors.Is(opErr, syscall.EIO) || !faultFired.Load() {
					rt.Fatalf("step %d unexpected error=%v (faultFired=%v)", step, opErr, faultFired.Load())
				}
				modelPoisoned = true
				// If rotation ran and faulted AFTER stampSeal succeeded (close,
				// fallocate, or dir sync), the seal published preRotWriteSeq.
				if willRotate {
					fop := armedOp.Load().(string)
					if fop == "close" || fop == "fallocate" || fop == "sync" {
						modelDurableSeq = preRotWriteSeq
					}
					// Notice: even if fop == "datasync" during willRotate, in
					// durable mode (!unsafe) the 1st datasync IS stampSeal (so
					// seal failed -> no advance); if warmZeroFill had a 2nd
					// datasync, faultFired only triggers on the 1st datasync.
				}
			} else {
				if len(ents) > 0 {
					nextIdx[stream]++
				}
				if willRotate {
					modelDurableSeq = preRotWriteSeq
					modelRotations++
					modelSegBytes = headerLen
				}
				modelSegBytes += wireLen
				modelWriteSeq++
				if class == Durable {
					delta := modelWriteSeq - modelDurableSeq
					modelLastWave = delta
					modelDurableSeq = modelWriteSeq
					if !unsafe {
						modelSawWave = true
					}
				}
			}

			m := st.Metrics()
			stats := st.Stats()
			sigFlushes, sigEMA, sigAge := st.FlushSignal()
			if st.Poisoned() != modelPoisoned || m.Poisoned != modelPoisoned {
				rt.Fatalf("step %d: Poisoned=%v/%v, want %v", step, st.Poisoned(), m.Poisoned, modelPoisoned)
			}
			if got := st.DurableSeq(); got != modelDurableSeq {
				rt.Fatalf("step %d: DurableSeq=%d, want %d (willRotate=%v poisoned=%v)", step, got, modelDurableSeq, willRotate, modelPoisoned)
			}
			if m.LastWave != modelLastWave {
				rt.Fatalf("step %d: LastWave=%d, want %d", step, m.LastWave, modelLastWave)
			}
			if (m.FlushEMA > 0) != modelSawWave || sigEMA != m.FlushEMA || st.FlushEMA() != int64(m.FlushEMA) {
				rt.Fatalf("step %d: FlushEMA=%v sig=%v raw=%d, wantSawWave=%v", step, m.FlushEMA, sigEMA, st.FlushEMA(), modelSawWave)
			}
			wantFlushes := openFlushes + issuedSyncs.Load()
			if unsafe && wantFlushes != 0 {
				rt.Fatalf("step %d: UnsafeNoFsync issued %d syncs", step, wantFlushes)
			}
			if m.Flushes != wantFlushes || stats.Flushes != wantFlushes || sigFlushes != wantFlushes {
				rt.Fatalf("step %d: Flushes metrics=%d stats=%d sig=%d, want %d", step, m.Flushes, stats.Flushes, sigFlushes, wantFlushes)
			}
			if m.Rotations != modelRotations || m.Rotations != m.Recycles+m.PrewarmServed+m.WarmStalls || m.Segments != int(modelRotations) {
				rt.Fatalf("step %d: Rotations=%d (want %d) Segments=%d, legs=%d+%d+%d",
					step, m.Rotations, modelRotations, m.Segments, m.Recycles, m.PrewarmServed, m.WarmStalls)
			}
			if sigAge != 0 || m.FlushInFlightAge != 0 {
				rt.Fatalf("step %d: quiescent FlushInFlightAge sig=%v metrics=%v, want 0", step, sigAge, m.FlushInFlightAge)
			}
		}
	})
}
