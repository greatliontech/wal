//pew:scratch walbench-*
package wal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Benchmarks measure the store's own cost surfaces: append latency and
// throughput across payload size, sync mode, and stream parallelism;
// cell writes by durability class; reads by cache temperature; floor
// raises with live reclamation; and open/replay.
//
// Medium discipline: device flush cost dominates durable operations, so
// benchmarks run on a REAL filesystem — the package directory's own
// medium by default (never the system tempdir: tmpfs makes fdatasync a
// no-op and durable numbers fiction), or WAL_BENCH_DIR to target
// another medium. The no-fsync variants isolate the store's CPU path on
// the same medium. OpenReplay evicts its input from the kernel page
// cache so the timed open reads the device (crash-recovery semantics);
// the Entries benches deliberately do NOT — see their comment.
//
// Decision-grade runs: a single -benchtime 1s pass quantifies no
// variance. For numbers that drive decisions, run with -count 10
// through benchstat, on a quiet machine with a pinned CPU governor, on
// every target medium. A SIGKILLed run leaks walbench-* directories
// (cleanup never fires) — pew run sweeps them via the //pew:scratch
// declaration before each recording; hand runs remove them by hand.

const benchSegSize = 8 << 20

func benchDir(b *testing.B) string {
	b.Helper()
	parent := os.Getenv("WAL_BENCH_DIR")
	if parent == "" {
		parent = "." // the package dir: real disk, wherever the repo lives
	}
	dir, err := os.MkdirTemp(parent, "walbench-*")
	if err != nil {
		b.Fatalf("bench dir: %v", err)
	}
	b.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			b.Errorf("bench scratch not removed (leaks into the next arm's observation bracket): %v", err)
		}
	})
	return dir
}

// benchOpen opens with Prewarm on — the deliberate steady-state shape;
// inline-warm rotation stalls are a config choice these benchmarks do
// not measure.
func benchOpen(b *testing.B, dir string, o Options) *Store {
	b.Helper()
	if o.SegmentSize == 0 {
		o.SegmentSize = benchSegSize
	}
	o.Prewarm = true
	st, err := Open(context.Background(), dir, o)
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	b.Cleanup(func() { _ = st.Close() })
	return st
}

// recordBytes measures the full persisted size of one append record —
// frame, payload envelope, entries — by appending it and reading the
// segment cursor delta. SetBytes uses this, not the logical entry size,
// so MB/s reflects bytes actually written.
func recordBytes(b *testing.B, st *Store, stream uint64, ents []Entry, cell *Cell) int64 {
	b.Helper()
	st.seg.mu.Lock()
	before := st.seg.size
	st.seg.mu.Unlock()
	if err := st.Append(stream, ents, cell, Durable); err != nil {
		b.Fatalf("probe append: %v", err)
	}
	st.seg.mu.Lock()
	defer st.seg.mu.Unlock()
	return st.seg.size - before
}

type benchSyncMode struct {
	name   string
	pipe   bool
	window time.Duration
}

func benchSyncModes() [3]benchSyncMode {
	return [3]benchSyncMode{
		{"wave", false, 0},
		{"pipe", true, 0},        // adaptive window (EMA/3, clamped)
		{"pipe-eager", true, -1}, // no batching window: flush back-to-back
	}
}

type benchPayload struct {
	name string
	size int
}

func benchPayloads() [3]benchPayload {
	return [3]benchPayload{
		{"64B", 64},
		{"512B", 512},
		{"4KiB", 4 << 10},
	}
}

// One durable entry-append per op, single stream, no cell: the
// uncontended latency floor, flush included. The store grows across
// b.N — rotation and recycling amortize in, which is the sustained
// append shape.
//
//gofresh:pure
func BenchmarkAppendDurable(b *testing.B) {
	benchAppendDurable(b, nil)
}

func benchAppendDurable(b *testing.B, key []byte) {
	for _, mode := range benchSyncModes() {
		for _, pl := range benchPayloads() {
			b.Run(mode.name+"/"+pl.name, func(b *testing.B) {
				st := benchOpen(b, benchDir(b), Options{Pipe: mode.pipe, SyncWindow: mode.window, EncryptionKey: key})
				payload := make([]byte, pl.size)
				var entBuf [1]Entry
				entBuf[0] = Entry{Index: 1, Epoch: 1, Payload: payload}
				b.SetBytes(recordBytes(b, st, 1, entBuf[:], nil))
				b.ReportAllocs()
				for i := 0; b.Loop(); i++ {
					entBuf[0].Index = uint64(i + 2)
					if err := st.Append(1, entBuf[:], nil, Durable); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// The store's CPU ceiling: the identical path with every device flush
// elided — encoding, chaining, indexing, locking. The final rounds
// write hundreds of MB to the bench medium.
//
//gofresh:pure
func BenchmarkAppendNoFsync(b *testing.B) {
	benchAppendNoFsync(b, nil)
}

func benchAppendNoFsync(b *testing.B, key []byte) {
	for _, pl := range benchPayloads() {
		b.Run(pl.name, func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{UnsafeNoFsync: true, EncryptionKey: key})
			payload := make([]byte, pl.size)
			var entBuf [1]Entry
			entBuf[0] = Entry{Index: 1, Epoch: 1, Payload: payload}
			b.SetBytes(recordBytes(b, st, 1, entBuf[:], nil))
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				entBuf[0].Index = uint64(i + 2)
				if err := st.Append(1, entBuf[:], nil, Durable); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Pipelined async appends on ONE stream: depth submits outstanding,
// the slot's prior completion received before each reuse — the
// ordered seam's depth curve. depth-1 is the async surface's
// sequential floor (submit + wait, the sync path's shape with the
// channel hop); higher depths overlap each record's write with the
// prior records' flushes.
//
//gofresh:pure
func BenchmarkAppendAsyncPipelined(b *testing.B) {
	benchAppendAsyncPipelined(b, nil)
}

func benchAppendAsyncPipelined(b *testing.B, key []byte) {
	for _, mode := range benchSyncModes() {
		for _, depth := range []int{1, 4, 16} {
			b.Run(fmt.Sprintf("%s/depth-%d", mode.name, depth), func(b *testing.B) {
				st := benchOpen(b, benchDir(b), Options{Pipe: mode.pipe, SyncWindow: mode.window, EncryptionKey: key})
				payload := make([]byte, 512)
				var entBuf [1]Entry
				entBuf[0] = Entry{Index: 1, Epoch: 1, Payload: payload}
				b.SetBytes(recordBytes(b, st, 1, entBuf[:], nil))
				ring := make([]<-chan error, depth)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					pos := i % depth
					if ring[pos] != nil {
						if err := <-ring[pos]; err != nil {
							b.Fatal(err)
						}
					}
					entBuf[0].Index = uint64(i + 2)
					_, done, err := st.AppendAsync(1, entBuf[:], nil)
					if err != nil {
						b.Fatal(err)
					}
					ring[pos] = done
				}
				// Drain remaining in-flight completions before StopTimer so every
				// accepted AppendAsync in b.N includes its durability barrier.
				for _, d := range ring {
					if d != nil {
						if err := <-d; err != nil {
							b.Fatal(err)
						}
					}
				}
				b.StopTimer()
			})
		}
	}
}

// Concurrent appenders on DISTINCT streams sharing flush barriers — the
// store's purpose. Exactly b.N appends are performed: goroutines claim
// ops from a shared budget, so ns/op is honest in every round.
//
//gofresh:pure
func BenchmarkAppendConcurrentStreams(b *testing.B) {
	benchAppendConcurrentStreams(b, nil)
}

func benchAppendConcurrentStreams(b *testing.B, key []byte) {
	for _, mode := range benchSyncModes() {
		for _, streams := range []int{4, 16} {
			b.Run(fmt.Sprintf("%s/streams-%d", mode.name, streams), func(b *testing.B) {
				st := benchOpen(b, benchDir(b), Options{Pipe: mode.pipe, SyncWindow: mode.window, EncryptionKey: key})
				payload := make([]byte, 512)
				var probe [1]Entry
				probe[0] = Entry{Index: 1, Epoch: 1, Payload: payload}
				b.SetBytes(recordBytes(b, st, 999, probe[:], nil))
				b.ReportAllocs()
				var ready, wg sync.WaitGroup
				start := make(chan struct{})
				var budget atomic.Int64
				errc := make(chan error, streams)
				for g := 1; g <= streams; g++ {
					ready.Add(1)
					wg.Add(1)
					go func(g uint64) {
						defer wg.Done()
						var entBuf [1]Entry
						entBuf[0] = Entry{Epoch: 1, Payload: payload}
						ready.Done()
						<-start
						for idx := uint64(1); budget.Add(1) <= int64(b.N); idx++ {
							entBuf[0].Index = idx
							if err := st.Append(g, entBuf[:], nil, Durable); err != nil {
								errc <- err
								return
							}
						}
					}(uint64(g))
				}
				ready.Wait()
				b.ResetTimer()
				close(start)
				wg.Wait()
				b.StopTimer()
				select {
				case err := <-errc:
					b.Fatal(err)
				default:
				}
			})
		}
	}
}

// Cell-only writes: Durable pays a flush per op (across all sync
// modes); Lazy pays only the record write — mode-independent, so it
// runs once. At large b.N the lazy backlog's kernel writeback lands
// inside the timed region; that is part of the sustained shape.
//
//gofresh:pure
func BenchmarkCellWrite(b *testing.B) {
	run := func(b *testing.B, o Options, class Class) {
		st := benchOpen(b, benchDir(b), o)
		if err := st.Append(1, []Entry{{Index: 1, Epoch: 1, Payload: []byte{1}}}, nil, Durable); err != nil {
			b.Fatal(err)
		}
		cell := Cell{Words: [5]uint64{1, 0, 0}}
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			cell.Words[2] = uint64(i)
			if err := st.Append(1, nil, &cell, class); err != nil {
				b.Fatal(err)
			}
		}
	}
	for _, mode := range benchSyncModes() {
		b.Run("durable/"+mode.name, func(b *testing.B) {
			run(b, Options{Pipe: mode.pipe, SyncWindow: mode.window}, Durable)
		})
	}
	b.Run("lazy", func(b *testing.B) {
		run(b, Options{}, Lazy)
	})
}

// benchFill populates a stream in batches of 64 entries per record —
// one record shape, stated here because it is what the cold scan then
// parses. Flushes are elided: fill durability is not under test.
func benchFill(b *testing.B, st *Store, n int, payload int) {
	b.Helper()
	pl := make([]byte, payload)
	const batch = 64
	for lo := 1; lo <= n; lo += batch {
		ents := make([]Entry, 0, batch)
		for i := lo; i < lo+batch && i <= n; i++ {
			ents = append(ents, Entry{Index: uint64(i), Epoch: 1, Payload: pl})
		}
		if err := st.Append(1, ents, nil, Durable); err != nil {
			b.Fatal(err)
		}
	}
}

// Entries reads. "hot" serves from the store's entry cache. "cold"
// disables the store cache so every read chain-verifies against segment
// bytes — but the fill just wrote those bytes, so the KERNEL page cache
// is warm: cold measures the store's verify-and-parse path, not device
// reads.
//
//gofresh:pure
func BenchmarkEntries(b *testing.B) {
	benchEntries(b, nil)
}

func benchEntries(b *testing.B, key []byte) {
	const n, payload, window = 4096, 512, 64
	for _, temp := range []struct {
		name       string
		cacheBytes int64
	}{{"hot", 64 << 20}, {"cold", -1}} {
		b.Run(temp.name, func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{CacheBytes: temp.cacheBytes, UnsafeNoFsync: true, EncryptionKey: key})
			benchFill(b, st, n, payload)
			b.SetBytes(int64(window) * entStoredSize(Entry{Payload: make([]byte, payload)}))
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				lo := uint64(i%(n-window) + 1)
				if _, err := st.Entries(1, lo, lo+window, math.MaxInt64); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Epoch and Last, separately: the index-only paths raft drives hardest.
//
//gofresh:pure
func BenchmarkIndexReads(b *testing.B) {
	const n = 4096
	setup := func(b *testing.B) *Store {
		st := benchOpen(b, benchDir(b), Options{UnsafeNoFsync: true})
		benchFill(b, st, n, 64)
		return st
	}
	b.Run("epoch", func(b *testing.B) {
		st := setup(b)
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			if _, err := st.Epoch(1, uint64(i%n+1)); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("last", func(b *testing.B) {
		st := setup(b)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := st.Last(1); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// A floor raise with live reclamation behind it: the durable floor
// record, the prefix scan, pin refresh, and pool recycling all ride
// this path. Small segments keep reclamation continuously engaged.
//
//gofresh:pure
func BenchmarkSetFloorReclaim(b *testing.B) {
	for _, mode := range benchSyncModes() {
		b.Run(mode.name, func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{SegmentSize: 64 << 10, Pipe: mode.pipe, SyncWindow: mode.window})
			// Seed an idle stream's cell in segment 1 so reclamation carries
			// live pin-refresh forward across segment life cycles.
			if err := st.Append(2, nil, &Cell{Words: [5]uint64{1}}, Durable); err != nil {
				b.Fatal(err)
			}
			payload := make([]byte, 512)
			const (
				batch       = 32
				topUpWindow = 192 // 6 batches = 2 segments; stays within defaultPoolDepth (4)
			)
			ents := make([]Entry, 0, batch)
			next := uint64(1)
			appendBatches := func(batches int) {
				for k := 0; k < batches; k++ {
					ents = ents[:0]
					for j := 0; j < batch; j++ {
						ents = append(ents, Entry{Index: next, Epoch: 1, Payload: payload})
						next++
					}
					if err := st.Append(1, ents, nil, Durable); err != nil {
						b.Fatal(err)
					}
				}
			}
			// Seal 3 segments (indices 1..288) and open segment 4 (289..320),
			// then advance floor to 64 so segment 1 reclaims after 32 ops.
			appendBatches(10)
			if err := st.SetFloor(1, 64, nil); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				if i > 0 && i%topUpWindow == 0 {
					b.StopTimer()
					appendBatches(topUpWindow / batch)
					b.StartTimer()
				}
				if err := st.SetFloor(1, uint64(65+i), nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Rotation warming: the prewarm arm keeps a warmed spare segment
// ready while the inline arm pays allocation and warming on the
// rotation path itself — the curve behind the Prewarm default. The
// workload is pure append GROWTH: with nothing reclaimed the recycle
// pool stays empty and every rotation must be fed by warming, which
// is exactly the regime the two arms differ in (a live pool serves
// both arms identically — that steady state is ReclaimPoolDepth's
// territory). Flushes are elided: warming cost is allocation
// mechanics (fallocate, header), not flush latency, and the cheap
// baseline keeps the stall visible in ns/op rather than drowned
// under fdatasync; the durable append cost has its own benchmarks.
// warmstalls/op is the inline arm's stall exposure
// (wal.warm_stalls).
//
//gofresh:pure
func BenchmarkRotationWarm(b *testing.B) {
	for _, warm := range []struct {
		name    string
		prewarm bool
	}{{"prewarm", true}, {"inline", false}} {
		b.Run(warm.name, func(b *testing.B) {
			st, err := Open(context.Background(), benchDir(b), Options{SegmentSize: 256 << 10, Pipe: true, Prewarm: warm.prewarm, UnsafeNoFsync: true})
			if err != nil {
				b.Fatalf("open: %v", err)
			}
			b.Cleanup(func() { _ = st.Close() })
			payload := make([]byte, 4<<10)
			var entBuf [1]Entry
			entBuf[0] = Entry{Epoch: 1, Payload: payload}
			next := uint64(1)
			base := st.Metrics()
			b.ReportAllocs()
			var iters int
			for b.Loop() {
				entBuf[0].Index = next
				if err := st.Append(1, entBuf[:], nil, Durable); err != nil {
					b.Fatal(err)
				}
				next++
				iters++
			}
			b.StopTimer()
			m := st.Metrics()
			b.ReportMetric(float64(m.Rotations-base.Rotations)/float64(iters), "rotations/op")
			b.ReportMetric(float64(m.WarmStalls-base.WarmStalls)/float64(iters), "warmstalls/op")
		})
	}
}

// Recycle-pool depth: BURSTY reclamation frees a run of segments at
// once — a floor jump after catch-up, the compaction shape raft
// actually produces — of which the pool keeps at most depth; the
// following rotations draw the pool down and miss once it empties.
// The curve behind the PoolDepth default: recycle hit rate against
// the pool's disk footprint (depth × segment size, held even when
// idle). Per-op reclamation trivially hits at any depth ≥ 1 and
// measures nothing. Flushes elided for the same reason as
// RotationWarm: recycle mechanics, not flush latency.
//
//gofresh:pure
func BenchmarkReclaimPoolDepth(b *testing.B) {
	// 559 B per record (frame + envelope + 512 B payload) on a 64 KiB
	// segment ≈ 117 appends per segment; a 2048-append burst window
	// reclaims ~17.5 segments at once, so even the deepest arm's hit
	// rate is structurally capped near 16/17.5 ≈ 0.91 — the sweep
	// reads relative to that ceiling, not to 1.0.
	const burstWindow = 2048
	for _, depth := range []int{1, 4, 16} {
		b.Run(fmt.Sprintf("depth-%d", depth), func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{SegmentSize: 64 << 10, Pipe: true, PoolDepth: depth, UnsafeNoFsync: true})
			payload := make([]byte, 512)
			var entBuf [1]Entry
			entBuf[0] = Entry{Epoch: 1, Payload: payload}
			next := uint64(1)
			base := st.Metrics()
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				entBuf[0].Index = next
				if err := st.Append(1, entBuf[:], nil, Durable); err != nil {
					b.Fatal(err)
				}
				next++
				if i%burstWindow == burstWindow-1 {
					if err := st.SetFloor(1, next-2, nil); err != nil {
						b.Fatal(err)
					}
				}
			}
			b.StopTimer()
			m := st.Metrics()
			if rot := m.Rotations - base.Rotations; rot > 0 {
				b.ReportMetric(float64(m.Recycles-base.Recycles)/float64(rot), "recycle-hit-rate")
			}
		})
	}
}

// Open/replay of a populated directory with a COLD kernel page cache —
// crash-recovery semantics: the timed open reads the device. The
// template is built and cloned once per round; before each subsequent
// timed open, read-only sealed segments are evicted in place via
// FADV_DONTNEED and the adopted tail segment is restored, synced, and
// evicted outside the timer.
//
//gofresh:pure
func BenchmarkOpenReplay(b *testing.B) {
	benchOpenReplay(b, nil)
}

func benchOpenReplay(b *testing.B, key []byte) {
	runArm := func(b *testing.B, tmpl string, segSize int64) {
		dir := benchDir(b)
		absDir, err := filepath.Abs(dir)
		if err != nil {
			b.Fatalf("abs dir: %v", err)
		}
		fs := ConfinedFS(filepath.Dir(absDir), OSFS())
		copyBuf := make([]byte, 256<<10)
		cloneEvicted(b, tmpl, absDir, copyBuf)

		srcSegs := mustGlob(b, tmpl)
		nSegs := len(srcSegs)
		lastName := filepath.Base(srcSegs[nSegs-1])
		lastSrc := srcSegs[nSegs-1]
		lastDst := filepath.Join(absDir, lastName)
		sealedDst := make([]string, 0, nSegs-1)
		for i := 0; i < nSegs-1; i++ {
			sealedDst = append(sealedDst, filepath.Join(absDir, filepath.Base(srcSegs[i])))
		}

		// Sealed segments are opened read-only during Open, so FADV_DONTNEED
		// drops their clean pages from the kernel page cache in-place without
		// re-copying or fdatasync-ing them; only the single adopted tail
		// segment receives an adoption mark and needs byte restoration.
		resetForReplay := func() {
			dents, rerr := os.ReadDir(absDir)
			if rerr != nil {
				b.Fatalf("reset readdir: %v", rerr)
			}
			if len(dents) > nSegs {
				for _, de := range dents {
					if de.Name() > lastName {
						if err := os.Remove(filepath.Join(absDir, de.Name())); err != nil {
							b.Fatalf("reset remove: %v", err)
						}
					}
				}
			}
			for _, sp := range sealedDst {
				f, oerr := os.Open(sp)
				if oerr != nil {
					b.Fatalf("evict open: %v", oerr)
				}
				if ferr := benchEvictFileCache(f); ferr != nil {
					_ = f.Close()
					b.Fatalf("evict sealed: %v", ferr)
				}
				_ = f.Close()
			}
			sf, oerr := os.Open(lastSrc)
			if oerr != nil {
				b.Fatalf("tail open src: %v", oerr)
			}
			df, cerr := os.OpenFile(lastDst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if cerr != nil {
				_ = sf.Close()
				b.Fatalf("tail open dst: %v", cerr)
			}
			if _, werr := io.CopyBuffer(df, sf, copyBuf); werr != nil {
				_ = df.Close()
				_ = sf.Close()
				b.Fatalf("tail copy: %v", werr)
			}
			_ = sf.Close()
			if serr := benchSyncAndEvictFileCache(df); serr != nil {
				_ = df.Close()
				b.Fatalf("tail sync/evict: %v", serr)
			}
			if xerr := df.Close(); xerr != nil {
				b.Fatalf("tail close: %v", xerr)
			}
		}

		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			if i > 0 {
				b.StopTimer()
				resetForReplay()
				b.StartTimer()
			}
			st2, oerr := Open(context.Background(), absDir, Options{SegmentSize: segSize, EncryptionKey: key, FS: fs})
			b.StopTimer()
			if oerr != nil {
				b.Fatal(oerr)
			}
			if cerr := st2.Close(); cerr != nil {
				b.Fatal(cerr)
			}
			b.StartTimer()
		}
	}

	// The sealed demand-read shape: segments larger than the
	// speculative cap, so every sealed segment's record area is
	// fetched through demand growth — the dominant replay cost of a
	// mature store. Five full 8MiB sealed segments put ~40MiB of
	// demand reads in the timer; the open adopts the final segment,
	// so no provisioning competes.
	b.Run("sealed-demand", func(b *testing.B) {
		const segSize = 8 << 20
		tmpl := benchDir(b)
		st, err := Open(context.Background(), tmpl, Options{SegmentSize: segSize, UnsafeNoFsync: true, EncryptionKey: key})
		if err != nil {
			b.Fatalf("template open: %v", err)
		}
		payload := make([]byte, 4096)
		next := uint64(1)
		for len(mustGlob(b, tmpl)) < 6 {
			if err := st.Append(1, []Entry{{Index: next, Epoch: 1, Payload: payload}}, &Cell{Words: [5]uint64{1, 0, next}}, Durable); err != nil {
				b.Fatal(err)
			}
			next++
		}
		if err := st.Close(); err != nil {
			b.Fatal(err)
		}
		runArm(b, tmpl, segSize)
	})
	for _, segs := range []int{8, 64} {
		b.Run(fmt.Sprintf("segments-%d", segs), func(b *testing.B) {
			tmpl := benchDir(b)
			st, err := Open(context.Background(), tmpl, Options{SegmentSize: 1 << 20, UnsafeNoFsync: true, EncryptionKey: key})
			if err != nil {
				b.Fatalf("template open: %v", err)
			}
			payload := make([]byte, 512)
			next := uint64(1)
			for len(mustGlob(b, tmpl)) < segs {
				ents := make([]Entry, 0, 8)
				for j := 0; j < 8; j++ {
					ents = append(ents, Entry{Index: next, Epoch: 1, Payload: payload})
					next++
				}
				if err := st.Append(1, ents, &Cell{Words: [5]uint64{1, 0, next - 1}}, Durable); err != nil {
					b.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				b.Fatal(err)
			}
			runArm(b, tmpl, 1<<20)
		})
	}
}

func mustGlob(b *testing.B, dir string) []string {
	b.Helper()
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil {
		b.Fatal(err)
	}
	return segs
}

// cloneEvicted copies the template's files (segment dirs are flat) using a
// pre-allocated scratch buffer (so b.StopTimer setup does not pollute
// runtime.MemProfile with multi-MiB os.ReadFile allocations) and evicts every
// copy from the kernel page cache: fdatasync first (dirty pages cannot be
// dropped), then FADV_DONTNEED — so the subsequent open performs real device
// reads.
func cloneEvicted(b *testing.B, src, dst string, copyBuf []byte) {
	b.Helper()
	ents, err := os.ReadDir(src)
	if err != nil {
		b.Fatalf("clone readdir: %v", err)
	}
	for _, e := range ents {
		sf, err := os.Open(filepath.Join(src, e.Name()))
		if err != nil {
			b.Fatalf("clone open src: %v", err)
		}
		path := filepath.Join(dst, e.Name())
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			_ = sf.Close()
			b.Fatalf("clone create: %v", err)
		}
		if _, err := io.CopyBuffer(f, sf, copyBuf); err != nil {
			_ = f.Close()
			_ = sf.Close()
			b.Fatalf("clone copy: %v", err)
		}
		_ = sf.Close()
		if err := benchSyncAndEvictFileCache(f); err != nil {
			_ = f.Close()
			b.Fatalf("clone sync/evict: %v", err)
		}
		if err := f.Close(); err != nil {
			b.Fatalf("clone close: %v", err)
		}
	}
}

// BenchmarkScrubPass prices one background-scrub pass
// (REQ-wal-scrub) as MB/s over the sealed corpus, across corpus
// size. The corpus is page-cache warm after the first pass — the arm
// measures the scrub's CPU and syscall path (frame walk, digest
// verification), which is the recurring cost of a cadence; a
// cold-cache pass is device-bound and priced by the medium, not the
// store.
//
//gofresh:pure
func BenchmarkScrubPass(b *testing.B) {
	benchScrubPass(b, nil)
}

func benchScrubPass(b *testing.B, key []byte) {
	for _, segs := range []int{4, 16, 64} {
		b.Run(fmt.Sprintf("sealed=%d", segs), func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{SegmentSize: 1 << 20, UnsafeNoFsync: true, EncryptionKey: key})
			// Fill until segs segments sit sealed behind the active one.
			payload := make([]byte, 4096)
			idx := uint64(1)
			for {
				st.seg.mu.Lock()
				sealed := len(st.seg.sealed)
				st.seg.mu.Unlock()
				if sealed >= segs {
					break
				}
				ents := make([]Entry, 16)
				for j := range ents {
					ents[j] = Entry{Index: idx, Epoch: 1, Payload: payload}
					idx++
				}
				if err := st.Append(1, ents, nil, Durable); err != nil {
					b.Fatal(err)
				}
			}
			rep, err := st.Scrub(context.Background())
			if err != nil {
				b.Fatalf("warmup scrub: %v", err)
			}
			b.SetBytes(rep.Bytes)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := st.Scrub(context.Background()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkScrubInterference is the write-grid A/B
// (REQ-wal-scrub: a pass never blocks the write path): durable cell
// writes — the grid's loaded-cell shape — measured quiet and under a
// continuous concurrent scrub of a sealed corpus in the same store.
// The scrub must not move the cell write's latency; the delta IS the
// interference curve the cadence knob is chosen against.
//
//gofresh:pure
func BenchmarkScrubInterference(b *testing.B) {
	for _, leg := range []string{"quiet", "scrubbing"} {
		b.Run("leg="+leg, func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{SegmentSize: 1 << 20})
			// The sealed corpus the concurrent pass walks.
			payload := make([]byte, 4096)
			idx := uint64(1)
			for {
				st.seg.mu.Lock()
				sealed := len(st.seg.sealed)
				st.seg.mu.Unlock()
				if sealed >= 16 {
					break
				}
				ents := make([]Entry, 16)
				for j := range ents {
					ents[j] = Entry{Index: idx, Epoch: 1, Payload: payload}
					idx++
				}
				if err := st.Append(1, ents, nil, Durable); err != nil {
					b.Fatal(err)
				}
			}
			if err := st.Append(2, []Entry{{Index: 1, Epoch: 1, Payload: []byte{1}}}, nil, Durable); err != nil {
				b.Fatal(err)
			}
			stop := make(chan struct{})
			scrubCtx, cancelScrub := context.WithCancel(context.Background())
			defer cancelScrub()
			var wg sync.WaitGroup
			var scrubErr atomic.Pointer[error]
			baseScrubBytes := st.Metrics().ScrubBytes
			if leg == "scrubbing" {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						if _, err := st.Scrub(scrubCtx); err != nil {
							select {
							case <-stop:
								if errors.Is(err, context.Canceled) {
									return
								}
							default:
							}
							scrubErr.Store(&err)
							return
						}
					}
				}()
				// Wait until the scrub goroutine has verified at least one
				// segment so timed appends always overlap active scrub work.
				for st.Metrics().ScrubBytes == baseScrubBytes && scrubErr.Load() == nil {
					runtime.Gosched()
				}
			}
			cell := Cell{Words: [5]uint64{1, 0, 0}}
			b.ReportAllocs()
			timedStartBytes := st.Metrics().ScrubBytes
			b.ResetTimer()
			for i := 0; b.Loop(); i++ {
				cell.Words[2] = uint64(i)
				if err := st.Append(2, nil, &cell, Durable); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			elapsed := b.Elapsed()
			timedEndBytes := st.Metrics().ScrubBytes
			close(stop)
			cancelScrub()
			wg.Wait()
			// Verify the background scrub overlapped the timed region without
			// error: pre-timer wait confirmed scrub entry (timedStartBytes >
			// baseScrubBytes), and sustained measurement windows must also
			// observe additional scrub progress inside [ResetTimer, StopTimer].
			if leg == "scrubbing" {
				if ep := scrubErr.Load(); ep != nil {
					b.Fatalf("concurrent scrub failed: %v", *ep)
				}
				if timedStartBytes == baseScrubBytes {
					b.Fatal("scrub did not start before timed region")
				}
				if elapsed >= 50*time.Millisecond && timedEndBytes == timedStartBytes {
					b.Fatal("no scrub progress overlapped sustained timed region")
				}
			}
		})
	}
}

func benchEncKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(0x60 + i)
	}
	return k
}

// BenchmarkAppendDurableEncrypted prices durable single-stream appends under
// XAES-256-GCM encryption-at-rest (REQ-wal-encryption) across sync modes and
// payload sizes, matching BenchmarkAppendDurable 1:1.
//
//gofresh:pure
func BenchmarkAppendDurableEncrypted(b *testing.B) {
	benchAppendDurable(b, benchEncKey())
}

// BenchmarkAppendNoFsyncEncrypted isolates the CPU and allocation cost of
// XAES-256-GCM record sealing (192-bit CSPRNG nonce + cached subkey + AES-GCM)
// with device flushes elided, matching BenchmarkAppendNoFsync 1:1.
//
//gofresh:pure
func BenchmarkAppendNoFsyncEncrypted(b *testing.B) {
	benchAppendNoFsync(b, benchEncKey())
}

// BenchmarkEntriesEncrypted prices hot-cache (unencrypted in memory) and
// cold-segment (chain verify + XAES-256-GCM openRecord + parse) reads,
// matching BenchmarkEntries 1:1.
//
//gofresh:pure
func BenchmarkEntriesEncrypted(b *testing.B) {
	benchEntries(b, benchEncKey())
}

// BenchmarkOpenReplayEncrypted prices cold-page-cache crash-recovery replay
// under XAES-256-GCM decryption and authentication, matching
// BenchmarkOpenReplay 1:1.
//
//gofresh:pure
func BenchmarkOpenReplayEncrypted(b *testing.B) {
	benchOpenReplay(b, benchEncKey())
}

// BenchmarkScrubPassEncrypted prices one background-scrub pass over encrypted
// sealed segments (outer XXH3 chain + XAES-256-GCM AEAD authentication +
// zero-alloc payload walk), matching BenchmarkScrubPass 1:1.
//
//gofresh:pure
func BenchmarkScrubPassEncrypted(b *testing.B) {
	benchScrubPass(b, benchEncKey())
}

// BenchmarkAppendAsyncPipelinedEncrypted prices pipelined async single-stream
// appends across depth=1,4,16 under XAES-256-GCM encryption-at-rest, matching
// BenchmarkAppendAsyncPipelined 1:1.
//
//gofresh:pure
func BenchmarkAppendAsyncPipelinedEncrypted(b *testing.B) {
	benchAppendAsyncPipelined(b, benchEncKey())
}

// BenchmarkAppendConcurrentStreamsEncrypted prices multi-stream shared-flush
// appends under XAES-256-GCM encryption-at-rest, matching
// BenchmarkAppendConcurrentStreams 1:1.
//
//gofresh:pure
func BenchmarkAppendConcurrentStreamsEncrypted(b *testing.B) {
	benchAppendConcurrentStreams(b, benchEncKey())
}

// BenchmarkAppendOLAP prices oversized multi-hundred-KiB and multi-MiB batch
// appends (256 KiB, 2 MiB, 8 MiB on 64 MiB segments) across durable pipe mode
// and no-fsync CPU/kernel-copy ceiling, exercising unencrypted zero-copy
// scatter-gather Pwritev. Segments are compacted outside the timer so disk
// footprint stays bounded to the recycle pool across multi-round campaigns.
//
//gofresh:pure
func BenchmarkAppendOLAP(b *testing.B) {
	benchAppendOLAP(b, nil)
}

// BenchmarkAppendOLAPEncrypted prices oversized batch appends under
// XAES-256-GCM encryption-at-rest using out-of-lock pooled frame buffers,
// matching BenchmarkAppendOLAP 1:1.
//
//gofresh:pure
func BenchmarkAppendOLAPEncrypted(b *testing.B) {
	benchAppendOLAP(b, benchEncKey())
}

func benchAppendOLAP(b *testing.B, key []byte) {
	const segSize = 64 << 20
	sizes := []struct {
		name          string
		bytes         int
		reclaimWindow int
	}{
		{"256KiB", 256 << 10, 512},
		{"2MiB", 2 << 20, 64},
		{"8MiB", 8 << 20, 16},
	}
	modes := []struct {
		name   string
		nosync bool
	}{
		{"pipe", false},
		{"nosync", true},
	}
	maxPayload := make([]byte, 8<<20)
	for _, m := range modes {
		for _, sz := range sizes {
			b.Run(m.name+"/"+sz.name, func(b *testing.B) {
				st := benchOpen(b, benchDir(b), Options{
					SegmentSize:   segSize,
					Pipe:          true,
					PoolDepth:     4,
					CacheBytes:    -1,
					UnsafeNoFsync: m.nosync,
					EncryptionKey: key,
				})
				payload := maxPayload[:sz.bytes:sz.bytes]
				var entBuf [1]Entry
				entBuf[0] = Entry{Index: 1, Epoch: 1, Payload: payload}
				b.SetBytes(recordBytes(b, st, 1, entBuf[:], nil))
				b.ReportAllocs()
				for i := 0; b.Loop(); i++ {
					idx := uint64(i + 2)
					if i > 0 && i%sz.reclaimWindow == 0 {
						b.StopTimer()
						if err := st.SetFloor(1, idx-1, nil); err != nil {
							b.Fatal(err)
						}
						b.StartTimer()
					}
					entBuf[0].Index = idx
					if err := st.Append(1, entBuf[:], nil, Durable); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkAppendMixedRaftAndOLAP measures small-entry Raft tail latency and
// aggregate throughput when 15 Raft streams (512B Durable appends) share one
// store with 2 concurrent OLAP streams (4 MiB Durable batches).
//
//gofresh:pure
func BenchmarkAppendMixedRaftAndOLAP(b *testing.B) {
	const (
		raftStreams = 15
		olapStreams = 2
		segSize     = 64 << 20
	)
	raftPayload := make([]byte, 512)
	olapPayload := make([]byte, 4<<20)
	for _, keyArm := range []struct {
		name string
		key  []byte
	}{
		{"plain", nil},
		{"encrypted", benchEncKey()},
	} {
		b.Run(keyArm.name, func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{
				SegmentSize:   segSize,
				Pipe:          true,
				PoolDepth:     8,
				EncryptionKey: keyArm.key,
			})
			var probe [1]Entry
			probe[0] = Entry{Index: 1, Epoch: 1, Payload: raftPayload}
			raftRecBytes := recordBytes(b, st, 999, probe[:], nil)
			b.SetBytes(raftRecBytes)
			if err := st.Remove(999); err != nil {
				b.Fatal(err)
			}
			var olapProbe [1]Entry
			olapProbe[0] = Entry{Index: 1, Epoch: 1, Payload: olapPayload}
			olapRecBytes := recordBytes(b, st, 998, olapProbe[:], nil)
			if err := st.Remove(998); err != nil {
				b.Fatal(err)
			}

			const reservoirCap = 8192
			perWorkerSamples := make([][]int64, raftStreams)
			for i := range perWorkerSamples {
				perWorkerSamples[i] = make([]int64, 0, reservoirCap)
			}

			var ready, raftWG, olapWG sync.WaitGroup
			start := make(chan struct{})
			stopOLAP := make(chan struct{})
			var (
				budget        atomic.Int64
				raftCompleted atomic.Int64
				olapCompleted atomic.Int64
				raftTimedStop atomic.Bool
			)
			errc := make(chan error, raftStreams+olapStreams)

			for g := 1; g <= olapStreams; g++ {
				ready.Add(1)
				olapWG.Add(1)
				go func(stream uint64) {
					defer olapWG.Done()
					var entBuf [1]Entry
					entBuf[0] = Entry{Epoch: 1, Payload: olapPayload}
					ready.Done()
					<-start
					for idx := uint64(1); ; idx++ {
						select {
						case <-stopOLAP:
							return
						default:
						}
						entBuf[0].Index = idx
						if err := st.Append(stream, entBuf[:], nil, Durable); err != nil {
							errc <- err
							return
						}
						if !raftTimedStop.Load() {
							olapCompleted.Add(1)
						}
						if idx > 8 && idx%8 == 0 {
							if err := st.SetFloor(stream, idx-4, nil); err != nil {
								errc <- err
								return
							}
						}
					}
				}(uint64(100 + g))
			}

			for w := 0; w < raftStreams; w++ {
				ready.Add(1)
				raftWG.Add(1)
				go func(workerIdx int, stream uint64) {
					defer raftWG.Done()
					samples := perWorkerSamples[workerIdx]
					rng := uint64(workerIdx+1) * 0x9e3779b97f4a7c15
					var seen uint64
					var entBuf [1]Entry
					entBuf[0] = Entry{Epoch: 1, Payload: raftPayload}
					ready.Done()
					<-start
					for idx := uint64(1); budget.Add(1) <= int64(b.N); idx++ {
						entBuf[0].Index = idx
						t0 := time.Now()
						if err := st.Append(stream, entBuf[:], nil, Durable); err != nil {
							errc <- err
							return
						}
						lat := time.Since(t0).Nanoseconds()
						raftCompleted.Add(1)
						seen++
						if len(samples) < reservoirCap {
							samples = append(samples, lat)
						} else {
							// Deterministic xorshift64* Algorithm R reservoir sample
							// so p50/p99 represent the entire timed window uniformly.
							rng ^= rng >> 12
							rng ^= rng << 25
							rng ^= rng >> 27
							if j := (rng * 0x2545f4914f6cdd1d) % seen; j < reservoirCap {
								samples[j] = lat
							}
						}
						if idx > 32 && idx%16 == 0 {
							if err := st.SetFloor(stream, idx-16, nil); err != nil {
								errc <- err
								return
							}
						}
					}
					perWorkerSamples[workerIdx] = samples
				}(w, uint64(w+1))
			}

			ready.Wait()
			b.ReportAllocs()
			b.ResetTimer()
			close(start)
			raftWG.Wait()
			raftTimedStop.Store(true)
			b.StopTimer()
			elapsed := b.Elapsed()
			close(stopOLAP)
			olapWG.Wait()

			select {
			case err := <-errc:
				b.Fatal(err)
			default:
			}

			if secs := elapsed.Seconds(); secs > 0 {
				raftMBs := float64(raftCompleted.Load()*raftRecBytes) / secs / 1e6
				olapMBs := float64(olapCompleted.Load()*olapRecBytes) / secs / 1e6
				b.ReportMetric(raftMBs, "raft-MB/s")
				b.ReportMetric(olapMBs, "olap-MB/s")
				b.ReportMetric(raftMBs+olapMBs, "total-MB/s")
			}

			var merged []int64
			for _, s := range perWorkerSamples {
				merged = append(merged, s...)
			}
			if len(merged) > 0 {
				slices.Sort(merged)
				p50 := float64(merged[len(merged)*50/100]) / 1e3
				p99 := float64(merged[len(merged)*99/100]) / 1e3
				b.ReportMetric(p50, "raft-p50-us")
				b.ReportMetric(p99, "raft-p99-us")
			}
		})
	}
}

// BenchmarkEntriesColdInterleavedJump prices cold Entries(stream=1, 1, 3) when
// two 4 KiB entries of stream 1 are separated by 64 MiB of stream 2 entries
// inside one 128 MiB segment — isolating provSample skip-jumps, bounded scan
// buffer reuse, and cached segment read handles.
//
//gofresh:pure
func BenchmarkEntriesColdInterleavedJump(b *testing.B) {
	for _, keyArm := range []struct {
		name string
		key  []byte
	}{
		{"plain", nil},
		{"encrypted", benchEncKey()},
	} {
		b.Run(keyArm.name, func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{
				SegmentSize:   128 << 20,
				CacheBytes:    -1,
				UnsafeNoFsync: true,
				EncryptionKey: keyArm.key,
			})
			p4k := make([]byte, 4<<10)
			if err := st.Append(1, []Entry{{Index: 1, Epoch: 1, Payload: p4k}}, nil, Durable); err != nil {
				b.Fatal(err)
			}
			p64k := make([]byte, 64<<10)
			for idx := uint64(1); idx <= 1024; idx++ {
				if err := st.Append(2, []Entry{{Index: idx, Epoch: 1, Payload: p64k}}, nil, Durable); err != nil {
					b.Fatal(err)
				}
			}
			if err := st.Append(1, []Entry{{Index: 2, Epoch: 1, Payload: p4k}}, nil, Durable); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(2 * entStoredSize(Entry{Payload: p4k}))
			b.ReportAllocs()
			for b.Loop() {
				ents, err := st.Entries(1, 1, 3, math.MaxInt64)
				if err != nil || len(ents) != 2 {
					b.Fatalf("Entries = (%d, %v)", len(ents), err)
				}
			}
		})
	}
}

// BenchmarkScanLive prices Store.ScanLive across 64 interleaved streams (64
// live 512B entries per stream above a compacted prefix) spanning sealed and
// active segments.
//
//gofresh:pure
func BenchmarkScanLive(b *testing.B) {
	for _, keyArm := range []struct {
		name string
		key  []byte
	}{
		{"plain", nil},
		{"encrypted", benchEncKey()},
	} {
		b.Run(keyArm.name, func(b *testing.B) {
			st := benchOpen(b, benchDir(b), Options{
				SegmentSize:   1 << 20,
				CacheBytes:    -1,
				UnsafeNoFsync: true,
				EncryptionKey: keyArm.key,
			})
			const (
				nStreams    = 64
				totalPerStr = 96
				floorIdx    = 32
				livePerStr  = totalPerStr - floorIdx
			)
			pl := make([]byte, 512)
			for round := 0; round < totalPerStr; round += 8 {
				for g := uint64(1); g <= nStreams; g++ {
					batch := make([]Entry, 8)
					for k := range batch {
						batch[k] = Entry{Index: uint64(round + k + 1), Epoch: 1, Payload: pl}
					}
					if err := st.Append(g, batch, nil, Durable); err != nil {
						b.Fatal(err)
					}
				}
			}
			for g := uint64(1); g <= nStreams; g++ {
				if err := st.SetFloor(g, floorIdx, nil); err != nil {
					b.Fatal(err)
				}
			}
			b.SetBytes(int64(nStreams*livePerStr) * entStoredSize(Entry{Payload: pl}))
			b.ReportAllocs()
			for b.Loop() {
				count := 0
				if err := st.ScanLive(context.Background(), func(_ uint64, ents []Entry) error {
					count += len(ents)
					return nil
				}); err != nil || count != nStreams*livePerStr {
					b.Fatalf("ScanLive = (count=%d, err=%v)", count, err)
				}
			}
		})
	}
}

// BenchmarkSetFloorHighStreamCount prices SetFloor + prefix reclamation +
// batched metadata pin refresh when 2,000 idle streams hold live metadata pins
// alongside an active churning stream.
//
//gofresh:pure
func BenchmarkSetFloorHighStreamCount(b *testing.B) {
	const (
		idleStreams = 2000
		activeID    = 5000
		batch       = 32
		topUpWindow = 192
	)
	st := benchOpen(b, benchDir(b), Options{
		SegmentSize:   64 << 10,
		Pipe:          true,
		PoolDepth:     8,
		UnsafeNoFsync: true,
	})
	for g := uint64(1); g <= idleStreams; g++ {
		if err := st.Append(g, nil, &Cell{Words: [5]uint64{1, g}}, Durable); err != nil {
			b.Fatal(err)
		}
	}
	payload := make([]byte, 512)
	ents := make([]Entry, 0, batch)
	next := uint64(1)
	appendBatches := func(batches int) {
		for k := 0; k < batches; k++ {
			ents = ents[:0]
			for j := 0; j < batch; j++ {
				ents = append(ents, Entry{Index: next, Epoch: 1, Payload: payload})
				next++
			}
			if err := st.Append(activeID, ents, nil, Durable); err != nil {
				b.Fatal(err)
			}
		}
	}
	appendBatches(10)
	if err := st.SetFloor(activeID, 64, nil); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if i > 0 && i%topUpWindow == 0 {
			b.StopTimer()
			appendBatches(topUpWindow / batch)
			b.StartTimer()
		}
		if err := st.SetFloor(activeID, uint64(65+i), nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAppendBatch prices multi-entry batch appends across two workload
// regimes: a 64x512B Raft Ready batch (~33 KiB inline scratch + cell) and a
// 128x16KiB multi-buffer OLAP batch (~2 MiB across 257 iovecs, exercising
// buildAppendIovs + sealVectoredFrame + scatter-gather Pwritev).
//
//gofresh:pure
func BenchmarkAppendBatch(b *testing.B) {
	benchAppendBatch(b, nil)
}

// BenchmarkAppendBatchEncrypted prices multi-entry batch appends under
// XAES-256-GCM encryption-at-rest, matching BenchmarkAppendBatch 1:1.
//
//gofresh:pure
func BenchmarkAppendBatchEncrypted(b *testing.B) {
	benchAppendBatch(b, benchEncKey())
}

func benchAppendBatch(b *testing.B, key []byte) {
	shapes := []struct {
		name          string
		segSize       int64
		count         int
		entryBytes    int
		withCell      bool
		cacheBytes    int64
		reclaimWindow int
	}{
		{"raft-64x512B", 8 << 20, 64, 512, true, 0, 512},
		{"olap-128x16KiB", 64 << 20, 128, 16 << 10, false, -1, 64},
	}
	modes := []struct {
		name   string
		nosync bool
	}{
		{"pipe", false},
		{"nosync", true},
	}
	for _, m := range modes {
		for _, sh := range shapes {
			b.Run(m.name+"/"+sh.name, func(b *testing.B) {
				st := benchOpen(b, benchDir(b), Options{
					SegmentSize:   sh.segSize,
					Pipe:          true,
					PoolDepth:     4,
					CacheBytes:    sh.cacheBytes,
					UnsafeNoFsync: m.nosync,
					EncryptionKey: key,
				})
				payload := make([]byte, sh.entryBytes)
				batch := make([]Entry, sh.count)
				for j := range batch {
					batch[j] = Entry{Index: uint64(j + 1), Epoch: 1, Payload: payload}
				}
				var cell Cell
				var cellPtr *Cell
				if sh.withCell {
					cell = Cell{Words: [5]uint64{1, 1, uint64(sh.count)}}
					cellPtr = &cell
				}
				b.SetBytes(recordBytes(b, st, 1, batch, cellPtr))
				next := uint64(sh.count + 1)
				b.ReportAllocs()
				for i := 0; b.Loop(); i++ {
					if i > 0 && i%sh.reclaimWindow == 0 {
						b.StopTimer()
						if err := st.SetFloor(1, next-1, nil); err != nil {
							b.Fatal(err)
						}
						b.StartTimer()
					}
					for j := range batch {
						batch[j].Index = next
						next++
					}
					if cellPtr != nil {
						cell.Words[2] = next - 1
					}
					if err := st.Append(1, batch, cellPtr, Durable); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkIntrospectionHighStreamCount prices Store.Streams and
// Store.ReclaimBlockers when 2,000 live streams span sealed and active
// segments (half holding uncompacted entries in the oldest sealed segment,
// half holding metadata pins).
//
//gofresh:pure
func BenchmarkIntrospectionHighStreamCount(b *testing.B) {
	const totalStreams = 2000
	st := benchOpen(b, benchDir(b), Options{
		SegmentSize:   256 << 10,
		UnsafeNoFsync: true,
	})
	pl := make([]byte, 128)
	for g := uint64(1); g <= totalStreams; g++ {
		if g%2 == 0 {
			if err := st.Append(g, []Entry{{Index: 1, Epoch: 1, Payload: pl}}, nil, Durable); err != nil {
				b.Fatal(err)
			}
		} else {
			if err := st.Append(g, nil, &Cell{Words: [5]uint64{1, g}}, Durable); err != nil {
				b.Fatal(err)
			}
		}
	}
	// Force at least one rotation so s.sealed[0] holds the populated streams.
	pad := make([]byte, 16<<10)
	for idx := uint64(2); idx <= 24; idx++ {
		if err := st.Append(2, []Entry{{Index: idx, Epoch: 1, Payload: pad}}, nil, Durable); err != nil {
			b.Fatal(err)
		}
	}

	b.Run("streams-2000", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ids, err := st.Streams()
			if err != nil || len(ids) != totalStreams {
				b.Fatalf("Streams = (%d, %v)", len(ids), err)
			}
		}
	})

	b.Run("reclaim-blockers-2000", func(b *testing.B) {
		dst := make([]uint64, 0, totalStreams)
		b.ReportAllocs()
		for b.Loop() {
			var (
				sealedN int
				err     error
			)
			dst, sealedN, err = st.ReclaimBlockers(dst[:0])
			if err != nil || sealedN == 0 || len(dst) != totalStreams/2 {
				b.Fatalf("ReclaimBlockers = (len=%d, sealed=%d, err=%v)", len(dst), sealedN, err)
			}
		}
	})
}

// BenchmarkConcurrentHotReads prices non-tail Epoch and Entries hot-cache
// reads solo vs across 8 concurrent readers on distinct streams under
// index.mu.RLock without inner cache-mutex serialization.
//
//gofresh:pure
func BenchmarkConcurrentHotReads(b *testing.B) {
	const (
		nStreams = 8
		nPerStr  = 512
	)
	st := benchOpen(b, benchDir(b), Options{
		SegmentSize:   16 << 20,
		CacheBytes:    16 << 20,
		UnsafeNoFsync: true,
	})
	pl := make([]byte, 64)
	batch := make([]Entry, 64)
	for g := uint64(1); g <= nStreams; g++ {
		for base := 0; base < nPerStr; base += len(batch) {
			for k := range batch {
				batch[k] = Entry{Index: uint64(base + k + 1), Epoch: 1, Payload: pl}
			}
			if err := st.Append(g, batch, nil, Durable); err != nil {
				b.Fatal(err)
			}
		}
	}

	b.Run("epoch-solo", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			// Probe non-tail indices [2..nPerStr-1] so every read hits entryCache.get.
			idx := uint64(i%(nPerStr-2) + 2)
			if ep, err := st.Epoch(1, idx); err != nil || ep != 1 {
				b.Fatalf("Epoch = (%d, %v)", ep, err)
			}
		}
	})

	b.Run("epoch-readers-8", func(b *testing.B) {
		b.ReportAllocs()
		var ready, wg sync.WaitGroup
		start := make(chan struct{})
		var budget atomic.Int64
		for r := 1; r <= nStreams; r++ {
			ready.Add(1)
			wg.Add(1)
			go func(stream uint64) {
				defer wg.Done()
				ready.Done()
				<-start
				for i := 0; budget.Add(1) <= int64(b.N); i++ {
					idx := uint64(i%(nPerStr-2) + 2)
					if ep, err := st.Epoch(stream, idx); err != nil || ep != 1 {
						panic(fmt.Sprintf("Epoch(%d, %d) = (%d, %v)", stream, idx, ep, err))
					}
				}
			}(uint64(r))
		}
		ready.Wait()
		b.ResetTimer()
		close(start)
		wg.Wait()
		b.StopTimer()
	})

	const entriesWindow = 16
	b.Run("entries-solo", func(b *testing.B) {
		b.SetBytes(int64(entriesWindow) * entStoredSize(Entry{Payload: pl}))
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			lo := uint64(i%(nPerStr-entriesWindow) + 1)
			if es, err := st.Entries(1, lo, lo+entriesWindow, math.MaxInt64); err != nil || len(es) != entriesWindow {
				b.Fatalf("Entries = (%d, %v)", len(es), err)
			}
		}
	})

	b.Run("entries-readers-8", func(b *testing.B) {
		b.SetBytes(int64(entriesWindow) * entStoredSize(Entry{Payload: pl}))
		b.ReportAllocs()
		var ready, wg sync.WaitGroup
		start := make(chan struct{})
		var budget atomic.Int64
		for r := 1; r <= nStreams; r++ {
			ready.Add(1)
			wg.Add(1)
			go func(stream uint64) {
				defer wg.Done()
				ready.Done()
				<-start
				for i := 0; budget.Add(1) <= int64(b.N); i++ {
					lo := uint64(i%(nPerStr-entriesWindow) + 1)
					if es, err := st.Entries(stream, lo, lo+entriesWindow, math.MaxInt64); err != nil || len(es) != entriesWindow {
						panic(fmt.Sprintf("Entries(%d, %d) = (%d, %v)", stream, lo, len(es), err))
					}
				}
			}(uint64(r))
		}
		ready.Wait()
		b.ResetTimer()
		close(start)
		wg.Wait()
		b.StopTimer()
	})
}
