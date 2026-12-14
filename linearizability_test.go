package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
)

// §7 under the race detector: different-stream operations run fully
// concurrently (one writer goroutine per stream — same-stream calls stay
// caller-serialized, per contract) with floor raises interleaved, while
// reader goroutines race Last/First/Entries/CellOf across every stream.
// Both sync modes; the final state (and its replay) must be exactly each
// stream's sequential history.
func TestConcurrentStreams(t *testing.T) {
	streams := []uint64{1, 2, 3, 7}
	const perStream = 120
	for _, mode := range []struct {
		name       string
		pipe       bool
		cacheBytes int64
		key        []byte
		scrub      bool
	}{
		{name: "wave", pipe: false},
		{name: "pipe", pipe: true},
		{name: "encrypted-cold-scrub", pipe: false, cacheBytes: -1, key: testEncKey(0x6d), scrub: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			dir := testStoreDir(t)
			open := func() *Store {
				st, err := Open(context.Background(), dir, testOptions(Options{
					SegmentSize:   2 << 10,
					Pipe:          mode.pipe,
					Prewarm:       true,
					CacheBytes:    mode.cacheBytes,
					EncryptionKey: mode.key,
				}))
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				return st
			}
			st := open()

			var wg sync.WaitGroup
			stop := make(chan struct{})
			errs := make(chan error, len(streams)+1)
			if mode.scrub {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						rep, err := st.Scrub(context.Background())
						if err != nil {
							errs <- fmt.Errorf("concurrent scrub: %w", err)
							return
						}
						if len(rep.Findings) > 0 {
							errs <- fmt.Errorf("concurrent scrub findings: %+v", rep.Findings)
							return
						}
					}
				}()
			}
			for r := 0; r < 2; r++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						for _, g := range streams {
							last, err := st.Last(g)
							if err != nil || last == 0 {
								continue
							}
							first, _ := st.First(g)
							if first <= last {
								_, _ = st.Entries(g, first, last+1, 1<<20)
								_, _ = st.Epoch(g, last)
							}
							_, _, _ = st.CellOf(g)
						}
					}
				}()
			}
			for _, g := range streams {
				wg.Add(1)
				go func(g uint64) {
					defer wg.Done()
					for i := uint64(1); i <= perStream; i++ {
						if err := st.Append(g, []Entry{ent(i, 1, []byte{byte(g), byte(i), byte(i >> 8)})}, cellOf(1, g, i), Durable); err != nil {
							errs <- fmt.Errorf("stream %d append %d: %w", g, i, err)
							return
						}
						if i%25 == 0 {
							if err := st.SetFloor(g, i-1, nil); err != nil {
								errs <- fmt.Errorf("stream %d floor %d: %w", g, i-1, err)
								return
							}
						}
					}
					errs <- nil
				}(g)
			}
			var firstErr error
			for range streams {
				if err := <-errs; err != nil && firstErr == nil {
					firstErr = err
				}
			}
			close(stop)
			wg.Wait()
			select {
			case err := <-errs:
				if err != nil && firstErr == nil {
					firstErr = err
				}
			default:
			}
			if firstErr != nil {
				t.Fatal(firstErr)
			}

			check := func(st *Store, when string) {
				for _, g := range streams {
					last, err := st.Last(g)
					if err != nil || last != perStream {
						t.Fatalf("%s stream %d Last: got (%d,%v) want %d", when, g, last, err, perStream)
					}
					first, _ := st.First(g)
					got, err := st.Entries(g, first, last+1, math.MaxInt64)
					if err != nil {
						t.Fatalf("%s stream %d Entries: %v", when, g, err)
					}
					for _, e := range got {
						want := []byte{byte(g), byte(e.Index), byte(e.Index >> 8)}
						if e.Epoch != 1 || len(e.Payload) != 3 || e.Payload[0] != want[0] || e.Payload[1] != want[1] || e.Payload[2] != want[2] {
							t.Fatalf("%s stream %d entry %d: got %+v", when, g, e.Index, e)
						}
					}
					cell, ok, err := st.CellOf(g)
					if err != nil || !ok || cell != (Cell{Words: [5]uint64{1, g, perStream}}) {
						t.Fatalf("%s stream %d cell: got (%v,%v,%v)", when, g, cell, ok, err)
					}
				}
			}
			check(st, "live")
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2 := open()
			defer func() { _ = st2.Close() }()
			check(st2, "replayed")
		})
	}
}

// REQ-wal-concurrency & REQ-wal-reads: a cold scan holding an open segment
// descriptor pins that segment against removeDeletable() rename/removal and
// pool recycling without blocking concurrent appends on other streams, while
// subsequent cold readers arriving after the fence receive ErrCompacted.
func TestColdReadPinnedAcrossConcurrentReclaimAndRecycle(t *testing.T) {
	dir := testStoreDir(t)
	hfs := &hookReadFS{FS: testFS()}
	st, err := Open(context.Background(), dir, Options{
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

	// SetFloor(1, 3) makes segment 1 deletable: because r1 holds a cold-read
	// pin on segment 1, SetFloor fences segment 1 against new cold pins,
	// defers physical reclamation behind r1's pin, and returns immediately
	// without blocking on r1.
	if ferr := st.SetFloor(1, 3, []byte("f3")); ferr != nil {
		close(readRelease)
		t.Fatalf("SetFloor failed: %v", ferr)
	}

	st.seg.readPins.mu.Lock()
	fenced := st.seg.readPins.minLiveSeq > 1
	st.seg.readPins.mu.Unlock()
	if !fenced {
		close(readRelease)
		t.Fatal("SetFloor did not fence segment 1")
	}

	// Segment 1 MUST still exist on disk while r1 holds its pin, and a reader
	// pin deferral is NOT a reclamation failure.
	if _, serr := os.Stat(segsBefore[0]); serr != nil {
		close(readRelease)
		t.Fatalf("segment 1 was renamed/removed while cold reader held pin: %v", serr)
	}
	if m := st.Metrics(); m.ReclaimFailures != 0 || m.ReclaimErrorActive || m.LastReclaimError != nil {
		close(readRelease)
		t.Fatalf("reader-pin deferral falsely reported as failure: %+v", m)
	}

	// Live appends on stream 2 MUST NOT stall while segment 1 is pinned.
	if err := st.Append(2, []Entry{ent(7, 1, []byte("unblocked"))}, nil, Durable); err != nil {
		close(readRelease)
		t.Fatalf("concurrent append blocked or failed during pinned read: %v", err)
	}

	// A new cold reader arriving after the floor advance gets ErrCompacted cleanly.
	if _, err := st.Entries(1, 1, 4, math.MaxInt64); !errors.Is(err, ErrCompacted) {
		close(readRelease)
		t.Fatalf("post-fence cold reader got %v, want ErrCompacted", err)
	}

	// Release r1: it completes with the intact pre-floor entries, and automatic
	// background retry reclaims segment 1 into the pool with zero new SetFloors.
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

	deadline := time.Now().Add(5 * time.Second)
	for {
		if st.Metrics().PoolDepth >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("deferred reclamation did not automatically move drained segment 1 to pool")
		}
		time.Sleep(time.Millisecond)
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
	// Under retained-capacity accounting (CacheBytes < 16 KiB -> exact per-entry
	// slabs): 1 stream base (96+24+8 = 128B) + 4-slot ring (4*64 = 256B) + 4
	// entries * (32B slab + 200B payload) = 1312B (5 entries would require an
	// 8-slot ring + 5 slabs = 1800B). CacheBytes = 1400 holds 4 entries [5..8]
	// AND admits the 4-entry rewind batch [4..7] (1312 <= cacheAdmitLimit(1400))
	// so serveRange hits hot post-rewind entries across the cold-to-hot seam.
	st, err := Open(context.Background(), dir, Options{
		SegmentSize: 64 << 10,
		CacheBytes:  1400,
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
		key        []byte
	}{
		{name: "cached", cacheBytes: 64 << 10, key: nil},
		{name: "cold", cacheBytes: -1, key: nil},
		{name: "encrypted-hybrid", cacheBytes: 768, key: testEncKey(0x42)},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{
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
							if slErr := st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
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

// REQ-wal-reads & REQ-wal-concurrency: when a cold read's target segment is
// fenced just before ix updates, retrying from authoritative ix state must
// never return false ErrCompacted on Epoch(stream, floor) or across
// Remove -> tomb-segment reclaim -> stream recreation.
func TestColdReadPinFenceRetriesLinearizably(t *testing.T) {
	t.Run("epoch-at-floor-never-compacted", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{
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
		var stepMu sync.RWMutex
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
					stepMu.RLock()
					k := target.Load()
					ep, eerr := st.Epoch(1, k)
					stepMu.RUnlock()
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
			// Drain any in-flight Epoch(1, k-1) calls before step k+1's floor
			// advances past k-1; SetFloor(1, k) itself runs outside stepMu so
			// all 4 readers hammer Epoch(1, k) concurrently across its write,
			// ix.noteFloor, and segment-reclamation fence.
			stepMu.Lock()
			target.Store(k)
			stepMu.Unlock()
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
		st, err := Open(context.Background(), dir, testOptions(Options{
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
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10}))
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

// REQ-wal-concurrency, REQ-wal-reads & REQ-wal-reclaim-blockers: concurrent
// multi-life stream churn (Append -> SetFloor -> shrinking rewind -> Install ->
// Seal -> Remove -> recreate) across multiple streams in parallel with
// continuous Streams, ScanLive, ReclaimBlockers, Sealed, FloorMeta, CellOf, and
// Entries readers preserves per-stream linearizable state both live and across
// recovery.
func TestConcurrentMultiLifeChurnWithIntrospection(t *testing.T) {
	for _, keyArm := range []struct {
		name string
		key  []byte
	}{
		{"plain", nil},
		{"encrypted", testEncKey(0x73)},
	} {
		t.Run(keyArm.name, func(t *testing.T) {
			dir := testStoreDir(t)
			opts := testOptions(Options{
				SegmentSize:   16 << 10,
				PoolDepth:     4,
				CacheBytes:    8 << 10,
				Pipe:          true,
				EncryptionKey: keyArm.key,
			})
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = st.Close() }()

			const nWriters = 6
			type finalExpect struct {
				first uint64
				last  uint64
				cell  Cell
				meta  string
			}
			expected := make([]finalExpect, nWriters)

			stopReaders := make(chan struct{})
			var readerWG, writerWG sync.WaitGroup
			errCh := make(chan error, nWriters+4)

			// Launch 3 concurrent introspection & point-read goroutines.
			for r := 0; r < 3; r++ {
				readerWG.Add(1)
				go func(rid int) {
					defer readerWG.Done()
					var blockersDst []uint64
					for {
						select {
						case <-stopReaders:
							return
						default:
						}
						ids, serr := st.Streams()
						if serr != nil {
							errCh <- fmt.Errorf("reader %d Streams: %w", rid, serr)
							return
						}
						if !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
							errCh <- fmt.Errorf("reader %d Streams unsorted/dup: %v", rid, ids)
							return
						}

						var berr error
						blockersDst, _, berr = st.ReclaimBlockers(blockersDst[:0])
						if berr != nil {
							errCh <- fmt.Errorf("reader %d ReclaimBlockers: %w", rid, berr)
							return
						}
						if !slices.IsSorted(blockersDst) || len(slices.Compact(slices.Clone(blockersDst))) != len(blockersDst) {
							errCh <- fmt.Errorf("reader %d ReclaimBlockers unsorted/dup: %v", rid, blockersDst)
							return
						}

						prevIdxByStream := make(map[uint64]uint64, nWriters)
						if lerr := st.ScanLive(context.Background(), func(g uint64, ents []Entry) error {
							prevIdx := prevIdxByStream[g]
							for _, e := range ents {
								if prevIdx > 0 && e.Index != prevIdx+1 {
									return fmt.Errorf("ScanLive stream %d non-contiguous %d -> %d", g, prevIdx, e.Index)
								}
								prevIdx = e.Index
							}
							prevIdxByStream[g] = prevIdx
							return nil
						}); lerr != nil {
							errCh <- fmt.Errorf("reader %d ScanLive: %w", rid, lerr)
							return
						}

						target := uint64((rid % nWriters) + 1)
						_, _ = st.Sealed(target)
						_, _, _ = st.FloorMeta(target)
						_, _, _ = st.CellOf(target)
						if first, ferr := st.First(target); ferr == nil {
							if last, lerr := st.Last(target); lerr == nil && last >= first {
								_, _ = st.Entries(target, first, last+1, 32<<10)
							}
						}
					}
				}(r)
			}

			// Launch 6 concurrent multi-life stream writers.
			for w := 0; w < nWriters; w++ {
				writerWG.Add(1)
				go func(slot int, g uint64) {
					defer writerWG.Done()
					const cycles = 4
					for c := 1; c <= cycles; c++ {
						ep := uint64(c * 10)
						// Life phase 1: batch append 1..8, compact to 3, shrinking rewind to 5.
						batch := make([]Entry, 8)
						for i := range batch {
							batch[i] = ent(uint64(i+1), ep, fmt.Appendf(nil, "s%d-c%d-i%d", g, c, i+1))
						}
						if err := st.Append(g, batch, cellOf(ep, 1, 8), Durable); err != nil {
							errCh <- fmt.Errorf("s%d c%d append 1..8: %w", g, c, err)
							return
						}
						if err := st.SetFloor(g, 3, fmt.Appendf(nil, "flr-%d-%d", g, c)); err != nil {
							errCh <- fmt.Errorf("s%d c%d setfloor 3: %w", g, c, err)
							return
						}
						// Shrinking rewind at index 5 (drops 6..8).
						if err := st.Append(g, []Entry{ent(5, ep+1, fmt.Appendf(nil, "rew-%d-%d", g, c))}, cellOf(ep+1, 2, 5), Durable); err != nil {
							errCh <- fmt.Errorf("s%d c%d rewind 5: %w", g, c, err)
							return
						}
						// Snapshot install at index 12, then append 13..15.
						metaStr := fmt.Sprintf("inst-%d-%d", g, c)
						if err := st.Install(g, 12, ep+2, []byte(metaStr)); err != nil {
							errCh <- fmt.Errorf("s%d c%d install 12: %w", g, c, err)
							return
						}
						finalCell := Cell{Words: [5]uint64{ep + 2, g, 15, uint64(c)}}
						if err := st.Append(g, []Entry{
							ent(13, ep+2, fmt.Appendf(nil, "post-%d-%d-13", g, c)),
							ent(14, ep+2, fmt.Appendf(nil, "post-%d-%d-14", g, c)),
							ent(15, ep+2, fmt.Appendf(nil, "post-%d-%d-15", g, c)),
						}, &finalCell, Durable); err != nil {
							errCh <- fmt.Errorf("s%d c%d append 13..15: %w", g, c, err)
							return
						}
						if c < cycles {
							// Seal and Remove before starting the next life on the same stream ID.
							if err := st.Seal(g); err != nil {
								errCh <- fmt.Errorf("s%d c%d seal: %w", g, c, err)
								return
							}
							if err := st.Remove(g); err != nil {
								errCh <- fmt.Errorf("s%d c%d remove: %w", g, c, err)
								return
							}
						} else {
							expected[slot] = finalExpect{
								first: 13,
								last:  15,
								cell:  finalCell,
								meta:  metaStr,
							}
						}
					}
				}(w, uint64(w+1))
			}

			writerWG.Wait()
			close(stopReaders)
			readerWG.Wait()
			close(errCh)
			for gerr := range errCh {
				t.Fatal(gerr)
			}

			verifyStore := func(label string, s *Store) {
				t.Helper()
				ids, err := s.Streams()
				if err != nil || !slices.Equal(ids, []uint64{1, 2, 3, 4, 5, 6}) {
					t.Fatalf("%s Streams() = (%v, %v), want [1..6]", label, ids, err)
				}
				seenScan := map[uint64][]Entry{}
				if err := s.ScanLive(context.Background(), func(g uint64, ents []Entry) error {
					seenScan[g] = append(seenScan[g], ents...)
					return nil
				}); err != nil {
					t.Fatalf("%s ScanLive: %v", label, err)
				}
				for w := 0; w < nWriters; w++ {
					g := uint64(w + 1)
					exp := expected[w]
					first, err := s.First(g)
					if err != nil || first != exp.first {
						t.Fatalf("%s First(%d) = (%d, %v), want %d", label, g, first, err, exp.first)
					}
					last, err := s.Last(g)
					if err != nil || last != exp.last {
						t.Fatalf("%s Last(%d) = (%d, %v), want %d", label, g, last, err, exp.last)
					}
					gotCell, ok, err := s.CellOf(g)
					if err != nil || !ok || gotCell != exp.cell {
						t.Fatalf("%s CellOf(%d) = (%+v, %v, %v), want %+v", label, g, gotCell, ok, err, exp.cell)
					}
					meta, mok, err := s.FloorMeta(g)
					if err != nil || !mok || string(meta) != exp.meta {
						t.Fatalf("%s FloorMeta(%d) = (%q, %v, %v), want %q", label, g, meta, mok, err, exp.meta)
					}
					ents, err := s.Entries(g, exp.first, exp.last+1, math.MaxInt64)
					if err != nil || len(ents) != 3 || !slices.EqualFunc(ents, seenScan[g], func(a, b Entry) bool {
						return a.Index == b.Index && a.Epoch == b.Epoch && bytes.Equal(a.Payload, b.Payload)
					}) {
						t.Fatalf("%s stream %d Entries vs ScanLive mismatch: ents=%+v scan=%+v err=%v", label, g, ents, seenScan[g], err)
					}
				}
			}

			verifyStore("live", st)
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer func() { _ = st2.Close() }()
			verifyStore("reopen", st2)
		})
	}
}
