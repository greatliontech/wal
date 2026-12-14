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
	"sync"
	"sync/atomic"
	"testing"
)

// REQ-wal-reads & REQ-wal-cold-read: cold Entries jumps across 68 MiB of
// interleaved foreign-stream records via snapshotted provSamples (reading
// O(128 KiB) and allocating < 1 MiB, verifying chain and XAES integrity at
// both samples), slides its scan buffer across multi-MB sequential reads, and
// caches per-segment read File handles until reclamation or Close.
func TestColdReadSampleJumpSlidingBufAndCachedHandles(t *testing.T) {
	for _, encKey := range [][]byte{nil, testEncKey(0xa5)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			var openReads, closeReads, readBytes atomic.Int64
			cfs := &countingReadFS{
				FS:         testFS(),
				openReads:  &openReads,
				closeReads: &closeReads,
				readBytes:  &readBytes,
			}
			const segSize = 96 << 20
			st, err := Open(context.Background(), dir, Options{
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
	st, err := Open(context.Background(), dir, opts)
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

	st2, err := Open(context.Background(), dir, opts)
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

// REQ-wal-reads: ScanLive filters out wholly-superseded, partially-rewound
// same-segment, compacted, and tombstoned entries, detaches payloads, honors
// early callback error termination, and runs linearizably alongside writers.
func TestScanLiveSameSegmentRewindsEarlyStopAndConcurrency(t *testing.T) {
	for _, encKey := range [][]byte{nil, testEncKey(0x71)} {
		name := "plain"
		if encKey != nil {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{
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
			if err := st.ScanLive(context.Background(), func(uint64, []Entry) error {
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
			if err := st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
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
			if err := st.ScanLive(context.Background(), func(uint64, []Entry) error {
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
			// rewind [5..8] (epoch 9) so it lands at headerLen (off=80) in the newer
			// segment (startOff=80 < recFileOff in the older segment). Without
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
			if err := st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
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
				if serr := st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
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
			st, err := Open(context.Background(), dir, testOptions(Options{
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
			if err := st.ScanLive(context.Background(), func(uint64, []Entry) error {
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

// Cold reads must survive a reopen (empty cache) across segment rotations
// and sample boundaries: payloads are sized so one provider range spans
// several samples and the log spans several segments.
func TestColdReadAcrossSegmentsAndSamples(t *testing.T) {
	dir := testStoreDir(t)
	open := func() (*Store, error) {
		return Open(context.Background(), dir, testOptions(Options{SegmentSize: 128 << 10, CacheBytes: -1}))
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
		return Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: cacheBytes}))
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
		return Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: -1}))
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

// maxBytes always includes the first entry — the deterministic anchor for
// the accounting the conformance probe exercises randomly.
func TestEntriesMaxBytesFirstIncluded(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1 << 20, CacheBytes: -1}))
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

// TestColdReadPeekAppendWithCell is a targeted regression test for the 48-byte
// cell skip in peekAppend: when a cold scan walks past a record start into a
// same-stream record carrying a 5-word Cell with nonzero Words[4], peekAppend
// must read count and first at p[49:], never at p[33:].
func TestColdReadPeekAppendWithCell(t *testing.T) {
	// Start stream above 1<<32 via Install so revision=1 placed in the upper
	// half of a mis-sliced p[37:45] first-index read ((1<<32) < target) would
	// erroneously satisfy next >= pfirst+pcount and skip the target record!
	const base = (uint64(1) << 32) + 10
	for _, key := range [][]byte{nil, testEncKey(0x77)} {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{
			SegmentSize:   64 << 10,
			CacheBytes:    -1,
			EncryptionKey: key,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Install(1, base, 1, nil); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(1, []Entry{ent(base+1, 1, []byte("first"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		batch := make([]Entry, 0, 9)
		for idx := base + 2; idx <= base+10; idx++ {
			batch = append(batch, ent(idx, 2, []byte{byte(idx), 0xaa, 0xbb}))
		}
		cell := &Cell{Words: [5]uint64{2, 1, 1, 1, 2}} // Words[4] = 2 (low32=2, high32=0), rev = 1
		if err := st.Append(1, batch, cell, Durable); err != nil {
			t.Fatal(err)
		}

		ents, err := st.Entries(1, base+5, base+9, math.MaxInt64)
		if err != nil || len(ents) != 4 {
			t.Fatalf("key=%v: Entries(%d, %d) = (%d, %v), want 4 entries", key != nil, base+5, base+9, len(ents), err)
		}
		for i, e := range ents {
			wantIdx := base + 5 + uint64(i)
			if e.Index != wantIdx || e.Epoch != 2 || !bytes.Equal(e.Payload, []byte{byte(wantIdx), 0xaa, 0xbb}) {
				t.Fatalf("entry %d = %+v, want idx=%d epoch=2", i, e, wantIdx)
			}
		}
		ep, err := st.Epoch(1, base+6)
		if err != nil || ep != 2 {
			t.Fatalf("Epoch(1, %d) = (%d, %v), want (2, nil)", base+6, ep, err)
		}
		_ = st.Close()
	}
}

func TestColdReadRottedHugeFrameLengthRefusesBounded(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: testEncKey(0x88),
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Append(1, []Entry{ent(1, 1, []byte("cold-one")), ent(2, 1, []byte("cold-two"))}, cellOf(1, 1, 2), Durable); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	raw, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	// Overwrite the first record's u32 plen with 0xffffffff (4 GiB).
	binary.LittleEndian.PutUint32(raw[headerLen:headerLen+4], 0xffffffff)
	if err := os.WriteFile(segs[0], raw, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := st.Entries(1, 1, 3, math.MaxInt64); err == nil {
		t.Fatal("Entries succeeded on rotted 0xffffffff frame length")
	}
	if _, err := st.Epoch(1, 1); err == nil {
		t.Fatal("Epoch succeeded on rotted 0xffffffff frame length")
	}
	sc := st.ix.coldBufs.Get().(*coldScratch)
	gotCap := cap(sc.buf)
	st.ix.coldBufs.Put(sc)
	if gotCap > 16<<20 {
		t.Fatalf("coldBufs retained oversized buffer cap=%d (> 16 MiB)", gotCap)
	}
}

func TestNonCanonicalDirColdReadsOverPathKeyedFS(t *testing.T) {
	for _, rawDir := range []string{"", ".", "/", "./wal", "/wal//", "/a/../wal", "rel/sub/"} {
		got := segFilePath(filepath.Clean(rawDir), 42)
		want := filepath.Join(rawDir, fmt.Sprintf("%016d.seg", 42))
		if got != want {
			t.Fatalf("segFilePath(Clean(%q), 42) = %q, want %q", rawDir, got, want)
		}
	}

	cfs := newCrashFS()
	st, err := Open(context.Background(), "/a/../wal//", testOptions(Options{
		SegmentSize:   512,
		CacheBytes:    -1,
		FS:            cfs,
		EncryptionKey: testEncKey(0x91),
	}))
	if err != nil {
		t.Fatalf("Open non-canonical dir: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Append(1, []Entry{ent(1, 3, []byte("p1")), ent(2, 3, []byte("p2"))}, cellOf(3, 1, 2), Durable); err != nil {
		t.Fatal(err)
	}
	ents, err := st.Entries(1, 1, 3, math.MaxInt64)
	if err != nil || len(ents) != 2 || string(ents[0].Payload) != "p1" || string(ents[1].Payload) != "p2" {
		t.Fatalf("Entries over non-canonical dir = (%+v, %v)", ents, err)
	}
	ep, err := st.Epoch(1, 2)
	if err != nil || ep != 3 {
		t.Fatalf("Epoch over non-canonical dir = (%d, %v), want (3, nil)", ep, err)
	}
}

type fdLimitReadFS struct {
	FS
	limit    int64
	liveOpen atomic.Int64
	peakOpen atomic.Int64
	onReadAt func(name string)
	onClose  func(name string)
}

type fdLimitReadFile struct {
	File
	parent *fdLimitReadFS
	name   string
	closed atomic.Bool
}

func (f *fdLimitReadFile) ReadAt(p []byte, off int64) (int, error) {
	if f.closed.Load() {
		return 0, errors.New("wal test: ReadAt on already-closed read File (EBADF)")
	}
	if f.parent.onReadAt != nil {
		f.parent.onReadAt(f.name)
	}
	if f.closed.Load() {
		return 0, errors.New("wal test: ReadAt raced with File.Close (EBADF)")
	}
	return f.File.ReadAt(p, off)
}

func (f *fdLimitReadFile) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return errors.New("wal test: double Close on read File")
	}
	if f.parent.onClose != nil {
		f.parent.onClose(f.name)
	}
	f.parent.liveOpen.Add(-1)
	return f.File.Close()
}

func (fsys *fdLimitReadFS) OpenRead(name string) (File, error) {
	base := filepath.Base(name)
	isSeg := filepath.Ext(base) == ".seg"
	if isSeg {
		cur := fsys.liveOpen.Add(1)
		for {
			pk := fsys.peakOpen.Load()
			if cur <= pk || fsys.peakOpen.CompareAndSwap(pk, cur) {
				break
			}
		}
		if fsys.limit > 0 && cur > fsys.limit {
			fsys.liveOpen.Add(-1)
			return nil, fmt.Errorf("wal test: EMFILE open read handles %d > limit %d", cur, fsys.limit)
		}
	}
	f, err := fsys.FS.OpenRead(name)
	if err != nil {
		if isSeg {
			fsys.liveOpen.Add(-1)
		}
		return nil, err
	}
	if !isSeg {
		return f, nil
	}
	return &fdLimitReadFile{File: f, parent: fsys, name: base}, nil
}

// REQ-wal-reads & REQ-wal-concurrency: concurrent ScanLive snapshots, cold
// Entries/Epoch reads, and SetFloor prefix reclamation across 96+ segments keep
// simultaneously open segment read file descriptors bounded by the LRU handle
// table (falling back to ephemeral handles without EBADF if active concurrent
// readers temporarily exceed the cache table size) and drain to 0 on Close.
func TestBoundedReadFileDescriptorsConcurrentScans(t *testing.T) {
	dir := testStoreDir(t)
	const (
		segSize = 1024
		fdLimit = 32 // well below the 96+ segment count (maxCachedReadFiles == 24)
	)
	lfs := &fdLimitReadFS{FS: testFS(), limit: fdLimit}
	st, err := Open(context.Background(), dir, Options{
		SegmentSize:   segSize,
		CacheBytes:    -1,
		UnsafeNoFsync: true,
		PoolDepth:     4,
		FS:            lfs,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	const (
		nStreams = 8
		nPerStr  = 20
		payBytes = 480 // ~2 entries per 1 KiB segment -> ~85+ segments
	)
	for round := 1; round <= nPerStr; round++ {
		for s := uint64(1); s <= nStreams; s++ {
			pl := bytes.Repeat([]byte{byte(s*13 + uint64(round))}, payBytes)
			if err := st.Append(s, []Entry{ent(uint64(round), 1, pl)}, nil, Durable); err != nil {
				_ = st.Close()
				t.Fatalf("append r=%d s=%d: %v", round, s, err)
			}
		}
	}
	if segs := st.Metrics().Segments; segs < 80 {
		_ = st.Close()
		t.Fatalf("expected >= 80 segments, got %d", segs)
	}

	// Reset peak counter after writes; now pause ScanLive A on segment 1 while
	// ScanLive B walks all 80+ segments and 4 cold Entries/Epoch readers + a
	// SetFloor reclamation run concurrently under the strict 32-FD cap!
	lfs.peakOpen.Store(lfs.liveOpen.Load())
	scanAPaused := make(chan struct{})
	scanAResume := make(chan struct{})
	var pauseOnce atomic.Bool
	errCh := make(chan error, 8)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		cnt := 0
		err := st.ScanLive(context.Background(), func(_ uint64, ents []Entry) error {
			cnt += len(ents)
			if pauseOnce.CompareAndSwap(false, true) {
				close(scanAPaused)
				<-scanAResume
			}
			return nil
		})
		if err != nil {
			errCh <- fmt.Errorf("scanA: %w", err)
			return
		}
		if cnt != nStreams*nPerStr {
			errCh <- fmt.Errorf("scanA count=%d, want %d", cnt, nStreams*nPerStr)
		}
	}()

	<-scanAPaused

	// ScanLive B walks all 80+ segments while ScanLive A holds pins on all 80+!
	scanBSnapshotted := make(chan struct{})
	var scanBOnce atomic.Bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		cnt := 0
		err := st.ScanLive(context.Background(), func(_ uint64, ents []Entry) error {
			cnt += len(ents)
			if scanBOnce.CompareAndSwap(false, true) {
				close(scanBSnapshotted)
			}
			return nil
		})
		if err != nil {
			if scanBOnce.CompareAndSwap(false, true) {
				close(scanBSnapshotted)
			}
			errCh <- fmt.Errorf("scanB: %w", err)
			return
		}
		if cnt != nStreams*nPerStr {
			errCh <- fmt.Errorf("scanB count=%d, want %d", cnt, nStreams*nPerStr)
		}
	}()
	<-scanBSnapshotted

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 1; i <= nPerStr; i++ {
				s := uint64((worker+i)%nStreams) + 1
				idx := uint64(i)
				es, rerr := st.Entries(s, idx, idx+1, math.MaxInt64)
				if rerr != nil && !errors.Is(rerr, ErrCompacted) {
					errCh <- fmt.Errorf("reader %d Entries(%d,%d): %w", worker, s, idx, rerr)
					return
				}
				if rerr == nil && (len(es) != 1 || es[0].Index != idx) {
					errCh <- fmt.Errorf("reader %d bad Entries result: %+v", worker, es)
					return
				}
			}
		}(r)
	}

	// Compact prefix [1..4] across all streams while scans are active, then release ScanLive A.
	for s := uint64(1); s <= nStreams; s++ {
		if err := st.SetFloor(s, 4, nil); err != nil {
			close(scanAResume)
			wg.Wait()
			_ = st.Close()
			t.Fatalf("SetFloor(%d, 4): %v", s, err)
		}
	}
	close(scanAResume)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		_ = st.Close()
		t.Fatal(e)
	}

	if pk := lfs.peakOpen.Load(); pk > maxCachedReadFiles+6 {
		_ = st.Close()
		t.Fatalf("peak open segment read FDs = %d, want <= %d", pk, maxCachedReadFiles+6)
	}
	if live := lfs.liveOpen.Load(); live > maxCachedReadFiles {
		_ = st.Close()
		t.Fatalf("idle open segment read FDs = %d, want <= %d", live, maxCachedReadFiles)
	}

	// Ephemeral surge fallback: lower maxFiles to 4 and park 10 concurrent cold
	// readers inside ReadAt on 10 distinct segments simultaneously (> maxFiles).
	st.seg.readPins.mu.Lock()
	st.seg.readPins.maxFiles = 4
	st.seg.readPins.mu.Unlock()
	lfs.limit = 0 // allow the 10 active in-flight readers to exceed 4 ephemerally

	const surgeReaders = 10
	var atBarrier atomic.Int32
	releaseSurge := make(chan struct{})
	allParked := make(chan struct{})
	lfs.onReadAt = func(_ string) {
		if atBarrier.Add(1) == surgeReaders {
			close(allParked)
		}
		<-releaseSurge
	}

	var surgeWG sync.WaitGroup
	surgeErr := make(chan error, surgeReaders)
	for k := 0; k < surgeReaders; k++ {
		surgeWG.Add(1)
		go func(k int) {
			defer surgeWG.Done()
			s := uint64(k%nStreams) + 1
			idx := uint64(5 + k)
			if _, rerr := st.Entries(s, idx, idx+1, math.MaxInt64); rerr != nil {
				surgeErr <- rerr
			}
		}(k)
	}
	<-allParked
	lfs.onReadAt = nil
	close(releaseSurge)
	surgeWG.Wait()
	close(surgeErr)
	for e := range surgeErr {
		_ = st.Close()
		t.Fatalf("surge read failed: %v", e)
	}
	if live := lfs.liveOpen.Load(); live > 4 {
		_ = st.Close()
		t.Fatalf("ephemeral handles leaked after surge completed: liveOpen=%d, want <= 4", live)
	}

	// Recovering from a panicking ScanLive callback must still release the
	// active cachedReadFile lease so reclamation and Close never leak the FD.
	func() {
		defer func() {
			if r := recover(); r != "test-scanlive-callback-panic" {
				t.Fatalf("expected recovered callback panic, got %v", r)
			}
		}()
		_ = st.ScanLive(context.Background(), func(_ uint64, _ []Entry) error {
			panic("test-scanlive-callback-panic")
		})
	}()
	// Populate all 4 cache slots with segments in [5..8], then park
	// removeDeletable's detached File.Close() (leaving closingFiles == 4 while
	// len(p.files) == 0) and run ScanLive over [16..20]: closingFiles must
	// prevent p.files from refilling and doubling liveOpen to 8 > maxFiles (4).
	for s := uint64(1); s <= 4; s++ {
		if _, rerr := st.Entries(s, 5, 6, math.MaxInt64); rerr != nil {
			_ = st.Close()
			t.Fatalf("pre-park Entries(%d, 5): %v", s, rerr)
		}
	}
	closeParked := make(chan struct{})
	releaseClose := make(chan struct{})
	var parkCloseOnce atomic.Bool
	lfs.onClose = func(_ string) {
		if parkCloseOnce.CompareAndSwap(false, true) {
			close(closeParked)
			<-releaseClose
		}
	}
	var reclaimWG sync.WaitGroup
	reclaimWG.Add(1)
	go func() {
		defer reclaimWG.Done()
		for s := uint64(1); s <= nStreams; s++ {
			if ferr := st.SetFloor(s, 15, nil); ferr != nil {
				t.Errorf("post-panic SetFloor(%d, 15): %v", s, ferr)
				return
			}
		}
	}()
	<-closeParked
	if err := st.ScanLive(context.Background(), func(uint64, []Entry) error { return nil }); err != nil {
		lfs.onClose = nil
		close(releaseClose)
		reclaimWG.Wait()
		_ = st.Close()
		t.Fatalf("ScanLive during parked reclaim Close: %v", err)
	}
	if live := lfs.liveOpen.Load(); live > 4 {
		lfs.onClose = nil
		close(releaseClose)
		reclaimWG.Wait()
		_ = st.Close()
		t.Fatalf("liveOpen while reclaim Close parked = %d, want <= 4 (closingFiles bound)", live)
	}
	lfs.onClose = nil
	close(releaseClose)
	reclaimWG.Wait()

	// Populate one cached read FD and park G1's Close() mid-File.Close() to
	// verify a second concurrent st.Close() caller waits until all cached read
	// FDs have actually closed before returning.
	if _, rerr := st.Entries(1, 16, 17, math.MaxInt64); rerr != nil {
		_ = st.Close()
		t.Fatalf("pre-close Entries(1, 16): %v", rerr)
	}
	closeAllParked := make(chan struct{})
	releaseCloseAll := make(chan struct{})
	var closeAllOnce atomic.Bool
	lfs.onClose = func(_ string) {
		if closeAllOnce.CompareAndSwap(false, true) {
			close(closeAllParked)
			<-releaseCloseAll
		}
	}
	close1Done := make(chan error, 1)
	close2Done := make(chan error, 1)
	go func() { close1Done <- st.Close() }()
	<-closeAllParked
	go func() { close2Done <- st.Close() }()
	for {
		st.seg.readPins.mu.Lock()
		waiters := st.seg.readPins.waiters
		st.seg.readPins.mu.Unlock()
		if waiters > 0 {
			break
		}
		select {
		case cerr2 := <-close2Done:
			lfs.onClose = nil
			close(releaseCloseAll)
			<-close1Done
			t.Fatalf("concurrent Close() returned (%v) while read FD Close was still in flight (liveOpen=%d)", cerr2, lfs.liveOpen.Load())
		default:
			runtime.Gosched()
		}
	}
	lfs.onClose = nil
	close(releaseCloseAll)
	if err1 := <-close1Done; err1 != nil {
		t.Fatalf("close 1: %v", err1)
	}
	if err2 := <-close2Done; err2 != nil {
		t.Fatalf("close 2: %v", err2)
	}
	if live := lfs.liveOpen.Load(); live != 0 {
		t.Fatalf("open read FDs after Close = %d, want 0", live)
	}
}

// REQ-wal-reads: cold Entries clamps provider-span planning and segment pinning
// to the strict upper bound of entries remaining maxBytes can accept, so a
// small-maxBytes query over thousands of fragmented cold spans plans and scans
// only the needed prefix rather than allocating megabytes across [lo, hi).
func TestColdEntriesMaxBytesPlanningClamp(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 512,
		CacheBytes:  -1,
		PoolDepth:   -1,
	}))
	if err != nil {
		t.Fatalf("open 512B store: %v", err)
	}
	defer func() { _ = st.Close() }()

	// 4,096 distinct 1-entry segments -> 4,096 coldSpans (>1.3 MiB of planning
	// slice doublings if Entries(1, 1, 4097, 0) failed to clamp runHi).
	const totalEntries = 4096
	want := make([]Entry, totalEntries)
	for i := uint64(1); i <= totalEntries; i++ {
		pl := bytes.Repeat([]byte{byte(i)}, 200)
		if i%17 == 0 {
			pl = nil // exercise 0-byte payload min-size (entHeaderLen == 21) boundary too
		}
		e := ent(i, 1+(i%5), pl)
		want[i-1] = e
		if err := st.Append(1, []Entry{e}, nil, Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}

	// Warm segment 1's cached read handle once, then measure TotalAlloc and
	// ColdScans for Entries(1, 1, 4097, 0) spanning 4,096 cold segments. Under
	// -race, sync.Pool randomly drops ~25% of Put items (causing a 560 KiB
	// coldScratch allocation on miss), which is still well below the >1.3 MiB
	// unclamped span-planning allocation; without -race, the warm call allocates
	// <= 4 KiB total.
	if _, err := st.Entries(1, 1, 2, 0); err != nil {
		t.Fatal(err)
	}
	scansBefore := st.Metrics().ColdScans
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	got0, err := st.Entries(1, 1, totalEntries+1, 0)
	runtime.ReadMemStats(&m1)
	if err != nil || len(got0) != 1 || !bytes.Equal(got0[0].Payload, want[0].Payload) {
		t.Fatalf("Entries(1, 1, %d, 0) = (len=%d, err=%v)", totalEntries+1, len(got0), err)
	}
	if scanDelta := st.Metrics().ColdScans - scansBefore; scanDelta != 1 {
		t.Fatalf("Entries(..., maxBytes=0) performed %d cold scans, want 1", scanDelta)
	}
	maxExpectedAlloc := uint64(8 << 10)
	if raceEnabled {
		maxExpectedAlloc = 640 << 10
	}
	if allocDelta := m1.TotalAlloc - m0.TotalAlloc; allocDelta > maxExpectedAlloc {
		t.Fatalf("Entries(1, 1, %d, 0) allocated %d bytes, want <= %d (clamped planning)", totalEntries+1, allocDelta, maxExpectedAlloc)
	}

	// Verify exact maxBytes semantics across boundary budgets against the
	// reference oracle (including 0-byte payload entries at index 17).
	for _, tc := range []struct {
		lo       uint64
		hi       uint64
		maxBytes int64
	}{
		{1, totalEntries + 1, math.MinInt64},
		{1, totalEntries + 1, -1},
		{1, totalEntries + 1, 0},
		{1, totalEntries + 1, 20},
		{1, totalEntries + 1, 21},
		{1, totalEntries + 1, 221},
		{1, totalEntries + 1, 441},
		{1, totalEntries + 1, 442},
		{1, totalEntries + 1, 1200},
		{17, totalEntries + 1, 0},  // starts on 0-byte payload entry (21B)
		{17, totalEntries + 1, 21}, // 21B entry + next 221B entry > 21 -> 1 entry
		{17, totalEntries + 1, 241},
		{17, totalEntries + 1, 242}, // 21B + 221B == 242B -> exact 2 entries!
		{17, totalEntries + 1, 243},
		{1, 12, math.MaxInt64 - 1},
	} {
		got, err := st.Entries(1, tc.lo, tc.hi, tc.maxBytes)
		if err != nil {
			t.Fatalf("Entries(%d, %d, %d): %v", tc.lo, tc.hi, tc.maxBytes, err)
		}
		var exp []Entry
		var sz int64
		for idx := tc.lo; idx < tc.hi; idx++ {
			e := want[idx-1]
			s := entStoredSize(e)
			if len(exp) > 0 && sz+s > tc.maxBytes {
				break
			}
			exp = append(exp, e)
			sz += s
		}
		if len(got) != len(exp) {
			t.Fatalf("Entries(%d, %d, %d) len=%d, want %d", tc.lo, tc.hi, tc.maxBytes, len(got), len(exp))
		}
		for k := range exp {
			if got[k].Index != exp[k].Index || got[k].Epoch != exp[k].Epoch || !bytes.Equal(got[k].Payload, exp[k].Payload) {
				t.Fatalf("Entries(%d, %d, %d)[%d] mismatch", tc.lo, tc.hi, tc.maxBytes, k)
			}
		}
	}

	// Hybrid cold-prefix [1..2] + hot-tail [3..5] maxBytes boundary matrix
	// (exercising size == maxBytes - entHeaderLen vs size == maxBytes - entHeaderLen + 1
	// right at the cold-to-hot wlo transition).
	hdir := testStoreDir(t)
	hst, err := Open(context.Background(), hdir, testOptions(Options{
		SegmentSize: 16 << 10,
		CacheBytes:  1100, // trailing 3 x 180B entries [3..5] hot; [1..2] cold
	}))
	if err != nil {
		t.Fatalf("open hybrid store: %v", err)
	}
	defer func() { _ = hst.Close() }()
	var hwant []Entry
	for i := uint64(1); i <= 5; i++ {
		e := ent(i, 1, bytes.Repeat([]byte{byte(i)}, 180)) // stored size = 201
		hwant = append(hwant, e)
		if err := hst.Append(1, []Entry{e}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	// Index 6 has 0-byte payload (stored size = entHeaderLen = 21; 0 slab bytes),
	// so the 4-slot ring holds [3, 4, 5, 6] at 1020B <= 1100B while [1, 2] are cold.
	e6 := ent(6, 1, nil)
	hwant = append(hwant, e6)
	if err := hst.Append(1, []Entry{e6}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if wlo, whi, ok := hst.ix.cache.window(1); !ok || wlo != 3 || whi != 6 {
		t.Fatalf("hybrid cache window = [%d,%d] ok=%v, want [3,6]", wlo, whi, ok)
	}
	// Cold prefix [1, 2] has stored size 2*201 = 402.
	for _, maxB := range []int64{0, 201, 401, 402, 402 + entHeaderLen - 1, 402 + entHeaderLen, 602, 603, 804, 1005, 1026, math.MaxInt64 - 1} {
		got, err := hst.Entries(1, 1, 7, maxB)
		if err != nil {
			t.Fatalf("hybrid Entries(1, 1, 7, %d): %v", maxB, err)
		}
		var exp []Entry
		var sz int64
		for _, e := range hwant {
			s := entStoredSize(e)
			if len(exp) > 0 && sz+s > maxB {
				break
			}
			exp = append(exp, e)
			sz += s
		}
		if len(got) != len(exp) {
			t.Fatalf("hybrid Entries(maxB=%d) len=%d, want %d", maxB, len(got), len(exp))
		}
		for k := range exp {
			if got[k].Index != exp[k].Index || !bytes.Equal(got[k].Payload, exp[k].Payload) {
				t.Fatalf("hybrid Entries(maxB=%d)[%d] mismatch", maxB, k)
			}
		}
	}
}
