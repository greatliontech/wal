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
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func TestEntryCachePayloadIsolationUnderCallerMutation(t *testing.T) {
	dir := testStoreDir(t)
	// CacheBytes sized so [1..2] go cold while [3..4] stay hot for hybrid testing,
	// after verifying pure hot-cache write/read isolation on a generous cache.
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 64 << 10,
		CacheBytes:  64 << 10,
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// 1. Write-side buffer reuse across Append and AppendAsync.
	reused := []byte("alpha-payload-v1")
	if err := st.Append(1, []Entry{ent(1, 1, reused)}, nil, Durable); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	for i := range reused {
		reused[i] = 'X'
	}

	reusedAsync := []byte("bravo-payload-v2")
	_, done, err := st.AppendAsync(1, []Entry{ent(2, 1, reusedAsync)}, nil, Durable)
	if err != nil {
		t.Fatalf("appendAsync 2: %v", err)
	}
	for i := range reusedAsync {
		reusedAsync[i] = 'Y'
	}
	if err := <-done; err != nil {
		t.Fatalf("appendAsync wait: %v", err)
	}

	if scans := st.Metrics().ColdScans; scans != 0 {
		t.Fatalf("unexpected cold scans before read: %d", scans)
	}
	got, err := st.Entries(1, 1, 3, math.MaxInt64)
	if err != nil || len(got) != 2 {
		t.Fatalf("Entries(1, 1, 3) = (%+v, %v)", got, err)
	}
	if st.Metrics().ColdScans != 0 {
		t.Fatal("expected hot-cache hit without cold scans")
	}
	if string(got[0].Payload) != "alpha-payload-v1" || string(got[1].Payload) != "bravo-payload-v2" {
		t.Fatalf("write-side buffer reuse corrupted cached entries: %q / %q", got[0].Payload, got[1].Payload)
	}

	// 2. Read-side caller mutation under concurrent -race readers.
	got[0].Payload[0] = 'Z'
	got[1].Payload[0] = 'W'

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 32; iter++ {
				es, rerr := st.Entries(1, 1, 3, math.MaxInt64)
				if rerr != nil {
					errCh <- rerr
					return
				}
				if string(es[0].Payload) != "alpha-payload-v1" || string(es[1].Payload) != "bravo-payload-v2" {
					errCh <- fmt.Errorf("reader %d saw mutated payload %q / %q", id, es[0].Payload, es[1].Payload)
					return
				}
				es[0].Payload[0] = byte('0' + id)
				es[1].Payload[len(es[1].Payload)-1] = byte('a' + id)
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for rerr := range errCh {
		t.Fatal(rerr)
	}
	if st.Metrics().ColdScans != 0 {
		t.Fatalf("hot reads unexpectedly went cold (%d scans)", st.Metrics().ColdScans)
	}

	// 3. Same-stream concurrent writer (full-window rewinds to first and
	// full-window SetFloor(curIdx)+Append that empty sc.n to 0) racing hot-cache
	// Entries readers: write-once slab allocation must keep detachPayloads
	// completely race-free and free of torn/overwritten payloads even without -race.
	stopReaders := make(chan struct{})
	var rwWG sync.WaitGroup
	rwErrCh := make(chan error, 8)
	const racePayloadLen = 2048
	makePayload := func(buf []byte, idx, ep uint64) []byte {
		fill := byte((idx*31 + ep*17) | 1)
		for i := range buf {
			buf[i] = fill
		}
		binary.LittleEndian.PutUint64(buf[0:8], idx)
		binary.LittleEndian.PutUint64(buf[8:16], ep)
		binary.LittleEndian.PutUint64(buf[len(buf)-16:len(buf)-8], idx)
		binary.LittleEndian.PutUint64(buf[len(buf)-8:], ep)
		return buf
	}
	verifyPayload := func(rid int, e Entry) error {
		b := e.Payload
		if len(b) != racePayloadLen {
			return fmt.Errorf("reader %d bad payload len %d", rid, len(b))
		}
		hIdx := binary.LittleEndian.Uint64(b[0:8])
		hEp := binary.LittleEndian.Uint64(b[8:16])
		tIdx := binary.LittleEndian.Uint64(b[len(b)-16 : len(b)-8])
		tEp := binary.LittleEndian.Uint64(b[len(b)-8:])
		if hIdx != e.Index || tIdx != e.Index || hEp != e.Epoch || tEp != e.Epoch {
			return fmt.Errorf("reader %d saw overwritten/torn payload for (idx=%d, ep=%d): head=(%d,%d) tail=(%d,%d)",
				rid, e.Index, e.Epoch, hIdx, hEp, tIdx, tEp)
		}
		wantFill := byte((e.Index*31 + e.Epoch*17) | 1)
		for i := 16; i < len(b)-16; i += 64 {
			if b[i] != wantFill {
				return fmt.Errorf("reader %d saw torn interior byte at %d for (idx=%d, ep=%d): got %#x, want %#x",
					rid, i, e.Index, e.Epoch, b[i], wantFill)
			}
		}
		return nil
	}

	wbuf := make([]byte, racePayloadLen)
	if err := st.Append(2, []Entry{ent(1, 1, makePayload(wbuf, 1, 1))}, nil, Durable); err != nil {
		t.Fatalf("seed stream 2: %v", err)
	}
	for r := 0; r < 8; r++ {
		rwWG.Add(1)
		go func(rid int) {
			defer rwWG.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
				}
				first, ferr := st.First(2)
				last, lerr := st.Last(2)
				if ferr != nil || lerr != nil || last < first {
					continue
				}
				es, rerr := st.Entries(2, first, last+1, math.MaxInt64)
				if errors.Is(rerr, ErrCompacted) || errors.Is(rerr, ErrUnavailable) {
					continue
				}
				if rerr != nil {
					rwErrCh <- rerr
					return
				}
				for k := range es {
					if verr := verifyPayload(rid, es[k]); verr != nil {
						rwErrCh <- verr
						return
					}
					es[k].Payload[0] ^= 0xff
				}
			}
		}(r)
	}

	firstIdx := uint64(1)
	curIdx := uint64(1)
	curEp := uint64(1)
	for step := 0; step < 1500; step++ {
		switch step % 3 {
		case 0:
			curIdx++
			if err := st.Append(2, []Entry{ent(curIdx, curEp, makePayload(wbuf, curIdx, curEp))}, nil, Durable); err != nil {
				close(stopReaders)
				rwWG.Wait()
				t.Fatalf("writer append %d: %v", curIdx, err)
			}
		case 1:
			// Full-window rewind back to firstIdx: dropRange empties sc.n to 0!
			curEp++
			curIdx = firstIdx
			if err := st.Append(2, []Entry{ent(curIdx, curEp, makePayload(wbuf, curIdx, curEp))}, nil, Durable); err != nil {
				close(stopReaders)
				rwWG.Wait()
				t.Fatalf("writer full rewind %d: %v", curIdx, err)
			}
		case 2:
			// Full-window SetFloor up to curIdx: dropRange empties sc.n to 0,
			// immediately followed by a fresh append!
			if err := st.SetFloor(2, curIdx, nil); err != nil && !errors.Is(err, ErrCompacted) {
				close(stopReaders)
				rwWG.Wait()
				t.Fatalf("writer SetFloor: %v", err)
			}
			curIdx++
			firstIdx = curIdx
			if err := st.Append(2, []Entry{ent(curIdx, curEp, makePayload(wbuf, curIdx, curEp))}, nil, Durable); err != nil {
				close(stopReaders)
				rwWG.Wait()
				t.Fatalf("writer post-floor append %d: %v", curIdx, err)
			}
		}
	}
	close(stopReaders)
	rwWG.Wait()
	close(rwErrCh)
	for rerr := range rwErrCh {
		t.Fatal(rerr)
	}
}

func TestMaxUint64MinusOneHotCacheEntries(t *testing.T) {
	dir := testStoreDir(t)
	opts := testOptions(Options{
		SegmentSize: 16 << 10,
		CacheBytes:  64 << 10, // hot cache enabled!
	})
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Install(1, math.MaxUint64-3, 4, []byte("snap")); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if err := st.Append(1, []Entry{
		{Index: math.MaxUint64 - 2, Epoch: 5, Payload: []byte("penultimate")},
		{Index: math.MaxUint64 - 1, Epoch: 5, Payload: []byte("max-hot")},
	}, nil, Durable); err != nil {
		t.Fatalf("Append: %v", err)
	}

	if wlo, whi, ok := st.ix.cache.window(1); !ok || wlo != math.MaxUint64-2 || whi != math.MaxUint64-1 {
		t.Fatalf("cache window = [%d, %d] ok=%v, want [%d, %d]", wlo, whi, ok, uint64(math.MaxUint64-2), uint64(math.MaxUint64-1))
	}
	if ep, err := st.Epoch(1, math.MaxUint64-1); err != nil || ep != 5 {
		t.Fatalf("hot Epoch(MaxUint64-1) = (%d, %v)", ep, err)
	}
	ents, err := st.Entries(1, math.MaxUint64-1, math.MaxUint64, math.MaxInt64)
	if err != nil || len(ents) != 1 || string(ents[0].Payload) != "max-hot" {
		t.Fatalf("hot Entries(MaxUint64-1, MaxUint64) = (%+v, %v)", ents, err)
	}
	if st.Metrics().ColdScans != 0 {
		t.Fatalf("expected 0 cold scans, got %d", st.Metrics().ColdScans)
	}
	if err := st.SetFloor(1, math.MaxUint64-2, []byte("f")); err != nil {
		t.Fatalf("SetFloor(MaxUint64-2): %v", err)
	}
	ents, err = st.Entries(1, math.MaxUint64-1, math.MaxUint64, math.MaxInt64)
	if err != nil || len(ents) != 1 || string(ents[0].Payload) != "max-hot" {
		t.Fatalf("post-SetFloor hot Entries(MaxUint64-1, MaxUint64) = (%+v, %v)", ents, err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st2, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("reopen with hot cache at MaxUint64-1: %v", err)
	}
	defer func() { _ = st2.Close() }()
	ents2, err := st2.Entries(1, math.MaxUint64-1, math.MaxUint64, math.MaxInt64)
	if err != nil || len(ents2) != 1 || string(ents2[0].Payload) != "max-hot" {
		t.Fatalf("reopened hot Entries(MaxUint64-1, MaxUint64) = (%+v, %v)", ents2, err)
	}
}

func TestScrubActiveSegmentAndUnflushedUnpinSafety(t *testing.T) {
	t.Run("active-segment-corruption-poisons", func(t *testing.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 16 << 10}))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		for i := uint64(1); i <= 4; i++ {
			if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 128))}, cellOf(1, 1, i), Durable); err != nil {
				t.Fatalf("append %d: %v", i, err)
			}
		}
		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		if len(segs) != 1 {
			t.Fatalf("want single active segment, got %v", segs)
		}

		// Writing non-zero garbage past activeEnd in the unallocated tail must
		// NOT cause a false positive on the written prefix [0, activeEnd).
		st.seg.mu.Lock()
		activeEnd := st.seg.size
		st.seg.mu.Unlock()
		f, err := os.OpenFile(segs[0], os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte{0xde, 0xad, 0xbe, 0xef}, activeEnd+64); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()

		if rep, err := st.Scrub(context.Background()); err != nil || rep.Segments != 1 || rep.Bytes == 0 {
			t.Fatalf("clean active scrub = (%+v, %v), want 1 clean segment", rep, err)
		}

		// Corrupt a byte inside the written active prefix [headerLen, activeEnd):
		// Scrub must detect it, wrap ErrCorrupt, and latch the store!
		flipRecordByte(t, segs[0])
		rep, err := st.Scrub(context.Background())
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("corrupt active scrub err = %v, want ErrCorrupt (rep=%+v)", err, rep)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Dead {
			t.Fatalf("corrupt active findings = %+v, want 1 load-bearing finding", rep.Findings)
		}
		if !st.Poisoned() {
			t.Fatal("corrupt active segment did not poison the store")
		}
	})

	t.Run("unflushed-lazy-cell-keeps-prior-segment-load-bearing", func(t *testing.T) {
		for _, flushLazy := range []bool{false, true} {
			name := "unflushed-poisons"
			if flushLazy {
				name = "flushed-dead-no-poison"
			}
			t.Run(name, func(t *testing.T) {
				dir := testStoreDir(t)
				st, err := Open(context.Background(), dir, Options{
					SegmentSize: 336,
				})
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				defer func() { _ = st.Close() }()

				// Stream 1 writes Durable cell rev 1 in segment 1 (no entries, so
				// Stream 1's cell pin is the SOLE live state in segment 1).
				if err := st.Append(1, nil, cellOf(10, 20, 1), Durable); err != nil {
					t.Fatalf("stream 1 durable cell: %v", err)
				}
				// Stream 2 writes a record that does not fit in the remaining bytes
				// of segment 1, forcing rotation so segment 1 seals with ONLY
				// stream 1's durable rev 1 cell (and without calling SetFloor/refreshPins).
				if err := st.Append(2, []Entry{ent(1, 1, make([]byte, 200))}, nil, Durable); err != nil {
					t.Fatalf("stream 2 rotating append: %v", err)
				}
				sealed := sealedSegPaths(t, dir)

				// Stream 1 writes Lazy cell rev 2 in active segment 2: NOT flushed!
				// In memory (st.cur), stream 1's cell moved to segment 2, so a
				// live-only deletability check would falsely treat segment 1 as dead
				// even though rev 2 is still volatile and crash recovery rests on segment 1.
				if err := st.Append(1, nil, cellOf(10, 20, 2), Lazy); err != nil {
					t.Fatalf("stream 1 lazy cell: %v", err)
				}
				if flushLazy {
					// Flush active segment 2 via a small Durable append on stream 2
					// (without calling SetFloor, so segment 1 stays on disk in s.sealed
					// while rev 2 in segment 2 is now flush-covered).
					if err := st.Append(2, []Entry{ent(2, 1, []byte("barrier"))}, nil, Durable); err != nil {
						t.Fatalf("barrier append: %v", err)
					}
				}

				// Corrupt sealed[0] (which holds stream 1's durable rev 1 cell).
				flipRecordByte(t, sealed[0])
				rep, serr := st.Scrub(context.Background())
				if !errors.Is(serr, ErrCorrupt) {
					t.Fatalf("Scrub err = %v, want ErrCorrupt (rep=%+v)", serr, rep)
				}
				if len(rep.Findings) != 1 {
					t.Fatalf("Findings = %+v, want 1 finding", rep.Findings)
				}
				if !flushLazy {
					if rep.Findings[0].Dead || !st.Poisoned() {
						t.Fatalf("unflushed lazy unpin judged Dead=%v Poisoned=%v, want Dead=false Poisoned=true",
							rep.Findings[0].Dead, st.Poisoned())
					}
				} else {
					if !rep.Findings[0].Dead || st.Poisoned() {
						t.Fatalf("flushed lazy unpin judged Dead=%v Poisoned=%v, want Dead=true Poisoned=false",
							rep.Findings[0].Dead, st.Poisoned())
					}
				}
			})
		}
	})

	t.Run("partial-flush-unpins-dead-segment-despite-newer-lazy-write", func(t *testing.T) {
		// Regression pin: when an async Durable unpinning write (wseq1) is
		// being flushed while a subsequent Lazy write (wseq2 > wseq1) arrives
		// on the same stream, completing Wave 1 (DurableSeq >= wseq1) makes the
		// prior sealed segment durably dead even though wseq2 is still unflushed.
		// Scrub on the rotted prior segment must report Dead: true without poisoning.
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, Options{SegmentSize: 336})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = st.Close() }()

		// Seg 1: Stream 1 Durable cell rev 1; force rotation to Seg 2 via Stream 2.
		if err := st.Append(1, nil, cellOf(10, 20, 1), Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(2, []Entry{ent(1, 1, make([]byte, 200))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		sealed := sealedSegPaths(t, dir)

		// Seg 2: Submit AppendAsync(Durable) cell rev 2, park its flush wave in
		// flushGate, then submit Append(Lazy) cell rev 3 while syncedMirror < wseq(rev2).
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		st.seg.flushGate = func() {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
		seqRev2, doneRev2, err := st.AppendAsync(1, nil, cellOf(10, 20, 2), Durable)
		if err != nil {
			t.Fatal(err)
		}
		<-entered
		if err := st.Append(1, nil, cellOf(10, 20, 3), Lazy); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		if err := <-doneRev2; err != nil {
			t.Fatal(err)
		}
		st.seg.flushGate = nil
		if st.DurableSeq() < seqRev2 {
			t.Fatalf("DurableSeq = %d, want >= %d", st.DurableSeq(), seqRev2)
		}

		// Corrupt sealed[0]: rev 2 in Seg 2 is flush-covered, so sealed[0] is
		// durably dead even though rev 3 is still unflushed!
		flipRecordByte(t, sealed[0])
		rep, serr := st.Scrub(context.Background())
		if !errors.Is(serr, ErrCorrupt) {
			t.Fatalf("Scrub err = %v, want ErrCorrupt (rep=%+v)", serr, rep)
		}
		if len(rep.Findings) != 1 || !rep.Findings[0].Dead || st.Poisoned() {
			t.Fatalf("partial-flush scrub Findings=%+v Poisoned=%v, want 1 Dead finding and Poisoned=false",
				rep.Findings, st.Poisoned())
		}

		// Also verify mid-pass context cancellation after recording sealed[0]'s
		// Dead finding preserves BOTH context.Canceled and ErrCorrupt wrapping.
		midCtx, midCancel := context.WithCancel(context.Background())
		st.scrubVerdictGate = func(path string) {
			if path == sealed[0] {
				// Let sealed[0]'s verdict record Dead: true, then cancel before active segment walks.
				midCancel()
			}
		}
		rep2, serr2 := st.Scrub(midCtx)
		st.scrubVerdictGate = nil
		if len(rep2.Findings) != 1 || !errors.Is(serr2, context.Canceled) || !errors.Is(serr2, ErrCorrupt) {
			t.Fatalf("mid-pass canceled Scrub = (findings=%d, err=%v), want 1 finding wrapping both Canceled and ErrCorrupt",
				len(rep2.Findings), serr2)
		}
	})

	t.Run("effectiveMaxIdx-and-multi-pending-transitions", func(t *testing.T) {
		// Direct state-machine pin:
		// 1. prev.lastIdx from an older segment (seq=1) must NEVER shrink maxIdx
		//    of entries written in a newer segment (seq=2) whose floor raise in
		//    seq=3 is not yet flush-covered.
		// 2. Multi-step pending transitions in st.pend release older segments as
		//    synced advances past their individual superseding wseq while keeping
		//    newer unflushed segments blocked.
		ss1 := segStream{cell: true}
		ss2 := segStream{maxIdx: 7, cell: true}
		stState := &streamState{
			cur: coreStreamState{floor: 5, lastIdx: 5, lastSeg: 1, cellSeg: 1, cellRev: 1},
		}
		seg2 := newSegMeta(2, "0000000000000002.seg")
		seg3 := newSegMeta(3, "0000000000000003.seg")

		before1 := stState.cur
		applyCoreTouch(seg2, &stState.cur, writeTouch{stream: 1, lastIdx: 7, hasCell: true, cellRev: 2})
		stState.recordPreTransition(before1, 10, 5)

		before2 := stState.cur
		applyCoreTouch(seg3, &stState.cur, writeTouch{stream: 1, floorIdx: 7, hasCell: true, cellRev: 3})
		stState.recordPreTransition(before2, 20, 5)

		// At synced=5: neither wseq=10 nor wseq=20 is durable -> both seq=1 and seq=2 are blocked.
		if !streamBlocksDurable(1, ss1, stState, 5) || !streamBlocksDurable(2, ss2, stState, 5) {
			t.Fatal("expected both seq=1 and seq=2 blocked at synced=5")
		}
		// At synced=10: wseq=10 (cell moved 1->2) is durable, so seq=1 is dead,
		// while wseq=20 (floor moved 5->7, cell moved 2->3) is NOT durable, so seq=2 remains blocked!
		if streamBlocksDurable(1, ss1, stState, 10) {
			t.Fatal("expected seq=1 unblocked once wseq=10 is flush-covered")
		}
		if !streamBlocksDurable(2, ss2, stState, 10) {
			t.Fatal("expected seq=2 still blocked until wseq=20 is flush-covered")
		}
		// At synced=20: both transitions are durable -> seq=2 is also unblocked.
		if streamBlocksDurable(2, ss2, stState, 20) {
			t.Fatal("expected seq=2 unblocked once wseq=20 is flush-covered")
		}
	})
}

func TestPoisonNeverAdvancesDurableSeqDuringInFlightWave(t *testing.T) {
	ffs := newFaultFS()
	st := openFault(t, ffs, Options{SegmentSize: 4 << 10})
	if err := st.Append(1, []Entry{ent(1, 1, []byte("seed"))}, nil, Durable); err != nil {
		t.Fatalf("seed: %v", err)
	}
	durableBefore := st.DurableSeq()

	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	st.seg.flushGate = func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}

	seq2, done2, err := st.AppendAsync(1, []Entry{ent(2, 1, []byte("inflight"))}, nil, Durable)
	if err != nil {
		t.Fatalf("AppendAsync: %v", err)
	}
	<-entered // wave captured target >= seq2, Datasync about to succeed

	// Poison concurrently on stream 2's write before Wave 1 finishes Datasync.
	ffs.arm("writeat", func(string) error { return errInjected })
	if err := st.Append(2, []Entry{ent(1, 1, []byte("boom"))}, nil, Durable); !errors.Is(err, errInjected) {
		t.Fatalf("poisoning append = %v, want %v", err, errInjected)
	}
	ffs.arm("writeat", nil)

	// Release Wave 1: its Datasync succeeds, but because the store is already
	// poisoned, DurableSeq MUST NOT advance past durableBefore!
	close(release)
	if cerr := <-done2; !errors.Is(cerr, errInjected) {
		t.Fatalf("done2 = %v, want %v", cerr, errInjected)
	}
	// Give compDriver a moment to finish leadOneWave's sy.mu publish block.
	if st.seg.compDriverDone != nil {
		<-st.seg.compDriverDone
	}
	if got := st.DurableSeq(); got != durableBefore || got >= seq2 {
		t.Fatalf("DurableSeq advanced on poisoned store: before=%d after=%d seq2=%d", durableBefore, got, seq2)
	}
}

type strictHandleFS struct {
	FS
	t        testing.TB
	openCnt  atomic.Int64
	doubleCl atomic.Int64
}

func (s *strictHandleFS) Unwrap() FS { return s.FS }

type strictHandleFile struct {
	File
	parent *strictHandleFS
	name   string
	closed atomic.Bool
}

func (s *strictHandleFS) wrap(f File, name string, err error) (File, error) {
	if err != nil {
		return nil, err
	}
	s.openCnt.Add(1)
	return &strictHandleFile{File: f, parent: s, name: name}, nil
}

func (s *strictHandleFS) Create(name string) (File, error) {
	f, err := s.FS.Create(name)
	return s.wrap(f, name, err)
}

func (s *strictHandleFS) OpenWrite(name string) (File, error) {
	f, err := s.FS.OpenWrite(name)
	return s.wrap(f, name, err)
}

func (s *strictHandleFS) OpenRead(name string) (File, error) {
	f, err := s.FS.OpenRead(name)
	return s.wrap(f, name, err)
}

func (s *strictHandleFS) OpenDir(name string) (Dir, error) {
	d, err := s.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	s.openCnt.Add(1)
	return &strictHandleDir{Dir: d, parent: s, name: name}, nil
}

type strictHandleDir struct {
	Dir
	parent *strictHandleFS
	name   string
	closed atomic.Bool
}

func (d *strictHandleDir) Unwrap() Dir { return d.Dir }

func (d *strictHandleDir) Close() error {
	if !d.closed.CompareAndSwap(false, true) {
		d.parent.doubleCl.Add(1)
		d.parent.t.Errorf("double Close() on dir handle %q", d.name)
		return errors.New("double close")
	}
	d.parent.openCnt.Add(-1)
	return d.Dir.Close()
}

func (f *strictHandleFile) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		f.parent.doubleCl.Add(1)
		f.parent.t.Errorf("double Close() on handle %q", f.name)
		return errors.New("double close")
	}
	f.parent.openCnt.Add(-1)
	return f.File.Close()
}

func TestPostSealRotationFailureNeverDoubleClosesFileAndClosesDir(t *testing.T) {
	ffs := newFaultFS()
	hfs := &strictHandleFS{FS: ffs, t: t}
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, Options{
		SegmentSize: MinSegmentSize,
		FS:          hfs,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, []byte("seed"))}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("seed: %v", err)
	}

	ffs.arm("fallocate", func(string) error { return errInjected })
	var rotErr error
	for i := uint64(2); i < 32 && rotErr == nil; i++ {
		rotErr = st.Append(1, []Entry{ent(i, 1, []byte("force-rotate"))}, cellOf(1, 1, i), Durable)
	}
	if !errors.Is(rotErr, errInjected) {
		t.Fatalf("rotation err = %v, want %v", rotErr, errInjected)
	}

	// Repeated Close calls must release dirf once and never double-close s.f or dirf.
	if cerr := st.Close(); !errors.Is(cerr, errInjected) {
		t.Fatalf("first Close = %v, want %v", cerr, errInjected)
	}
	if cerr := st.Close(); !errors.Is(cerr, errInjected) {
		t.Fatalf("second Close = %v, want %v", cerr, errInjected)
	}
	if dc := hfs.doubleCl.Load(); dc != 0 {
		t.Fatalf("double closes = %d, want 0", dc)
	}
	if leak := hfs.openCnt.Load(); leak != 0 {
		t.Fatalf("leaked open File handles after Close = %d, want 0", leak)
	}
}

func TestReopenPoolDepthTrimmingAndNegativeDisablesPool(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 320,
		PoolDepth:   4,
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	next := uint64(1)
	for i := 0; i < 40; i++ {
		if err := st.Append(1, []Entry{ent(next, 1, []byte("12345678"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		next++
	}
	if err := st.SetFloor(1, next-2, nil); err != nil {
		t.Fatal(err)
	}
	if got := st.Metrics().PoolDepth; got != 4 {
		t.Fatalf("initial PoolDepth = %d, want 4", got)
	}
	poolsBefore, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
	sort.Strings(poolsBefore)
	maxPoolSeqBefore, err := parseCanonicalSeqFile(poolsBefore[len(poolsBefore)-1], ".pool")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen with PoolDepth=1: must trim 3 oldest .pool files while preserving
	// the seq watermark above maxPoolSeqBefore.
	st2, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 320,
		PoolDepth:   1,
	}))
	if err != nil {
		t.Fatalf("reopen PoolDepth=1: %v", err)
	}
	pools1, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
	if len(pools1) != 1 || st2.Metrics().PoolDepth != 1 {
		_ = st2.Close()
		t.Fatalf("PoolDepth=1 reopen left %d disk pool files, metric=%d", len(pools1), st2.Metrics().PoolDepth)
	}
	if pools1[0] != poolsBefore[len(poolsBefore)-1] {
		_ = st2.Close()
		t.Fatalf("kept %q, want newest pool file %q", pools1[0], poolsBefore[len(poolsBefore)-1])
	}
	for i := 0; i < 10; i++ {
		if err := st2.Append(1, []Entry{ent(next, 1, []byte("12345678"))}, nil, Durable); err != nil {
			_ = st2.Close()
			t.Fatal(err)
		}
		next++
	}
	if st2.seg.seq <= maxPoolSeqBefore {
		_ = st2.Close()
		t.Fatalf("seq watermark regressed: %d <= %d", st2.seg.seq, maxPoolSeqBefore)
	}
	if err := st2.SetFloor(1, next-2, nil); err != nil {
		_ = st2.Close()
		t.Fatal(err)
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen with PoolDepth=-1 (disabled): trims all .pool files and never pools again.
	st3, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 320,
		PoolDepth:   -1,
	}))
	if err != nil {
		t.Fatalf("reopen PoolDepth=-1: %v", err)
	}
	defer func() { _ = st3.Close() }()
	pools0, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
	if len(pools0) != 0 || st3.Metrics().PoolDepth != 0 {
		t.Fatalf("PoolDepth=-1 left %d disk pool files, metric=%d", len(pools0), st3.Metrics().PoolDepth)
	}
	for i := 0; i < 15; i++ {
		if err := st3.Append(1, []Entry{ent(next, 1, []byte("12345678"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		next++
	}
	if err := st3.SetFloor(1, next-2, nil); err != nil {
		t.Fatal(err)
	}
	poolsAfter, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
	if len(poolsAfter) != 0 || st3.Metrics().PoolDepth != 0 {
		t.Fatalf("PoolDepth=-1 created pool files: disk=%d metric=%d", len(poolsAfter), st3.Metrics().PoolDepth)
	}
}

func TestRemoveCleansStreamOpsAndStillTrapsRacer(t *testing.T) {
	st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 16 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	for id := uint64(100); id < 200; id++ {
		if err := st.Append(id, []Entry{ent(1, 1, []byte("ephemeral"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		if err := st.Remove(id); err != nil {
			t.Fatal(err)
		}
	}
	count := 0
	st.streamOps.Range(func(_, _ any) bool {
		count++
		return true
	})
	if count != 0 {
		t.Fatalf("streamOps retained %d entries after 100 Remove calls, want 0", count)
	}

	// Sequential reuse of a removed stream ID still works and traps concurrent overlap.
	if err := st.Append(150, []Entry{ent(1, 2, []byte("reborn"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	st.submitGate = func() {
		close(entered)
		<-release
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = st.Append(150, []Entry{ent(2, 2, []byte("in-flight"))}, nil, Durable)
	}()
	<-entered
	func() {
		defer func() {
			r := recover()
			if r == nil {
				t.Error("expected panic on overlapping Remove during Append submit")
				return
			}
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "docs/specs") || strings.Contains(msg, "REQ-wal") {
				t.Errorf("panic message leaked internal spec jargon: %q", msg)
			}
		}()
		_ = st.Remove(150)
	}()
	close(release)
	wg.Wait()
	st.submitGate = nil
}

func TestContextCancellationAndFastTeardownMatrix(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	dir := testStoreDir(t)
	if _, err := Open(canceledCtx, dir, testOptions(Options{SegmentSize: 4096})); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open(canceledCtx) = %v, want context.Canceled", err)
	}

	// Nil ctx falls back safely to context.Background().
	var nilCtx context.Context
	st, err := Open(nilCtx, dir, testOptions(Options{SegmentSize: 4096}))
	if err != nil {
		t.Fatalf("Open(nilCtx): %v", err)
	}
	for i := uint64(1); i <= 16; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 200))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}

	if err := st.ScanLive(canceledCtx, func(uint64, []Entry) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanLive(canceledCtx) = %v, want context.Canceled", err)
	}
	if _, err := st.Scrub(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Scrub(canceledCtx) = %v, want context.Canceled", err)
	}
	if st.Poisoned() {
		t.Fatal("context cancellation poisoned the store")
	}

	// Scrub waiting on scrubSem aborts immediately when its ctx cancels.
	st.scrubSem <- struct{}{}
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer waitCancel()
	if _, err := st.Scrub(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		<-st.scrubSem
		t.Fatalf("contended Scrub(timeout) = %v, want DeadlineExceeded", err)
	}
	<-st.scrubSem

	// ScanLive mid-scan cancellation + slice retention safety across multi-segment callback invocations.
	var retained [][]Entry
	if err := st.ScanLive(nilCtx, func(_ uint64, ents []Entry) error {
		retained = append(retained, ents)
		return nil
	}); err != nil {
		t.Fatalf("ScanLive(nilCtx): %v", err)
	}
	var seen uint64
	for _, batch := range retained {
		for _, e := range batch {
			seen++
			if e.Index != seen || len(e.Payload) != 200 || e.Payload[0] != byte(seen) {
				t.Fatalf("retained ScanLive entry %d corrupted: got idx=%d payload[0]=%d", seen, e.Index, e.Payload[0])
			}
		}
	}
	if seen != 16 {
		t.Fatalf("retained ScanLive count = %d, want 16", seen)
	}

	midCtx, midCancel := context.WithCancel(context.Background())
	calls := 0
	if err := st.ScanLive(midCtx, func(_ uint64, _ []Entry) error {
		calls++
		midCancel()
		return nil
	}); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("mid-ScanLive cancel: err=%v calls=%d, want (context.Canceled, 1)", err, calls)
	}

	if _, err := Inspect(canceledCtx, dir, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Inspect(canceledCtx) = %v, want context.Canceled", err)
	}
	if sum, err := Inspect(nilCtx, dir, Options{}); err != nil || sum.Streams[1].Last != 16 {
		t.Fatalf("Inspect(nilCtx) = (%+v, %v)", sum, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Fast Close() when Pipe SyncWindow is huge (5s), Prewarm is on, and ScrubEvery is active.
	stPipe, err := Open(context.Background(), testStoreDir(t), testOptions(Options{
		SegmentSize: 1 << 20,
		Pipe:        true,
		SyncWindow:  5 * time.Second,
		Prewarm:     true,
		ScrubEvery:  5 * time.Millisecond,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := stPipe.Append(1, []Entry{ent(1, 1, []byte("a"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	_, _, _ = stPipe.AppendAsync(2, []Entry{ent(1, 1, []byte("b"))}, nil, Durable)
	_, _, _ = stPipe.AppendAsync(3, []Entry{ent(1, 1, []byte("c"))}, nil, Durable)
	t0 := time.Now()
	if err := stPipe.Close(); err != nil {
		t.Fatalf("stPipe.Close: %v", err)
	}
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Fatalf("Close stalled behind 5s SyncWindow: %v", elapsed)
	}
}

func TestNilZeroStoreAndInputValidationMatrix(t *testing.T) {
	mustPanicInit := func(name string, fn func()) {
		t.Helper()
		defer func() {
			r := recover()
			if r == nil {
				t.Fatalf("%s did not panic on nil/uninitialized Store", name)
			}
			if !strings.Contains(fmt.Sprint(r), "wal: nil or uninitialized Store") {
				t.Fatalf("%s panic = %v, want 'wal: nil or uninitialized Store'", name, r)
			}
		}()
		fn()
	}

	for _, bad := range []*Store{nil, {}} {
		mustPanicInit("Append", func() { _ = bad.Append(1, nil, nil, Durable) })
		mustPanicInit("AppendAsync", func() { _, _, _ = bad.AppendAsync(1, nil, nil, Durable) })
		mustPanicInit("Install", func() { _ = bad.Install(1, 1, 1, nil) })
		mustPanicInit("SetFloor", func() { _ = bad.SetFloor(1, 1, nil) })
		mustPanicInit("Seal", func() { _ = bad.Seal(1) })
		mustPanicInit("Remove", func() { _ = bad.Remove(1) })
		mustPanicInit("First", func() { _, _ = bad.First(1) })
		mustPanicInit("Last", func() { _, _ = bad.Last(1) })
		mustPanicInit("Epoch", func() { _, _ = bad.Epoch(1, 1) })
		mustPanicInit("Entries", func() { _, _ = bad.Entries(1, 1, 2, 1024) })
		mustPanicInit("CellOf", func() { _, _, _ = bad.CellOf(1) })
		mustPanicInit("FloorMeta", func() { _, _, _ = bad.FloorMeta(1) })
		mustPanicInit("Sealed", func() { _, _ = bad.Sealed(1) })
		mustPanicInit("Streams", func() { _, _ = bad.Streams() })
		mustPanicInit("ScanLive", func() { _ = bad.ScanLive(context.Background(), nil) })
		mustPanicInit("ReclaimBlockers", func() { _, _, _ = bad.ReclaimBlockers(nil) })
		mustPanicInit("Scrub", func() { _, _ = bad.Scrub(context.Background()) })
		mustPanicInit("Close", func() { _ = bad.Close() })
		mustPanicInit("Stats", func() { _ = bad.Stats() })
		mustPanicInit("Metrics", func() { _ = bad.Metrics() })
		mustPanicInit("FlushSignal", func() { _, _, _ = bad.FlushSignal() })
		mustPanicInit("FlushEMA", func() { _ = bad.FlushEMA() })
		mustPanicInit("DurableSeq", func() { _ = bad.DurableSeq() })
		mustPanicInit("Poisoned", func() { _ = bad.Poisoned() })
	}

	// Empty directory path rejected cleanly wrapping os.ErrNotExist.
	if _, err := Open(context.Background(), "", testOptions(Options{SegmentSize: 4096})); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open('') = %v, want os.ErrNotExist", err)
	}
	if _, err := Inspect(context.Background(), "", testOptions(Options{})); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Inspect('') = %v, want os.ErrNotExist", err)
	}

	// Wrong-length EncryptionKey slices fail upfront with ErrInvalidKey (never ErrCorrupt).
	for _, keyLen := range []int{1, 16, 31, 33, 64} {
		badKey := bytes.Repeat([]byte{0x42}, keyLen)
		_, oerr := Open(context.Background(), testStoreDir(t), testOptions(Options{
			SegmentSize:   4096,
			EncryptionKey: badKey,
		}))
		if !errors.Is(oerr, ErrInvalidKey) || errors.Is(oerr, ErrCorrupt) {
			t.Fatalf("Open(keyLen=%d) = %v, want ErrInvalidKey without ErrCorrupt", keyLen, oerr)
		}
		_, ierr := Inspect(context.Background(), testStoreDir(t), testOptions(Options{
			EncryptionKey: badKey,
		}))
		if !errors.Is(ierr, ErrInvalidKey) || errors.Is(ierr, ErrCorrupt) {
			t.Fatalf("Inspect(keyLen=%d) = %v, want ErrInvalidKey without ErrCorrupt", keyLen, ierr)
		}
	}

	// Empty []byte{} EncryptionKey behaves identically to nil (unencrypted).
	stPlain, err := Open(context.Background(), testStoreDir(t), testOptions(Options{
		SegmentSize:   4096,
		EncryptionKey: []byte{},
	}))
	if err != nil {
		t.Fatalf("Open(empty key slice): %v", err)
	}
	defer func() { _ = stPlain.Close() }()

	// Invalid Class rejected upfront without poisoning or mutating state.
	if err := stPlain.Append(1, []Entry{ent(1, 1, []byte("x"))}, cellOf(1, 2, 3), Class(99)); err == nil || stPlain.Poisoned() {
		t.Fatalf("Append(Class(99)) = %v, poisoned=%v", err, stPlain.Poisoned())
	}
	if _, done, err := stPlain.AppendAsync(1, nil, cellOf(1, 2, 3), Class(255)); err == nil || done != nil || stPlain.Poisoned() {
		t.Fatalf("AppendAsync(Class(255)) = (done=%v, err=%v, poisoned=%v)", done, err, stPlain.Poisoned())
	}
	if last, err := stPlain.Last(1); err != nil || last != 0 {
		t.Fatalf("Last(1) after rejected Class = (%d, %v), want 0", last, err)
	}
}

func TestErrCorruptWrappingMatrix(t *testing.T) {
	// 1. Non-canonical .seg and .pool names wrap ErrCorrupt on Open & Inspect.
	for _, badFile := range []string{"bad.seg", "0000000000000000.seg", "bad.pool"} {
		dir := testStoreDir(t)
		if err := os.WriteFile(filepath.Join(dir, badFile), []byte("junk"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4096})); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("Open(%s) = %v, want ErrCorrupt", badFile, err)
		}
		if _, err := Inspect(context.Background(), dir, Options{}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("Inspect(%s) = %v, want ErrCorrupt", badFile, err)
		}
	}

	// 2. Cold read corruption (Entries, Epoch, ScanLive) wraps ErrCorrupt without
	// poisoning, whereas raw ReadAt I/O errors surface their cause without ErrCorrupt.
	for _, encKey := range [][]byte{nil, testEncKey(0x6e)} {
		mode := "plain"
		if encKey != nil {
			mode = "encrypted"
		}
		t.Run(mode, func(t *testing.T) {
			dir := testStoreDir(t)
			ffs := newFaultFS()
			st, err := Open(context.Background(), dir, Options{
				SegmentSize:   4096,
				CacheBytes:    -1,
				EncryptionKey: encKey,
				FS:            ffs,
			})
			if err != nil {
				t.Fatal(err)
			}
			for i := uint64(1); i <= 4; i++ {
				if err := st.Append(1, []Entry{ent(i, 2, bytes.Repeat([]byte{byte(i)}, 128))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}

			// Corrupt record 2 on disk behind the live store.
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			f, err := os.OpenFile(segs[0], os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			var hdr [4]byte
			if _, err := f.ReadAt(hdr[:], headerLen); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			rec2PayloadOff := int64(headerLen + recHdrLen + int(binary.LittleEndian.Uint32(hdr[:])) + recHdrLen)
			var b [1]byte
			if _, err := f.ReadAt(b[:], rec2PayloadOff); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			b[0] ^= 0xff
			if _, err := f.WriteAt(b[:], rec2PayloadOff); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			_ = f.Close()

			if _, err := st.Entries(1, 2, 3, math.MaxInt64); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corrupt cold Entries = %v, want ErrCorrupt", err)
			}
			if _, err := st.Epoch(1, 2); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corrupt cold Epoch = %v, want ErrCorrupt", err)
			}
			if err := st.ScanLive(context.Background(), func(uint64, []Entry) error { return nil }); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corrupt ScanLive = %v, want ErrCorrupt", err)
			}
			if st.Poisoned() {
				t.Fatal("cold-read corruption poisoned the store")
			}

			// Repair the byte, then verify raw ReadAt I/O errors surface their
			// underlying cause WITHOUT wrapping ErrCorrupt and WITHOUT poisoning.
			f, err = os.OpenFile(segs[0], os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			b[0] ^= 0xff
			if _, err := f.WriteAt(b[:], rec2PayloadOff); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			_ = f.Close()

			ffs.arm("readat", func(string) error { return errInjected })
			if _, err := st.Entries(1, 2, 3, math.MaxInt64); !errors.Is(err, errInjected) || errors.Is(err, ErrCorrupt) {
				t.Fatalf("I/O fault cold Entries = %v, want errInjected without ErrCorrupt", err)
			}
			if _, err := st.Epoch(1, 2); !errors.Is(err, errInjected) || errors.Is(err, ErrCorrupt) {
				t.Fatalf("I/O fault cold Epoch = %v, want errInjected without ErrCorrupt", err)
			}
			if err := st.ScanLive(context.Background(), func(uint64, []Entry) error { return nil }); !errors.Is(err, errInjected) || errors.Is(err, ErrCorrupt) {
				t.Fatalf("I/O fault ScanLive = %v, want errInjected without ErrCorrupt", err)
			}
			ffs.arm("readat", nil)
			if st.Poisoned() {
				t.Fatal("cold-read I/O fault poisoned the store")
			}

			// Force rotation so segs[0] becomes a sealed segment, close cleanly,
			// corrupt segs[0], and verify both Open and Inspect wrap ErrCorrupt.
			for i := uint64(5); i <= 24; i++ {
				if err := st.Append(1, []Entry{ent(i, 2, bytes.Repeat([]byte{byte(i)}, 256))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			flipRecordByte(t, segs[0])
			if _, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4096, EncryptionKey: encKey})); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open(corrupt sealed seg) = %v, want ErrCorrupt", err)
			}
			if _, err := Inspect(context.Background(), dir, Options{EncryptionKey: encKey}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Inspect(corrupt sealed seg) = %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestSortUint64s(t *testing.T) {
	var pool sync.Pool
	check := func(name string, in []uint64, usePool bool) {
		t.Helper()
		got := slices.Clone(in)
		want := slices.Clone(in)
		slices.Sort(want)
		var p *sync.Pool
		if usePool {
			p = &pool
		}
		sortUint64s(got, p)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: mismatch (len=%d)", name, len(in))
		}
	}

	for _, n := range []int{0, 1, 2, 63, 64, 65, 255, 256, 257, 1024} {
		// Reverse sequential (1-2 varying bytes -> odd and even pass counts).
		rev := make([]uint64, n)
		for i := range rev {
			rev[i] = uint64(n - i)
		}
		check(fmt.Sprintf("rev-%d-pool", n), rev, true)
		check(fmt.Sprintf("rev-%d-nopool", n), rev, false)

		// Already sorted.
		asc := make([]uint64, n)
		for i := range asc {
			asc[i] = uint64(i)
		}
		check(fmt.Sprintf("asc-%d", n), asc, true)

		// All equal.
		eq := make([]uint64, n)
		for i := range eq {
			eq[i] = 0xdeadbeefcafebabe
		}
		check(fmt.Sprintf("eq-%d", n), eq, true)
	}

	// Pure single high-byte variation (genuine 1-pass odd copyback at shift 56).
	highOnly := make([]uint64, 300)
	for i := range highOnly {
		highOnly[i] = uint64((300-i)&0xff)<<56 | 0x0011223344556677
	}
	check("high-byte-odd-pass", highOnly, true)

	// Extremes mixed with high-byte variation (0 and MaxUint64 force all 8 passes).
	extremes := slices.Clone(highOnly)
	extremes[0] = 0
	extremes[1] = math.MaxUint64
	check("high-byte-and-extremes", extremes, true)

	// Full 64-bit random-like mixing (all 8 passes) + duplicates.
	full := make([]uint64, 512)
	x := uint64(0x9e3779b97f4a7c15)
	for i := range full {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		full[i] = x * 0x2545f4914f6cdd1d
		if i%17 == 0 && i > 0 {
			full[i] = full[i-1]
		}
	}
	check("full64-dups", full, true)

	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(0, 400).Draw(rt, "n")
		maskBits := rapid.SampledFrom([]int{4, 8, 12, 16, 32, 64}).Draw(rt, "maskBits")
		var mask uint64 = math.MaxUint64
		if maskBits < 64 {
			mask = (uint64(1) << maskBits) - 1
		}
		base := rapid.Uint64().Draw(rt, "base")
		in := make([]uint64, n)
		for i := range in {
			in[i] = (base &^ mask) | (rapid.Uint64().Draw(rt, "v") & mask)
		}
		got := slices.Clone(in)
		want := slices.Clone(in)
		slices.Sort(want)
		sortUint64s(got, &pool)
		if !slices.Equal(got, want) {
			rt.Fatalf("sortUint64s mismatch for n=%d maskBits=%d", n, maskBits)
		}
	})
}

func TestSeqFilePathPoolAndSeg(t *testing.T) {
	for _, dir := range []string{"", ".", "/tmp/wal", "/tmp/wal/", "rel/dir"} {
		clean := filepath.Clean(dir)
		if got, want := poolFilePath(clean, 42), filepath.Join(dir, fmt.Sprintf("%016d.pool", 42)); got != want {
			t.Fatalf("poolFilePath(%q, 42) = %q, want %q", clean, got, want)
		}
		if got, want := segFilePath(clean, 42), filepath.Join(dir, fmt.Sprintf("%016d.seg", 42)); got != want {
			t.Fatalf("segFilePath(%q, 42) = %q, want %q", clean, got, want)
		}
	}
	if got := seqFilePathForOS("C:.", 7, ".pool", "windows", '\\'); got != "C:0000000000000007.pool" {
		t.Fatalf("windows drive-relative pool = %q", got)
	}
}

func TestDetachPayloadsArena(t *testing.T) {
	var arena []byte
	src := bytes.Repeat([]byte("abcd"), 1024)

	// Multi-entry batches with 3 non-empty payloads plus an empty payload verify
	// both chunk rollover and per-entry 3-index cap clipping inside each batch.
	type keptItem struct {
		got  []byte
		want []byte
	}
	var kept []keptItem
	for i := 0; i < 40; i++ {
		p0 := src[i : i+24]
		p1 := src[i+24 : i+64]
		p2 := src[i+64 : i+80]
		ents := []Entry{
			{Index: uint64(i*4 + 1), Payload: p0},
			{Index: uint64(i*4 + 2), Payload: p1},
			{Index: uint64(i*4 + 3), Payload: []byte{}},
			{Index: uint64(i*4 + 4), Payload: p2},
		}
		w0 := bytes.Clone(p0)
		w1 := bytes.Clone(p1)
		w2 := bytes.Clone(p2)
		detachPayloadsArena(ents, len(p0)+len(p1)+len(p2), &arena, 256)
		if ents[2].Payload != nil {
			t.Fatalf("empty payload not normalized to nil")
		}
		for _, idx := range []int{0, 1, 3} {
			if cap(ents[idx].Payload) != len(ents[idx].Payload) {
				t.Fatalf("batch %d entry %d cap=%d != len=%d", i, idx, cap(ents[idx].Payload), len(ents[idx].Payload))
			}
		}
		kept = append(kept,
			keptItem{got: ents[0].Payload, want: w0},
			keptItem{got: ents[1].Payload, want: w1},
			keptItem{got: ents[3].Payload, want: w2},
		)
	}
	// Mutating source and appending to each detached slice must not corrupt
	// intra-batch or cross-batch peers.
	clear(src)
	for i, item := range kept {
		if !bytes.Equal(item.got, item.want) {
			t.Fatalf("kept[%d] corrupted before append", i)
		}
		_ = append(item.got, 0xff, 0xfe)
	}
	for i, item := range kept {
		if !bytes.Equal(item.got, item.want) {
			t.Fatalf("kept[%d] corrupted after peer append", i)
		}
	}

	// Oversized batch (> inlineCacheSlabLimit) detaches outside arena.
	big := bytes.Repeat([]byte{0x5a}, inlineCacheSlabLimit+128)
	ents := []Entry{{Index: 1, Payload: big}}
	detachPayloadsArena(ents, len(big), &arena, 256)
	clear(big)
	if len(ents[0].Payload) != inlineCacheSlabLimit+128 || ents[0].Payload[0] != 0x5a {
		t.Fatal("oversized arena detach aliased source buffer")
	}

	// Zero slabBytes normalizes empty slices to nil.
	emptyEnts := []Entry{{Index: 1, Payload: []byte{}}}
	detachPayloadsArena(emptyEnts, 0, &arena, 256)
	if emptyEnts[0].Payload != nil {
		t.Fatal("zero-slab detach failed to normalize empty slice to nil")
	}
}

func TestCellsSlotLifecycleAndPresentCount(t *testing.T) {
	cl := newCells()
	ix := newIndex(".", 0, OSFS())
	ix.cl = cl

	// allocRev reserves a revision without publishing a live cell: get/withRev
	// miss, presentCount remains 0, and streamsList excludes the stream.
	if rev := cl.allocRev(10); rev != 1 {
		t.Fatalf("allocRev(10) = %d, want 1", rev)
	}
	if _, ok := cl.get(10); ok {
		t.Fatal("get(10) hit uncommitted allocRev slot")
	}
	if _, _, ok := cl.withRev(10); ok {
		t.Fatal("withRev(10) hit uncommitted allocRev slot")
	}
	if cl.presentCount != 0 {
		t.Fatalf("presentCount after allocRev = %d, want 0", cl.presentCount)
	}
	if got := ix.streamsList(); len(got) != 0 {
		t.Fatalf("streamsList with uncommitted allocRev = %v, want empty", got)
	}
	// Even when another stream has a published cell (cellCount > 0), the
	// uncommitted allocRev slot must stay excluded from streamsList.
	cl.publish(20, Cell{Words: [5]uint64{2}}, 0)
	if cl.presentCount != 1 {
		t.Fatalf("presentCount after rev=0 publish = %d, want 1", cl.presentCount)
	}
	if got := ix.streamsList(); !slices.Equal(got, []uint64{20}) {
		t.Fatalf("streamsList = %v, want [20]", got)
	}
	if v, r, ok := cl.withRev(20); !ok || r != 0 || v.Words[0] != 2 {
		t.Fatalf("withRev(20) = (%+v, %d, %v), want ({2}, 0, true)", v, r, ok)
	}

	// Publish stream 10, verify idempotent re-publish and stale-rev rejection.
	cl.publish(10, Cell{Words: [5]uint64{1}}, 1)
	if cl.presentCount != 2 {
		t.Fatalf("presentCount = %d, want 2", cl.presentCount)
	}
	cl.publish(10, Cell{Words: [5]uint64{3}}, 2)
	cl.publish(10, Cell{Words: [5]uint64{99}}, 1) // stale rev ignored
	if v, r, ok := cl.withRev(10); !ok || r != 2 || v.Words[0] != 3 {
		t.Fatalf("withRev(10) = (%+v, %d, %v), want ({3}, 2, true)", v, r, ok)
	}
	if cl.presentCount != 2 {
		t.Fatalf("presentCount after updates = %d, want 2", cl.presentCount)
	}

	// set seeds a third stream, and removing present vs absent-with-nextRev
	// slots tracks presentCount accurately down to 0.
	cl.set(30, Cell{Words: [5]uint64{30}}, 5)
	_ = cl.allocRev(40)
	if cl.presentCount != 3 {
		t.Fatalf("presentCount = %d, want 3", cl.presentCount)
	}
	cl.remove(40) // absent-with-nextRev: must not decrement presentCount
	if cl.presentCount != 3 {
		t.Fatalf("presentCount after removing absent slot = %d, want 3", cl.presentCount)
	}
	cl.remove(10)
	cl.remove(20)
	cl.remove(30)
	cl.remove(30) // idempotent remove
	if cl.presentCount != 0 {
		t.Fatalf("presentCount after removing all = %d, want 0", cl.presentCount)
	}
	if got := ix.streamsList(); len(got) != 0 {
		t.Fatalf("streamsList after removing all = %v, want empty", got)
	}
}

func TestReplayOversizedBypassClearsPriorStreamCacheWindow(t *testing.T) {
	dir := testStoreDir(t)
	// SegmentSize=128KiB and CacheBytes=512KiB give admitLimit=64KiB (< SegmentSize)
	// while keeping sealed segment 1 inside the replay cache fill window.
	opts := testOptions(Options{
		SegmentSize: 128 << 10,
		CacheBytes:  512 << 10,
	})
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Stream 1 writes a small entry (admitted) followed by an oversized entry
	// (> 64KiB admitLimit) in the same segment, then stream 2 forces rotation so
	// segment 1 is sealed and scanned via scanSealed with fill=true.
	if err := st.Append(1, []Entry{ent(1, 1, bytes.Repeat([]byte("s"), 512))}, nil, Durable); err != nil {
		t.Fatalf("append small: %v", err)
	}
	bigPayload := bytes.Repeat([]byte("B"), 80<<10)
	if err := st.Append(1, []Entry{ent(2, 1, bigPayload)}, nil, Durable); err != nil {
		t.Fatalf("append big: %v", err)
	}
	pad := bytes.Repeat([]byte("p"), 16<<10)
	for i := uint64(1); i <= 4; i++ {
		if err := st.Append(2, []Entry{ent(i, 1, pad)}, nil, Durable); err != nil {
			t.Fatalf("append pad %d: %v", i, err)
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

	if wlo, whi, ok := st2.ix.cache.window(1); ok {
		t.Fatalf("stream 1 retained stale cache window [%d,%d] after oversized replay bypass", wlo, whi)
	}
	ents, err := st2.Entries(1, 1, 3, math.MaxInt64)
	if err != nil || len(ents) != 2 || len(ents[1].Payload) != len(bigPayload) {
		t.Fatalf("Entries(1, 1, 3) = (len=%d, err=%v)", len(ents), err)
	}
}

func TestSetFloorEntryBlockedSuppressesSpuriousPinRefresh(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize: 8 << 10,
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Pin stream 2's cell in segment 1, then rotate to segment 2 while stream 1
	// still holds uncompacted entries [1..16] in segment 1.
	if err := st.Append(2, nil, &Cell{Words: [5]uint64{42}}, Durable); err != nil {
		t.Fatalf("seed cell: %v", err)
	}
	pl := bytes.Repeat([]byte("x"), 512)
	for i := uint64(1); i <= 20; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, pl)}, nil, Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	st.seg.mu.Lock()
	sealedBefore := len(st.seg.sealed)
	recBefore := st.seg.recCount
	st.seg.mu.Unlock()
	if sealedBefore == 0 {
		t.Fatal("expected at least one sealed segment")
	}

	// Raising stream 1's floor to 2 leaves segment 1 entry-blocked, so SetFloor
	// must write only the single floor record and emit zero pin-refresh records
	// for stream 2's cell pin.
	if err := st.SetFloor(1, 2, nil); err != nil {
		t.Fatalf("SetFloor: %v", err)
	}
	st.seg.mu.Lock()
	recAfter := st.seg.recCount
	st.seg.mu.Unlock()
	if delta := recAfter - recBefore; delta != 1 {
		t.Fatalf("active recCount delta = %d, want 1 (spurious pin refresh on entry-blocked segment)", delta)
	}
}
