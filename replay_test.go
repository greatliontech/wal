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
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"
)

// REQ-wal-corruption-refusal: untrusted or corrupted segment records carrying
// wholly-below-floor appends (under enabled entryCache), non-contiguous entry
// runs, or out-of-range indices (0 or math.MaxUint64) must refuse Open and
// Scrub cleanly with an error — never panicking or wrapping uint64 bounds.
func TestCorruptReplayPayloadsRefusedWithoutPanic(t *testing.T) {
	writeRawSegment := func(t *testing.T, dir string, payloads ...[]byte) {
		t.Helper()
		const segSize = 4096
		const rawChainSeed = 0xabcdef0123456789
		img := make([]byte, segSize)
		var hdr [headerLen]byte
		encodeSegmentHeader(&hdr, false, nil, rawChainSeed, segSize, 1)
		copy(img, hdr[:])
		off := headerLen
		seed := initialChainSeed(rawChainSeed, 1)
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
		if _, err := Open(context.Background(), dir, testOptions(Options{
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
			if _, err := Open(context.Background(), dir, testOptions(Options{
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

// §5.2/§5.3 recovery contract (docs/specs/wal.md): corruption refuses the
// open with an ERROR — never a panic, never silent loss — and the
// rotation-crash residue shapes are discarded exactly as specified.

// fillSegments writes a continuous stream until at least min segments
// exist, returning the store's dir listing.
func fillSegments(t *testing.T, st *Store, min int, dir string) {
	t.Helper()
	next := uint64(1)
	for {
		if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		if len(segs) >= min {
			return
		}
	}
}

// A corrupted record in a FRESH non-final segment refuses the open: the
// chain stops before the header's seal point (§5.3).
func TestCorruptFreshSealedSegmentRefuses(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fillSegments(t, st, 3, dir)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	victim := segs[0] // non-final, fresh (no recycling happened)
	f, err := os.OpenFile(victim, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open victim: %v", err)
	}
	var b [1]byte
	pos := int64(headerLen + 40) // inside an early record
	if _, err := f.ReadAt(b[:], pos); err != nil {
		t.Fatalf("read: %v", err)
	}
	b[0] ^= 0x10
	if _, err := f.WriteAt(b[:], pos); err != nil {
		t.Fatalf("flip: %v", err)
	}
	_ = f.Close()

	if _, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512})); err == nil {
		t.Fatal("open over a corrupt fresh sealed segment succeeded")
	}
}

// The seal-point check is not subsumed by the post-replay coverage
// validation (§5.3): a corrupt record whose loss contradicts nothing —
// here a cell-only record sitting LAST in a sealed segment, so the chain
// stop owes no later segment any entries — still refuses the open.
// Without the exact-stop check the store would open cleanly and silently
// drop an acked durable record.
func TestCorruptionWithoutContradictionRefuses(t *testing.T) {
	const segSize = int64(512)
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Measure the two record sizes on the fresh (empty, far from
	// rotation) first segment: every stream-1 append writes the same
	// size R; a stream-7 cell-only record writes C.
	segSize7 := func() int64 {
		st.seg.mu.Lock()
		defer st.seg.mu.Unlock()
		return st.seg.size
	}
	next := uint64(1)
	appendOne := func() {
		if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
	}
	appendCell7 := func() {
		if err := st.Append(7, nil, cellOf(1, 2, 3), Durable); err != nil {
			t.Fatalf("append cell: %v", err)
		}
	}
	s0 := segSize7()
	appendOne()
	r := segSize7() - s0
	appendCell7()
	c := segSize7() - s0 - r

	// Plant a stream-7 cell-only record exactly where the NEXT stream-1
	// append must rotate: remaining space fits the cell record but not
	// cell+entry. The plant is then the sealed segment's final record.
	victimSeq := -1
	for i := 0; i < 400 && victimSeq == -1; i++ {
		st.seg.mu.Lock()
		rem, seq := segSize-st.seg.size, st.seg.seq
		st.seg.mu.Unlock()
		if rem >= c && rem < c+r {
			appendCell7()
			victimSeq = seq
			break
		}
		appendOne()
	}
	if victimSeq == -1 {
		t.Fatal("test premise broken: never hit the tail-record window")
	}
	// Seal the victim under later segments.
	for {
		st.seg.mu.Lock()
		seq := st.seg.seq
		st.seg.mu.Unlock()
		if seq > victimSeq {
			break
		}
		appendOne()
	}
	appendOne()
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Locate the planted record in the victim file and flip a payload
	// byte inside it.
	victim := filepath.Join(dir, segName(victimSeq))
	data, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("read victim: %v", err)
	}
	off7 := int64(-1)
	victimRoot := initialChainSeed(binary.LittleEndian.Uint64(data[chainSeedOff:]), uint64(victimSeq))
	if _, _, _, err := scan(data[headerLen:], uint64(victimSeq), 0, victimRoot, nil,
		func(rec appendRec, off int64, _, _ uint64) error {
			if rec.stream == 7 {
				off7 = off
			}
			return nil
		},
		func(floorRec) error { return nil },
		func(uint64) error { return nil },
		func(uint64) error { return nil },
		func(installRec) error { return nil }); err != nil {
		t.Fatalf("pre-corruption scan: %v", err)
	}
	if off7 == -1 {
		t.Fatal("test premise broken: planted record not in victim segment")
	}
	f, err := os.OpenFile(victim, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open victim: %v", err)
	}
	pos := int64(headerLen) + off7 + 13 // past the frame, inside the payload
	var b [1]byte
	if _, err := f.ReadAt(b[:], pos); err != nil {
		t.Fatalf("read: %v", err)
	}
	b[0] ^= 0x10
	if _, err := f.WriteAt(b[:], pos); err != nil {
		t.Fatalf("flip: %v", err)
	}
	_ = f.Close()

	_, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err == nil {
		t.Fatal("open over a contradiction-free corrupt record succeeded")
	}
	if !strings.Contains(err.Error(), "corrupt record") {
		t.Fatalf("refusal came from the wrong clause: %v", err)
	}
}

// A corrupted record in a RECYCLED non-final segment refuses the open
// with an ERROR: the chain stops before the seal point, so previous-life
// tolerance never applies to it (§5.3). This is the panic-shaped
// deviation the promoted replay closes: the refusal is an error, not a
// crash.
func TestCorruptRecycledSealedSegmentRefuses(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Drive rotations and floor raises until at least one RECYCLED
	// segment sits in the middle of the live log with more appends after
	// it.
	next := uint64(1)
	appendOne := func() {
		if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
	}
	for i := 0; i < 30; i++ {
		appendOne()
		if i%6 == 5 {
			if err := st.SetFloor(1, next-2, nil); err != nil {
				t.Fatalf("setfloor: %v", err)
			}
		}
	}
	for st.seg.recycles.Load() == 0 {
		appendOne()
		if next%8 == 0 {
			if err := st.SetFloor(1, next-2, nil); err != nil {
				t.Fatalf("setfloor: %v", err)
			}
		}
	}
	for i := 0; i < 12; i++ {
		appendOne() // ensure segments AFTER the recycled one carry entries
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Find a recycled non-final segment (header flag) and corrupt its
	// first record so the chain stops immediately, leaving later segments
	// owed entries.
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	victim := ""
	for _, p := range segs[:len(segs)-1] {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if len(data) > headerLen && data[10] == 1 {
			victim = p
			break
		}
	}
	if victim == "" {
		t.Fatal("test premise broken: no recycled non-final segment")
	}
	f, err := os.OpenFile(victim, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open victim: %v", err)
	}
	var b [1]byte
	pos := int64(headerLen + 20) // inside the first record's payload
	if _, err := f.ReadAt(b[:], pos); err != nil {
		t.Fatalf("read: %v", err)
	}
	b[0] ^= 0x10
	if _, err := f.WriteAt(b[:], pos); err != nil {
		t.Fatalf("flip: %v", err)
	}
	_ = f.Close()

	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err == nil {
		last, _ := st2.Last(1)
		_ = st2.Close()
		t.Fatalf("open over a corrupt recycled segment succeeded (last=%d)", last)
	}
	if !strings.Contains(err.Error(), "corrupt record") {
		t.Fatalf("refusal error does not name the corruption: %v", err)
	}
}

// A NON-final segment with an invalid header refuses the open (§5.2,
// §5.3 fourth clause): only the FINAL position gets the rotation-residue
// discard tolerance. Two damage shapes: a broken magic, and rotted
// version bytes (version 0 with an intact epoch — unreachable by the
// tear model, so it is header rot, and headerOK must not accept it).
func TestBadHeaderNonFinalRefuses(t *testing.T) {
	for _, shape := range []string{"broken-magic", "rotted-version"} {
		t.Run(shape, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			fillSegments(t, st, 3, dir)
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			f, err := os.OpenFile(segs[0], os.O_RDWR, 0o644)
			if err != nil {
				t.Fatalf("open victim: %v", err)
			}
			switch shape {
			case "broken-magic":
				var b [1]byte
				if _, err := f.ReadAt(b[:], 0); err != nil {
					t.Fatalf("read: %v", err)
				}
				b[0] ^= 0xFF
				if _, err := f.WriteAt(b[:], 0); err != nil {
					t.Fatalf("flip: %v", err)
				}
			case "rotted-version":
				if _, err := f.WriteAt(make([]byte, 2), 8); err != nil {
					t.Fatalf("zero version: %v", err)
				}
			}
			_ = f.Close()
			_, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
			if err == nil {
				t.Fatal("open accepted a non-final segment with an invalid header")
			}
			if !strings.Contains(err.Error(), "bad header") {
				t.Fatalf("refusal came from the wrong clause: %v", err)
			}
			if _, err := os.Stat(segs[0]); err != nil {
				t.Fatalf("the refusal deleted the segment: %v", err)
			}
		})
	}
}

// A non-final segment carrying NO seal point refuses the open (§5.3):
// rotation's ordering guarantees every real non-final segment a durable
// stamp, so a missing one means the header was destroyed or the
// directory violates the crash model (§4.4's no-flush shapes).
func TestUnsealedNonFinalRefuses(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fillSegments(t, st, 3, dir)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	f, err := os.OpenFile(segs[0], os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open victim: %v", err)
	}
	if _, err := f.WriteAt(make([]byte, 8), sealOff); err != nil {
		t.Fatalf("erase stamp: %v", err)
	}
	_ = f.Close()
	_, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err == nil {
		t.Fatal("open accepted an unsealed non-final segment")
	}
	if !strings.Contains(err.Error(), "no seal point") {
		t.Fatalf("refusal came from the wrong clause: %v", err)
	}
}

// The post-replay coverage validation (§5.3): losing a WHOLE segment —
// a shape no per-segment check can see — refuses the open when a
// stream's live window loses provider coverage.
func TestMissingSegmentRefused(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fillSegments(t, st, 4, dir)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	if err := os.Remove(segs[1]); err != nil { // a middle segment
		t.Fatalf("remove: %v", err)
	}
	_, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err == nil {
		t.Fatal("open over a missing segment succeeded")
	}
	if !strings.Contains(err.Error(), "no provider") {
		t.Fatalf("refusal does not name the coverage contradiction: %v", err)
	}
}

// An unknown format version refuses the open at ANY position, final
// included (§5.2): the magic is version-invariant, so this is a newer
// format's segment and an old reader must never destroy it.
func TestUnknownVersionRefusesNeverDiscards(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fillSegments(t, st, 2, dir)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Craft a FINAL segment carrying the known magic with version 3.
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	var lastSeq int
	if _, err := fmt.Sscanf(filepath.Base(segs[len(segs)-1]), "%d.seg", &lastSeq); err != nil {
		t.Fatalf("seq parse: %v", err)
	}
	stampSeal(t, segs[len(segs)-1]) // rotation seals before the successor exists
	newer := filepath.Join(dir, segName(lastSeq+1))
	var hdr [headerLen]byte
	binary.LittleEndian.PutUint64(hdr[:], segMagic)
	binary.LittleEndian.PutUint16(hdr[8:], 3)
	binary.LittleEndian.PutUint64(hdr[epochOff:], uint64(lastSeq+1))
	if err := os.WriteFile(newer, hdr[:], 0o644); err != nil {
		t.Fatalf("write newer segment: %v", err)
	}

	if _, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512})); err == nil {
		t.Fatal("open destroyed or accepted a newer-format segment")
	}
	if _, err := os.Stat(newer); err != nil {
		t.Fatalf("the refusal deleted the newer-format segment: %v", err)
	}
}

// The rotation-crash residue shapes discard (§5.2): a FINAL segment whose
// header does not carry the known magic and a matching epoch was never
// acked (all-zero create residue; a pool file's old header under a new
// name). The open discards it and recovers everything before it.
func TestRotationCrashResidueDiscarded(t *testing.T) {
	for _, shape := range []string{"zeros", "old-epoch", "torn-at-version"} {
		t.Run(shape, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			fillSegments(t, st, 2, dir)
			lastBefore, _ := st.Last(1)
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			var lastSeq int
			if _, err := fmt.Sscanf(filepath.Base(segs[len(segs)-1]), "%d.seg", &lastSeq); err != nil {
				t.Fatalf("seq parse: %v", err)
			}
			stampSeal(t, segs[len(segs)-1]) // rotation seals before the successor exists
			residue := filepath.Join(dir, segName(lastSeq+1))
			switch shape {
			case "zeros":
				// The create-crash: dirent durable, header write volatile.
				if err := os.WriteFile(residue, make([]byte, 512), 0o644); err != nil {
					t.Fatalf("write residue: %v", err)
				}
			case "old-epoch":
				// The recycle-crash: a previous life's header under the new
				// name (epoch != filename seq).
				var hdr [headerLen]byte
				encodeSegmentHeader(&hdr, true, nil, 0x99, 512, 1) // wrong epoch
				if err := os.WriteFile(residue, hdr[:], 0o644); err != nil {
					t.Fatalf("write residue: %v", err)
				}
			case "torn-at-version":
				// The header write torn at exactly the magic/version
				// boundary: known magic, version 0 — reserved-invalid in
				// every generation, so it is residue, never the
				// newer-format refusal (§5.2). Found by the crash-schedule
				// harness bricking a legal crash state.
				hdr := make([]byte, 512)
				binary.LittleEndian.PutUint64(hdr, segMagic)
				if err := os.WriteFile(residue, hdr, 0o644); err != nil {
					t.Fatalf("write residue: %v", err)
				}
			}
			st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
			if err != nil {
				t.Fatalf("reopen over residue refused: %v", err)
			}
			defer func() { _ = st2.Close() }()
			if last, _ := st2.Last(1); last != lastBefore {
				t.Fatalf("residue discard lost acked entries: last=%d want %d", last, lastBefore)
			}
			if _, err := os.Stat(residue); !os.IsNotExist(err) {
				t.Fatalf("residue segment survived the discard: %v", err)
			}
			if _, err := st2.Entries(1, 1, lastBefore+1, math.MaxInt64); err != nil {
				t.Fatalf("post-discard read: %v", err)
			}
		})
	}
}

// A verified frame carrying an unknown payload KIND is structural
// corruption (§3.5, §5.3 first clause): the open refuses — it is never
// skipped as residue (unknown VERSIONS are refused at the header, §5.2).
func TestUnknownRecordKindRefuses(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 3; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, []byte{byte(i)})}, cellOf(1, 1, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	victim := segs[len(segs)-1]
	var seq int
	if _, err := fmt.Sscanf(filepath.Base(victim), "%d.seg", &seq); err != nil {
		t.Fatalf("seq parse: %v", err)
	}
	data, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// Append a correctly framed, correctly chained record whose payload
	// kind no parser knows, at the current chain stop.
	rootSeed := initialChainSeed(binary.LittleEndian.Uint64(data[chainSeedOff:]), uint64(seq))
	valid, chain, _, err := scan(data[headerLen:], uint64(seq), 0, rootSeed, nil,
		func(appendRec, int64, uint64, uint64) error { return nil },
		func(floorRec) error { return nil },
		func(uint64) error { return nil },
		func(uint64) error { return nil },
		func(installRec) error { return nil })
	if err != nil {
		t.Fatalf("pre-scan: %v", err)
	}
	buf := make([]byte, recHdrLen)
	buf = append(buf, 99)                 // unknown kind
	buf = append(buf, make([]byte, 8)...) // stream field, so the
	buf, _ = sealFrame(buf, 0, chain)     // kind switch is reached
	f, err := os.OpenFile(victim, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open victim: %v", err)
	}
	if _, err := f.WriteAt(buf, int64(headerLen+valid)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = f.Close()

	_, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err == nil {
		t.Fatal("open skipped a verified frame with an unknown kind")
	}
	if !strings.Contains(err.Error(), "unknown record kind") {
		t.Fatalf("refusal came from the wrong clause: %v", err)
	}
}

// segName formats a segment file name for seq.
func segName(seq int) string { return fmt.Sprintf("%016d.seg", seq) }

// stampSeal reproduces rotation's seal stamp on a crafted crash state:
// the real rotation stamps the outgoing segment durably BEFORE its
// successor's dirent can exist, so a test fabricating a LATER file must
// stamp the preceding (previously final, unstamped) segment or it
// fabricates an unreachable directory.
func stampSeal(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("stamp read: %v", err)
	}
	var seq int
	if _, err := fmt.Sscanf(filepath.Base(path), "%d.seg", &seq); err != nil {
		t.Fatalf("stamp seq parse: %v", err)
	}
	rootSeed := initialChainSeed(binary.LittleEndian.Uint64(data[chainSeedOff:]), uint64(seq))
	valid, _, _, err := scan(data[headerLen:], uint64(seq), 0, rootSeed, nil,
		func(appendRec, int64, uint64, uint64) error { return nil },
		func(floorRec) error { return nil },
		func(uint64) error { return nil },
		func(uint64) error { return nil },
		func(installRec) error { return nil })
	if err != nil {
		t.Fatalf("stamp scan: %v", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("stamp open: %v", err)
	}
	var stamp [8]byte
	binary.LittleEndian.PutUint64(stamp[:], uint64(headerLen+valid))
	if _, err := f.WriteAt(stamp[:], sealOff); err != nil {
		t.Fatalf("stamp write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("stamp close: %v", err)
	}
}

// TestCorruptionRefusalProperty quantifies §5.3 beyond the directed
// cases (REQ-wal-corruption-refusal): over generated multi-segment
// directories, ANY random damage — byte flips, truncation, whole
// missing segments — yields refuse-or-legal-stop, never silently
// wrong data. The oracle: a refused open is always legal; a
// successful open must serve only byte-exact acked records (a), no
// stream past its acked tail (b), and — when every damage was a
// byte flip or truncation away from the final, unsealed segment —
// the whole acked state (c): sealed segments refuse live-record
// corruption, so a clean success then means the damage hit slack.
// Whole-segment DELETION is excluded from (c) deliberately: a
// stream wholly contained in the vanished segment leaves no
// surviving trace to contradict, and a self-validating store cannot
// refuse what nothing evidences — for deletions the oracle is
// (a)+(b): whatever serves is byte-exact prefix truth, never
// fabrication.
func TestCorruptionRefusalProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		dir := testStoreDir(t)
		// Per-iteration cleanup: the generated directories would
		// otherwise accumulate across the whole run (preallocated
		// segments on a tmpfs).
		defer os.RemoveAll(dir)
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
		if err != nil {
			rt.Fatalf("open: %v", err)
		}
		defer func() {
			if st != nil {
				_ = st.Close()
			}
		}()
		type ledger struct {
			ents  map[uint64][]byte // index → payload
			last  uint64
			floor uint64
			cells []Cell
		}
		streams := []uint64{1, 2}
		led := map[uint64]*ledger{}
		next := map[uint64]uint64{}
		for _, s := range streams {
			led[s] = &ledger{ents: map[uint64][]byte{}}
			next[s] = 1
		}
		steps := rapid.IntRange(8, 60).Draw(rt, "steps")
		for i := 0; i < steps; i++ {
			s := rapid.SampledFrom(streams).Draw(rt, fmt.Sprintf("s%d", i))
			l := led[s]
			switch rapid.IntRange(0, 5).Draw(rt, fmt.Sprintf("op%d", i)) {
			case 0, 1, 2, 3: // durable append, sometimes with a cell
				payload := []byte{byte(i), byte(s), byte(next[s]), 7, 7, 7, 7, 7}
				var c *Cell
				if rapid.Bool().Draw(rt, fmt.Sprintf("c%d", i)) {
					c = cellOf(uint64(i)+1, s, next[s])
				}
				if err := st.Append(s, []Entry{ent(next[s], 1, payload)}, c, Durable); err != nil {
					rt.Fatalf("append: %v", err)
				}
				l.ents[next[s]] = payload
				l.last = next[s]
				next[s]++
				if c != nil {
					l.cells = append(l.cells, *c)
				}
			case 4: // floor advance
				if l.last > l.floor+1 {
					target := uint64(rapid.IntRange(int(l.floor)+1, int(l.last)-1).Draw(rt, fmt.Sprintf("ft%d", i)))
					if err := st.SetFloor(s, target, nil); err != nil {
						rt.Fatalf("setfloor: %v", err)
					}
					l.floor = target
				}
			case 5: // cell-only durable append
				c := cellOf(uint64(i)+1, s, next[s])
				if err := st.Append(s, nil, c, Durable); err != nil {
					rt.Fatalf("cell append: %v", err)
				}
				l.cells = append(l.cells, *c)
			}
		}
		if err := st.Close(); err != nil {
			rt.Fatalf("close: %v", err)
		}
		st = nil

		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		sort.Strings(segs)
		if len(segs) == 0 {
			rt.Fatal("no segments")
		}
		final := segs[len(segs)-1]
		finalDamaged := false
		deleted := false
		damages := rapid.IntRange(1, 3).Draw(rt, "damages")
		for d := 0; d < damages; d++ {
			victim := segs[rapid.IntRange(0, len(segs)-1).Draw(rt, fmt.Sprintf("v%d", d))]
			if _, err := os.Stat(victim); err != nil {
				continue // already deleted by an earlier damage
			}
			if victim == final {
				finalDamaged = true
			}
			switch rapid.IntRange(0, 2).Draw(rt, fmt.Sprintf("dk%d", d)) {
			case 0: // flip bytes
				f, err := os.OpenFile(victim, os.O_RDWR, 0o644)
				if err != nil {
					rt.Fatal(err)
				}
				fi, _ := f.Stat()
				if fi.Size() > 0 {
					n := rapid.IntRange(1, 8).Draw(rt, fmt.Sprintf("n%d", d))
					for k := 0; k < n; k++ {
						pos := int64(rapid.IntRange(0, int(fi.Size())-1).Draw(rt, fmt.Sprintf("p%d_%d", d, k)))
						var b [1]byte
						if _, err := f.ReadAt(b[:], pos); err == nil {
							b[0] ^= byte(rapid.IntRange(1, 255).Draw(rt, fmt.Sprintf("x%d_%d", d, k)))
							if _, err := f.WriteAt(b[:], pos); err != nil {
								rt.Fatal(err)
							}
						}
					}
				}
				_ = f.Close()
			case 1: // truncate
				fi, err := os.Stat(victim)
				if err != nil {
					rt.Fatal(err)
				}
				if fi.Size() > 1 {
					to := int64(rapid.IntRange(0, int(fi.Size())-1).Draw(rt, fmt.Sprintf("t%d", d)))
					if err := os.Truncate(victim, to); err != nil {
						rt.Fatal(err)
					}
				}
			case 2: // whole segment missing
				if err := os.Remove(victim); err != nil {
					rt.Fatal(err)
				}
				deleted = true
			}
		}

		st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
		if err != nil {
			return // refused: always legal under damage
		}
		defer func() { _ = st2.Close() }()
		for _, s := range streams {
			l := led[s]
			last, lerr := st2.Last(s)
			if lerr != nil {
				// Last on an open store cannot error today; if it ever
				// gains per-stream errors this must not silently
				// exempt the stream from the oracle.
				rt.Fatalf("stream %d: Last errored on a successful open: %v", s, lerr)
			}
			if last > l.last {
				rt.Fatalf("stream %d served past its acked tail: %d > %d", s, last, l.last)
			}
			first, _ := st2.First(s)
			for idx := first; idx <= last; idx++ {
				got, err := st2.Entries(s, idx, idx+1, 1<<20)
				if err != nil || len(got) != 1 {
					rt.Fatalf("stream %d entry %d unreadable on a successful open: %v err=%v", s, idx, got, err)
				}
				want, ok := l.ents[idx]
				if !ok || string(got[0].Payload) != string(want) {
					rt.Fatalf("stream %d entry %d served WRONG bytes: %q want %q", s, idx, got[0].Payload, want)
				}
			}
			if cell, ok, err := st2.CellOf(s); err == nil && ok {
				known := false
				for _, c := range l.cells {
					if cell == c {
						known = true
					}
				}
				if !known {
					rt.Fatalf("stream %d served a fabricated cell: %v", s, cell)
				}
			}
			if !finalDamaged && !deleted {
				if last != l.last {
					rt.Fatalf("sealed-only damage on a successful open must serve whole: stream %d last=%d want %d", s, last, l.last)
				}
				if len(l.cells) > 0 {
					cell, ok, err := st2.CellOf(s)
					if err != nil || !ok || cell != l.cells[len(l.cells)-1] {
						rt.Fatalf("sealed-only damage: stream %d cell %v (ok=%v err=%v), want latest %v", s, cell, ok, err, l.cells[len(l.cells)-1])
					}
				}
			}
		}
	})
}

// Replay reads only the record area, never a segment's preallocated
// zero tail (docs/specs/wal.md §5.3: bytes past the stamp are dead
// and never judged): reopening a large near-empty segment must fetch
// on the order of its live bytes, not its fallocated size.
func TestReplayReadsOnlyRecordArea(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 16 << 20
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 4<<10)
	for i := uint64(1); i <= 12; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(7, []Entry{ent(i, 1, pay)}, cellOf(i, 7, i), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var read atomic.Int64
	st, err = Open(context.Background(), dir, testOptions(Options{
		SegmentSize: segSize,
		FS:          &countingReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	// ~48KiB live in a 16MiB segment: the speculative read (capped at
	// one replayChunk) covers it; anything near the fallocated size
	// means the zero tail was fetched.
	if got := read.Load(); got > replayChunk+(64<<10) {
		t.Fatalf("replay read %d bytes for ~48KiB of records in a %d segment", got, segSize)
	}
	ents, err := st.Entries(7, 1, 13, 1<<30)
	if err != nil {
		t.Fatalf("entries: %v", err)
	}
	if len(ents) != 12 {
		t.Fatalf("recovered %d entries, want 12", len(ents))
	}
}

// Bounded replay must resume the digest chain across its internal
// read-chunk boundaries: records sized to straddle the speculative
// read's edge and the demand chunks' recover byte-exact.
func TestReplayRecordsStraddleChunkBoundaries(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 16 << 20
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const n, paySize = 90, 100 << 10 // ~9MiB of records in one final segment
	pay := make([]byte, paySize)
	for i := range pay {
		pay[i] = byte(i * 31)
	}
	for i := uint64(1); i <= n; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		var c *Cell
		if i%7 == 0 {
			c = cellOf(i, 1, i)
		}
		if err := st.Append(3, []Entry{ent(i, 2, pay)}, c, Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	first, err := st.First(3)
	if err != nil || first != 1 {
		t.Fatalf("first = %d, %v", first, err)
	}
	last, err := st.Last(3)
	if err != nil || last != n {
		t.Fatalf("last = %d, %v", last, err)
	}
	for i := uint64(1); i <= n; i++ {
		ents, err := st.Entries(3, i, i+1, 0)
		if err != nil {
			t.Fatalf("entries(%d): %v", i, err)
		}
		if len(ents) != 1 || len(ents[0].Payload) != paySize {
			t.Fatalf("entry %d: %d entries, payload %d", i, len(ents), len(ents[0].Payload))
		}
		binary.LittleEndian.PutUint64(pay, i)
		if got := ents[0].Payload; string(got) != string(pay) {
			t.Fatalf("entry %d payload diverges", i)
		}
	}
	cell, ok, err := st.CellOf(3)
	if err != nil || !ok {
		t.Fatalf("cell: %v %v", ok, err)
	}
	if cell.Words[0] != 84 { // the last i%7==0 append
		t.Fatalf("cell words = %v, want first word 84", cell.Words)
	}
}

// A healthy store with sealed segments reopens serving every stream —
// the acceptance half of the bounded sealed read: reading exactly the
// stamped record area recovers everything the stamp covers.
func TestSealedSegmentsReopenServing(t *testing.T) {
	fx := sealedSegmentFixture(t)
	st, err := Open(context.Background(), fx.dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	ents, err := st.Entries(1, 1, 6, 1<<20)
	if err != nil || len(ents) != 5 {
		t.Fatalf("stream 1: %d entries, %v", len(ents), err)
	}
	ents, err = st.Entries(9, 1, 2, 1<<20)
	if err != nil || len(ents) != 1 {
		t.Fatalf("stream 9: %d entries, %v", len(ents), err)
	}
}

// A sealed segment whose stamp claims an area past the file's end is
// corruption: the open refuses (chain cannot stop at the stamp), and
// the refusal allocates by bytes actually present — a garbage stamp
// never sizes a buffer.
func TestSealedSegmentOversizedStampRefused(t *testing.T) {
	fx := sealedSegmentFixture(t)
	fx.stamp(t, 1<<60)
	if _, err := Open(context.Background(), fx.dir, testOptions(Options{SegmentSize: 512})); err == nil {
		t.Fatal("open accepted a sealed segment stamped past its end")
	}
}

// A sealed segment truncated below its stamp lost records that
// verified at seal time: the open refuses on the exact-stop check
// alone. The cut lands on the fixture's tail-only stream, so the
// whole-replay coverage judgment stays silent — nothing else may
// refuse for this shape (REQ-wal-corruption-refusal).
func TestSealedSegmentTruncatedBelowStampRefused(t *testing.T) {
	fx := sealedSegmentFixture(t)
	if err := os.Truncate(fx.seg, fx.lastFrame); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := Open(context.Background(), fx.dir, testOptions(Options{SegmentSize: 512})); err == nil {
		t.Fatal("open accepted a sealed segment truncated below its stamp")
	}
}

// A stamp rotted or forged DOWN to an exact record boundary reads as
// a clean seal to the bounded scan — the record past it (which
// verified at seal time) would silently vanish. The one-frame
// continuation probe must refuse it; the hidden record belongs to the
// fixture's tail-only stream, so no other judgment can.
func TestSealedSegmentStampRegressionRefused(t *testing.T) {
	fx := sealedSegmentFixture(t)
	fx.stamp(t, uint64(fx.lastFrame))
	_, err := Open(context.Background(), fx.dir, testOptions(Options{SegmentSize: 512}))
	if err == nil {
		t.Fatal("open accepted a sealed segment with its stamp regressed over a verifying record")
	}
	if !strings.Contains(err.Error(), "verifying records past its seal point") {
		t.Fatalf("refusal came from the wrong guard: %v", err)
	}
}

// A sealed segment whose file ends inside the probe's frame-header
// slack (truncated just past the stamp) is a genuine chain stop — the
// probe's completing read hits end-of-file and the open serves.
func TestSealedSegmentFileEndingAtStampServes(t *testing.T) {
	fx := sealedSegmentFixture(t)
	raw, err := os.ReadFile(fx.seg)
	if err != nil {
		t.Fatalf("read seg: %v", err)
	}
	sealPt := int64(binary.LittleEndian.Uint64(raw[sealOff:]))
	if err := os.Truncate(fx.seg, sealPt+4); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	st, err := Open(context.Background(), fx.dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open refused a segment ending at its stamp: %v", err)
	}
	defer func() { _ = st.Close() }()
	if ents, err := st.Entries(9, 1, 2, 1<<20); err != nil || len(ents) != 1 {
		t.Fatalf("stream 9: %d entries, %v", len(ents), err)
	}
}

// A stamp regressed over a record whose payload exceeds the demand
// chunk still refuses: the probe's chunked payload hash verifies the
// hidden record across multiple reads.
func TestSealedSegmentStampRegressionRefusedLargeRecord(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 8 << 20
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	small := make([]byte, 64)
	if err := st.Append(1, []Entry{ent(1, 1, small)}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	// The tail-only stream's record: payload larger than one demand
	// chunk, so the probe must hash it across reads.
	big := make([]byte, replayChunk+(1<<20))
	for i := range big {
		big[i] = byte(i * 13)
	}
	if err := st.Append(9, []Entry{ent(1, 1, big)}, nil, Durable); err != nil {
		t.Fatalf("append big: %v", err)
	}
	// Force rotation: a record that no longer fits seals the segment.
	if err := st.Append(1, []Entry{ent(2, 1, make([]byte, 4<<20))}, nil, Durable); err != nil {
		t.Fatalf("append rotating: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) < 2 {
		t.Fatalf("want >=2 segments, have %v (%v)", segs, err)
	}
	// Regress the stamp onto the last frame's boundary (stream 9's
	// oversized record).
	last := lastFrameStart(t, segs[0], 9)
	fx := sealedFixture{dir: dir, seg: segs[0]}
	fx.stamp(t, uint64(last))
	_, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err == nil {
		t.Fatal("open accepted a stamp regressed over a chunk-spanning record")
	}
	if !strings.Contains(err.Error(), "verifying records past its seal point") {
		t.Fatalf("refusal came from the wrong guard: %v", err)
	}
}

// lastFrameStart walks a sealed segment's frames to its stamp and
// returns the last frame's file offset, asserting the tail record is
// an append for wantStream (guards fixture-geometry drift) and that
// no frame overruns the stamp.
func lastFrameStart(t *testing.T, seg string, wantStream uint64) int64 {
	t.Helper()
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatalf("read seg: %v", err)
	}
	sealPt := int64(binary.LittleEndian.Uint64(raw[sealOff:]))
	if sealPt <= headerLen || sealPt > int64(len(raw)) {
		t.Fatalf("seal point %d outside file (%d)", sealPt, len(raw))
	}
	off := int64(headerLen)
	for off < sealPt {
		plen := int64(binary.LittleEndian.Uint32(raw[off:]))
		if off+recHdrLen+plen > sealPt {
			t.Fatalf("frame at %d runs past seal point %d", off, sealPt)
		}
		if off+recHdrLen+plen == sealPt {
			if kind, stream := raw[off+recHdrLen], binary.LittleEndian.Uint64(raw[off+recHdrLen+1:]); kind != kindAppend || stream != wantStream {
				t.Fatalf("tail record is kind %d stream %d, want append/%d", kind, stream, wantStream)
			}
			return off
		}
		off += recHdrLen + plen
	}
	t.Fatal("no tail frame found")
	return 0
}

// sealedFixture is a store with one sealed and one final segment,
// where the sealed segment's LAST record belongs to a stream (9)
// written nowhere else: hiding or destroying exactly that record
// creates no cross-segment coverage hole, isolating the sealed-
// segment judgments under test.
type sealedFixture struct {
	dir       string
	seg       string // the sealed segment
	lastFrame int64  // file offset of its last record frame
}

func (fx sealedFixture) stamp(t *testing.T, pt uint64) {
	t.Helper()
	f, err := os.OpenFile(fx.seg, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	defer f.Close()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], pt)
	if _, err := f.WriteAt(b[:], sealOff); err != nil {
		t.Fatalf("stamp: %v", err)
	}
}

func sealedSegmentFixture(t *testing.T) sealedFixture {
	t.Helper()
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 60)
	append1 := func(stream, idx uint64) {
		t.Helper()
		if err := st.Append(stream, []Entry{ent(idx, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append %d/%d: %v", stream, idx, err)
		}
	}
	// Three stream-1 records, then stream 9's only record — sized so
	// the next append rotates: stream 9 is the sealed segment's tail.
	append1(1, 1)
	append1(1, 2)
	append1(1, 3)
	append1(9, 1)
	append1(1, 4)
	append1(1, 5)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) < 2 {
		t.Fatalf("want >=2 segments, have %v (%v)", segs, err)
	}
	fx := sealedFixture{dir: dir, seg: segs[0]}
	fx.lastFrame = lastFrameStart(t, fx.seg, 9)
	return fx
}

// Recovery fills the entry cache with the tail it just verified: a
// catch-up read after reopen is served from memory — no segment
// bytes are fetched beyond what replay itself read.
func TestReplayFillsTailCache(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 16 << 20
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 2048)
	for i := uint64(1); i <= 64; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var read atomic.Int64
	st, err = Open(context.Background(), dir, testOptions(Options{
		SegmentSize: segSize,
		FS:          &countingReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	afterOpen := read.Load()
	ents, err := st.Entries(5, 1, 65, 1<<30)
	if err != nil || len(ents) != 64 {
		t.Fatalf("catch-up: %d entries, %v; want 64", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges from the cache", i+1)
		}
	}
	if got := read.Load(); got != afterOpen {
		t.Fatalf("catch-up read %d segment bytes after open; want 0 (cache-served)", got-afterOpen)
	}
}

// The replay fill respects the cache budget: with a budget far below
// the log, reopen still serves the whole window correctly (old
// entries via cold reads) and the cache stays within budget.
func TestReplayFillBoundedByBudget(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 1 << 20
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 32 << 10})
	st, err := Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 1024)
	for i := uint64(1); i <= 200; i++ { // ~210KiB, far over the 32KiB budget
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st, err = Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	m := st.Metrics()
	if m.CacheBytes > m.CacheBudget {
		t.Fatalf("cache %d over budget %d after replay fill", m.CacheBytes, m.CacheBudget)
	}
	ents, err := st.Entries(5, 1, 201, 1<<30)
	if err != nil || len(ents) != 200 {
		t.Fatalf("catch-up: %d entries, %v; want 200", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges across the cache/cold boundary", i+1)
		}
	}
}

// The replay fill OWNS its cached payloads: an alias into the replay
// scan buffers would pin whole read chunks behind a tiny budget,
// making the budget accounting meaningless. Measured as heap
// retention: a small budget over a large replay must not hold the
// scan buffers live.
func TestReplayFillDetachesFromScanBuffers(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 8 << 20
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 64 << 10})
	st, err := Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 4096)
	for i := uint64(1); i <= 3000; i++ { // ~12MiB across two segments
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	st, err = Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	// The 64KiB cache plus index bookkeeping is far below half a
	// replay chunk; an aliased fill retains whole scan chunks, so the
	// bound is derived from replayChunk — if the chunk ever shrinks,
	// the gate shrinks with it instead of going vacuous.
	if grew := int64(after.HeapInuse) - int64(before.HeapInuse); grew > replayChunk/2 {
		t.Fatalf("reopen retains %d bytes against a 64KiB cache budget — the fill aliases replay buffers", grew)
	}
}

// A residue-discarded final segment must not occupy the fill window's
// tail slot: the crash that discarded it would otherwise also leave
// the catch-up cold in the exact scenario the fill exists for.
func TestReplayFillSurvivesResidueDiscard(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 64 << 10
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 32 << 10})
	st, err := Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 1024)
	i := uint64(1)
	for segCount(t, dir) < 2 { // fill past one segment so a sealed one exists
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		i++
	}
	last := i - 1
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Garbage the final segment's header: rotation-crash residue, to
	// be discarded by the reopen (§5.2).
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) != 2 {
		t.Fatalf("want 2 segments, have %v (%v)", segs, err)
	}
	f, err := os.OpenFile(segs[1], os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	if _, err := f.WriteAt(make([]byte, headerLen), 0); err != nil {
		t.Fatalf("garbage header: %v", err)
	}
	_ = f.Close()

	var read atomic.Int64
	st, err = Open(context.Background(), dir, testOptions(Options{
		SegmentSize: segSize, CacheBytes: 32 << 10,
		FS: &countingReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	recovered, err := st.Last(5)
	if err != nil || recovered >= last {
		t.Fatalf("last = %d, %v; the discarded segment's entries must be gone (had %d)", recovered, err, last)
	}
	afterOpen := read.Load()
	lo := recovered - 9
	ents, err := st.Entries(5, lo, recovered+1, 1<<30)
	if err != nil || len(ents) != 10 {
		t.Fatalf("tail read: %d entries, %v", len(ents), err)
	}
	if got := read.Load(); got != afterOpen {
		t.Fatalf("post-discard catch-up went cold: %d bytes read; the fill window skipped the surviving tail", got-afterOpen)
	}
}

// A disabled cache (CacheBytes < 0) reopens serving correctly with no
// fill: every read goes cold, and the gauges stay zero.
func TestReplayNoFillWhenCacheDisabled(t *testing.T) {
	dir := testStoreDir(t)
	o := testOptions(Options{SegmentSize: 1 << 20, CacheBytes: -1})
	st, err := Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 512)
	for i := uint64(1); i <= 32; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st, err = Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if m := st.Metrics(); m.CacheBytes != 0 || m.CacheBudget != 0 {
		t.Fatalf("disabled cache holds %d/%d after replay", m.CacheBytes, m.CacheBudget)
	}
	ents, err := st.Entries(5, 1, 33, 1<<30)
	if err != nil || len(ents) != 32 {
		t.Fatalf("cold catch-up: %d entries, %v", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges on the cold path", i+1)
		}
	}
}

// The fill covers SEALED tail segments through the parallel scan
// path, not just the adopted final: a multi-segment store within
// budget serves its whole catch-up from memory.
func TestReplayFillsSealedTailSegments(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 8 << 10
	o := testOptions(Options{SegmentSize: segSize, CacheBytes: 1 << 20})
	st, err := Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 512)
	i := uint64(1)
	for segCount(t, dir) < 4 {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(5, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		i++
	}
	last := i - 1
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var read atomic.Int64
	st, err = Open(context.Background(), dir, testOptions(Options{
		SegmentSize: segSize, CacheBytes: 1 << 20,
		FS: &countingReadFS{FS: testFS(), readBytes: &read},
	}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	afterOpen := read.Load()
	ents, err := st.Entries(5, 1, last+1, 1<<30)
	if err != nil || uint64(len(ents)) != last {
		t.Fatalf("catch-up: %d entries, %v; want %d", len(ents), err, last)
	}
	for k, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(k+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges (sealed-segment fill)", k+1)
		}
	}
	if got := read.Load(); got != afterOpen {
		t.Fatalf("catch-up read %d bytes; sealed tail segments were not cache-filled", got-afterOpen)
	}
}

func TestSealedSegmentCorruptExtremeSealPointRefuses(t *testing.T) {
	for _, encKey := range [][]byte{nil, testEncKey(0x7c)} {
		for _, badSeal := range []uint64{
			1,
			headerLen - 1,
			513,
			uint64(math.MaxInt64 - recHdrLen + 1),
			uint64(math.MaxInt64),
			uint64(1) << 63,
			^uint64(0),
		} {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{
				SegmentSize:   512,
				CacheBytes:    -1,
				EncryptionKey: encKey,
			}))
			if err != nil {
				t.Fatal(err)
			}
			for i := uint64(1); i <= 8; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte("z"), 48))}, cellOf(1, 1, i), Durable); err != nil {
					t.Fatal(err)
				}
			}
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			if len(segs) < 2 {
				t.Fatalf("expected >= 2 segments, got %d", len(segs))
			}

			// 1. Corrupt sealed segment[0]'s seal point while live and verify Scrub
			// reports a finding and poisons cleanly without panicking.
			raw0, err := os.ReadFile(segs[0])
			if err != nil {
				t.Fatal(err)
			}
			corrupt0 := bytes.Clone(raw0)
			binary.LittleEndian.PutUint64(corrupt0[sealOff:sealOff+8], badSeal)
			if err := os.WriteFile(segs[0], corrupt0, 0o644); err != nil {
				t.Fatal(err)
			}
			rep, serr := st.Scrub(context.Background())
			if serr == nil {
				t.Fatalf("Scrub(badSeal=%#x) returned nil error, want poisoning refutation", badSeal)
			}
			if len(rep.Findings) != 1 || rep.Findings[0].Dead || !st.Metrics().Poisoned {
				t.Fatalf("Scrub(badSeal=%#x) = (%+v, %v), poisoned=%v", badSeal, rep, serr, st.Metrics().Poisoned)
			}
			_ = st.Close()

			// 2. Reopen must refuse cleanly as a refutation error (never a panic
			// or ErrInvalidKey).
			_, oerr := Open(context.Background(), dir, testOptions(Options{
				SegmentSize:   512,
				CacheBytes:    -1,
				EncryptionKey: encKey,
			}))
			if oerr == nil || errors.Is(oerr, ErrInvalidKey) {
				t.Fatalf("Open(badSeal=%#x) err = %v, want non-ErrInvalidKey corruption refusal", badSeal, oerr)
			}
			var refErr *refutationError
			if !errors.As(oerr, &refErr) {
				t.Fatalf("Open(badSeal=%#x) err = %T (%v), want *refutationError", badSeal, oerr, oerr)
			}
		}
	}
}

// REQ-wal-dir-layout & REQ-wal-seq-no-reuse: Open strictly enforces canonical
// %016d.seg and %016d.pool directory names with seq in [1, math.MaxInt-1],
// refusing seq == 0, non-16-digit widths, negative/hex characters, duplicate
// numeric seqs, and trailing characters matching *.seg / *.pool.
func TestOpenRefusesNonCanonicalSegmentAndPoolNames(t *testing.T) {
	seedDir := testStoreDir(t)
	st, err := Open(context.Background(), seedDir, testOptions(Options{SegmentSize: 1024}))
	if err != nil {
		t.Fatalf("seed open: %v", err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, bytes.Repeat([]byte("s"), 600))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(1, []Entry{ent(2, 1, bytes.Repeat([]byte("t"), 600))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	seg1Bytes, err := os.ReadFile(filepath.Join(seedDir, "0000000000000001.seg"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		files map[string][]byte
	}{
		{
			name: "zero-seq-seg",
			files: map[string][]byte{
				"0000000000000000.seg": seg1Bytes,
			},
		},
		{
			name: "zero-seq-pool",
			files: map[string][]byte{
				"0000000000000000.pool": seg1Bytes,
				"0000000000000001.seg":  seg1Bytes,
			},
		},
		{
			name: "short-width-seg",
			files: map[string][]byte{
				"2.seg":                seg1Bytes,
				"0000000000000010.seg": seg1Bytes,
			},
		},
		{
			name: "duplicate-numeric-seg",
			files: map[string][]byte{
				"1.seg":                seg1Bytes,
				"0000000000000001.seg": seg1Bytes,
			},
		},
		{
			name: "negative-prefix-seg",
			files: map[string][]byte{
				"-000000000000001.seg": seg1Bytes,
			},
		},
		{
			name: "hex-digit-seg",
			files: map[string][]byte{
				"000000000000001a.seg": seg1Bytes,
			},
		},
		{
			name: "trailing-double-suffix-seg",
			files: map[string][]byte{
				"0000000000000001.seg.seg": seg1Bytes,
			},
		},
		{
			name: "short-width-pool",
			files: map[string][]byte{
				"7.pool":               seg1Bytes,
				"0000000000000001.seg": seg1Bytes,
			},
		},
		{
			name: "trailing-double-suffix-pool",
			files: map[string][]byte{
				"0000000000000007.pool.pool": seg1Bytes,
				"0000000000000001.seg":       seg1Bytes,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			for fn, body := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, fn), body, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			s, oerr := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1024}))
			if oerr == nil {
				_ = s.Close()
				t.Fatalf("Open(%s) succeeded on non-canonical filename", tc.name)
			}
		})
	}

	// An unlocked LOCK file in the store directory is permitted by REQ-wal-dir-layout
	// and must neither trip Open nor trip Inspect.
	if err := os.WriteFile(filepath.Join(seedDir, "LOCK"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if sum, ierr := Inspect(context.Background(), seedDir, Options{}); ierr != nil || sum.Streams[1].Last != 2 {
		t.Fatalf("Inspect with LOCK file = (%+v, %v), want Last=2", sum, ierr)
	}
	sOK, oerr := Open(context.Background(), seedDir, testOptions(Options{SegmentSize: 1024}))
	if oerr != nil {
		t.Fatalf("Open with LOCK file failed: %v", oerr)
	}
	_ = sOK.Close()
}

// REQ-wal-seq-no-reuse & REQ-wal-final-tail: segment sequence allocation allows
// maxSegSeq-1 -> maxSegSeq and refuses maxSegSeq -> maxSegSeq+1 with
// non-poisoning ErrSequenceExhausted before sealing, closing, or consuming pool
// or spare files — keeping reads, Scrub, Close, fitting writes (including
// SetFloor when stale pins cannot fit a refresh batch), and reopen of a full
// terminal segment operational.
func TestSequenceExhaustionBoundaryAndRecovery(t *testing.T) {
	ctx := context.Background()

	// Seed directory at segment maxSegSeq-1 using an in-memory crashFS.
	disk := newCrashFS()
	penultimate := maxSegSeq - 1
	var hdr [headerLen]byte
	encodeSegmentHeader(&hdr, false, nil, 0x778899aabbccdde0, MinSegmentSize, uint64(penultimate))
	recPay := appendPayload(nil, 1, []Entry{ent(1, 1, []byte("p1"))}, nil, 0)
	frame := append(make([]byte, recHdrLen), recPay...)
	frame, _ = sealFrame(frame, 0, initialChainSeed(0x778899aabbccdde0, uint64(penultimate)))
	segImg := make([]byte, MinSegmentSize)
	copy(segImg, hdr[:])
	copy(segImg[headerLen:], frame)

	f, err := disk.Create(segFilePath("wal", penultimate))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(segImg, 0); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// Also plant stream 2's cell in penultimate so SetFloor on stream 1 later
	// triggers a pin-refresh attempt while inside terminal segment maxSegSeq!
	st, err := Open(ctx, "wal", Options{FS: disk, UnsafeNoFsync: true})
	if err != nil {
		t.Fatalf("Open at maxSegSeq-1: %v", err)
	}
	if err := st.Append(2, nil, cellOf(2, 2, 2), Durable); err != nil {
		t.Fatalf("seed stream 2 pin in maxSegSeq-1: %v", err)
	}

	// 1. Rotating maxSegSeq-1 -> maxSegSeq MUST succeed!
	if err := st.Append(1, []Entry{ent(2, 1, make([]byte, 90))}, nil, Durable); err != nil {
		t.Fatalf("rotation maxSegSeq-1 -> maxSegSeq failed: %v", err)
	}
	if st.seg.active.seq != maxSegSeq {
		t.Fatalf("active.seq = %d, want maxSegSeq (%d)", st.seg.active.seq, maxSegSeq)
	}

	// 2. Writing a record that overflows remaining room in maxSegSeq MUST refuse
	// with ErrSequenceExhausted WITHOUT poisoning or sealing maxSegSeq!
	if err := st.Append(1, []Entry{ent(3, 1, make([]byte, 90))}, nil, Durable); !errors.Is(err, ErrSequenceExhausted) || errors.Is(err, ErrCorrupt) {
		t.Fatalf("overflow at maxSegSeq = %v, want ErrSequenceExhausted", err)
	}
	if st.Poisoned() {
		t.Fatal("ErrSequenceExhausted poisoned the store")
	}

	// 3. Reads, Scrub, and a fitting SetFloor (even though stream 2's 74B cell
	// pin refresh cannot fit in the remaining 39 bytes of maxSegSeq!) MUST succeed!
	if gotLast, err := st.Last(1); err != nil || gotLast != 2 {
		t.Fatalf("Last(1) after exhaustion refusal = (%d, %v), want (2, nil)", gotLast, err)
	}
	if _, err := st.Scrub(ctx); err != nil {
		t.Fatalf("Scrub after exhaustion refusal: %v", err)
	}
	remBeforeFloor := MinSegmentSize - st.seg.size // 256 - (80 + 137) = 39 bytes (< 41B floor? Wait: floor with 0 meta is 41B!)
	_ = remBeforeFloor
	// Remove(2) is 21 bytes (<= 39 bytes remaining), fitting cleanly in maxSegSeq!
	if err := st.Remove(2); err != nil {
		t.Fatalf("fitting Remove(2) inside terminal segment: %v", err)
	}
	// Now remaining bytes in maxSegSeq is 39 - 21 = 18 bytes (< 21B adoption mark!).
	if rem := MinSegmentSize - st.seg.size; rem != 18 {
		t.Fatalf("remaining bytes = %d, want 18 (< 21B adoption mark)", rem)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close at terminal segment: %v", err)
	}

	// 4. Inspect and Open on a cleanly closed terminal segment with < 21B room
	// for an adoption mark MUST succeed for reads, ScanLive, Scrub, and Close,
	// while refusing any write with ErrSequenceExhausted!
	sum, err := Inspect(ctx, "wal", Options{FS: disk})
	if err != nil || sum.Streams[1].Last != 2 {
		t.Fatalf("Inspect terminal store = (%+v, %v), want stream 1 Last=2", sum, err)
	}
	stFull, err := Open(ctx, "wal", Options{FS: disk, UnsafeNoFsync: true})
	if err != nil {
		t.Fatalf("Open full terminal store failed: %v", err)
	}
	ents, err := stFull.Entries(1, 1, 3, math.MaxInt64)
	if err != nil || len(ents) != 2 {
		t.Fatalf("Entries on reopened full terminal store = (%d, %v), want 2", len(ents), err)
	}
	var scanned int
	if err := stFull.ScanLive(ctx, func(_ uint64, es []Entry) error {
		scanned += len(es)
		return nil
	}); err != nil || scanned != 2 {
		t.Fatalf("ScanLive on reopened full terminal store = (%d, %v), want 2", scanned, err)
	}
	if _, err := stFull.Scrub(ctx); err != nil {
		t.Fatalf("Scrub on reopened full terminal store: %v", err)
	}
	if err := stFull.Seal(1); !errors.Is(err, ErrSequenceExhausted) || stFull.Poisoned() {
		t.Fatalf("Seal on full terminal store = %v (poisoned=%v), want non-poisoning ErrSequenceExhausted", err, stFull.Poisoned())
	}
	if err := stFull.Close(); err != nil {
		t.Fatal(err)
	}

	// 5. Verify SetFloor inside terminal segment when floor fits (41B) and one
	// of TWO 74B pin-refresh records would fit in the remaining 88B (74 <= 88)
	// while the full 148B refresh batch does not: writeBatch MUST preflight the
	// entire batch so a partial refresh write does not strand 14B and block
	// subsequent 21B Remove calls!
	disk2 := newCrashFS()
	const pinSegSz int64 = 320
	var hdr2 [headerLen]byte
	encodeSegmentHeader(&hdr2, false, nil, 0x1122334455667788, pinSegSz, uint64(penultimate))
	seg2 := make([]byte, 0, pinSegSz)
	seg2 = append(seg2, hdr2[:]...)
	seed2 := initialChainSeed(0x1122334455667788, uint64(penultimate))
	for _, pl := range [][]byte{
		appendPayload(nil, 1, []Entry{ent(1, 1, []byte("p1"))}, nil, 0),
		appendPayload(nil, 2, nil, cellOf(2, 2, 2), 1),
		appendPayload(nil, 3, nil, cellOf(3, 3, 3), 1),
	} {
		start := len(seg2)
		seg2 = append(seg2, make([]byte, recHdrLen)...)
		seg2 = append(seg2, pl...)
		seg2, seed2 = sealFrame(seg2, start, seed2)
	}
	seg2 = append(seg2, make([]byte, int(pinSegSz)-len(seg2))...)
	f2, _ := disk2.Create(segFilePath("wal", penultimate))
	_, _ = f2.WriteAt(seg2, 0)
	_ = f2.Close()

	stPin, err := Open(ctx, "wal", Options{FS: disk2, UnsafeNoFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	// Rotate penultimate -> maxSegSeq with a 64B payload (80 + 111 = 191 used;
	// 41B SetFloor brings size to 232, leaving 320 - 232 = 88B remaining!).
	if err := stPin.Append(1, []Entry{ent(2, 1, make([]byte, 64))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if stPin.seg.active.seq != maxSegSeq {
		t.Fatalf("active.seq = %d, want %d", stPin.seg.active.seq, maxSegSeq)
	}
	if err := stPin.SetFloor(1, 2, nil); err != nil {
		t.Fatalf("SetFloor with un-fittable 2-stream pin-refresh at maxSegSeq failed: %v", err)
	}
	if err := stPin.Remove(2); err != nil {
		t.Fatalf("Remove(2) in preserved terminal slack failed: %v", err)
	}
	if err := stPin.Remove(3); err != nil {
		t.Fatalf("Remove(3) in preserved terminal slack failed: %v", err)
	}
	_ = stPin.Close()

	// 6. Open when no surviving final .seg exists at watermark maxSegSeq (e.g.
	// all-zero residue at maxSegSeq.seg + spare file) refuses with
	// ErrSequenceExhausted before mutating files!
	resDisk := newCrashFS()
	rf, _ := resDisk.Create(segFilePath("wal", maxSegSeq))
	_, _ = rf.WriteAt(make([]byte, MinSegmentSize), 0)
	_ = rf.Close()
	sparePath := filepath.Join("wal", "00000001.spare")
	sf, _ := resDisk.Create(sparePath)
	_, _ = sf.WriteAt([]byte("spare"), 0)
	_ = sf.Close()
	if _, err := Open(ctx, "wal", Options{FS: resDisk, SegmentSize: MinSegmentSize, UnsafeNoFsync: true}); !errors.Is(err, ErrSequenceExhausted) {
		t.Fatalf("Open with only residue at maxSegSeq = %v, want ErrSequenceExhausted", err)
	}
	_, hasRes := resDisk.names[segFilePath("wal", maxSegSeq)]
	_, hasSpare := resDisk.names[sparePath]
	if !hasRes || !hasSpare {
		t.Fatal("ErrSequenceExhausted on Open mutated residue or spare files")
	}

	// 7. Crash during a legal (maxSegSeq-1) -> maxSegSeq rotation after
	// maxSegSeq.seg's dirent became durable (leaving sealed (maxSegSeq-1).seg
	// plus all-zero residue maxSegSeq.seg): Open MUST discard maxSegSeq.seg and
	// adopt (maxSegSeq-1).seg (both when room for an adoption mark remains and
	// when < 21B remains), recovering all acknowledged durable records!
	for _, fullPred := range []bool{false, true} {
		rotCrashDisk := newCrashFS()
		payLen := 32 // leaves plenty of room for 21B adoption mark
		if fullPred {
			// 256 - 80 - (12 + 14 + 48 + 21 + 67) = 14B < 21B adoption mark!
			payLen = 67
		}
		var predHdr [headerLen]byte
		encodeSegmentHeader(&predHdr, false, nil, 0x33445566778899aa, MinSegmentSize, uint64(penultimate))
		predSeg := make([]byte, 0, MinSegmentSize)
		predSeg = append(predSeg, predHdr[:]...)
		pPl := appendPayload(nil, 1, []Entry{ent(1, 7, bytes.Repeat([]byte("k"), payLen))}, cellOf(7, 8, 9), 1)
		pStart := len(predSeg)
		predSeg = append(predSeg, make([]byte, recHdrLen)...)
		predSeg = append(predSeg, pPl...)
		predSeg, _ = sealFrame(predSeg, pStart, initialChainSeed(0x33445566778899aa, uint64(penultimate)))
		binary.LittleEndian.PutUint64(predSeg[sealOff:chainSeedOff], uint64(len(predSeg)))
		predSeg = append(predSeg, make([]byte, int(MinSegmentSize)-len(predSeg))...)

		pf, _ := rotCrashDisk.Create(segFilePath("wal", penultimate))
		_, _ = pf.WriteAt(predSeg, 0)
		_ = pf.Close()
		rf2, _ := rotCrashDisk.Create(segFilePath("wal", maxSegSeq))
		_, _ = rf2.WriteAt(make([]byte, MinSegmentSize), 0)
		_ = rf2.Close()

		stRec, err := Open(ctx, "wal", Options{FS: rotCrashDisk, UnsafeNoFsync: true})
		if err != nil {
			t.Fatalf("fullPred=%v: Open after rotation-crash residue at maxSegSeq failed: %v", fullPred, err)
		}
		if _, exists := rotCrashDisk.names[segFilePath("wal", maxSegSeq)]; exists {
			_ = stRec.Close()
			t.Fatalf("fullPred=%v: residue maxSegSeq.seg was not removed", fullPred)
		}
		gotEnts, err := stRec.Entries(1, 1, 2, math.MaxInt64)
		if err != nil || len(gotEnts) != 1 || len(gotEnts[0].Payload) != payLen {
			_ = stRec.Close()
			t.Fatalf("fullPred=%v: recovered Entries = (%d, %v), want 1 (%dB)", fullPred, len(gotEnts), err, payLen)
		}
		if _, err := stRec.Scrub(ctx); err != nil {
			_ = stRec.Close()
			t.Fatalf("fullPred=%v: Scrub after terminal residue recovery: %v", fullPred, err)
		}
		if !fullPred {
			// Fitting 21B Seal(1) inside adopted penultimate must succeed!
			if err := stRec.Seal(1); err != nil {
				_ = stRec.Close()
				t.Fatalf("fitting Seal(1) on adopted penultimate failed: %v", err)
			}
		} else {
			if err := stRec.Seal(1); !errors.Is(err, ErrSequenceExhausted) || stRec.Poisoned() {
				_ = stRec.Close()
				t.Fatalf("overflowing Seal(1) on full adopted penultimate = %v (poisoned=%v), want ErrSequenceExhausted", err, stRec.Poisoned())
			}
		}
		if err := stRec.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// 8. Multi-segment writeBatch preflight starting at penultimate (maxSegSeq-1):
	// a batch whose greedy segment packing would require rotating penultimate ->
	// maxSegSeq AND maxSegSeq -> maxSegSeq+1 (3 x 161B = 483B > 400B per-segment
	// record capacity) must return ErrSequenceExhausted upfront without sealing
	// penultimate or writing any prefix items.
	diskWB := newCrashFS()
	prePenultimate := maxSegSeq - 2
	const wbSegSz int64 = 480 // record capacity = 400B
	var hdrWB [headerLen]byte
	encodeSegmentHeader(&hdrWB, false, nil, 0x5566778899aabbcc, wbSegSz, uint64(prePenultimate))
	segWB := make([]byte, 0, wbSegSz)
	segWB = append(segWB, hdrWB[:]...)
	seedWB := initialChainSeed(0x5566778899aabbcc, uint64(prePenultimate))
	wbRec := appendPayload(nil, 1, []Entry{ent(1, 1, make([]byte, 240))}, nil, 0)
	wbStart := len(segWB)
	segWB = append(segWB, make([]byte, recHdrLen)...)
	segWB = append(segWB, wbRec...)
	segWB, _ = sealFrame(segWB, wbStart, seedWB)
	segWB = append(segWB, make([]byte, int(wbSegSz)-len(segWB))...)
	fwb, _ := diskWB.Create(segFilePath("wal", prePenultimate))
	_, _ = fwb.WriteAt(segWB, 0)
	_ = fwb.Close()

	stWB, err := Open(ctx, "wal", Options{FS: diskWB, UnsafeNoFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	// Rotate maxSegSeq-2 -> maxSegSeq-1 (`penultimate`).
	if err := stWB.Append(1, []Entry{ent(2, 1, make([]byte, 200))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if stWB.seg.active.seq != penultimate {
		t.Fatalf("active.seq = %d, want penultimate (%d)", stWB.seg.active.seq, penultimate)
	}
	sizeBeforeWB := stWB.seg.size
	var rawSlab []byte
	var wbItems []batchRecord
	for sID := uint64(10); sID < 13; sID++ {
		off := len(rawSlab)
		rawSlab = installPayload(rawSlab, sID, 1, 1, make([]byte, 120)) // 161B framed each (3*161 = 483B > 400B)
		wbItems = append(wbItems, batchRecord{off: off, end: len(rawSlab), t: writeTouch{stream: sID, floorIdx: 1}})
	}
	if err := stWB.seg.writeBatch(rawSlab, wbItems); !errors.Is(err, ErrSequenceExhausted) {
		t.Fatalf("multi-segment writeBatch overflow = %v, want ErrSequenceExhausted", err)
	}
	if stWB.seg.active.seq != penultimate || stWB.seg.size != sizeBeforeWB || stWB.Poisoned() {
		t.Fatalf("failed multi-segment writeBatch mutated state: seq=%d (want %d) size=%d (want %d) poisoned=%v",
			stWB.seg.active.seq, penultimate, stWB.seg.size, sizeBeforeWB, stWB.Poisoned())
	}
	_ = stWB.Close()
}

// Replay of 1 dense sealed segment (direct streaming fold, 0 segOp buffer) and
// 3+ dense sealed segments (parallel scanSealed with 72-byte noscan segOps,
// 64-record adaptive pre-sizing, side slices for cells/metas, and segScanPool
// reuse) recovers identical state across entries, cells, floors, installs,
// seals, and tombstones with bounded cumulative allocations.
func TestReplayDenseSealedSegmentsBoundedAllocs(t *testing.T) {
	const (
		segSize  = 2 << 20
		payBytes = 64
	)
	// Subcase 1: single dense 2 MiB sealed segment + active tail (CacheBytes: -1).
	t.Run("single-dense-sealed-segment", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: segSize, CacheBytes: -1})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		pl := bytes.Repeat([]byte{0x42}, payBytes)
		var lastIdx uint64
		for st.Metrics().Segments < 2 {
			lastIdx++
			var cp *Cell
			if lastIdx%500 == 0 {
				cp = cellOf(1, 1, lastIdx)
			}
			if err := st.Append(1, []Entry{ent(lastIdx, 1, pl)}, cp, Durable); err != nil {
				_ = st.Close()
				t.Fatalf("append %d: %v", lastIdx, err)
			}
			if lastIdx == 1000 {
				// Place floor, install, seal, and tombstone records inside the
				// single sealed segment (segment 1) before rotation to segment 2.
				if err := st.SetFloor(1, 100, []byte("floor-100")); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
				if err := st.Install(2, 50, 3, []byte("inst-50")); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
				if err := st.Seal(3); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
				if err := st.Append(4, []Entry{ent(1, 1, pl)}, nil, Durable); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
				if err := st.Remove(4); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		st2, err := Open(context.Background(), dir, opts)
		runtime.ReadMemStats(&m1)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st2.Close() }()

		// Direct streaming fold for nSealed == 1 reuses one ~2 MiB read buffer
		// across the sealed and final segments with zero sc.ops allocations.
		if allocDelta := m1.TotalAlloc - m0.TotalAlloc; allocDelta > 8<<20 {
			t.Fatalf("single 2 MiB dense sealed replay allocated %d bytes, want <= 8 MiB", allocDelta)
		}
		if f, err := st2.First(1); err != nil || f != 101 {
			t.Fatalf("First(1)=(%d,%v), want 101", f, err)
		}
		if l, err := st2.Last(1); err != nil || l != lastIdx {
			t.Fatalf("Last(1)=(%d,%v), want %d", l, err, lastIdx)
		}
		wantCellIdx := (lastIdx / 500) * 500
		if c, ok, err := st2.CellOf(1); err != nil || !ok || c.Words[2] != wantCellIdx {
			t.Fatalf("CellOf(1)=(%+v,%v,%v), want word2=%d", c, ok, err, wantCellIdx)
		}
		if fm, ok, err := st2.FloorMeta(2); err != nil || !ok || string(fm) != "inst-50" {
			t.Fatalf("FloorMeta(2)=(%q,%v,%v)", fm, ok, err)
		}
		if ep2, err := st2.Epoch(2, 50); err != nil || ep2 != 3 {
			t.Fatalf("Epoch(2, 50)=(%d,%v), want 3", ep2, err)
		}
		if sealed, err := st2.Sealed(3); err != nil || !sealed {
			t.Fatalf("Sealed(3)=(%v,%v), want true", sealed, err)
		}
		if l4, err := st2.Last(4); err != nil || l4 != 0 {
			t.Fatalf("removed stream 4 Last=(%d,%v), want 0", l4, err)
		}
	})

	// Subcase 2: 3 dense sealed segments + active tail (nSealed == 3, parallel
	// scanSealed with side-slice cells/metas and cache fill enabled).
	t.Run("multi-dense-sealed-segments-parallel", func(t *testing.T) {
		dir := testStoreDir(t)
		opts := testOptions(Options{SegmentSize: segSize, CacheBytes: 512 << 10})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		pl := bytes.Repeat([]byte{0x7b}, payBytes)
		var last1 uint64
		for st.Metrics().Segments < 4 {
			last1++
			var cp *Cell
			if last1%250 == 0 {
				cp = cellOf(2, 1, last1)
			}
			if err := st.Append(1, []Entry{ent(last1, 2, pl)}, cp, Durable); err != nil {
				_ = st.Close()
				t.Fatalf("append %d: %v", last1, err)
			}
			if last1 == 2000 {
				if err := st.SetFloor(1, 500, []byte("f-seg1")); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
				if err := st.Install(10, 99, 7, []byte("inst-seg1")); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
				if err := st.Seal(11); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
				if err := st.Append(12, []Entry{ent(1, 1, []byte("gone"))}, nil, Durable); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
			}
			if last1 == 20000 {
				if err := st.Remove(12); err != nil {
					_ = st.Close()
					t.Fatal(err)
				}
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		sum, err := Inspect(context.Background(), dir, Options{})
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if sum.Streams[1].Floor != 500 || sum.Streams[1].Last != last1 || !sum.Streams[1].HasCell {
			t.Fatalf("Inspect stream 1 = %+v", sum.Streams[1])
		}
		if sum.Streams[10].Floor != 99 || !sum.Streams[11].Sealed {
			t.Fatalf("Inspect streams 10/11 = %+v / %+v", sum.Streams[10], sum.Streams[11])
		}
		if _, exists := sum.Streams[12]; exists {
			t.Fatalf("Inspect resurrected removed stream 12: %+v", sum.Streams[12])
		}

		st2, err := Open(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = st2.Close() }()
		auditCacheRetainedBytes(t, st2.ix.cache)
		if f, err := st2.First(1); err != nil || f != 501 {
			t.Fatalf("First(1)=(%d,%v), want 501", f, err)
		}
		if l, err := st2.Last(1); err != nil || l != last1 {
			t.Fatalf("Last(1)=(%d,%v), want %d", l, err, last1)
		}
		wantC := (last1 / 250) * 250
		if c, ok, err := st2.CellOf(1); err != nil || !ok || c.Words[2] != wantC {
			t.Fatalf("CellOf(1)=(%+v,%v,%v), want %d", c, ok, err, wantC)
		}
		if fm, ok, err := st2.FloorMeta(1); err != nil || !ok || string(fm) != "f-seg1" {
			t.Fatalf("FloorMeta(1)=(%q,%v,%v)", fm, ok, err)
		}
		if fm, ok, err := st2.FloorMeta(10); err != nil || !ok || string(fm) != "inst-seg1" {
			t.Fatalf("FloorMeta(10)=(%q,%v,%v)", fm, ok, err)
		}
		if ep10, err := st2.Epoch(10, 99); err != nil || ep10 != 7 {
			t.Fatalf("Epoch(10, 99)=(%d,%v), want 7", ep10, err)
		}
		if sealed, err := st2.Sealed(11); err != nil || !sealed {
			t.Fatalf("Sealed(11)=(%v,%v), want true", sealed, err)
		}
		if l12, err := st2.Last(12); err != nil || l12 != 0 {
			t.Fatalf("Last(12)=(%d,%v), want 0", l12, err)
		}
		es, err := st2.Entries(1, last1-8, last1+1, math.MaxInt64)
		if err != nil || len(es) != 9 {
			t.Fatalf("tail Entries=(%d,%v)", len(es), err)
		}
	})
}
