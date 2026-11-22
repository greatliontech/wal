package wal

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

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
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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

	if _, err := Open(dir, testOptions(Options{SegmentSize: 512})); err == nil {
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
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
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
	if _, _, _, err := scan(data[headerLen:], uint64(victimSeq), 0, uint64(victimSeq), nil,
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

	_, err = Open(dir, testOptions(Options{SegmentSize: segSize}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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

	st2, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
			st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
			_, err = Open(dir, testOptions(Options{SegmentSize: 512}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
	_, err = Open(dir, testOptions(Options{SegmentSize: 512}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
	_, err = Open(dir, testOptions(Options{SegmentSize: 512}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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

	if _, err := Open(dir, testOptions(Options{SegmentSize: 512})); err == nil {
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
			st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
				binary.LittleEndian.PutUint64(hdr[:], segMagic)
				binary.LittleEndian.PutUint16(hdr[8:], formatVer)
				hdr[10] = 1
				binary.LittleEndian.PutUint64(hdr[epochOff:], uint64(1)) // wrong epoch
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
			st2, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
	valid, chain, _, err := scan(data[headerLen:], uint64(seq), 0, uint64(seq), nil,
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

	_, err = Open(dir, testOptions(Options{SegmentSize: 512}))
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
	valid, _, _, err := scan(data[headerLen:], uint64(seq), 0, uint64(seq), nil,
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
		st, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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

		st2, err := Open(dir, testOptions(Options{SegmentSize: 512}))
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
