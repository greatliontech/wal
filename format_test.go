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
	"strconv"
	"testing"

	"github.com/zeebo/xxh3"
	"pgregory.net/rapid"
)

// Pins the persisted format byte-for-byte (docs/specs/wal.md §3:
// REQ-wal-endianness, REQ-wal-segment-header, REQ-wal-frame,
// REQ-wal-record-payloads): the expected image is built here by hand in
// little-endian order, independent of the store's encoders, so a byte-order
// or layout change in the codec fails against these literals rather than
// round-tripping invisibly. The magic's little-endian image is the ASCII
// string "GLIONWAL" — a big-endian writer would store "LAWNOILG".
func TestPersistedFormatGoldenBytes(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4096}))
	if err != nil {
		t.Fatal(err)
	}
	ent := Entry{Index: 1, Epoch: 3, Tag: 9, Payload: []byte{0xde, 0xad, 0xbe, 0xef}}
	// Every word distinct and nonzero, and distinct from the revision:
	// the replay leg below can then catch any swapped or misaligned
	// offset in the parser, not just the encoder.
	cell := &Cell{Words: [5]uint64{3, 2, 1, 9, 7}}
	if err := st.Append(42, []Entry{ent}, cell, Durable); err != nil {
		t.Fatal(err)
	}
	// The revision is store-assigned and not surfaced by the read API;
	// the literal below is the first revision of a fresh stream under
	// the current allocation. REQ-wal-revision-assign pins only
	// monotonicity, so an allocation-scheme change legally moves this
	// byte — update the literal, not the contract.
	const rev = 1
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) != 1 {
		t.Fatalf("want exactly one segment, got %v (%v)", segs, err)
	}
	seq, err := strconv.ParseUint(filepath.Base(segs[0][:len(segs[0])-len(".seg")]), 10, 64)
	if err != nil {
		t.Fatalf("segment name seq: %v", err)
	}
	raw, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}

	// Header (64 bytes).
	if got, want := raw[0:8], []byte("GLIONWAL"); !bytes.Equal(got, want) {
		t.Fatalf("magic bytes = %q, want %q", got, want)
	}
	if got, want := raw[8:10], []byte{1, 0}; !bytes.Equal(got, want) {
		t.Fatalf("version bytes = %v, want %v", got, want)
	}
	if raw[10] != 0 {
		t.Fatalf("recycled flag = %d, want 0 (fresh)", raw[10])
	}
	if raw[11] != 0 {
		t.Fatalf("encrypted flag = %d, want 0 (unencrypted)", raw[11])
	}
	if !bytes.Equal(raw[12:16], make([]byte, 4)) {
		t.Fatalf("header pad = %v, want zeros", raw[12:16])
	}
	if !bytes.Equal(raw[16:48], make([]byte, 32)) {
		t.Fatalf("unencrypted wal_id + key_check = %v, want zeros", raw[16:48])
	}
	le64 := func(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }
	le32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	if got, want := raw[48:56], le64(0); !bytes.Equal(got, want) {
		t.Fatalf("seal point bytes = %v, want unsealed %v", got, want)
	}
	if got, want := raw[56:64], le64(seq); !bytes.Equal(got, want) {
		t.Fatalf("header epoch bytes = %v, want seq %d LE %v", got, seq, want)
	}

	// First record: expected payload built by hand.
	// u8 kind=1 append | u64 stream | u8 hasCell=1 | 5×u64 words |
	// u64 revision=1 | u32 count=1 | u64 index | u64 epoch | u8 tag |
	// u32 len | bytes.
	var p []byte
	p = append(p, 1)
	p = append(p, le64(42)...)
	p = append(p, 1)
	p = append(p, le64(3)...)
	p = append(p, le64(2)...)
	p = append(p, le64(1)...)
	p = append(p, le64(9)...) // w3 (lead under the raft mapping)
	p = append(p, le64(7)...) // w4 (lead epoch under the raft mapping)
	p = append(p, le64(rev)...)
	p = append(p, le32(1)...)
	p = append(p, le64(1)...)
	p = append(p, le64(3)...)
	p = append(p, 9)
	p = append(p, le32(4)...)
	p = append(p, 0xde, 0xad, 0xbe, 0xef)

	rec := raw[64:]
	if got, want := rec[0:4], le32(uint32(len(p))); !bytes.Equal(got, want) {
		t.Fatalf("plen bytes = %v, want %v", got, want)
	}
	// Chain root is the header epoch (the seq); digest is XXH3-64 of the
	// payload seeded by it, stored LE.
	if got, want := rec[4:12], le64(xxh3.HashSeed(p, seq)); !bytes.Equal(got, want) {
		t.Fatalf("digest bytes = %v, want %v", got, want)
	}
	if got := rec[12 : 12+len(p)]; !bytes.Equal(got, p) {
		t.Fatalf("record payload =\n%v\nwant\n%v", got, p)
	}
	// End-of-log sentinel: the next frame's plen is zero (the
	// preallocated zeroed tail, REQ-wal-chain).
	if got, want := rec[12+len(p):12+len(p)+4], le32(0); !bytes.Equal(got, want) {
		t.Fatalf("sentinel plen bytes = %v, want %v", got, want)
	}

	// Replay leg: the same golden bytes back through the parser — the
	// recovered cell must carry every word at its offset and the
	// revision from its own slot, not a word's.
	st, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: 4096}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	got, gotRev, ok := st.cl.withRev(42)
	if !ok || got != *cell || gotRev != rev {
		t.Fatalf("replayed cell = (%+v, rev %d, %v), want (%+v, rev %d)", got, gotRev, ok, *cell, rev)
	}
}

// Pins the floor record's persisted layout byte-for-byte
// (REQ-wal-record-payloads kind 2): u8 kind | u64 stream | u64 index
// | u64 epoch | u32 len | bytes meta — the metadata is the recovery
// summary at the floor (REQ-wal-setfloor). Hand-built, independent
// of the encoder, exactly as the append golden above.
func TestFloorRecordGoldenBytes(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4096}))
	if err != nil {
		t.Fatal(err)
	}
	ents := []Entry{
		{Index: 1, Epoch: 3, Tag: 9, Payload: []byte{1}},
		{Index: 2, Epoch: 3, Tag: 9, Payload: []byte{2}},
	}
	if err := st.Append(42, ents, nil, Durable); err != nil {
		t.Fatal(err)
	}
	meta := []byte{0xca, 0xfe}
	if err := st.SetFloor(42, 1, meta); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) != 1 {
		t.Fatalf("want exactly one segment, got %v (%v)", segs, err)
	}
	raw, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	le64 := func(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }
	le32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

	// Walk past the append record's frame to the floor record.
	plen1 := binary.LittleEndian.Uint32(raw[64:])
	rec := raw[64+12+int(plen1):]

	// u8 kind=2 floor | u64 stream | u64 index | u64 epoch | u32 len |
	// bytes meta.
	var p []byte
	p = append(p, 2)
	p = append(p, le64(42)...)
	p = append(p, le64(1)...)
	p = append(p, le64(3)...)
	p = append(p, le32(2)...)
	p = append(p, 0xca, 0xfe)

	if got, want := rec[0:4], le32(uint32(len(p))); !bytes.Equal(got, want) {
		t.Fatalf("floor plen bytes = %v, want %v", got, want)
	}
	// The digest chains from the prior record: seed is the append
	// frame's stored digest.
	prevDigest := binary.LittleEndian.Uint64(raw[64+4:])
	if got, want := rec[4:12], le64(xxh3.HashSeed(p, prevDigest)); !bytes.Equal(got, want) {
		t.Fatalf("floor digest bytes = %v, want %v", got, want)
	}
	if got := rec[12 : 12+len(p)]; !bytes.Equal(got, p) {
		t.Fatalf("floor record payload =\n%v\nwant\n%v", got, p)
	}
}

// REQ-wal-reads & REQ-wal-append: exhaustive bounds and contiguity matrix
// across never-written, populated, compacted, installed-empty, and removed
// streams.
func TestEntriesAndAppendBoundsMatrix(t *testing.T) {
	st, err := Open(context.Background(), testStoreDir(t), testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic, returned normally", name)
			}
		}()
		fn()
	}

	// Caller-local lo > hi ALWAYS panics regardless of stream state.
	for _, pair := range [][2]uint64{{1, 0}, {5, 4}, {math.MaxUint64, 0}, {math.MaxUint64, math.MaxUint64 - 1}} {
		mustPanic(fmt.Sprintf("empty stream lo=%d>hi=%d", pair[0], pair[1]), func() {
			_, _ = st.Entries(1, pair[0], pair[1], math.MaxInt64)
		})
	}

	// Never-written stream (floor=0, last=0): lo == 0 -> ErrCompacted; lo >= 1 -> ErrUnavailable.
	for _, hi := range []uint64{0, 1, 5} {
		if _, err := st.Entries(1, 0, hi, math.MaxInt64); !errors.Is(err, ErrCompacted) {
			t.Fatalf("empty Entries(0, %d) = %v, want ErrCompacted", hi, err)
		}
	}
	for _, pair := range [][2]uint64{{1, 1}, {1, 2}, {5, 10}, {1, math.MaxUint64}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("empty Entries(%d, %d) = %v, want ErrUnavailable", pair[0], pair[1], err)
		}
	}

	// Append index validation: zero index, non-contiguous, duplicate, descending.
	for _, bad := range [][]Entry{
		{ent(0, 1, []byte("zero"))},
		{ent(0, 1, nil), ent(1, 1, nil)},
		{ent(1, 1, nil), ent(3, 1, nil)},
		{ent(1, 1, nil), ent(1, 1, nil)},
		{ent(2, 1, nil), ent(1, 1, nil)},
	} {
		if err := st.Append(1, bad, cellOf(9, 9, 9), Durable); err == nil {
			t.Fatalf("Append(%+v) succeeded, want error", bad)
		}
		if _, ok, err := st.CellOf(1); err != nil || ok {
			t.Fatalf("rejected Append published phantom cell: ok=%v err=%v", ok, err)
		}
	}

	// Populate [1..7] and compact to floor=3.
	var seed []Entry
	for i := uint64(1); i <= 7; i++ {
		seed = append(seed, ent(i, 2, []byte{byte(i)}))
	}
	if err := st.Append(1, seed, cellOf(2, 1, 7), Durable); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := st.SetFloor(1, 3, []byte("m3")); err != nil {
		t.Fatalf("setfloor: %v", err)
	}

	// Compacted bounds (lo <= 3 -> ErrCompacted).
	for _, pair := range [][2]uint64{{0, 0}, {0, 8}, {3, 3}, {3, 5}, {3, 99}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrCompacted) {
			t.Fatalf("compacted Entries(%d, %d) = %v, want ErrCompacted", pair[0], pair[1], err)
		}
	}
	// Valid empty slices above floor up to last+1: [4,4) .. [8,8).
	for _, idx := range []uint64{4, 7, 8} {
		got, err := st.Entries(1, idx, idx, math.MaxInt64)
		if err != nil || len(got) != 0 {
			t.Fatalf("empty range Entries(%d, %d) = (%d, %v), want (0, nil)", idx, idx, len(got), err)
		}
	}
	// Past last+1 -> ErrUnavailable (never panics).
	for _, pair := range [][2]uint64{{4, 9}, {8, 9}, {9, 9}, {4, math.MaxUint64}, {math.MaxUint64, math.MaxUint64}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("past-last Entries(%d, %d) = %v, want ErrUnavailable", pair[0], pair[1], err)
		}
	}

	// Installed empty stream (floor=20, last=20).
	if err := st.Install(1, 20, 5, []byte("snap20")); err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := st.Entries(1, 20, 21, math.MaxInt64); !errors.Is(err, ErrCompacted) {
		t.Fatalf("installed floor Entries(20, 21) = %v, want ErrCompacted", err)
	}
	for _, pair := range [][2]uint64{{21, 21}, {21, 22}, {25, 30}} {
		if _, err := st.Entries(1, pair[0], pair[1], math.MaxInt64); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("installed empty Entries(%d, %d) = %v, want ErrUnavailable", pair[0], pair[1], err)
		}
	}
}

// REQ-wal-record-size: exact framing ceiling across Append, AppendAsync,
// SetFloor, and Install, unencrypted and encrypted, with and without Cell,
// on both fresh and partially-filled segments, plus u32 overflow bounds.
func TestRecordTooLargeBoundaries(t *testing.T) {
	// 1. Pure wire-length arithmetic at u32 frame ceiling without 4 GiB allocs.
	const maxBody = int64(math.MaxUint32)
	if wl, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen), false); !ok || wl != maxFrameWireLen {
		t.Fatalf("exact max unencrypted floorWireLen = (%d, %v), want (%d, true)", wl, ok, maxFrameWireLen)
	}
	if _, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen)+1, false); ok {
		t.Fatal("floorWireLen accepted payload exceeding math.MaxUint32")
	}
	if wl, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen-xaesOverhead), true); !ok || wl != maxFrameWireLen {
		t.Fatalf("exact max encrypted floorWireLen = (%d, %v), want (%d, true)", wl, ok, maxFrameWireLen)
	}
	if _, ok := floorWireLen(int(maxBody-floorPayloadHeaderLen-xaesOverhead)+1, true); ok {
		t.Fatal("encrypted floorWireLen accepted ciphertext exceeding math.MaxUint32")
	}

	// 2. End-to-end Store boundary matrix on SegmentSize = 1024 (maxWire = 960).
	const segSize = 1024
	const maxWire = segSize - headerLen // 960

	for _, enc := range []struct {
		name string
		key  []byte
		over int
	}{
		{name: "plain", key: nil, over: 0},
		{name: "encrypted", key: testEncKey(0x77), over: xaesOverhead},
	} {
		for _, withCell := range []bool{false, true} {
			cellExtra := 0
			var cell *Cell
			if withCell {
				cellExtra = cellBlockLen
				cell = &Cell{Words: [5]uint64{10, 20, 30, 40, 50}}
			}
			t.Run(fmt.Sprintf("%s/cell=%v", enc.name, withCell), func(t *testing.T) {
				dir := testStoreDir(t)
				st, err := Open(context.Background(), dir, testOptions(Options{
					SegmentSize:   segSize,
					EncryptionKey: enc.key,
				}))
				if err != nil {
					t.Fatalf("open: %v", err)
				}

				// Seed a small entry + initial cell so s.size > headerLen: an
				// oversized rejection MUST NOT rotate the partially-filled segment
				// or overwrite the committed cell!
				seedCell := &Cell{Words: [5]uint64{1, 1, 1, 1, 1}}
				if err := st.Append(1, []Entry{ent(1, 1, []byte("seed"))}, seedCell, Durable); err != nil {
					t.Fatalf("seed: %v", err)
				}
				rotBefore := st.Metrics().Rotations
				revBefore := st.cl.entries[1].nextRev

				// Exact single-entry payload budget:
				// maxWire - (12 frame + 14 appendHdr + cellExtra + 21 entHdr + enc.over)
				exactAppendPayload := maxWire - (recHdrLen + appendPayloadHeaderLen + cellExtra + entHeaderLen + enc.over)

				// +1 byte over budget -> ErrRecordTooLarge on both Append and AppendAsync.
				badCell := &Cell{Words: [5]uint64{99, 99, 99, 99, 99}}
				useBadCell := cell
				if withCell {
					useBadCell = badCell
				}
				if err := st.Append(1, []Entry{ent(2, 1, make([]byte, exactAppendPayload+1))}, useBadCell, Durable); !errors.Is(err, ErrRecordTooLarge) {
					t.Fatalf("Append(+1B) = %v, want ErrRecordTooLarge", err)
				}
				if _, done, err := st.AppendAsync(1, []Entry{ent(2, 1, make([]byte, exactAppendPayload+1))}, useBadCell, Durable); !errors.Is(err, ErrRecordTooLarge) || done != nil {
					t.Fatalf("AppendAsync(+1B) = (done=%v, err=%v), want (nil, ErrRecordTooLarge)", done, err)
				}
				if st.Poisoned() {
					t.Fatal("ErrRecordTooLarge poisoned the store")
				}
				if gotRot := st.Metrics().Rotations; gotRot != rotBefore {
					t.Fatalf("ErrRecordTooLarge rotated segment: %d -> %d", rotBefore, gotRot)
				}
				if gotRev := st.cl.entries[1].nextRev; gotRev != revBefore {
					t.Fatalf("ErrRecordTooLarge advanced cell nextRev: %d -> %d", revBefore, gotRev)
				}
				if gotCell, ok, err := st.CellOf(1); err != nil || !ok || gotCell != *seedCell {
					t.Fatalf("CellOf after rejection = (%+v, %v, %v), want %+v", gotCell, ok, err, *seedCell)
				}

				// Exact budget -> rotates cleanly into a fresh segment and fills it to SegmentSize!
				exactBytes := bytes.Repeat([]byte{0xab}, exactAppendPayload)
				if err := st.Append(1, []Entry{ent(2, 1, exactBytes)}, cell, Durable); err != nil {
					t.Fatalf("Append(exact=%d) failed: %v", exactAppendPayload, err)
				}

				// SetFloor & Install exact vs +1B meta ceiling:
				// maxWire - (12 frame + 29 floorHdr + enc.over)
				exactMetaLen := maxWire - (recHdrLen + floorPayloadHeaderLen + enc.over)
				if err := st.SetFloor(1, 1, make([]byte, exactMetaLen+1)); !errors.Is(err, ErrRecordTooLarge) {
					t.Fatalf("SetFloor(+1B) = %v, want ErrRecordTooLarge", err)
				}
				if first, _ := st.First(1); first != 1 {
					t.Fatalf("rejected SetFloor advanced First to %d", first)
				}
				if err := st.SetFloor(1, 1, bytes.Repeat([]byte{0xcd}, exactMetaLen)); err != nil {
					t.Fatalf("SetFloor(exact=%d) failed: %v", exactMetaLen, err)
				}

				if err := st.Install(2, 10, 2, make([]byte, exactMetaLen+1)); !errors.Is(err, ErrRecordTooLarge) {
					t.Fatalf("Install(+1B) = %v, want ErrRecordTooLarge", err)
				}
				if last2, _ := st.Last(2); last2 != 0 {
					t.Fatalf("rejected Install mutated stream 2 Last=%d", last2)
				}
				if err := st.Install(2, 10, 2, bytes.Repeat([]byte{0xef}, exactMetaLen)); err != nil {
					t.Fatalf("Install(exact=%d) failed: %v", exactMetaLen, err)
				}

				// Verify no .seg file exceeded SegmentSize (REQ-wal-prealloc),
				// Scrub passes clean, and Open replays every exact-ceiling record.
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				for _, sp := range segs {
					fi, serr := os.Stat(sp)
					if serr != nil {
						t.Fatal(serr)
					}
					if fi.Size() != segSize {
						t.Fatalf("segment %s size = %d, want exact preallocated %d", sp, fi.Size(), segSize)
					}
				}
				if rep, serr := st.Scrub(context.Background()); serr != nil || len(rep.Findings) != 0 {
					t.Fatalf("Scrub = (%+v, %v)", rep, serr)
				}
				if err := st.Close(); err != nil {
					t.Fatalf("close: %v", err)
				}
				st2, err := Open(context.Background(), dir, testOptions(Options{
					SegmentSize:   segSize,
					CacheBytes:    -1,
					EncryptionKey: enc.key,
				}))
				if err != nil {
					t.Fatalf("reopen: %v", err)
				}
				defer func() { _ = st2.Close() }()
				ents, err := st2.Entries(1, 2, 3, math.MaxInt64)
				if err != nil || len(ents) != 1 || !bytes.Equal(ents[0].Payload, exactBytes) {
					t.Fatalf("reopened exact entry mismatch: err=%v len=%d", err, len(ents))
				}
				fm, ok, err := st2.FloorMeta(2)
				if err != nil || !ok || len(fm) != exactMetaLen {
					t.Fatalf("reopened exact Install meta len=%d ok=%v err=%v, want %d", len(fm), ok, err, exactMetaLen)
				}
			})
		}
	}
}

// REQ-wal-append & REQ-wal-install: entry and install indices are bounded to
// [1, math.MaxUint64), preventing uint64 wraparound to 0 in First, Entries,
// cold provider planning, and post-replay validate().
func TestMaxUint64IndexRejected(t *testing.T) {
	dir := testStoreDir(t)
	opts := testOptions(Options{
		SegmentSize: 4 << 10,
		CacheBytes:  -1,
	})
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	// Install at math.MaxUint64 must be rejected without mutating state.
	if err := st.Install(1, math.MaxUint64, 1, []byte("bad")); err == nil {
		t.Fatal("Install(math.MaxUint64) succeeded, want rejection")
	}
	if first, _ := st.First(1); first != 1 {
		t.Fatalf("First(1) after rejected Install = %d, want 1", first)
	}

	// Install at math.MaxUint64-2 and Append at math.MaxUint64-1 are at the
	// legal upper bound and must work across cold Epoch, Entries, and reopen.
	if err := st.Install(1, math.MaxUint64-2, 4, []byte("ok-meta")); err != nil {
		t.Fatalf("Install(MaxUint64-2): %v", err)
	}
	if err := st.Append(1, []Entry{{Index: math.MaxUint64 - 1, Epoch: 5, Payload: []byte("max-legal")}}, nil, Durable); err != nil {
		t.Fatalf("Append(MaxUint64-1): %v", err)
	}

	// Single-entry and multi-entry appends ending at math.MaxUint64 must fail.
	if err := st.Append(1, []Entry{{Index: math.MaxUint64, Epoch: 5}}, nil, Durable); err == nil {
		t.Fatal("Append(MaxUint64) succeeded, want rejection")
	}
	if err := st.Append(1, []Entry{
		{Index: math.MaxUint64 - 1, Epoch: 6},
		{Index: math.MaxUint64, Epoch: 6},
	}, nil, Durable); err == nil {
		t.Fatal("Append([MaxUint64-1, MaxUint64]) succeeded, want rejection")
	}
	if _, done, err := st.AppendAsync(1, []Entry{{Index: math.MaxUint64, Epoch: 5}}, nil, Durable); err == nil || done != nil {
		t.Fatalf("AppendAsync(MaxUint64) = (done=%v, err=%v), want rejection", done, err)
	}

	if ep, err := st.Epoch(1, math.MaxUint64-1); err != nil || ep != 5 {
		t.Fatalf("cold Epoch(MaxUint64-1) = (%d, %v), want (5, nil)", ep, err)
	}
	ents, err := st.Entries(1, math.MaxUint64-1, math.MaxUint64, math.MaxInt64)
	if err != nil || len(ents) != 1 || string(ents[0].Payload) != "max-legal" {
		t.Fatalf("cold Entries(MaxUint64-1, MaxUint64) = (%+v, %v)", ents, err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("reopen validate failed at MaxUint64-1: %v", err)
	}
	defer func() { _ = st2.Close() }()
	ents2, err := st2.Entries(1, math.MaxUint64-1, math.MaxUint64, math.MaxInt64)
	if err != nil || len(ents2) != 1 || string(ents2[0].Payload) != "max-legal" {
		t.Fatalf("reopened Entries(MaxUint64-1, MaxUint64) = (%+v, %v)", ents2, err)
	}
}

// REQ-wal-chain & REQ-wal-frame: scatter-gather frame construction
// (buildAppendIovs + sealVectoredFrame over xxh3.Hasher) produces bit-exact
// wire bytes and chained XXH3 digests matching contiguous appendPayload +
// sealFrame across all seed transitions, cell states, entry counts, and XXH3
// block-size regimes.
func TestPropVectoredFrameAndHasherBitExactParity(t *testing.T) {
	var sharedHasher xxh3.Hasher
	rapid.Check(t, func(rt *rapid.T) {
		seed := rapid.SampledFrom([]uint64{
			0,
			1,
			^uint64(0),
			rapid.Uint64().Draw(rt, "randSeed"),
		}).Draw(rt, "seed")
		stream := rapid.Uint64Range(1, 1000).Draw(rt, "stream")
		hasCell := rapid.Bool().Draw(rt, "hasCell")
		var cell *Cell
		var rev uint64
		if hasCell {
			c := Cell{Words: [5]uint64{
				rapid.Uint64().Draw(rt, "w0"),
				rapid.Uint64().Draw(rt, "w1"),
				rapid.Uint64().Draw(rt, "w2"),
				rapid.Uint64().Draw(rt, "w3"),
				rapid.Uint64().Draw(rt, "w4"),
			}}
			cell = &c
			rev = rapid.Uint64Range(1, 1<<32).Draw(rt, "rev")
		}
		nEnts := rapid.IntRange(0, 48).Draw(rt, "nEnts")
		firstIdx := rapid.Uint64Range(1, 10000).Draw(rt, "firstIdx")
		ents := make([]Entry, nEnts)
		for i := 0; i < nEnts; i++ {
			plen := rapid.SampledFrom([]int{
				0, 1, 7, 16, 17, 63, 64, 128, 129, 239, 240, 241,
				512, 1023, 1024, 1025, 1087, 1088, 1089, 2048, 4097,
			}).Draw(rt, fmt.Sprintf("plen-%d", i))
			var pl []byte
			if plen > 0 {
				pl = make([]byte, plen)
				fillByte := byte(rapid.Uint8().Draw(rt, fmt.Sprintf("fill-%d", i)))
				for k := range pl {
					pl[k] = fillByte ^ byte(k*31+i)
				}
			}
			ents[i] = Entry{
				Index:   firstIdx + uint64(i),
				Epoch:   rapid.Uint64Range(1, 100).Draw(rt, fmt.Sprintf("ep-%d", i)),
				Tag:     rapid.Uint8().Draw(rt, fmt.Sprintf("tag-%d", i)),
				Payload: pl,
			}
		}

		wireLen, ok := appendWireLen(ents, cell != nil, false)
		if !ok {
			rt.Fatalf("appendWireLen failed unexpectedly")
		}
		wantBuf := appendPayload(make([]byte, recHdrLen, wireLen), stream, ents, cell, rev)
		wantBuf, wantD := sealFrame(wantBuf, 0, seed)

		hdrBuf := make([]byte, 0, appendHeaderOnlyLen(len(ents), cell != nil))
		iovs := buildAppendIovs(hdrBuf, nil, stream, ents, cell, rev)
		for k, b := range iovs {
			if len(b) == 0 {
				rt.Fatalf("iovs[%d] is empty", k)
			}
		}
		gotD := sealVectoredFrame(&sharedHasher, iovs, int(wireLen)-recHdrLen, seed)
		if gotD != wantD {
			rt.Fatalf("digest mismatch: got %#x, want %#x (seed=%#x nEnts=%d)", gotD, wantD, seed, nEnts)
		}
		gotBuf := bytes.Join(iovs, nil)
		if !bytes.Equal(gotBuf, wantBuf) {
			rt.Fatalf("framed wire mismatch: len got=%d want=%d", len(gotBuf), len(wantBuf))
		}
	})
}
