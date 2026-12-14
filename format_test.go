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
	"sort"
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

	// Header (80 bytes, Format v2).
	if got, want := raw[0:8], []byte("GLIONWAL"); !bytes.Equal(got, want) {
		t.Fatalf("magic bytes = %q, want %q", got, want)
	}
	if got, want := raw[8:10], []byte{2, 0}; !bytes.Equal(got, want) {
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
	chainSeedBytes := raw[56:64]
	if got, want := raw[64:72], le64(4096); !bytes.Equal(got, want) {
		t.Fatalf("header segment_size bytes = %v, want 4096 LE %v", got, want)
	}
	if got, want := raw[72:80], le64(seq); !bytes.Equal(got, want) {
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

	rec := raw[80:]
	if got, want := rec[0:4], le32(uint32(len(p))); !bytes.Equal(got, want) {
		t.Fatalf("plen bytes = %v, want %v", got, want)
	}
	// Chain root is XXH3-64(le64(chain_seed) || le64(epoch)); digest is
	// XXH3-64 of the payload seeded by that root, stored LE.
	var rootIn []byte
	rootIn = append(rootIn, chainSeedBytes...)
	rootIn = append(rootIn, le64(seq)...)
	rootSeed := xxh3.Hash(rootIn)
	if got, want := rec[4:12], le64(xxh3.HashSeed(p, rootSeed)); !bytes.Equal(got, want) {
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
	plen1 := binary.LittleEndian.Uint32(raw[80:])
	rec := raw[80+12+int(plen1):]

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
	prevDigest := binary.LittleEndian.Uint64(raw[80+4:])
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

	// 2. End-to-end Store boundary matrix on SegmentSize = 1024 (maxWire = 944).
	const segSize = 1024
	const maxWire = segSize - headerLen // 944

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

// REQ-wal-frame, REQ-wal-chain, REQ-wal-previous-life: verbatim payload bytes
// copied from another WAL at the same segment seq and record prefix cannot
// resurrect as a valid control record after .pool recycling, across both
// clean-close and torn-adoption length-completion shapes — paired with a
// deterministic-seed control proving the exact frame-alignment geometry.
func TestCrossWALCopiedFrameCannotResurrectAfterRecycle(t *testing.T) {
	ctx := context.Background()
	leadEnt := ent(3, 1, []byte("shared-prefix"))
	leadWire, ok := appendWireLen([]Entry{leadEnt}, false, false)
	if !ok {
		t.Fatal("appendWireLen failed")
	}
	stopOff := int(headerLen + leadWire)

	// Build donor store B through segment 3 with leadEnt + Remove(1) tombstone
	// sitting at exact file offset stopOff inside 0000000000000003.seg.
	donorDir := testStoreDir(t)
	donor, err := Open(ctx, donorDir, testOptions(Options{SegmentSize: MinSegmentSize, PoolDepth: -1}))
	if err != nil {
		t.Fatal(err)
	}
	// Fill seg 1 and rotate to seg 2, then seg 3.
	if err := donor.Append(1, []Entry{ent(1, 1, make([]byte, 100))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := donor.Append(1, []Entry{ent(2, 1, make([]byte, 100))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := donor.Append(1, []Entry{leadEnt}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := donor.Remove(1); err != nil {
		t.Fatal(err)
	}
	if err := donor.Close(); err != nil {
		t.Fatal(err)
	}
	donorSeg3, err := os.ReadFile(filepath.Join(donorDir, "0000000000000003.seg"))
	if err != nil {
		t.Fatal(err)
	}
	donorSeed := binary.LittleEndian.Uint64(donorSeg3[chainSeedOff:segSizeOff])
	tombLen := int(controlWireLen(false)) // 21 bytes
	copiedTombFrame := bytes.Clone(donorSeg3[stopOff : stopOff+tombLen])
	if gotPlen := binary.LittleEndian.Uint32(copiedTombFrame[:4]); gotPlen != 9 {
		t.Fatalf("donor tombstone plen = %d, want 9", gotPlen)
	}

	for _, tc := range []struct {
		name         string
		tornLength4B bool
	}{
		{name: "clean-close-full-frame", tornLength4B: false},
		{name: "torn-adoption-4byte-length", tornLength4B: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// In seg 1 of target store A, append(1, [ent(1, 1, payload)]) starts
			// payload bytes at headerLen + recHdrLen + appendPayloadHeaderLen + entHeaderLen = 80 + 12 + 14 + 21 = 127.
			const payFileOff = headerLen + recHdrLen + appendPayloadHeaderLen + entHeaderLen
			if stopOff < payFileOff {
				t.Fatalf("stopOff %d < payFileOff %d", stopOff, payFileOff)
			}
			pad := stopOff - payFileOff
			var poisonPayload []byte
			if !tc.tornLength4B {
				poisonPayload = make([]byte, pad+len(copiedTombFrame))
				copy(poisonPayload[pad:], copiedTombFrame)
			} else {
				// Omit the 4-byte plen word in seg 1's payload; plant only
				// [digest || body] at stopOff+4, then simulate a 4-byte torn
				// write of uint32(9) at stopOff!
				poisonPayload = make([]byte, pad+4+len(copiedTombFrame)-4)
				copy(poisonPayload[pad+4:], copiedTombFrame[4:])
			}

			targetDir := testStoreDir(t)
			st, err := Open(ctx, targetDir, testOptions(Options{SegmentSize: MinSegmentSize, PoolDepth: 1}))
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Append(1, []Entry{ent(1, 1, poisonPayload)}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			// Rotate to seg 2 (leaving room for the 41B floor record in seg 2!)
			// and compact stream 1 through index 2 so seg 1 enters .pool.
			if err := st.Append(1, []Entry{ent(2, 1, make([]byte, 60))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.SetFloor(1, 2, nil); err != nil {
				t.Fatal(err)
			}
			if gotPool := st.Metrics().PoolDepth; gotPool != 1 {
				t.Fatalf("PoolDepth = %d, want 1", gotPool)
			}
			// Next append rotates seg 2 -> seg 3 by recycling 1.pool WITHOUT zeroing,
			// writing leadEnt so seg 3's valid chain stops at exact offset stopOff!
			if err := st.Append(1, []Entry{leadEnt}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}

			seg3Path := filepath.Join(targetDir, "0000000000000003.seg")
			raw3, err := os.ReadFile(seg3Path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.tornLength4B {
				binary.LittleEndian.PutUint32(raw3[stopOff:stopOff+4], 9)
				if err := os.WriteFile(seg3Path, raw3, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(raw3[stopOff:stopOff+tombLen], copiedTombFrame) {
				t.Fatalf("recycled tail at %d did not align with donor tombstone frame", stopOff)
			}

			// Under Format v2's per-life CSPRNG chain_seed, both Inspect and Open
			// must reject the recycled bytes at stopOff and keep stream 1 alive at Last=3.
			sum, err := Inspect(ctx, targetDir, Options{})
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if s1, ok := sum.Streams[1]; !ok || s1.Last != 3 {
				t.Fatalf("Inspect resurrected donor tombstone: Streams=%+v, want stream 1 Last=3", sum.Streams)
			}

			controlDir := testStoreDir(t)
			copyDirContents(t, targetDir, controlDir)

			stReopen, err := Open(ctx, targetDir, testOptions(Options{}))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			gotLast, err := stReopen.Last(1)
			_ = stReopen.Close()
			if err != nil || gotLast != 3 {
				t.Fatalf("reopened Last(1) = (%d, %v), want (3, nil)", gotLast, err)
			}

			// Causal control: overwrite controlDir's seg 3 chain_seed with donorSeed
			// and rehash only the first record [headerLen:stopOff] under donorSeed.
			// That reproduces Format v1's deterministic-seed collision and proves the
			// planted tombstone at stopOff immediately erases stream 1!
			ctrlSeg3Path := filepath.Join(controlDir, "0000000000000003.seg")
			ctrlRaw, err := os.ReadFile(ctrlSeg3Path)
			if err != nil {
				t.Fatal(err)
			}
			binary.LittleEndian.PutUint64(ctrlRaw[chainSeedOff:segSizeOff], donorSeed)
			d0 := xxh3.HashSeed(ctrlRaw[headerLen+recHdrLen:stopOff], initialChainSeed(donorSeed, 3))
			binary.LittleEndian.PutUint64(ctrlRaw[headerLen+4:headerLen+12], d0)
			if err := os.WriteFile(ctrlSeg3Path, ctrlRaw, 0o644); err != nil {
				t.Fatal(err)
			}
			ctrlSum, err := Inspect(ctx, controlDir, Options{})
			if err != nil {
				t.Fatalf("causal control Inspect: %v", err)
			}
			if _, ok := ctrlSum.Streams[1]; ok {
				t.Fatalf("causal control failed to trigger tombstone at offset %d: %+v", stopOff, ctrlSum.Streams)
			}
		})
	}
}

// REQ-wal-frame & REQ-wal-segment-header: the initial chain root binds BOTH
// the per-life CSPRNG chain_seed and the segment epoch so neither mutating
// chain_seed nor relocating an unencrypted segment to a new seq with a patched
// epoch header can verify existing frames.
func TestInitialChainSeedBindsBothRandomSeedAndEpochProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		seq := rapid.IntRange(1, 1<<20).Draw(rt, "seq")
		altSeq := seq + rapid.IntRange(1, 1000).Draw(rt, "seqDelta")
		cSeed := rapid.Uint64().Draw(rt, "chainSeed")
		seedDelta := rapid.Uint64Range(1, math.MaxUint64).Draw(rt, "seedDelta")
		payBytes := rapid.SliceOfN(rapid.Byte(), 1, 64).Draw(rt, "payload")

		const segSz int64 = 512
		img := make([]byte, segSz)
		var hdr [headerLen]byte
		encodeSegmentHeader(&hdr, false, nil, cSeed, segSz, uint64(seq))
		copy(img, hdr[:])

		recPay := appendPayload(nil, 1, []Entry{ent(1, 1, payBytes)}, nil, 0)
		frame := append(make([]byte, recHdrLen), recPay...)
		frame, _ = sealFrame(frame, 0, initialChainSeed(cSeed, uint64(seq)))
		copy(img[headerLen:], frame)
		sealPt := uint64(headerLen + len(frame))
		binary.LittleEndian.PutUint64(img[sealOff:chainSeedOff], sealPt)

		// Positive control: valid (chainSeed, seq) verifies cleanly.
		var scratch []byte
		valid, err := walkSealed(context.Background(), memReadFS{data: img}, segName(seq), seq, segSz, nil, &scratch, nil, nil, nil, nil, nil)
		if err != nil || valid != len(frame) {
			rt.Fatalf("positive walkSealed = (%d, %v), want (%d, nil)", valid, err, len(frame))
		}

		// Negative control 1: changed chain_seed under same epoch fails chain verification.
		mutSeed := bytes.Clone(img)
		binary.LittleEndian.PutUint64(mutSeed[chainSeedOff:segSizeOff], cSeed^seedDelta)
		if _, err := walkSealed(context.Background(), memReadFS{data: mutSeed}, segName(seq), seq, segSz, nil, &scratch, nil, nil, nil, nil, nil); !errors.Is(err, ErrCorrupt) {
			rt.Fatalf("walkSealed accepted mutated chain_seed: %v", err)
		}
		mf1 := &memReadFile{r: bytes.NewReader(mutSeed)}
		v1, _, _, torn1, err1 := scanFinal(context.Background(), mf1, uint64(seq), initialChainSeed(cSeed^seedDelta, uint64(seq)), nil, bytes.Clone(mutSeed[headerLen:]), true,
			func(appendRec, int64, uint64, uint64) error { return nil }, nil, nil, nil, nil)
		if err1 != nil || v1 != 0 || !torn1 {
			rt.Fatalf("scanFinal mutated chain_seed = (v=%d, torn=%v, err=%v), want (0, true, nil)", v1, torn1, err1)
		}

		// Negative control 2: segment relocated to altSeq with patched epoch but
		// identical chain_seed fails chain verification.
		reloc := bytes.Clone(img)
		binary.LittleEndian.PutUint64(reloc[epochOff:headerLen], uint64(altSeq))
		if _, err := walkSealed(context.Background(), memReadFS{data: reloc}, segName(altSeq), altSeq, segSz, nil, &scratch, nil, nil, nil, nil, nil); !errors.Is(err, ErrCorrupt) {
			rt.Fatalf("walkSealed accepted relocated segment with identical chain_seed: %v", err)
		}
		mf2 := &memReadFile{r: bytes.NewReader(reloc)}
		v2, _, _, torn2, err2 := scanFinal(context.Background(), mf2, uint64(altSeq), initialChainSeed(cSeed, uint64(altSeq)), nil, bytes.Clone(reloc[headerLen:]), true,
			func(appendRec, int64, uint64, uint64) error { return nil }, nil, nil, nil, nil)
		if err2 != nil || v2 != 0 || !torn2 {
			rt.Fatalf("scanFinal relocated epoch = (v=%d, torn=%v, err=%v), want (0, true, nil)", v2, torn2, err2)
		}
	})
}

// REQ-wal-newer-version-refusal & REQ-wal-residue-discard: any >=10-byte
// segment carrying segMagic and a nonzero version != formatVer (v=1 older
// format and v>=3 newer formats alike, including 10..79-byte short headers and
// 64-byte v1 headers) refuses Open and Inspect with ErrCorrupt at any position
// without deleting the segment, stale spares, or pool files, whereas version 0
// or <10-byte prefixes in final position discard as rotation residue.
func TestFormatVersionRefusalAndShortHeaderProperty(t *testing.T) {
	ctx := context.Background()
	rapid.Check(t, func(rt *rapid.T) {
		ver := rapid.SampledFrom([]uint16{
			0,
			1, // legacy Format v1
			3,
			uint16(rapid.Uint16Range(4, 65535).Draw(rt, "highVer")),
		}).Draw(rt, "ver")
		fileLen := rapid.SampledFrom([]int{
			0, 4, 8, 9, 10, 11, 64, 79, 80, int(MinSegmentSize),
		}).Draw(rt, "fileLen")
		hasSealedPrefix := rapid.Bool().Draw(rt, "hasSealedPrefix")
		targetSealed := hasSealedPrefix && rapid.Bool().Draw(rt, "targetSealed")

		dir := testStoreDir(t)
		defer os.RemoveAll(dir)
		if hasSealedPrefix {
			st, err := Open(ctx, dir, testOptions(Options{SegmentSize: MinSegmentSize}))
			if err != nil {
				rt.Fatal(err)
			}
			for i := uint64(1); i <= 4; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 64))}, nil, Durable); err != nil {
					rt.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				rt.Fatal(err)
			}
		}

		raw := make([]byte, fileLen)
		var full [headerLen]byte
		binary.LittleEndian.PutUint64(full[0:8], segMagic)
		binary.LittleEndian.PutUint16(full[8:10], ver)
		binary.LittleEndian.PutUint64(full[segSizeOff:epochOff], uint64(MinSegmentSize))
		targetPath := filepath.Join(dir, "0000000000000001.seg")
		targetSeq := 1
		if hasSealedPrefix {
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			if targetSealed {
				targetPath = segs[0]
				targetSeq, _ = parseCanonicalSeqFile(targetPath, ".seg")
			} else {
				stampSeal(t, segs[len(segs)-1])
				lastSeq, _ := parseCanonicalSeqFile(segs[len(segs)-1], ".seg")
				targetSeq = lastSeq + 1
				targetPath = filepath.Join(dir, segName(targetSeq))
			}
		}
		binary.LittleEndian.PutUint64(full[epochOff:headerLen], uint64(targetSeq))
		copy(raw, full[:min(fileLen, headerLen)])
		if err := os.WriteFile(targetPath, raw, 0o644); err != nil {
			rt.Fatal(err)
		}
		sparePath := filepath.Join(dir, "00000001.spare")
		if err := os.WriteFile(sparePath, []byte("spare"), 0o644); err != nil {
			rt.Fatal(err)
		}

		wantRefuse := targetSealed || (fileLen >= minVerHdrLen && ver != 0)
		beforeInspect := snapshotDirBytes(t, dir)

		sum, ierr := Inspect(ctx, dir, Options{})
		if wantRefuse {
			if !errors.Is(ierr, ErrCorrupt) {
				rt.Fatalf("Inspect(ver=%d, len=%d, sealed=%v) = %v, want ErrCorrupt", ver, fileLen, targetSealed, ierr)
			}
			assertDirBytesUnchanged(t, dir, beforeInspect)
			// Pre-seed LOCK before Open so Windows TryLock's LOCK creation does
			// not mask verification that Open leaves all segments/spares untouched.
			lockPath := filepath.Join(dir, "LOCK")
			if _, lerr := os.Stat(lockPath); os.IsNotExist(lerr) {
				if werr := os.WriteFile(lockPath, nil, 0o644); werr != nil {
					rt.Fatal(werr)
				}
			}
			beforeOpen := snapshotDirBytes(t, dir)
			st, oerr := Open(ctx, dir, testOptions(Options{}))
			if st != nil {
				_ = st.Close()
			}
			if !errors.Is(oerr, ErrCorrupt) {
				rt.Fatalf("Open(ver=%d, len=%d, sealed=%v) = %v, want ErrCorrupt", ver, fileLen, targetSealed, oerr)
			}
			assertDirBytesUnchanged(t, dir, beforeOpen)
			return
		}

		if ierr != nil || !sum.TornTail {
			rt.Fatalf("Inspect final residue(ver=%d, len=%d) = (%+v, %v), want TornTail=true", ver, fileLen, sum, ierr)
		}
		st, oerr := Open(ctx, dir, testOptions(Options{SegmentSize: MinSegmentSize}))
		if oerr != nil {
			rt.Fatalf("Open final residue(ver=%d, len=%d) failed: %v", ver, fileLen, oerr)
		}
		_ = st.Close()
	})
}

// REQ-wal-config-scale-free & REQ-wal-corruption-refusal: Options.SegmentSize == 0
// inherits a surviving store's persisted segment_size across reopens, rotations,
// and pin refreshes; explicit mismatches refuse upfront with ErrSegmentSizeMismatch
// and zero file mutations; and corrupt/conflicting segment_size declarations,
// physical over-length files, and wrong keys take precedence over mismatch.
func TestSegmentSizePersistenceMismatchAndPrecedence(t *testing.T) {
	ctx := context.Background()

	// 1. Reopen inheritance (SegmentSize=0) preserves 1024B geometry across
	// pin refresh of 300B Install metadata, whereas 256B or 2048B refuses upfront
	// with zero directory mutations.
	dir := testStoreDir(t)
	st, err := Open(ctx, dir, testOptions(Options{SegmentSize: 1024}))
	if err != nil {
		t.Fatal(err)
	}
	bigMeta := bytes.Repeat([]byte("M"), 300)
	if err := st.Install(1, 5, 1, bigMeta); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 6; i++ {
		if err := st.Append(2, []Entry{ent(i, 1, make([]byte, 220))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Plant a stale spare, a trailing residue .seg, and an excess .pool file to
	// prove ErrSegmentSizeMismatch performs ZERO cleanup or adoption writes!
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	lastSeq, _ := parseCanonicalSeqFile(segs[len(segs)-1], ".seg")
	stampSeal(t, segs[len(segs)-1])
	if err := os.WriteFile(filepath.Join(dir, segName(lastSeq+1)), make([]byte, 1024), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "00000001.spare"), []byte("keep-spare"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%016d.pool", lastSeq+2)), make([]byte, 512), 0o644); err != nil {
		t.Fatal(err)
	}
	beforeMismatch := snapshotDirBytes(t, dir)

	for _, badReq := range []int64{MinSegmentSize, 512, 2048} {
		if _, err := Inspect(ctx, dir, Options{SegmentSize: badReq}); !errors.Is(err, ErrSegmentSizeMismatch) || errors.Is(err, ErrCorrupt) {
			t.Fatalf("Inspect(SegmentSize=%d) = %v, want ErrSegmentSizeMismatch", badReq, err)
		}
		sBad, oerr := Open(ctx, dir, testOptions(Options{SegmentSize: badReq, PoolDepth: -1}))
		if sBad != nil {
			_ = sBad.Close()
		}
		if !errors.Is(oerr, ErrSegmentSizeMismatch) || errors.Is(oerr, ErrCorrupt) {
			t.Fatalf("Open(SegmentSize=%d) = %v, want ErrSegmentSizeMismatch", badReq, oerr)
		}
		assertDirBytesUnchanged(t, dir, beforeMismatch)
	}

	// Now reopen with SegmentSize: 0 -> inherits 1024, discards residue and
	// wrong-sized 512B pool, compacts stream 2, and refreshes stream 1's 300B
	// install metadata cleanly!
	stInh, err := Open(ctx, dir, testOptions(Options{}))
	if err != nil {
		t.Fatalf("Open(SegmentSize=0 inherit): %v", err)
	}
	if stInh.seg.maxSize != 1024 {
		t.Fatalf("inherited maxSize = %d, want 1024", stInh.seg.maxSize)
	}
	if err := stInh.SetFloor(2, 6, []byte("f6")); err != nil {
		t.Fatalf("SetFloor triggering 300B install pin refresh under inherited size: %v", err)
	}
	gotMeta, ok, err := stInh.FloorMeta(1)
	if err != nil || !ok || !bytes.Equal(gotMeta, bigMeta) {
		t.Fatalf("FloorMeta(1) = (%dB, %v, %v), want 300B", len(gotMeta), ok, err)
	}
	if err := stInh.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. Directory with ONLY residue .seg and old-sized .pool establishes new
	// requested SegmentSize without inheriting from discarded/inert files.
	inertDir := testStoreDir(t)
	if err := os.WriteFile(filepath.Join(inertDir, "0000000000000004.pool"), make([]byte, 512), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inertDir, "0000000000000005.seg"), make([]byte, 512), 0o644); err != nil {
		t.Fatal(err)
	}
	stFresh, err := Open(ctx, inertDir, testOptions(Options{SegmentSize: 1024}))
	if err != nil {
		t.Fatalf("Open over inert+residue with new SegmentSize: %v", err)
	}
	if stFresh.seg.maxSize != 1024 || stFresh.seg.seq != 6 || stFresh.Metrics().PoolDepth != 0 {
		t.Fatalf("inert+residue Open state: maxSize=%d seq=%d pool=%d, want 1024, 6, 0",
			stFresh.seg.maxSize, stFresh.seg.seq, stFresh.Metrics().PoolDepth)
	}
	_ = stFresh.Close()

	// 3. Disk-corruption & key precedence over ErrSegmentSizeMismatch (including
	// physical over-length > replayChunk where the 1-byte probe past specEOF runs!).
	key := testEncKey(0x61)
	wrongKey := testEncKey(0x62)
	t.Run("wrong-key-precedes-size-mismatch", func(t *testing.T) {
		d := testStoreDir(t)
		s, err := Open(ctx, d, testOptions(Options{SegmentSize: 512, EncryptionKey: key}))
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Append(1, []Entry{ent(1, 1, []byte("enc"))}, nil, Durable)
		_ = s.Close()
		if _, err := Open(ctx, d, testOptions(Options{SegmentSize: 1024, EncryptionKey: wrongKey})); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("wrong key + wrong size Open = %v, want ErrInvalidKey", err)
		}
		if _, err := Inspect(ctx, d, Options{SegmentSize: 1024, EncryptionKey: wrongKey}); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("wrong key + wrong size Inspect = %v, want ErrInvalidKey", err)
		}
	})

	t.Run("over-length-past-replayChunk-refuses-corrupt", func(t *testing.T) {
		const bigSeg = replayChunk + 4096
		for _, targetFinal := range []bool{false, true} {
			d := testStoreDir(t)
			s, err := Open(ctx, d, testOptions(Options{SegmentSize: bigSeg}))
			if err != nil {
				t.Fatal(err)
			}
			_ = s.Append(1, []Entry{ent(1, 1, make([]byte, int(bigSeg/2)))}, nil, Durable)
			_ = s.Append(1, []Entry{ent(2, 1, make([]byte, int(bigSeg/2)+100))}, nil, Durable)
			_ = s.Close()
			sPaths, _ := filepath.Glob(filepath.Join(d, "*.seg"))
			sort.Strings(sPaths)
			victim := sPaths[0]
			if targetFinal {
				victim = sPaths[len(sPaths)-1]
			}
			f, err := os.OpenFile(victim, os.O_RDWR, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteAt([]byte{0}, bigSeg); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			_ = f.Close()
			if _, err := Inspect(ctx, d, Options{SegmentSize: bigSeg * 2}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("targetFinal=%v Inspect over-length = %v, want ErrCorrupt", targetFinal, err)
			}
			if _, err := Open(ctx, d, testOptions(Options{SegmentSize: bigSeg * 2})); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("targetFinal=%v Open over-length = %v, want ErrCorrupt", targetFinal, err)
			}
		}
	})
}

func TestSegmentSizeCorruptionAndMismatchProperty(t *testing.T) {
	ctx := context.Background()
	rapid.Check(t, func(rt *rapid.T) {
		segSz := rapid.SampledFrom([]int64{MinSegmentSize, 384, 512, 1024}).Draw(rt, "segSz")
		dir := testStoreDir(t)
		defer os.RemoveAll(dir)

		st, err := Open(ctx, dir, testOptions(Options{SegmentSize: segSz}))
		if err != nil {
			rt.Fatal(err)
		}
		for i := uint64(1); i <= 6; i++ {
			if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 48))}, nil, Durable); err != nil {
				rt.Fatal(err)
			}
		}
		// Scrub while healthy must pass.
		if _, err := st.Scrub(ctx); err != nil {
			rt.Fatalf("healthy Scrub: %v", err)
		}
		if err := st.Close(); err != nil {
			rt.Fatal(err)
		}

		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		sort.Strings(segs)
		mode := rapid.IntRange(0, 5).Draw(rt, "mode")
		victimIdx := rapid.IntRange(0, len(segs)-1).Draw(rt, "victim")
		victim := segs[victimIdx]
		raw, err := os.ReadFile(victim)
		if err != nil {
			rt.Fatal(err)
		}

		wantErr := ErrCorrupt
		reqSz := segSz + 256 // deliberately mismatched request!
		switch mode {
		case 0: // Valid store, SegmentSize=0 inherits cleanly.
			reqSz = 0
			wantErr = ""
		case 1: // Valid store, mismatched non-zero SegmentSize -> ErrSegmentSizeMismatch.
			wantErr = ErrSegmentSizeMismatch
		case 2: // Out-of-range segment_size (< MinSegmentSize or > MaxInt64) -> ErrCorrupt.
			bad := rapid.SampledFrom([]uint64{0, 1, headerLen, uint64(MinSegmentSize - 1), uint64(math.MaxInt64) + 1, ^uint64(0)}).Draw(rt, "badRaw")
			binary.LittleEndian.PutUint64(raw[segSizeOff:epochOff], bad)
			if err := os.WriteFile(victim, raw, 0o644); err != nil {
				rt.Fatal(err)
			}
		case 3: // Cross-segment conflicting valid segment_size -> ErrCorrupt.
			if len(segs) < 2 {
				return
			}
			binary.LittleEndian.PutUint64(raw[segSizeOff:epochOff], uint64(segSz*2))
			if err := os.WriteFile(victim, raw, 0o644); err != nil {
				rt.Fatal(err)
			}
		case 4: // Physical file length > declared segment_size -> ErrCorrupt.
			raw = append(raw, 0)
			if err := os.WriteFile(victim, raw, 0o644); err != nil {
				rt.Fatal(err)
			}
		case 5: // Live Scrub catches mutated segment_size or over-length active/sealed file!
			stLive, err := Open(ctx, dir, testOptions(Options{}))
			if err != nil {
				rt.Fatal(err)
			}
			defer func() { _ = stLive.Close() }()
			liveSegs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(liveSegs)
			lv := liveSegs[rapid.IntRange(0, len(liveSegs)-1).Draw(rt, "liveVictim")]
			lraw, _ := os.ReadFile(lv)
			if rapid.Bool().Draw(rt, "extendLive") {
				lraw = append(lraw, 0)
			} else {
				binary.LittleEndian.PutUint64(lraw[segSizeOff:epochOff], uint64(segSz*2))
			}
			if err := os.WriteFile(lv, lraw, 0o644); err != nil {
				rt.Fatal(err)
			}
			rep, serr := stLive.Scrub(ctx)
			if !errors.Is(serr, ErrCorrupt) || len(rep.Findings) == 0 {
				rt.Fatalf("live Scrub missed segment_size/length corruption: rep=%+v err=%v", rep, serr)
			}
			return
		}

		before := snapshotDirBytes(t, dir)
		_, ierr := Inspect(ctx, dir, Options{SegmentSize: reqSz})
		st2, oerr := Open(ctx, dir, testOptions(Options{SegmentSize: reqSz}))
		if wantErr == "" {
			if ierr != nil || oerr != nil {
				if st2 != nil {
					_ = st2.Close()
				}
				rt.Fatalf("inherit failed: ierr=%v oerr=%v", ierr, oerr)
			}
			if st2.seg.maxSize != segSz {
				_ = st2.Close()
				rt.Fatalf("inherited maxSize = %d, want %d", st2.seg.maxSize, segSz)
			}
			_ = st2.Close()
			return
		}
		if st2 != nil {
			_ = st2.Close()
		}
		if !errors.Is(ierr, wantErr) || !errors.Is(oerr, wantErr) {
			rt.Fatalf("mode=%d: Inspect=%v Open=%v, want %v", mode, ierr, oerr, wantErr)
		}
		assertDirBytesUnchanged(t, dir, before)
	})
}
