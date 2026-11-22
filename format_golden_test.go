package wal

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/zeebo/xxh3"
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 4096}))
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
	st, err = Open(dir, testOptions(Options{SegmentSize: 4096}))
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
	st, err := Open(dir, testOptions(Options{SegmentSize: 4096}))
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
