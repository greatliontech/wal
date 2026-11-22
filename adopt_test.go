package wal

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func segCount(t *testing.T, dir string) int {
	t.Helper()
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	return len(segs)
}

// The open adopts the final segment as the active segment
// (REQ-wal-final-tail): reopening creates no new segment file, appends
// resume the digest chain where it stopped, and the adopted segment
// seals normally at its eventual rotation.
func TestAdoptionResumesFinalSegment(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 4096
	pay := make([]byte, 200)
	open := func() *Store {
		t.Helper()
		st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		return st
	}
	appendN := func(st *Store, from, n uint64) {
		t.Helper()
		for i := from; i < from+n; i++ {
			binary.LittleEndian.PutUint64(pay, i)
			if err := st.Append(1, []Entry{ent(i, 1, pay)}, cellOf(i, 1, i), Durable); err != nil {
				t.Fatalf("append %d: %v", i, err)
			}
		}
	}

	st := open()
	appendN(st, 1, 5)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if n := segCount(t, dir); n != 1 {
		t.Fatalf("first life left %d segments, want 1", n)
	}

	st = open()
	if n := segCount(t, dir); n != 1 {
		t.Fatalf("reopen provisioned a fresh segment: %d files, want 1 (adoption)", n)
	}
	appendN(st, 6, 5)
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Third life: verify both lives' records recovered from the one
	// resumed chain, then run the segment over its capacity so the
	// ADOPTED segment rotates — its seal stamp must satisfy the next
	// open's exact-stop check.
	st = open()
	ents, err := st.Entries(1, 1, 11, 1<<20)
	if err != nil || len(ents) != 10 {
		t.Fatalf("recovered %d entries, %v; want 10", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d payload diverges after resume", i+1)
		}
	}
	appendN(st, 11, 12) // ~2.5KiB more: forces rotation past 4KiB
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if n := segCount(t, dir); n < 2 {
		t.Fatalf("no rotation happened: %d segments", n)
	}
	st = open() // exact-stop check on the sealed ex-adopted segment
	defer func() { _ = st.Close() }()
	if ents, err := st.Entries(1, 1, 23, 1<<20); err != nil || len(ents) != 22 {
		t.Fatalf("after rotation: %d entries, %v; want 22", len(ents), err)
	}
}

// Torn bytes above the chain stop were never acked: adoption resumes
// at the stop — the mark takes their place — and new appends overwrite
// the rest (REQ-wal-final-tail).
func TestAdoptionOverwritesTornTail(t *testing.T) {
	dir := testStoreDir(t)
	const segSize = 8192
	st, err := Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 100)
	for i := uint64(1); i <= 3; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(1, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	seg := filepath.Join(dir, filepath.Base(mustOneSeg(t, dir)))

	// Plant a torn frame at the chain stop: a plausible length with a
	// garbage digest — the shape a crashed in-flight append leaves.
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	stop := chainStop(t, raw)
	torn := make([]byte, recHdrLen+40)
	binary.LittleEndian.PutUint32(torn, 40)
	binary.LittleEndian.PutUint64(torn[4:], 0xDEADBEEFDEADBEEF)
	f, err := os.OpenFile(seg, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	if _, err := f.WriteAt(torn, stop); err != nil {
		t.Fatalf("plant: %v", err)
	}
	_ = f.Close()

	st, err = Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if last, err := st.Last(1); err != nil || last != 3 {
		t.Fatalf("last = %d, %v; torn tail must not extend the log", last, err)
	}
	for i := uint64(4); i <= 5; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(1, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append over torn tail: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st, err = Open(dir, testOptions(Options{SegmentSize: segSize}))
	if err != nil {
		t.Fatalf("reopen 2: %v", err)
	}
	defer func() { _ = st.Close() }()
	ents, err := st.Entries(1, 1, 6, 1<<20)
	if err != nil || len(ents) != 5 {
		t.Fatalf("recovered %d entries, %v; want 5", len(ents), err)
	}
	for i, e := range ents {
		binary.LittleEndian.PutUint64(pay, uint64(i+1))
		if string(e.Payload) != string(pay) {
			t.Fatalf("entry %d diverges after overwrite", i+1)
		}
	}
}

func mustOneSeg(t *testing.T, dir string) string {
	t.Helper()
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) != 1 {
		t.Fatalf("want exactly 1 segment, have %v (%v)", segs, err)
	}
	return segs[0]
}

// chainStop walks a final segment's frames from the header to the
// first non-frame position — the record area's end for a cleanly
// closed store.
func chainStop(t *testing.T, raw []byte) int64 {
	t.Helper()
	off := int64(headerLen)
	for int64(len(raw))-off >= recHdrLen {
		plen := int64(binary.LittleEndian.Uint32(raw[off:]))
		if plen == 0 || int64(len(raw))-off-recHdrLen < plen {
			return off
		}
		off += recHdrLen + plen
	}
	return off
}

// A byte-identical re-append after adoption — the raft backfill shape:
// the leader re-sends the same index/epoch/payload a crash lost — must
// never revalidate first-life bytes lying above the stop. Life 1
// writes e1,e2,e3; the crash vanishes e2's write while e3's survives
// (legal unordered flushback, REQ-wal-crash-model); life 2 adopts
// after e1 and re-appends e2 identically; life 3's acked history is
// exactly e1,e2 (REQ-wal-acked-durable — nothing was in flight).
func TestAdoptionNoGhostAcrossIdenticalReappend(t *testing.T) {
	dir := testStoreDir(t)
	o := testOptions(Options{SegmentSize: 8192})
	e := func(i uint64) Entry {
		return Entry{Index: i, Epoch: 2, Tag: 1, Payload: []byte{byte(i), 0xAB, 0xCD}}
	}
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 3; i++ {
		if err := st.Append(1, []Entry{e(i)}, nil, Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	seg := mustOneSeg(t, dir)
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// Frame offsets of e1,e2,e3.
	var offs []int64
	off := int64(headerLen)
	for int64(len(raw))-off >= recHdrLen {
		plen := int64(binary.LittleEndian.Uint32(raw[off:]))
		if plen == 0 || int64(len(raw))-off-recHdrLen < plen {
			break
		}
		offs = append(offs, off)
		off += recHdrLen + plen
	}
	if len(offs) != 3 {
		t.Fatalf("want 3 frames, have %d", len(offs))
	}
	// Vanish e2 (zeros — the preallocated tail); e3 survives intact.
	f, err := os.OpenFile(seg, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	if _, err := f.WriteAt(make([]byte, off-offs[1]-(off-offs[2])), offs[1]); err != nil {
		t.Fatalf("vanish e2: %v", err)
	}
	_ = f.Close()

	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("life 2 open: %v", err)
	}
	if last, err := st.Last(1); err != nil || last != 1 {
		t.Fatalf("life 2 last = %d, %v; want 1", last, err)
	}
	if err := st.Append(1, []Entry{e(2)}, nil, Durable); err != nil {
		t.Fatalf("re-append e2: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("life 3 open: %v", err)
	}
	defer func() { _ = st.Close() }()
	last, err := st.Last(1)
	if err != nil {
		t.Fatalf("life 3 Last: %v", err)
	}
	if last != 2 {
		t.Fatalf("ghost: life 3 last = %d, want 2 — a discarded first-life record revalidated through the reused chain", last)
	}
}

// Two adoptions at the SAME chain stop must not chain into each
// other: life 2 adopts (mark M1) and appends without ever flushing;
// the crash drops M1 while the later writes survive (legal unordered
// flushback). Life 3 re-adopts at the same stop with a fresh nonce —
// its mark must refuse life 2's unacked records the chain would
// otherwise revalidate (REQ-wal-acked-durable allows at most ONE
// in-flight append to surface; here two would).
func TestAdoptionReAdoptSameStopRefusesPriorLife(t *testing.T) {
	dir := testStoreDir(t)
	o := testOptions(Options{SegmentSize: 8192})
	e := func(i uint64) Entry {
		return Entry{Index: i, Epoch: 2, Tag: 1, Payload: []byte{byte(i), 0x5A}}
	}
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(1, []Entry{e(1)}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	seg := mustOneSeg(t, dir)
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	stop := chainStop(t, raw)

	// Life 2: adoption writes M1 at stop; two appends follow. Close
	// flushes everything — then M1 alone is zeroed by hand, the
	// materialized shape of "M1's write vanished, later writes
	// survived".
	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("life 2 open: %v", err)
	}
	if err := st.Append(1, []Entry{e(2)}, nil, Durable); err != nil {
		t.Fatalf("life 2 append: %v", err)
	}
	if err := st.Append(1, []Entry{e(3)}, nil, Durable); err != nil {
		t.Fatalf("life 2 append: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	raw, err = os.ReadFile(seg)
	if err != nil {
		t.Fatalf("read 2: %v", err)
	}
	markLen := int64(recHdrLen + 9)
	if got := int64(binary.LittleEndian.Uint32(raw[stop:])); got != 9 {
		t.Fatalf("expected the adoption mark's frame at the stop, plen=%d", got)
	}
	f, err := os.OpenFile(seg, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open seg: %v", err)
	}
	if _, err := f.WriteAt(make([]byte, markLen), stop); err != nil {
		t.Fatalf("vanish mark: %v", err)
	}
	_ = f.Close()

	// Life 3: re-adopts at the original stop (M1 reads as sentinel),
	// serving only e1 — life 2's records were never acked here.
	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("life 3 open: %v", err)
	}
	if last, err := st.Last(1); err != nil || last != 1 {
		t.Fatalf("life 3 last = %d, %v; want 1", last, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Life 4: the decisive replay — life 3's fresh-nonce mark M2 sits
	// at the stop; life 2's surviving records above must NOT chain
	// through it.
	st, err = Open(dir, o)
	if err != nil {
		t.Fatalf("life 4 open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if last, err := st.Last(1); err != nil || last != 1 {
		t.Fatalf("ghost across re-adoption: life 4 last = %d, %v; want 1", last, err)
	}
}

// An adopted segment without room for the mark seals immediately —
// the no-room clause (REQ-wal-final-tail): the reopen leaves a sealed
// segment with an exact stamp plus a fresh active one, and every
// record survives the next open's exact-stop check.
func TestAdoptionNoRoomSealsImmediately(t *testing.T) {
	cases := []struct {
		name    string
		segSize int64
		key     *[32]byte
	}{
		// Unencrypted: four 111-byte records leave fewer than the 21-byte
		// mark free: 64 + 4*111 = 508, 522-508 = 14 < 21.
		{name: "plain", segSize: 522},
		// Encrypted: each record adds 40B XAES-256-GCM overhead (151B vs 111B,
		// 61B mark vs 21B): 64 + 4*151 = 668, 682-668 = 14 < 61.
		{name: "encrypted", segSize: 682, key: func() *[32]byte {
			var k [32]byte
			for i := range k {
				k[i] = byte(0x70 + i)
			}
			return &k
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			o := testOptions(Options{SegmentSize: tc.segSize, EncryptionKey: tc.key})
			st, err := Open(dir, o)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			pay := make([]byte, 64)
			for i := uint64(1); i <= 4; i++ {
				binary.LittleEndian.PutUint64(pay, i)
				if err := st.Append(1, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
					t.Fatalf("append: %v", err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if n := segCount(t, dir); n != 1 {
				t.Fatalf("first life left %d segments, want 1", n)
			}

			st, err = Open(dir, o)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			if n := segCount(t, dir); n != 2 {
				t.Fatalf("no-room reopen left %d segments, want 2 (sealed + fresh)", n)
			}
			binary.LittleEndian.PutUint64(pay, 5)
			if err := st.Append(1, []Entry{ent(5, 1, pay)}, nil, Durable); err != nil {
				t.Fatalf("append after no-room seal: %v", err)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			st, err = Open(dir, o)
			if err != nil {
				t.Fatalf("reopen 2 (exact-stop on the no-room-sealed segment): %v", err)
			}
			defer func() { _ = st.Close() }()
			if ents, err := st.Entries(1, 1, 6, 1<<20); err != nil || len(ents) != 5 {
				t.Fatalf("recovered %d entries, %v; want 5", len(ents), err)
			}
		})
	}
}

// With several corrupt sealed segments, the open's refusal is the
// LOWEST-seq segment's — parallel scanning must not let worker
// completion order pick the error (REQ-wal-deterministic-recovery:
// same bytes, same result).
func TestParallelReplayRefusesLowestSeq(t *testing.T) {
	dir := testStoreDir(t)
	o := testOptions(Options{SegmentSize: 512})
	st, err := Open(dir, o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pay := make([]byte, 64)
	for i := uint64(1); segCount(t, dir) < 5; i++ {
		binary.LittleEndian.PutUint64(pay, i)
		if err := st.Append(1, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) < 5 {
		t.Fatalf("want >=5 segments, have %v (%v)", segs, err)
	}
	// Corrupt segments 2 and 3 (indexes 1 and 2) so the LOWER seq is
	// the SLOWER scan: segment 2 keeps its full record area with one
	// payload byte flipped in its last record (the scan walks the
	// whole chain before refusing), segment 3 is truncated to almost
	// nothing (refuses immediately). A completion-order mutant reports
	// segment 3 with overwhelming probability across the rounds; seq
	// order must report segment 2 every time.
	last := lastFrameStart(t, segs[1], 1)
	raw, err := os.ReadFile(segs[1])
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	raw[last+recHdrLen+15] ^= 0xFF
	if err := os.WriteFile(segs[1], raw, 0o644); err != nil {
		t.Fatalf("flip: %v", err)
	}
	if err := os.Truncate(segs[2], headerLen+4); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	for round := 0; round < 8; round++ {
		_, err := Open(dir, o)
		if err == nil {
			t.Fatal("open accepted a store with corrupt sealed segments")
		}
		if !strings.Contains(err.Error(), filepath.Base(segs[1])) {
			t.Fatalf("round %d: refusal names the wrong segment: %v", round, err)
		}
	}
}
