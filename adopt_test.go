package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"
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
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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

	st, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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

	st, err = Open(context.Background(), dir, testOptions(Options{SegmentSize: segSize}))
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
	st, err := Open(context.Background(), dir, o)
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

	st, err = Open(context.Background(), dir, o)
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

	st, err = Open(context.Background(), dir, o)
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

// Two adoptions at the SAME chain stop must not chain into each other.
// Erase the first mark by hand to isolate the nonce's role. Losing a
// mark while retaining later writes is outside the durable crash model
// once Open has flushed it.
func TestAdoptionReAdoptSameStopRefusesPriorLife(t *testing.T) {
	dir := testStoreDir(t)
	o := testOptions(Options{SegmentSize: 8192})
	e := func(i uint64) Entry {
		return Entry{Index: i, Epoch: 2, Tag: 1, Payload: []byte{byte(i), 0x5A}}
	}
	st, err := Open(context.Background(), dir, o)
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

	// Life 2: adoption writes M1 at stop; two appends follow.
	st, err = Open(context.Background(), dir, o)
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
	// serving only e1.
	st, err = Open(context.Background(), dir, o)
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
	st, err = Open(context.Background(), dir, o)
	if err != nil {
		t.Fatalf("life 4 open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if last, err := st.Last(1); err != nil || last != 1 {
		t.Fatalf("ghost across re-adoption: life 4 last = %d, %v; want 1", last, err)
	}
}

// Exercise the barrier on a clean tail too. A failed adoption must
// release both segment handles and the directory lock for the next Open.
func TestAdoptionBarrier(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"plain", nil},
		{"encrypted", make([]byte, 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := testStoreDir(t)
			faults := newFaultFS()
			handles := &strictHandleFS{FS: faults, t: t}
			opts := Options{FS: handles, SegmentSize: 1024, EncryptionKey: tc.key}
			st, err := Open(ctx, dir, opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Append(1, []Entry{ent(1, 1, nil)}, nil, Durable); err != nil {
				t.Fatal(err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			seg := mustOneSeg(t, dir)
			for _, op := range []string{"writeat", "datasync"} {
				faults.arm(op, func(name string) error {
					if name != seg {
						t.Fatalf("%s on %q, want %q", op, name, seg)
					}
					return errInjected
				})
				got, err := Open(ctx, dir, opts)
				if got != nil || !errors.Is(err, errInjected) {
					t.Fatalf("%s fault: Open = %p, %v; want nil, %v", op, got, err, errInjected)
				}
				if n := handles.openCnt.Load(); n != 0 {
					t.Fatalf("%s fault leaked %d handles", op, n)
				}
				faults.arm(op, nil)
			}

			var syncs int
			faults.arm("datasync", func(string) error {
				syncs++
				return nil
			})
			for _, unsafe := range []bool{false, true} {
				syncs = 0
				opts.UnsafeNoFsync = unsafe
				st, err := Open(ctx, dir, opts)
				if err != nil {
					t.Fatal(err)
				}
				want := 1
				if unsafe {
					want = 0
				}
				if syncs != want {
					t.Fatalf("Open: %d file syncs, want %d", syncs, want)
				}
				if last, err := st.Last(1); err != nil || last != 1 {
					t.Fatalf("after failed adoptions: last = %d, %v", last, err)
				}
				if err := st.Append(1, nil, &Cell{}, Lazy); err != nil || syncs != want {
					t.Fatalf("lazy append: %v, %d file syncs, want %d", err, syncs, want)
				}
				if err := st.Append(1, nil, &Cell{}, Durable); err != nil || syncs != 2*want {
					t.Fatalf("durable append: %v, %d file syncs, want %d", err, syncs, 2*want)
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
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
		key     []byte
	}{
		// Unencrypted: four 111-byte records leave fewer than the 21-byte
		// mark free: 64 + 4*111 = 508, 522-508 = 14 < 21.
		{name: "plain", segSize: 522},
		// Encrypted: each record adds 40B XAES-256-GCM overhead (151B vs 111B,
		// 61B mark vs 21B): 64 + 4*151 = 668, 682-668 = 14 < 61.
		{name: "encrypted", segSize: 682, key: func() []byte {
			k := make([]byte, 32)
			for i := range k {
				k[i] = byte(0x70 + i)
			}
			return k
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			o := testOptions(Options{SegmentSize: tc.segSize, EncryptionKey: tc.key})
			st, err := Open(context.Background(), dir, o)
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

			st, err = Open(context.Background(), dir, o)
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

			st, err = Open(context.Background(), dir, o)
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
	st, err := Open(context.Background(), dir, o)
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
		_, err := Open(context.Background(), dir, o)
		if err == nil {
			t.Fatal("open accepted a store with corrupt sealed segments")
		}
		if !strings.Contains(err.Error(), filepath.Base(segs[1])) {
			t.Fatalf("round %d: refusal names the wrong segment: %v", round, err)
		}
	}
}

// Pool and spare files are INERT (docs/specs/wal.md REQ-wal-inert-files):
// deleting them at rest loses nothing durable — reopen serves every
// acked record and sweeps stale spares — and deleting the pool under a
// running store costs at worst the poison latch (a liveness cost),
// never data.
func TestInertFilesDeletion(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Rotate and reclaim until the pool holds recycled segments.
	next := uint64(1)
	for i := 0; i < 60; i++ {
		if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
		if i%5 == 4 && next > 3 {
			if err := st.SetFloor(1, next-2, nil); err != nil {
				t.Fatalf("setfloor: %v", err)
			}
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	pool, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
	if len(pool) == 0 {
		t.Fatal("setup: reclamation produced no pool files")
	}

	// At rest: delete every pool file and plant a stale spare.
	for _, p := range pool {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	stale := filepath.Join(dir, "00000099.spare")
	if err := os.WriteFile(stale, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("reopen after pool deletion: %v", err)
	}
	first, _ := st2.First(1)
	last, _ := st2.Last(1)
	if last != next-1 || first > last {
		t.Fatalf("durable state moved: first=%d last=%d, want tail %d", first, last, next-1)
	}
	if cell, ok, err := st2.CellOf(1); err != nil || !ok || cell != *cellOf(1, 1, next-1) {
		t.Fatalf("cell lost: %v ok=%v err=%v", cell, ok, err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale spare survived open: %v", err)
	}

	// Mid-run: delete the pool underneath the running store, then keep
	// rotating. Either every append keeps acking (fresh segments) or
	// the store poisons loudly — never silent loss.
	poisoned := false
	for i := 0; i < 60 && !poisoned; i++ {
		if i == 10 {
			mid, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
			for _, p := range mid {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := st2.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			poisoned = true
			if m := st2.Metrics(); !m.Poisoned {
				t.Fatalf("mid-run pool deletion produced a non-latch failure: %v", err)
			}
			next-- // the failed append acked nothing
		}
		next++
		if i%5 == 4 {
			if err := st2.SetFloor(1, next-2, nil); err != nil && !poisoned {
				if m := st2.Metrics(); !m.Poisoned {
					t.Fatalf("floor advance failed without the latch: %v", err)
				}
				poisoned = true
			}
		}
	}
	cerr := st2.Close()
	if poisoned && cerr == nil {
		t.Fatal("poisoned store closed clean")
	}

	// Whatever the outcome, the acked prefix reopens whole.
	st3, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
	if err != nil {
		t.Fatalf("final reopen: %v", err)
	}
	defer func() { _ = st3.Close() }()
	l3, _ := st3.Last(1)
	if l3 != next-1 {
		t.Fatalf("acked tail lost across the pool deletion: last=%d want %d", l3, next-1)
	}
	f3, _ := st3.First(1)
	for idx := max(f3, next-3); idx <= l3; idx++ {
		ents, err := st3.Entries(1, idx, idx+1, 1<<20)
		if err != nil || len(ents) != 1 || fmt.Sprint(ents[0].Payload) != fmt.Sprint([]byte{1, 2, 3, 4, 5, 6, 7, 8}) {
			t.Fatalf("acked entry %d unreadable: %v err=%v", idx, ents, err)
		}
	}
}

// TestInertFilesDeletionProperty quantifies the invariant: for ANY
// workload shape and ANY subset of pool and spare files deleted at
// rest, reopen serves the acked ledger whole — inert files carry no
// durable state.
func TestInertFilesDeletionProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
		if err != nil {
			rt.Fatalf("open: %v", err)
		}
		next := uint64(1)
		floor := uint64(0)
		steps := rapid.IntRange(5, 60).Draw(rt, "steps")
		for i := 0; i < steps; i++ {
			if err := st.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
				rt.Fatalf("append: %v", err)
			}
			next++
			if next > 3 && rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("f%d", i)) == 0 {
				target := uint64(rapid.IntRange(int(floor)+1, int(next-2)).Draw(rt, fmt.Sprintf("ft%d", i)))
				if err := st.SetFloor(1, target, nil); err != nil {
					rt.Fatalf("setfloor: %v", err)
				}
				floor = target
			}
		}
		if err := st.Close(); err != nil {
			rt.Fatalf("close: %v", err)
		}
		// Plant stale spares so the deletion subset genuinely spans
		// both inert kinds (spares only exist under pre-warm, which
		// this workload does not enable).
		nSpares := rapid.IntRange(0, 3).Draw(rt, "spares")
		for i := 0; i < nSpares; i++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%08d.spare", 90+i)), []byte("stale"), 0o644); err != nil {
				rt.Fatal(err)
			}
		}
		inert, _ := filepath.Glob(filepath.Join(dir, "*.pool"))
		spares, _ := filepath.Glob(filepath.Join(dir, "*.spare"))
		inert = append(inert, spares...)
		for _, p := range inert {
			if rapid.Bool().Draw(rt, filepath.Base(p)) {
				if err := os.Remove(p); err != nil {
					rt.Fatal(err)
				}
			}
		}
		st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 320}))
		if err != nil {
			rt.Fatalf("reopen after inert deletion: %v", err)
		}
		defer func() { _ = st2.Close() }()
		last, _ := st2.Last(1)
		if last != next-1 {
			rt.Fatalf("acked tail moved: last=%d want %d", last, next-1)
		}
		if cell, ok, err := st2.CellOf(1); err != nil || !ok || cell != *cellOf(1, 1, next-1) {
			rt.Fatalf("cell moved: %v ok=%v err=%v", cell, ok, err)
		}
		first, _ := st2.First(1)
		if first != floor+1 {
			rt.Fatalf("floor moved: first=%d floor=%d", first, floor)
		}
		for idx := first; idx <= last; idx++ {
			ents, err := st2.Entries(1, idx, idx+1, 1<<20)
			if err != nil || len(ents) != 1 {
				rt.Fatalf("entry %d unreadable after inert deletion: %v err=%v", idx, ents, err)
			}
		}
	})
}
