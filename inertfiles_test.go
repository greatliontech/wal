package wal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// Pool and spare files are INERT (docs/specs/wal.md REQ-wal-inert-files):
// deleting them at rest loses nothing durable — reopen serves every
// acked record and sweeps stale spares — and deleting the pool under a
// running store costs at worst the poison latch (a liveness cost),
// never data.
func TestInertFilesDeletion(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
	st2, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
	st3, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
		st, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
		st2, err := Open(dir, testOptions(Options{SegmentSize: 320}))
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
