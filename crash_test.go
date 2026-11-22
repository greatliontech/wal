package wal

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"pgregory.net/rapid"
)

func ent(i, epoch uint64, payload []byte) Entry {
	return Entry{Index: i, Epoch: epoch, Payload: payload}
}

func cellOf(w0, w1, w2 uint64) *Cell {
	return &Cell{Words: [5]uint64{w0, w1, w2}}
}

// Torn-tail property: damage the newest segment (truncate, or flip a
// byte), reopen, and the store must come back as a prefix of the
// append-only history — every surviving entry byte-identical — OR refuse
// the open loudly for exactly the damage shapes the format cannot
// distinguish from a newer format (a flip inside the header's version
// field with the magic intact, docs/specs/wal.md §5.2; a flip producing
// version 0 instead DISCARDS the segment as residue, which the prefix
// check absorbs). Silent divergence and panics are never legal. The
// recovered store must accept appends again from its tail.
func TestTornTail(t *testing.T) {
	const g = 1
	for name, open := range storeCandidates {
		t.Run(name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				dir := testStoreDir(t)
				st, err := open(dir)
				if err != nil {
					rt.Fatalf("open: %v", err)
				}
				defer func() {
					if st != nil {
						_ = st.Close()
					}
				}()

				var final []Entry
				k := rapid.IntRange(2, 12).Draw(rt, "appends")
				next := uint64(1)
				for i := 0; i < k; i++ {
					cnt := rapid.IntRange(1, 3).Draw(rt, "cnt")
					ents := make([]Entry, cnt)
					for j := range ents {
						var data []byte
						if dl := rapid.IntRange(0, 24).Draw(rt, "dlen"); dl > 0 {
							data = rapid.SliceOfN(rapid.Byte(), dl, dl).Draw(rt, "data")
						}
						ents[j] = ent(next, 1, data)
						next++
					}
					if err := st.Append(g, ents, cellOf(1, 0, ents[cnt-1].Index), Durable); err != nil {
						rt.Fatalf("append: %v", err)
					}
					final = append(final, ents...)
				}
				if err := st.Close(); err != nil {
					rt.Fatalf("close: %v", err)
				}
				st = nil

				segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
				if err != nil || len(segs) == 0 {
					rt.Fatalf("no segments: %v", err)
				}
				sort.Strings(segs)
				victim := segs[len(segs)-1]
				fi, err := os.Stat(victim)
				if err != nil {
					rt.Fatalf("stat: %v", err)
				}
				// Two damage shapes: a torn tail (truncate) and a flipped
				// byte. The flip is what makes the digest chain load-bearing —
				// truncation alone is always caught by the length check.
				versionFlip := false
				encryptedIdentityFlip := false
				flipPos := -1
				if rapid.Bool().Draw(rt, "flip") {
					data, err := os.ReadFile(victim)
					if err != nil || len(data) == 0 {
						rt.Fatalf("read victim: %v", err)
					}
					wasEncrypted := len(data) >= headerLen && data[11] == 1
					pos := rapid.IntRange(0, len(data)-1).Draw(rt, "flippos")
					flipPos = pos
					data[pos] ^= byte(rapid.IntRange(1, 255).Draw(rt, "flipbit"))
					versionFlip = pos == 8 || pos == 9
					encryptedIdentityFlip = (wasEncrypted && pos >= walIDOff && pos < sealOff) ||
						(!wasEncrypted && len(data) >= headerLen && pos == 11 && data[11] == 1)
					if err := os.WriteFile(victim, data, 0o644); err != nil {
						rt.Fatalf("flip: %v", err)
					}
				} else {
					chop := int64(rapid.IntRange(1, 64).Draw(rt, "chop"))
					if chop > fi.Size() {
						chop = fi.Size()
					}
					if err := os.Truncate(victim, fi.Size()-chop); err != nil {
						rt.Fatalf("truncate: %v", err)
					}
				}

				st, err = open(dir)
				if encryptedIdentityFlip {
					if err == nil {
						rt.Fatalf("encrypted header identity flip at offset %d was silently accepted", flipPos)
					}
					if len(segs) == 1 && !errors.Is(err, ErrInvalidKey) {
						rt.Fatalf("single-segment identity flip err = %v, want ErrInvalidKey", err)
					}
					if len(segs) > 1 && errors.Is(err, ErrInvalidKey) {
						rt.Fatalf("multi-segment identity flip err = %v, want corruption refusal (not ErrInvalidKey)", err)
					}
					return
				}
				if err != nil {
					// The one other legal refusal: a version-field flip under an
					// intact magic reads as a newer format's segment, which
					// must never be destroyed (a flip yielding version 0
					// instead falls to the residue discard and the open
					// SUCCEEDS — handled by the prefix check below).
					if versionFlip {
						return
					}
					rt.Fatalf("reopen after damage refused: %v", err)
				}

				last, err := st.Last(g)
				if err != nil {
					rt.Fatalf("Last: %v", err)
				}
				if last > final[len(final)-1].Index {
					rt.Fatalf("recovered beyond history: last=%d", last)
				}
				if last > 0 {
					got, err := st.Entries(g, 1, last+1, math.MaxInt64)
					if err != nil {
						rt.Fatalf("Entries: %v", err)
					}
					for i, e := range got {
						if !entryEqual(e, final[i]) {
							rt.Fatalf("entry %d: got %+v want %+v", i+1, e, final[i])
						}
					}
				}

				// The recovered store must keep working from its tail.
				if err := st.Append(g, []Entry{ent(last+1, 2, []byte("post-crash"))}, nil, Durable); err != nil {
					rt.Fatalf("post-crash append: %v", err)
				}
				if nl, _ := st.Last(g); nl != last+1 {
					rt.Fatalf("post-crash Last: got %d want %d", nl, last+1)
				}

				// A second, crash-free cycle: the first reopen SEALED the
				// damaged segment by rotating past it, and the sealing
				// must have stamped the torn stop as the seal point
				// (§5.2) — a legally damaged directory stays openable
				// forever, not just once.
				if err := st.Close(); err != nil {
					rt.Fatalf("second close: %v", err)
				}
				st = nil
				st2, err := open(dir)
				if err != nil {
					rt.Fatalf("second reopen refused: %v", err)
				}
				nl, err := st2.Last(g)
				if cerr := st2.Close(); cerr != nil {
					rt.Fatalf("third close: %v", cerr)
				}
				if err != nil || nl != last+1 {
					rt.Fatalf("second reopen Last: got (%d,%v) want %d", nl, err, last+1)
				}
			})
		})
	}
}

// The §5.2 sealing rule, pinned deterministically: the open that seals a
// torn final segment stamps the observed chain stop as its seal point,
// so the directory does not brick on its SECOND open (the segment is
// non-final by then, and a stop short of a trusted stamp is §5.3's
// corruption refusal).
func TestTornTailSealedSegmentStaysOpenable(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, Options{SegmentSize: 512})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	next := uint64(1)
	appendOne := func(s *Store) {
		if err := s.Append(1, []Entry{ent(next, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8})}, cellOf(1, 1, next), Durable); err != nil {
			t.Fatalf("append: %v", err)
		}
		next++
	}
	for i := 0; i < 4; i++ {
		appendOne(st)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Tear the (only, final) segment mid-record.
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	f, err := os.OpenFile(segs[len(segs)-1], os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open victim: %v", err)
	}
	var b [1]byte
	pos := int64(headerLen + 40)
	if _, err := f.ReadAt(b[:], pos); err != nil {
		t.Fatalf("read: %v", err)
	}
	b[0] ^= 0x10
	if _, err := f.WriteAt(b[:], pos); err != nil {
		t.Fatalf("flip: %v", err)
	}
	_ = f.Close()

	st2, err := Open(dir, Options{SegmentSize: 512})
	if err != nil {
		t.Fatalf("reopen after tear refused: %v", err)
	}
	last, _ := st2.Last(1)
	// Rotate well past the sealed torn segment.
	next = last + 1
	for i := 0; i < 20; i++ {
		appendOne(st2)
	}
	wantLast := next - 1
	if err := st2.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st3, err := Open(dir, Options{SegmentSize: 512})
	if err != nil {
		t.Fatalf("second reopen refused — torn residue survived the seal: %v", err)
	}
	defer func() { _ = st3.Close() }()
	if got, _ := st3.Last(1); got != wantLast {
		t.Fatalf("Last after second reopen: got %d want %d", got, wantLast)
	}
	first, _ := st3.First(1)
	if _, err := st3.Entries(1, first, wantLast+1, math.MaxInt64); err != nil {
		t.Fatalf("Entries after second reopen: %v", err)
	}
}
