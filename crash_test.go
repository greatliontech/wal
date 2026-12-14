package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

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
	for _, cand := range storeCandidates() {
		name, open := cand.name, cand.open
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
				segSizeFlip := false
				var flippedSegRaw uint64
				var victimLen int64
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
						(wasEncrypted && len(data) >= headerLen && pos == 11 && data[11] == 0) ||
						(!wasEncrypted && len(data) >= headerLen && pos == 11 && data[11] == 1)
					if len(data) >= headerLen && pos >= segSizeOff && pos < epochOff {
						segSizeFlip = true
						flippedSegRaw = binary.LittleEndian.Uint64(data[segSizeOff:epochOff])
						victimLen = int64(len(data))
					}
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
				if segSizeFlip {
					if err == nil {
						rt.Fatalf("segment_size flip at offset %d was silently accepted", flipPos)
					}
					wantMismatch := len(segs) == 1 &&
						flippedSegRaw >= uint64(MinSegmentSize) &&
						flippedSegRaw <= math.MaxInt64 &&
						victimLen <= int64(flippedSegRaw)
					if wantMismatch {
						if !errors.Is(err, ErrSegmentSizeMismatch) {
							rt.Fatalf("single-segment valid segment_size flip err = %v, want ErrSegmentSizeMismatch", err)
						}
					} else if !errors.Is(err, ErrCorrupt) {
						rt.Fatalf("corrupt/conflicting segment_size flip err = %v, want ErrCorrupt", err)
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

				// A second, crash-free cycle must replay the post-crash
				// append whether the damaged tail was resumed or sealed.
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
	st, err := Open(context.Background(), dir, Options{SegmentSize: 512})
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

	st2, err := Open(context.Background(), dir, Options{SegmentSize: 512})
	if err != nil {
		t.Fatalf("reopen after tear refused: %v", err)
	}
	last, _ := st2.Last(1)
	// Rotate well past the adopted segment, sealing it.
	next = last + 1
	for i := 0; i < 20; i++ {
		appendOne(st2)
	}
	wantLast := next - 1
	if err := st2.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st3, err := Open(context.Background(), dir, Options{SegmentSize: 512})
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

// Crash-schedule verification (docs/specs/wal.md §4, §5): the
// missing-fsync mutation class — an elided flush whose loss only a crash
// can observe — is uncoverable by in-process mutation testing. This
// harness closes it: crashFS records every seam operation as an event,
// and ANY prefix of the event log can be folded into a crash state under
// the durability model the code itself claims, materialized into a real
// directory, reopened, and verified against the acked oracle.
//
// The model (each clause mirrors a stated code assumption):
//   - WriteAt is volatile until the file's Datasync folds it into the
//     durable base (fdatasync semantics; file data only).
//   - Dirent operations (create/rename/remove) form a QUEUE made durable
//     by the directory Sync; a crash persists a PREFIX of the queue —
//     the journaled-metadata ordering assumption (ext4/xfs) stated at
//     removeDeletable and rotation.
//   - At a crash, each volatile write independently survives in full, is
//     torn to a prefix, or vanishes — page-cache flushback is unordered,
//     so a LATER write may survive an EARLIER one's loss (the chain
//     digests are what make that recoverable).
//   - Data durability is per-inode: a fully synced file whose dirent
//     never became durable is still lost (the "lost suffix" the rotation
//     dir-fsync exists to prevent).
//   - SPLIT-CELL CLAUSE (§4.3, contractual): a cell write MAY become
//     durable ahead of — or, across a crash, without — its append's
//     entries. The store allocates the cell revision before the record
//     lands, and a concurrent cross-stream pin-refresh may durably
//     re-emit exactly that in-flight cell; the highest revision wins
//     replay. The converse is impossible — entries never become durable
//     without their cell (one record, one digest, all-or-nothing at
//     replay). This tier's serialized workload cannot reach the split;
//     the bubble tier's oracle carries its verification (the third
//     candidate in dst_bubble_test.go).

// ---- event-log filesystem ----

type fsEvent struct {
	kind    byte // c=create r=rename d=remove w=write s=datasync D=dirsync
	name    string
	newName string
	id      int
	off     int64
	data    []byte
}

type crashFS struct {
	mu      sync.Mutex
	nextID  int
	names   map[string]int // live view (the running store always sees everything applied)
	content map[int][]byte
	events  []fsEvent
}

func newCrashFS() *crashFS {
	return &crashFS{names: map[string]int{}, content: map[int][]byte{}}
}

func (c *crashFS) opCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

func (c *crashFS) MkdirAll(string) error { return nil }

func (c *crashFS) OpenDir(name string) (Dir, error) {
	return &crashDir{fs: c, dir: filepath.Clean(name)}, nil
}

func (c *crashFS) Create(name string) (File, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.names[name]; ok {
		return nil, fmt.Errorf("crashfs: %s exists", name)
	}
	id := c.nextID
	c.nextID++
	c.names[name] = id
	c.content[id] = nil
	c.events = append(c.events, fsEvent{kind: 'c', name: name, id: id})
	return &crashHandle{fs: c, id: id}, nil
}

func (c *crashFS) OpenWrite(name string) (File, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.names[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return &crashHandle{fs: c, id: id}, nil
}

func (c *crashFS) OpenRead(name string) (File, error) { return c.OpenWrite(name) }

func (c *crashFS) Rename(oldpath, newpath string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.names[oldpath]
	if !ok {
		return os.ErrNotExist
	}
	delete(c.names, oldpath)
	c.names[newpath] = id
	c.events = append(c.events, fsEvent{kind: 'r', name: oldpath, newName: newpath, id: id})
	return nil
}

func (c *crashFS) Remove(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.names[name]; !ok {
		return os.ErrNotExist
	}
	delete(c.names, name)
	c.events = append(c.events, fsEvent{kind: 'd', name: name})
	return nil
}

func matchCrashGlob(pattern, name string) bool {
	ok, err := path.Match(strings.ReplaceAll(pattern, `\`, "/"), strings.ReplaceAll(name, `\`, "/"))
	return err == nil && ok
}

func (c *crashFS) globTest(pattern string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for name := range c.names {
		if matchCrashGlob(pattern, name) {
			out = append(out, name)
		}
	}
	return out
}

type crashDir struct {
	fs  *crashFS
	dir string
}

func (d *crashDir) ReadNames() ([]string, error) {
	d.fs.mu.Lock()
	defer d.fs.mu.Unlock()
	var out []string
	for name := range d.fs.names {
		if filepath.Clean(filepath.Dir(name)) == d.dir {
			out = append(out, filepath.Base(name))
		}
	}
	return out, nil
}

func (d *crashDir) Sync() error {
	d.fs.mu.Lock()
	defer d.fs.mu.Unlock()
	d.fs.events = append(d.fs.events, fsEvent{kind: 'D', name: d.dir, id: -1})
	return nil
}

func (d *crashDir) TryLock() error { return nil }
func (d *crashDir) Close() error   { return nil }

type crashHandle struct {
	fs *crashFS
	id int // -1 = the directory
}

func (h *crashHandle) WriteAt(p []byte, off int64) (int, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	// The seam contract (fs.go) says p must not be retained — the event
	// log defers application to crash time, so it copies.
	data := append([]byte(nil), p...)
	h.fs.content[h.id] = applyWrite(h.fs.content[h.id], off, data)
	h.fs.events = append(h.fs.events, fsEvent{kind: 'w', id: h.id, off: off, data: data})
	return len(p), nil
}

func (h *crashHandle) ReadAt(p []byte, off int64) (int, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	b := h.fs.content[h.id]
	// io.ReaderAt semantics, load-bearing for chunked replay: an end
	// of content is io.EOF with the partial count, never a fault.
	if off >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (h *crashHandle) Close() error { return nil }

func (h *crashHandle) TryLock() error { return nil }

func (h *crashHandle) Fallocate(int64) error {
	// Space reservation only; the store's own zero-fill writes carry the
	// content the format relies on.
	return nil
}

func (h *crashHandle) Datasync() error {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	kind := byte('s')
	if h.id == -1 {
		kind = 'D'
	}
	h.fs.events = append(h.fs.events, fsEvent{kind: kind, id: h.id})
	return nil
}

func (h *crashHandle) Sync() error { return h.Datasync() }

func applyWrite(b []byte, off int64, data []byte) []byte {
	end := off + int64(len(data))
	if int64(len(b)) < end {
		nb := make([]byte, end)
		copy(nb, b)
		b = nb
	}
	copy(b[off:], data)
	return b
}

// materializeCrash folds events[:k] under the durability model and
// writes the resulting crash state into dir. pendingPick chooses the
// surviving PREFIX length of the post-last-dirsync dirent queue given
// its size; tear chooses each volatile write's surviving prefix length
// given its size (0 = vanished, n = intact, anything between = torn).
func materializeCrash(dir string, events []fsEvent, k int, pendingPick func(n int) int, tear func(i, n int) int) error {
	durNames := map[string]int{}
	durContent := map[int][]byte{}
	type vw struct {
		id   int
		off  int64
		data []byte
	}
	var vols []vw
	var pending []fsEvent
	for _, e := range events[:k] {
		switch e.kind {
		case 'c', 'r', 'd':
			pending = append(pending, e)
		case 'w':
			vols = append(vols, vw{id: e.id, off: e.off, data: e.data})
		case 's':
			for i := 0; i < len(vols); i++ {
				if vols[i].id == e.id {
					durContent[e.id] = applyWrite(durContent[e.id], vols[i].off, vols[i].data)
					vols = append(vols[:i], vols[i+1:]...)
					i--
				}
			}
		case 'D':
			for _, p := range pending {
				switch p.kind {
				case 'c':
					durNames[p.name] = p.id
				case 'r':
					delete(durNames, p.name)
					durNames[p.newName] = p.id
				case 'd':
					delete(durNames, p.name)
				}
			}
			pending = nil
		}
	}
	for _, p := range pending[:pendingPick(len(pending))] {
		switch p.kind {
		case 'c':
			durNames[p.name] = p.id
		case 'r':
			delete(durNames, p.name)
			durNames[p.newName] = p.id
		case 'd':
			delete(durNames, p.name)
		}
	}
	// Volatile writes survive per tear choice (global write index).
	surviving := map[int][]byte{}
	for id, b := range durContent {
		surviving[id] = append([]byte(nil), b...)
	}
	for i, v := range vols {
		if keep := tear(i, len(v.data)); keep > 0 {
			surviving[v.id] = applyWrite(surviving[v.id], v.off, v.data[:keep])
		}
	}
	for name, id := range durNames {
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(name)), surviving[id], 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ---- acked-state oracle ----

type ackedStream struct {
	ents       []Entry // folded; ents[0] has index base
	base       uint64
	floor      uint64
	floorEpoch uint64
	cell       Cell
	// durW2 is word 2 as carried by the last DURABLE-class cell write:
	// recovery may regress word 2 to it, never below it (§4.2's lazy
	// corridor). Words 0/1 are matched EXACTLY — a harness-workload
	// contract, not a store contract: the store restricts lazy writes to
	// cell-only, not to particular words, and both crash workloads change
	// words 0/1 exclusively via Durable writes. A workload that changed
	// them lazily would need the corridor generalized per word.
	durW2     uint64
	hasCell   bool
	removed   bool
	sealed    bool
	floorMeta []byte // newest floor metadata (floor or install record); nil = none
}

type ackedState struct {
	streams map[uint64]*ackedStream
}

func newAckedState() *ackedState { return &ackedState{streams: map[uint64]*ackedStream{}} }

func (a *ackedState) stream(g uint64) *ackedStream {
	gr := a.streams[g]
	if gr == nil {
		gr = &ackedStream{}
		a.streams[g] = gr
	}
	return gr
}

func (a *ackedState) clone() *ackedState {
	out := newAckedState()
	for g, gr := range a.streams {
		c := *gr
		c.ents = append([]Entry(nil), gr.ents...)
		out.streams[g] = &c
	}
	return out
}

func (a *ackedState) applyAppend(g uint64, ents []Entry, cell *Cell, class Class) {
	gr := a.stream(g)
	gr.removed = false
	if len(ents) > 0 {
		lo := ents[0].Index
		switch {
		case len(gr.ents) == 0 || lo < gr.base:
			gr.ents, gr.base = append([]Entry(nil), ents...), lo
		default:
			gr.ents = append(gr.ents[:lo-gr.base], ents...)
		}
	}
	if cell != nil {
		if class == Durable {
			gr.durW2 = cell.Words[2]
		}
		gr.cell = *cell
		gr.hasCell = true
	}
}

func (a *ackedState) applyFloor(g, index uint64, meta []byte) {
	gr := a.stream(g)
	if index <= gr.floor {
		return
	}
	gr.floorMeta = append(make([]byte, 0, len(meta)), meta...)
	gr.floorEpoch = gr.entEpoch(index)
	gr.floor = index
	if len(gr.ents) > 0 && index+1 > gr.base {
		drop := index + 1 - gr.base
		if drop > uint64(len(gr.ents)) {
			drop = uint64(len(gr.ents))
		}
		gr.ents, gr.base = gr.ents[drop:], index+1
	}
}

func (gr *ackedStream) entEpoch(i uint64) uint64 {
	if i == gr.floor {
		return gr.floorEpoch
	}
	if len(gr.ents) == 0 || i < gr.base || i >= gr.base+uint64(len(gr.ents)) {
		return 0
	}
	return gr.ents[i-gr.base].Epoch
}

func (gr *ackedStream) last() uint64 {
	if len(gr.ents) == 0 {
		return gr.floor
	}
	return gr.base + uint64(len(gr.ents)) - 1
}

// applyInstall mirrors REQ-wal-install: a floor raise with the
// supplied epoch, legal past last (the floor becomes the last), with
// the metadata entering the same fold as a floor record's.
func (a *ackedState) applyInstall(g, index, epoch uint64, meta []byte) {
	gr := a.stream(g)
	gr.removed = false
	if index <= gr.floor {
		return
	}
	gr.floorMeta = append(make([]byte, 0, len(meta)), meta...)
	gr.floorEpoch = epoch
	gr.floor = index
	if len(gr.ents) > 0 && index+1 > gr.base {
		drop := index + 1 - gr.base
		if drop > uint64(len(gr.ents)) {
			drop = uint64(len(gr.ents))
		}
		gr.ents, gr.base = gr.ents[drop:], index+1
	}
}

func (a *ackedState) applySeal(g uint64) {
	a.stream(g).sealed = true
}

func (a *ackedState) applyRemove(g uint64) {
	a.streams[g] = &ackedStream{removed: true}
}

// matches verifies the recovered store against this candidate: exact
// bounds and entry content above the floor, exact cell words 0/1, word 2
// allowed to regress to the last durable-class value (§4.3).
func (a *ackedState) matches(st *Store, streams []uint64) error {
	for _, g := range streams {
		gr := a.streams[g]
		if gr == nil {
			gr = &ackedStream{}
		}
		first, err := st.First(g)
		if err != nil {
			return fmt.Errorf("s%d First: %v", g, err)
		}
		last, err := st.Last(g)
		if err != nil {
			return fmt.Errorf("s%d Last: %v", g, err)
		}
		cell, ok, err := st.CellOf(g)
		if err != nil {
			return fmt.Errorf("s%d CellOf: %v", g, err)
		}
		if gr.removed {
			if first != 1 || last != 0 || ok {
				return fmt.Errorf("s%d removed but reads first=%d last=%d cell=%v", g, first, last, ok)
			}
			if gr.sealed {
				if err := st.Append(g, nil, cellOf(1, 1, 1), Durable); !errors.Is(err, ErrSealed) {
					return fmt.Errorf("s%d removed+resealed but the store accepted an append: %v", g, err)
				}
			}
			continue
		}
		if first != gr.floor+1 || last != gr.last() {
			return fmt.Errorf("s%d bounds (%d,%d) want (%d,%d)", g, first, last, gr.floor+1, gr.last())
		}
		if gr.floor > 0 {
			epoch, err := st.Epoch(g, gr.floor)
			if err != nil || epoch != gr.floorEpoch {
				return fmt.Errorf("s%d floor epoch (%d,%v) want %d", g, epoch, err, gr.floorEpoch)
			}
		}
		m, mok, err := st.FloorMeta(g)
		if err != nil {
			return fmt.Errorf("s%d FloorMeta: %v", g, err)
		}
		if wantOk := gr.floorMeta != nil; mok != wantOk || (wantOk && !bytes.Equal(m, gr.floorMeta)) {
			return fmt.Errorf("s%d floor meta (%v,%v) want (%v,%v)", g, m, mok, gr.floorMeta, wantOk)
		}
		if len(gr.ents) > 0 && last >= first {
			es, err := st.Entries(g, first, last+1, math.MaxInt64)
			if err != nil {
				return fmt.Errorf("s%d Entries: %v", g, err)
			}
			want := gr.ents[first-gr.base:]
			if len(es) != len(want) {
				return fmt.Errorf("s%d %d entries want %d", g, len(es), len(want))
			}
			for i := range es {
				if !entryEqual(es[i], want[i]) {
					return fmt.Errorf("s%d entry %d mismatch", g, first+uint64(i))
				}
			}
		}
		if gr.hasCell {
			if !ok {
				return fmt.Errorf("s%d cell lost", g)
			}
			if cell.Words[0] != gr.cell.Words[0] || cell.Words[1] != gr.cell.Words[1] {
				return fmt.Errorf("s%d cell (%d,%d) want (%d,%d)", g, cell.Words[0], cell.Words[1], gr.cell.Words[0], gr.cell.Words[1])
			}
			if cell.Words[2] > gr.cell.Words[2] || cell.Words[2] < gr.durW2 {
				return fmt.Errorf("s%d cell word2 %d outside [%d,%d]", g, cell.Words[2], gr.durW2, gr.cell.Words[2])
			}
		} else if ok {
			return fmt.Errorf("s%d phantom cell %v", g, cell)
		}
		if gr.sealed {
			// The fence is verified behaviorally. On refusal the probe
			// writes nothing; if the candidate mis-predicted sealed on
			// an unsealed store the append SUCCEEDS and mutates the
			// state — tolerable only because a sealed=false candidate
			// runs no probe and the acked candidate is judged first, so
			// the mutation can muddy a two-candidate failure message
			// but never manufacture a pass.
			if err := st.Append(g, nil, cellOf(1, 1, 1), Durable); !errors.Is(err, ErrSealed) {
				return fmt.Errorf("s%d sealed but the store accepted an append: %v", g, err)
			}
		}
	}
	return nil
}

// ---- the schedule harness ----

type storeCall struct {
	seamStart int
	seamEnd   int
	acked     *ackedState
	// Raw append arguments (isAppend only): the second-life backfill
	// corridor replays the crash-lost in-flight call byte-identically.
	isAppend bool
	stream   uint64
	ents     []Entry
	cell     *Cell
	class    Class
}

func crashStreams() [3]uint64 { return [3]uint64{1, 2, 3} }

// verifyStreams adds the never-written id the workload preemptively
// seals: it must verify (empty + sealed) at every crash point without
// ever being appended to.
func verifyStreams() []uint64 { return []uint64{1, 2, 3, 4} }

// runCrashWorkload drives the scripted lifecycle over a crashFS: appends
// with cell churn (word-0/1 changes AND lazy word-2 advances), a rewind
// at a higher epoch, floor raises, removal + same-ID recreation — every
// record kind and both durability classes cross every crash point.
func runCrashWorkload(t interface{ Fatalf(string, ...any) }, o Options) (*crashFS, []storeCall) {
	cfs := newCrashFS()
	if o.SegmentSize == 0 {
		o.SegmentSize = 512
	}
	o.CacheBytes, o.FS = -1, cfs
	// The path is nominal (crashFS is in-memory) but deliberately
	// absolute and outside the package directory: a mutant that
	// neuters the seam wiring must leak into the tempdir, never into
	// the observation bracket.
	st, err := Open(context.Background(), filepath.Join(os.TempDir(), "wal-crash-nominal"), o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	oracle := newAckedState()
	var calls []storeCall
	call := func(f func() error, apply func()) {
		start := cfs.opCount()
		if err := f(); err != nil {
			t.Fatalf("workload op failed: %v", err)
		}
		apply()
		calls = append(calls, storeCall{seamStart: start, seamEnd: cfs.opCount(), acked: oracle.clone()})
	}
	appendOp := func(g uint64, ents []Entry, cell *Cell, class Class) {
		call(func() error { return st.Append(g, ents, cell, class) },
			func() { oracle.applyAppend(g, ents, cell, class) })
		c := &calls[len(calls)-1]
		c.isAppend, c.stream, c.ents, c.cell, c.class = true, g, ents, cell, class
	}

	next := map[uint64]uint64{}
	for i := 0; i < 6; i++ {
		for _, g := range crashStreams() {
			n := next[g] + 1
			appendOp(g, []Entry{
				ent(n, 2, bytes.Repeat([]byte{byte(g), byte(n)}, 40)),
			}, cellOf(2, 1, n-1), Durable)
			next[g] = n
		}
	}
	appendOp(1, nil, cellOf(2, 1, next[1]), Lazy) // word-2-only advance: legally lossy
	rw := []Entry{                                // rewind at a higher epoch
		ent(next[2]-1, 3, []byte{9, 9}),
		ent(next[2], 3, []byte{9, 8}),
	}
	appendOp(2, rw, cellOf(3, 2, next[2]-2), Durable)
	fm1 := []byte{0xF1, byte(next[1])}
	call(func() error { return st.SetFloor(1, next[1]-2, fm1) },
		func() { oracle.applyFloor(1, next[1]-2, fm1) })
	call(func() error { return st.Remove(2) },
		func() { oracle.applyRemove(2) })
	appendOp(2, []Entry{ // recreated life under the same ID
		ent(1, 1, []byte{7}),
	}, cellOf(1, 0, 1), Durable)
	for i := 0; i < 10; i++ {
		for _, g := range crashStreams() {
			var n uint64
			if g == 2 {
				n = uint64(i) + 2
			} else {
				n = next[g] + 1
				next[g] = n
			}
			appendOp(g, []Entry{
				ent(n, 4, bytes.Repeat([]byte{byte(n)}, 30)),
			}, cellOf(4, 3, n-1), Durable)
		}
		if i == 5 { // reclaim mid-churn: unlink/pool-rename + later recycle cross crash points
			fm2 := []byte{0xF2, byte(next[1])}
			call(func() error { return st.SetFloor(1, next[1]-1, fm2) },
				func() { oracle.applyFloor(1, next[1]-1, fm2) })
			// An empty-meta floor: presence without bytes must also
			// survive every crash point.
			call(func() error { return st.SetFloor(2, uint64(i)+1, nil) },
				func() { oracle.applyFloor(2, uint64(i)+1, nil) })
		}
	}
	// Snapshot install on stream 3: the floor jumps past last with
	// metadata, then appends continue above the image — the install
	// record, its flush, and the post-install traffic cross every
	// crash point (REQ-wal-install).
	im := []byte{0xA5, 0x5A, 7}
	call(func() error { return st.Install(3, next[3]+4, 6, im) },
		func() { oracle.applyInstall(3, next[3]+4, 6, im) })
	next[3] += 4
	appendOp(3, []Entry{ent(next[3]+1, 6, []byte{6, 6})}, cellOf(6, 3, next[3]), Durable)
	next[3]++

	// Seal stream 1 and keep stream 2 moving: the seal record, its
	// flush, and post-seal foreign-stream traffic all cross crash points.
	call(func() error { return st.Seal(1) },
		func() { oracle.applySeal(1) })
	// Stream 2's recreated life ended the churn loop at index 11 (n=i+2,
	// i<10); its post-seal traffic continues from 12.
	appendOp(2, []Entry{ent(12, 5, []byte{5, 5})}, cellOf(5, 3, 11), Durable)
	// Preemptive fence of a never-written id (§2 Seal): empty + sealed
	// must hold across every crash point too. (Id 4 is outside the
	// workload's append set — sealing a WRITTEN stream is stream 1's
	// coverage above.)
	call(func() error { return st.Seal(4) },
		func() { oracle.applySeal(4) })
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return cfs, calls
}

// verifyCrashPoint materializes the crash state and requires the
// recovered store to match one of the two legal candidates: everything
// acked strictly before the in-flight call, or that plus the in-flight
// call applied in full.
func verifyCrashPoint(t interface{ Fatalf(string, ...any) }, dir string, cfs *crashFS, calls []storeCall, k int, pendingPick func(int) int, tear func(i, n int) int) {
	verifyCrashPointKey(t, dir, Options{}, cfs, calls, k, pendingPick, tear)
}

func verifyCrashPointKey(t interface{ Fatalf(string, ...any) }, dir string, o Options, cfs *crashFS, calls []storeCall, k int, pendingPick func(int) int, tear func(i, n int) int) {
	verifyCrashPointFromOpts(t, dir, newAckedState(), o, cfs, calls, k, pendingPick, tear)
}

// verifyCrashPointFromOpts is verifyCrashPointKey with an explicit pre-crash
// base state — the second-life harness seeds it with the state a
// prior life's recovery served (the empty state for a first life).
func verifyCrashPointFromOpts(t interface{ Fatalf(string, ...any) }, dir string, base *ackedState, o Options, cfs *crashFS, calls []storeCall, k int, pendingPick func(int) int, tear func(i, n int) int) {
	wal := filepath.Join(dir, "wal")
	if err := os.MkdirAll(wal, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := materializeCrash(wal, cfs.events, k, pendingPick, tear); err != nil {
		t.Fatalf("materialize: %v", err)
	}
	segSize := o.SegmentSize
	if segSize == 0 {
		segSize = 512
	}
	st, err := Open(context.Background(), wal, testOptions(Options{SegmentSize: segSize, CacheBytes: -1, EncryptionKey: o.EncryptionKey}))
	if err != nil {
		t.Fatalf("crash op %d: reopen refused: %v", k, err)
	}
	defer func() { _ = st.Close() }()

	acked := base
	var inflight *ackedState
	for i := range calls {
		if calls[i].seamEnd <= k {
			acked = calls[i].acked
			continue
		}
		if calls[i].seamStart < k {
			inflight = calls[i].acked
		}
		break
	}
	errA := acked.matches(st, verifyStreams())
	if errA == nil {
		return
	}
	if inflight != nil {
		if errB := inflight.matches(st, verifyStreams()); errB == nil {
			return
		} else {
			t.Fatalf("crash op %d: recovered matches neither candidate:\n acked: %v\n inflight: %v", k, errA, errB)
		}
	}
	t.Fatalf("crash op %d: recovered state diverges from acked: %v", k, errA)
}

// TestCrashSchedules: a crash after EVERY seam op, in the two
// deterministic tear extremes (all volatile writes survive / all
// vanish), with the full dirent queue surviving and with none of it.
func TestCrashSchedules(t *testing.T) {
	for _, arm := range []struct {
		name string
		opts Options
	}{
		{"wave", Options{}},
		{"pipe+prewarm", Options{Pipe: true, Prewarm: true}},
		{"encrypted-wave", Options{SegmentSize: 768, EncryptionKey: testEncKey(0x55)}},
		{"encrypted-pipe+prewarm", Options{SegmentSize: 768, Pipe: true, Prewarm: true, EncryptionKey: testEncKey(0x57)}},
	} {
		name, o := arm.name, arm.opts
		t.Run(name, func(t *testing.T) {
			cfs, calls := runCrashWorkload(t, o)
			total := len(cfs.events)
			for _, tearMode := range []string{"survive", "vanish"} {
				for _, pendMode := range []string{"all", "none"} {
					pick := func(n int) int { return n }
					if pendMode == "none" {
						pick = func(int) int { return 0 }
					}
					tear := func(_, n int) int { return n }
					if tearMode == "vanish" {
						tear = func(_, _ int) int { return 0 }
					}
					for k := 1; k <= total; k++ {
						verifyCrashPointKey(t, testStoreDir(t), o, cfs, calls, k, pick, tear)
					}
				}
			}
		})
	}
}

// observeAckedState reads a recovered store into an oracle: the
// second-life harness's seed. Everything the matcher will later judge
// is captured — bounds, entries, floor epoch and metadata, cell
// words, seal status. Word 2's durable floor is the observed value:
// the observed state was recovered from durable bytes, so a later
// crash may never regress below it (short of a second-life lazy
// write, which the matcher's corridor already models).
func observeAckedState(t *testing.T, st *Store, streams []uint64) *ackedState {
	t.Helper()
	out := newAckedState()
	for _, g := range streams {
		gr := out.stream(g)
		first, err := st.First(g)
		if err != nil {
			t.Fatalf("observe s%d First: %v", g, err)
		}
		last, err := st.Last(g)
		if err != nil {
			t.Fatalf("observe s%d Last: %v", g, err)
		}
		gr.floor = first - 1
		if gr.floor > 0 {
			if gr.floorEpoch, err = st.Epoch(g, gr.floor); err != nil {
				t.Fatalf("observe s%d floor epoch: %v", g, err)
			}
		}
		if m, ok, err := st.FloorMeta(g); err != nil {
			t.Fatalf("observe s%d FloorMeta: %v", g, err)
		} else if ok {
			// Present-but-empty metadata stays distinguishable from
			// absent (the applyFloor shape): non-nil empty, never nil.
			gr.floorMeta = append(make([]byte, 0, len(m)), m...)
		}
		if last >= first {
			ents, err := st.Entries(g, first, last+1, math.MaxInt64)
			if err != nil {
				t.Fatalf("observe s%d Entries: %v", g, err)
			}
			gr.ents, gr.base = ents, first
		}
		cell, ok, err := st.CellOf(g)
		if err != nil {
			t.Fatalf("observe s%d CellOf: %v", g, err)
		}
		gr.cell, gr.hasCell = cell, ok
		gr.durW2 = cell.Words[2]
		sealed, err := st.Sealed(g)
		if err != nil {
			t.Fatalf("observe s%d Sealed: %v", g, err)
		}
		gr.sealed = sealed
	}
	return out
}

// crashFSFromDir loads a materialized crash state into a fresh
// crashFS as its durable base: each file enters as created + written
// + datasynced, closed by one directory sync — so a second life's
// crash materialization folds the base as fully durable and the new
// events as the crashable suffix.
func crashFSFromDir(t *testing.T, src, nominal string) *crashFS {
	t.Helper()
	cfs := newCrashFS()
	des, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, de := range des {
		data, err := os.ReadFile(filepath.Join(src, de.Name()))
		if err != nil {
			t.Fatalf("load %s: %v", de.Name(), err)
		}
		f, err := cfs.Create(filepath.Join(nominal, de.Name()))
		if err != nil {
			t.Fatalf("seed create: %v", err)
		}
		if len(data) > 0 {
			if _, err := f.WriteAt(data, 0); err != nil {
				t.Fatalf("seed write: %v", err)
			}
		}
		if err := f.Datasync(); err != nil {
			t.Fatalf("seed sync: %v", err)
		}
	}
	d, err := cfs.OpenDir(nominal)
	if err != nil {
		t.Fatalf("seed dir: %v", err)
	}
	if err := d.Sync(); err != nil {
		t.Fatalf("seed dirsync: %v", err)
	}
	return cfs
}

// A torn install can have its entire digest and stream ID on disk but
// none of its index. The next life's cell frame starts exactly where that
// index belongs. If the mark can disappear independently of the cell's
// length word, the old install verifies again, compacting a durable entry.
func TestAdoptionDoesNotReviveTornInstall(t *testing.T) {
	const (
		markLen = recHdrLen + 9
		index   = 62 // body length of a plain cell-only append
	)
	ctx := context.Background()
	dir := testStoreDir(t)
	fs := newCrashFS()
	opts := Options{FS: fs, SegmentSize: 1024, CacheBytes: -1}
	entry := ent(1, 1, []byte("alive"))
	st, err := Open(ctx, dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(1, []Entry{entry}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	install := fs.opCount()
	if err := st.Install(1, index, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Cut the event history after the install write, before its flush.
	old := fs.events[install]
	if old.kind != 'w' || len(old.data) != markLen+20 || binary.LittleEndian.Uint64(old.data[markLen:]) != index {
		t.Fatalf("unexpected install event: %+v", old)
	}
	all := func(n int) int { return n }
	if err := materializeCrash(dir, fs.events, install+1, all, func(_, _ int) int { return markLen }); err != nil {
		t.Fatal(err)
	}
	check := func(st *Store) {
		t.Helper()
		if got, err := st.Entries(1, 1, 2, 1024); err != nil || len(got) != 1 || !entryEqual(got[0], entry) {
			t.Fatalf("durable entry after recovery = %v, %v; torn install must stay discarded", got, err)
		}
	}
	fs = crashFSFromDir(t, dir, dir)
	opts.FS = fs
	base := fs.opCount()
	st, err = Open(ctx, dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	check(st)
	cell := fs.opCount()
	if err := st.Append(1, nil, &Cell{}, Lazy); err != nil {
		t.Fatal(err)
	}
	cut := fs.opCount()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	w := fs.events[cell]
	if w.kind != 'w' || w.off != old.off+markLen || binary.LittleEndian.Uint32(w.data) != index || cut != cell+1 {
		t.Fatalf("expected a single unflushed cell write at the old index: %+v", fs.events[cell:cut])
	}

	// Materialize just the cell length, dropping every other volatile
	// write. Only a barrier in Open protects the mark from this cut.
	recoverAt := func(k int, tear func(int, int) int) {
		t.Helper()
		if err := materializeCrash(dir, fs.events, k, all, tear); err != nil {
			t.Fatal(err)
		}
		next, err := Open(ctx, dir, testOptions(Options{SegmentSize: opts.SegmentSize, CacheBytes: -1}))
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		check(next)
	}
	recoverAt(cut, func(_, n int) int {
		if n == len(w.data) {
			return 4
		}
		return 0
	})

	// A crash inside Open can still tear the mark at any byte. No
	// successor write can have reached the file at that point.
	for i := base; i < cell; i++ {
		if e := fs.events[i]; e.kind == 'w' && e.off == old.off && len(e.data) == markLen {
			for keep := 0; keep <= markLen; keep++ {
				recoverAt(i+1, func(_, _ int) int { return keep })
			}
			return
		}
	}
	t.Fatal("no adoption mark at the torn install")
}

// TestCrashSchedulesSecondLife: the adoption boundary
// (REQ-wal-final-tail). Crash the first life at sampled points,
// recover, and continue the workload in a SECOND recorded life on the
// adopted segment — appends resumed mid-segment over the first life's
// torn bytes, the adopted segment's rotation-seal, and floor raises
// all cross the second life's crash points; every second-life crash
// then re-verifies against the observed-recovery seed plus the acked
// second-life prefix.
func TestCrashSchedulesSecondLife(t *testing.T) {
	for _, mode := range []struct {
		name string
		opts Options
	}{
		{name: "plain", opts: Options{SegmentSize: 512}},
		{name: "encrypted", opts: Options{SegmentSize: 768, EncryptionKey: testEncKey(0x9b)}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			o := mode.opts
			cfs, firstCalls := runCrashWorkload(t, o)
			total := len(cfs.events)
			nominal := filepath.Join(os.TempDir(), "wal-crash-secondlife-"+mode.name)
			// Crash points: coarse samples across the first life, plus every
			// interior point of the call FOLLOWING the lazy write — the one
			// window where two writes are volatile at once (the lazy record
			// and the in-flight append), so the mixed tear below can vanish
			// the earlier write while the later survives: dead first-life
			// bytes above the stop, the ghost shape the adoption mark refuses.
			ks := []int{total / 5, 2 * total / 5, 3 * total / 5, 4 * total / 5, total}
			for i, c := range firstCalls {
				if c.isAppend && c.class == Lazy && i+1 < len(firstCalls) {
					for k := firstCalls[i+1].seamStart + 1; k <= firstCalls[i+1].seamEnd; k++ {
						ks = append(ks, k)
					}
					break
				}
			}
			backfills := 0
			for _, k := range ks {
				for _, arm := range []string{"survive", "vanish", "mixed"} {
					pick := func(n int) int { return n }
					tear := func(_, n int) int { return n }
					switch arm {
					case "vanish":
						pick = func(int) int { return 0 }
						tear = func(_, _ int) int { return 0 }
					case "mixed": // the earliest volatile write vanishes, later ones survive
						tear = func(i, n int) int {
							if i == 0 {
								return 0
							}
							return n
						}
					}
					dir := t.TempDir()
					wal := filepath.Join(dir, "wal")
					if err := os.MkdirAll(wal, 0o755); err != nil {
						t.Fatalf("mkdir: %v", err)
					}
					if err := materializeCrash(wal, cfs.events, k, pick, tear); err != nil {
						t.Fatalf("materialize: %v", err)
					}
					cfs2 := crashFSFromDir(t, wal, nominal)
					baseOps := cfs2.opCount()
					st, err := Open(context.Background(), nominal, testOptions(Options{SegmentSize: o.SegmentSize, CacheBytes: -1, FS: cfs2, EncryptionKey: o.EncryptionKey}))
					if err != nil {
						t.Fatalf("k=%d %s: second-life open refused: %v", k, arm, err)
					}
					seed := observeAckedState(t, st, verifyStreams())

					// The first life's in-flight call at this crash point: if
					// it was an append, the second life replays it
					// byte-identically — the consensus backfill shape the
					// adoption mark exists for (REQ-wal-final-tail). Under the
					// mixed arm its surviving bytes lie dead above the stop.
					var inflight *storeCall
					for i := range firstCalls {
						if firstCalls[i].seamStart < k && firstCalls[i].seamEnd > k {
							inflight = &firstCalls[i]
							break
						}
					}

					// The second life's workload: resume every unsealed
					// stream, churn cells, raise a floor, and write enough to
					// rotate the adopted segment at least once.
					oracle := seed.clone()
					var calls []storeCall
					call := func(f func() error, apply func()) {
						t.Helper()
						start := cfs2.opCount()
						if err := f(); err != nil {
							t.Fatalf("k=%d %s: second-life op: %v", k, arm, err)
						}
						apply()
						calls = append(calls, storeCall{seamStart: start, seamEnd: cfs2.opCount(), acked: oracle.clone()})
					}
					var live []uint64
					next := map[uint64]uint64{}
					w2 := map[uint64]uint64{}
					for _, g := range crashStreams() {
						gr := seed.stream(g) // observe seeded every verifyStream
						if gr.sealed {
							continue
						}
						live = append(live, g)
						next[g] = gr.last() + 1
						w2[g] = gr.durW2
					}
					if len(live) == 0 {
						t.Fatalf("k=%d: no unsealed stream to resume", k)
					}
					// Backfill: replay the lost in-flight append with its exact
					// arguments — entries, cell, class — before any new
					// traffic. Contiguity guard: a rewind starts at or below
					// the recovered end; a plain append exactly one above it;
					// anything else (the call landed in full, or its stream is
					// gone) skips.
					if c := inflight; c != nil && c.isAppend {
						g := c.stream
						gr := seed.stream(g)
						fits := !gr.sealed && (len(c.ents) == 0 || (c.ents[0].Index <= next[g] && c.ents[0].Index > gr.floor))
						// The call landed in full iff its last entry sits
						// recovered AT ITS EPOCH — a rewind reuses indexes, so
						// index presence alone cannot tell a lost rewind from
						// the entries it would have replaced.
						already := false
						if len(c.ents) > 0 {
							lastE := c.ents[len(c.ents)-1]
							if lastE.Index >= gr.base && lastE.Index < gr.base+uint64(len(gr.ents)) {
								already = gr.ents[lastE.Index-gr.base].Epoch == lastE.Epoch && next[g] == lastE.Index+1
							}
						}
						if fits && !already {
							call(func() error { return st.Append(g, c.ents, c.cell, c.class) },
								func() { oracle.applyAppend(g, c.ents, c.cell, c.class) })
							if len(c.ents) > 0 {
								next[g] = c.ents[len(c.ents)-1].Index + 1
							}
							backfills++
						}
					}
					for i := 0; i < 8; i++ {
						for _, g := range live {
							n, gw := next[g], w2[g]+1
							next[g], w2[g] = n+1, gw
							call(func() error {
								return st.Append(g, []Entry{ent(n, 9, bytes.Repeat([]byte{byte(g), byte(n)}, 35))}, cellOf(9, g, gw), Durable)
							}, func() {
								oracle.applyAppend(g, []Entry{ent(n, 9, bytes.Repeat([]byte{byte(g), byte(n)}, 35))}, cellOf(9, g, gw), Durable)
							})
						}
					}
					g0 := live[0]
					call(func() error { return st.Append(g0, nil, cellOf(9, g0, w2[g0]+7), Lazy) },
						func() { oracle.applyAppend(g0, nil, cellOf(9, g0, w2[g0]+7), Lazy) })
					fl := next[g0] - 3
					fm := []byte{0xC2, byte(fl)}
					call(func() error { return st.SetFloor(g0, fl, fm) },
						func() { oracle.applyFloor(g0, fl, fm) })
					if err := st.Close(); err != nil {
						t.Fatalf("second-life close: %v", err)
					}

					// Crash points start inside the adopting open's own seam
					// (the adoption-mark write, residue discards) — everything
					// after the durable base.
					for k2 := baseOps + 1; k2 <= len(cfs2.events); k2++ {
						verifyCrashPointFromOpts(t, t.TempDir(), seed.clone(), o, cfs2, calls, k2, pick, tear)
					}
				}
			}
			if backfills == 0 {
				t.Fatal("the backfill corridor never fired — the second-life geometry drifted")
			}
		})
	}
}

// TestCrashSchedulesRandomTears: rapid drives the crash point, the
// dirent-queue prefix, and an independent survive/vanish/tear choice per
// volatile write — the unordered-flushback space the deterministic
// extremes cannot cover.
func TestCrashSchedulesRandomTears(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{name: "plain", opts: Options{}},
		{name: "encrypted", opts: Options{SegmentSize: 768, EncryptionKey: testEncKey(0x56)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfs, calls := runCrashWorkload(t, tc.opts)
			total := len(cfs.events)
			rapid.Check(t, func(rt *rapid.T) {
				k := rapid.IntRange(1, total).Draw(rt, "crashpoint")
				dir, err := os.MkdirTemp("", "crash")
				if err != nil {
					rt.Fatalf("tmp: %v", err)
				}
				defer func() { _ = os.RemoveAll(dir) }()
				verifyCrashPointKey(rt, dir, tc.opts, cfs, calls, k,
					func(n int) int {
						return rapid.IntRange(0, n).Draw(rt, "pendprefix")
					},
					func(i, n int) int {
						return rapid.IntRange(0, n).Draw(rt, fmt.Sprintf("tear%d", i))
					})
			})
		})
	}
}

// TestSingleSegmentSetFloorDurabilityAndNilMetaCrashPresence pins two crash
// invariants: (1) SetFloor and Install on a single active segment (zero
// deletable sealed segments) must flush their records before returning so
// dropping all post-barrier volatile writes still recovers the raised floor
// and ok==true for nil metadata, and (2) nil floor/install metadata must
// retain ok==true across cross-rotation pin-refresh reclamation of segment 1.
func TestSingleSegmentSetFloorDurabilityAndNilMetaCrashPresence(t *testing.T) {
	cfs := newCrashFS()
	o := Options{SegmentSize: 1024, FS: cfs}
	st, err := Open(context.Background(), "/wal", o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := uint64(1); i <= 5; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, []byte("v"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	// Single active segment (no sealed segments): SetFloor(1, 5, nil) compacts
	// all of stream 1's segment-1 entries in place (leaving floorSeg == 1) and
	// Install(3, 10, 4, nil) leaves instSeg == 1, both with nil metadata.
	if err := st.SetFloor(1, 5, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Install(3, 10, 4, nil); err != nil {
		t.Fatal(err)
	}
	if _, sealedN, berr := st.ReclaimBlockers(nil); berr != nil || sealedN != 0 {
		t.Fatalf("expected single active segment before rotation, got sealed=%d err=%v", sealedN, berr)
	}
	kSingle := cfs.opCount()

	// Rotate out of segment 1 using stream 2 and compact stream 2's entries,
	// forcing removeDeletable -> refreshPins to re-emit both stream 1's nil-meta
	// floor pin and stream 3's nil-meta install pin before reclaiming segment 1.
	big := bytes.Repeat([]byte("r"), 300)
	for i := uint64(1); i <= 5; i++ {
		if err := st.Append(2, []Entry{ent(i, 1, big)}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetFloor(2, 5, []byte("s2")); err != nil {
		t.Fatal(err)
	}
	if blockers, sealedN, berr := st.ReclaimBlockers(nil); berr != nil || sealedN != 0 || len(blockers) != 0 {
		t.Fatalf("expected all sealed segments reclaimed via pin refresh, got blockers=%v sealed=%d err=%v", blockers, sealedN, berr)
	}
	kRefreshed := cfs.opCount()
	_ = st.Close()

	vanishAll := func(int) int { return 0 }
	vanishWrite := func(int, int) int { return 0 }

	// Crash 1: immediately after single-segment SetFloor/Install, all volatile writes vanish.
	dir1 := testStoreDir(t)
	if err := materializeCrash(dir1, cfs.events, kSingle, vanishAll, vanishWrite); err != nil {
		t.Fatal(err)
	}
	st1, err := Open(context.Background(), dir1, Options{SegmentSize: 1024})
	if err != nil {
		t.Fatalf("reopen single-segment crash: %v", err)
	}
	defer func() { _ = st1.Close() }()
	if first, ferr := st1.First(1); ferr != nil || first != 6 {
		t.Fatalf("single-segment crash First(1) = (%d, %v), want (6, nil)", first, ferr)
	}
	if meta, ok, merr := st1.FloorMeta(1); merr != nil || !ok || len(meta) != 0 {
		t.Fatalf("single-segment crash FloorMeta(1) = (%x, %v, %v), want ([], true, nil)", meta, ok, merr)
	}
	if first3, ferr := st1.First(3); ferr != nil || first3 != 11 {
		t.Fatalf("single-segment crash First(3) = (%d, %v), want (11, nil)", first3, ferr)
	}
	if meta3, ok3, merr := st1.FloorMeta(3); merr != nil || !ok3 || len(meta3) != 0 {
		t.Fatalf("single-segment crash FloorMeta(3) = (%x, %v, %v), want ([], true, nil)", meta3, ok3, merr)
	}

	// Crash 2: immediately after pin-refreshed nil-meta floor & install reclamation, all volatile writes vanish.
	dir2 := testStoreDir(t)
	if err := materializeCrash(dir2, cfs.events, kRefreshed, vanishAll, vanishWrite); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(context.Background(), dir2, Options{SegmentSize: 1024})
	if err != nil {
		t.Fatalf("reopen pin-refreshed crash: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if first, ferr := st2.First(1); ferr != nil || first != 6 {
		t.Fatalf("pin-refreshed crash First(1) = (%d, %v), want (6, nil)", first, ferr)
	}
	if meta, ok, merr := st2.FloorMeta(1); merr != nil || !ok || len(meta) != 0 {
		t.Fatalf("pin-refreshed crash FloorMeta(1) = (%x, %v, %v), want ([], true, nil)", meta, ok, merr)
	}
	if first3, ferr := st2.First(3); ferr != nil || first3 != 11 {
		t.Fatalf("pin-refreshed crash First(3) = (%d, %v), want (11, nil)", first3, ferr)
	}
	if meta3, ok3, merr := st2.FloorMeta(3); merr != nil || !ok3 || len(meta3) != 0 {
		t.Fatalf("pin-refreshed crash FloorMeta(3) = (%x, %v, %v), want ([], true, nil)", meta3, ok3, merr)
	}
}

// treeCrashFS models per-directory hierarchical dirent durability from a
// caller-provisioned durable root downward: MkdirAll creates volatile child-dir
// entries in each parent directory, Create/Rename/Remove queue volatile file
// entries in their immediate parent directory, Dir.Sync(p) commits only p's
// pending child entries, and crashDropUnsynced drops every unsynced directory
// entry (recursively unreachable subtrees vanish with their parent entry) and
// every unsynced file write.
type treeCrashFS struct {
	mu            sync.Mutex
	elideRootSync string
	nextID        int

	liveDirs    map[string]bool
	durDirs     map[string]map[string]bool // parent -> durable child dir basenames
	pendDirs    map[string][]string        // parent -> volatile child dir basenames
	liveFiles   map[string]int             // full path -> inode id
	durFiles    map[string]map[string]int  // parent -> basename -> inode id
	pendFileOps map[string][]fsEvent       // parent -> volatile create/rename/remove ops
	liveData    map[int][]byte
	durData     map[int][]byte
}

func newTreeCrashFS(durableRoot string) *treeCrashFS {
	root := filepath.Clean(durableRoot)
	tfs := &treeCrashFS{
		liveDirs:    map[string]bool{root: true},
		durDirs:     map[string]map[string]bool{root: {}},
		pendDirs:    map[string][]string{},
		liveFiles:   map[string]int{},
		durFiles:    map[string]map[string]int{root: {}},
		pendFileOps: map[string][]fsEvent{},
		liveData:    map[int][]byte{},
		durData:     map[int][]byte{},
	}
	return tfs
}

func (tfs *treeCrashFS) MkdirAll(p string) error {
	tfs.mu.Lock()
	defer tfs.mu.Unlock()
	clean := filepath.Clean(p)
	var chain []string
	for cur := clean; !tfs.liveDirs[cur]; cur = filepath.Dir(cur) {
		parent := filepath.Dir(cur)
		if parent == cur {
			return &os.PathError{Op: "mkdir", Path: p, Err: os.ErrNotExist}
		}
		chain = append(chain, cur)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		cur := chain[i]
		parent := filepath.Dir(cur)
		tfs.liveDirs[cur] = true
		if tfs.durDirs[cur] == nil {
			tfs.durDirs[cur] = map[string]bool{}
		}
		if tfs.durFiles[cur] == nil {
			tfs.durFiles[cur] = map[string]int{}
		}
		tfs.pendDirs[parent] = append(tfs.pendDirs[parent], filepath.Base(cur))
	}
	return nil
}

func (tfs *treeCrashFS) OpenDir(name string) (Dir, error) {
	tfs.mu.Lock()
	defer tfs.mu.Unlock()
	clean := filepath.Clean(name)
	if !tfs.liveDirs[clean] {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	}
	return &treeCrashDir{fs: tfs, dir: clean}, nil
}

func (tfs *treeCrashFS) Create(name string) (File, error) {
	tfs.mu.Lock()
	defer tfs.mu.Unlock()
	clean := filepath.Clean(name)
	parent := filepath.Dir(clean)
	if !tfs.liveDirs[parent] {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	}
	if _, exists := tfs.liveFiles[clean]; exists {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrExist}
	}
	tfs.nextID++
	id := tfs.nextID
	tfs.liveFiles[clean] = id
	tfs.pendFileOps[parent] = append(tfs.pendFileOps[parent], fsEvent{kind: 'c', name: filepath.Base(clean), id: id})
	return &treeCrashFile{fs: tfs, id: id}, nil
}

func (tfs *treeCrashFS) OpenWrite(name string) (File, error) {
	tfs.mu.Lock()
	defer tfs.mu.Unlock()
	clean := filepath.Clean(name)
	if !tfs.liveDirs[filepath.Dir(clean)] {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	}
	id, ok := tfs.liveFiles[clean]
	if !ok {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	}
	return &treeCrashFile{fs: tfs, id: id}, nil
}

func (tfs *treeCrashFS) OpenRead(name string) (File, error) {
	return tfs.OpenWrite(name)
}

func (tfs *treeCrashFS) Rename(oldpath, newpath string) error {
	tfs.mu.Lock()
	defer tfs.mu.Unlock()
	co, cn := filepath.Clean(oldpath), filepath.Clean(newpath)
	po, pn := filepath.Dir(co), filepath.Dir(cn)
	if po != pn || !tfs.liveDirs[po] {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: os.ErrNotExist}
	}
	id, ok := tfs.liveFiles[co]
	if !ok {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: os.ErrNotExist}
	}
	delete(tfs.liveFiles, co)
	tfs.liveFiles[cn] = id
	tfs.pendFileOps[po] = append(tfs.pendFileOps[po], fsEvent{kind: 'r', name: filepath.Base(co), newName: filepath.Base(cn), id: id})
	return nil
}

func (tfs *treeCrashFS) Remove(name string) error {
	tfs.mu.Lock()
	defer tfs.mu.Unlock()
	clean := filepath.Clean(name)
	parent := filepath.Dir(clean)
	if !tfs.liveDirs[parent] {
		return &os.PathError{Op: "remove", Path: name, Err: os.ErrNotExist}
	}
	if _, ok := tfs.liveFiles[clean]; !ok {
		return &os.PathError{Op: "remove", Path: name, Err: os.ErrNotExist}
	}
	delete(tfs.liveFiles, clean)
	tfs.pendFileOps[parent] = append(tfs.pendFileOps[parent], fsEvent{kind: 'd', name: filepath.Base(clean)})
	return nil
}

func (tfs *treeCrashFS) crashDropUnsynced(durableRoot string) *treeCrashFS {
	tfs.mu.Lock()
	defer tfs.mu.Unlock()
	root := filepath.Clean(durableRoot)
	after := newTreeCrashFS(root)
	after.nextID = tfs.nextID

	// BFS from durableRoot strictly along durDirs edges.
	queue := []string{root}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		after.liveDirs[cur] = true
		if after.durDirs[cur] == nil {
			after.durDirs[cur] = map[string]bool{}
		}
		if after.durFiles[cur] == nil {
			after.durFiles[cur] = map[string]int{}
		}
		for childBase := range tfs.durDirs[cur] {
			after.durDirs[cur][childBase] = true
			queue = append(queue, filepath.Join(cur, childBase))
		}
		for fileBase, id := range tfs.durFiles[cur] {
			full := filepath.Join(cur, fileBase)
			after.durFiles[cur][fileBase] = id
			after.liveFiles[full] = id
			b := append([]byte(nil), tfs.durData[id]...)
			after.durData[id] = b
			after.liveData[id] = append([]byte(nil), b...)
		}
	}
	return after
}

type treeCrashDir struct {
	fs  *treeCrashFS
	dir string
}

func (d *treeCrashDir) ReadNames() ([]string, error) {
	d.fs.mu.Lock()
	defer d.fs.mu.Unlock()
	if !d.fs.liveDirs[d.dir] {
		return nil, &os.PathError{Op: "readdir", Path: d.dir, Err: os.ErrNotExist}
	}
	var out []string
	for dir := range d.fs.liveDirs {
		if dir != d.dir && filepath.Dir(dir) == d.dir {
			out = append(out, filepath.Base(dir))
		}
	}
	for file := range d.fs.liveFiles {
		if filepath.Dir(file) == d.dir {
			out = append(out, filepath.Base(file))
		}
	}
	return out, nil
}

func (d *treeCrashDir) Sync() error {
	d.fs.mu.Lock()
	defer d.fs.mu.Unlock()
	if d.fs.elideRootSync != "" && d.dir == d.fs.elideRootSync {
		return nil
	}
	if d.fs.durDirs[d.dir] == nil {
		d.fs.durDirs[d.dir] = map[string]bool{}
	}
	for _, sub := range d.fs.pendDirs[d.dir] {
		d.fs.durDirs[d.dir][sub] = true
	}
	delete(d.fs.pendDirs, d.dir)

	if d.fs.durFiles[d.dir] == nil {
		d.fs.durFiles[d.dir] = map[string]int{}
	}
	for _, op := range d.fs.pendFileOps[d.dir] {
		switch op.kind {
		case 'c':
			d.fs.durFiles[d.dir][op.name] = op.id
		case 'r':
			delete(d.fs.durFiles[d.dir], op.name)
			d.fs.durFiles[d.dir][op.newName] = op.id
		case 'd':
			delete(d.fs.durFiles[d.dir], op.name)
		}
	}
	delete(d.fs.pendFileOps, d.dir)
	return nil
}

func (d *treeCrashDir) TryLock() error { return nil }
func (d *treeCrashDir) Close() error   { return nil }

type treeCrashFile struct {
	fs *treeCrashFS
	id int
}

func (f *treeCrashFile) WriteAt(p []byte, off int64) (int, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	f.fs.liveData[f.id] = applyWrite(f.fs.liveData[f.id], off, p)
	return len(p), nil
}

func (f *treeCrashFile) ReadAt(p []byte, off int64) (int, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	b := f.fs.liveData[f.id]
	if off >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *treeCrashFile) Datasync() error {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	f.fs.durData[f.id] = append([]byte(nil), f.fs.liveData[f.id]...)
	return nil
}

func (f *treeCrashFile) Sync() error           { return f.Datasync() }
func (f *treeCrashFile) Fallocate(int64) error { return nil }
func (f *treeCrashFile) TryLock() error        { return nil }
func (f *treeCrashFile) Close() error          { return nil }

// TestConfinedFSRootAndNestedDirCrashDurability proves that Open under
// ConfinedFS durably flushes every newly created intermediate directory up
// through the caller-provisioned ConfinedFS root boundary so acked durable
// writes survive power loss for both direct (root/wal) and nested
// (root/a/b/wal) children — paired with a negative control demonstrating that
// eliding the root sync loses the entire acked WAL subtree on crash.
func TestConfinedFSRootAndNestedDirCrashDurability(t *testing.T) {
	const root = "/data"
	for _, rel := range []string{"wal", filepath.Join("a", "b", "wal")} {
		storeDir := filepath.Join(root, rel)
		t.Run(rel, func(t *testing.T) {
			// Positive check: ConfinedFS syncs through root, so acked durable
			// writes across initial open, rotation, and reclamation survive crash.
			tfs := newTreeCrashFS(root)
			cfs := ConfinedFS(root, tfs)
			st, err := Open(context.Background(), storeDir, Options{
				SegmentSize: 512,
				FS:          cfs,
			})
			if err != nil {
				t.Fatalf("Open(%q): %v", storeDir, err)
			}
			for i := uint64(1); i <= 6; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 96))}, cellOf(1, 1, i), Durable); err != nil {
					t.Fatalf("Append(%d): %v", i, err)
				}
			}
			if err := st.SetFloor(1, 3, []byte("floor-3")); err != nil {
				t.Fatalf("SetFloor: %v", err)
			}

			crashed := tfs.crashDropUnsynced(root)
			crashedCFS := ConfinedFS(root, crashed)
			sum, err := Inspect(context.Background(), storeDir, Options{FS: crashedCFS})
			if err != nil {
				t.Fatalf("Inspect after crash: %v", err)
			}
			ss, ok := sum.Streams[1]
			if !ok || ss.Floor != 3 || ss.Last != 6 || !ss.HasCell || ss.Cell.Words[2] != 6 {
				t.Fatalf("Inspect after crash = %+v (ok=%v), want Floor=3 Last=6 Cell.Words[2]=6", ss, ok)
			}
			st2, err := Open(context.Background(), storeDir, Options{
				SegmentSize: 512,
				FS:          crashedCFS,
			})
			if err != nil {
				t.Fatalf("Reopen after crash: %v", err)
			}
			ents, err := st2.Entries(1, 4, 7, 1<<20)
			if err != nil || len(ents) != 3 || ents[0].Index != 4 || ents[2].Index != 6 {
				_ = st2.Close()
				t.Fatalf("Entries after crash = (%d, %v), want 4..6", len(ents), err)
			}
			_ = st2.Close()
			_ = st.Close()

			// Paired causal negative control: if root's Sync() were a no-op
			// (as under the old virtualDir), the unsynced child dirent inside
			// root vanishes on power loss and wipes out the acked WAL.
			badTFS := newTreeCrashFS(root)
			badTFS.elideRootSync = filepath.Clean(root)
			badSt, err := Open(context.Background(), storeDir, Options{
				SegmentSize: 512,
				FS:          ConfinedFS(root, badTFS),
			})
			if err != nil {
				t.Fatalf("Open control: %v", err)
			}
			if err := badSt.Append(1, []Entry{ent(1, 1, []byte("lost-without-root-sync"))}, nil, Durable); err != nil {
				t.Fatalf("Append control: %v", err)
			}
			badCrashed := badTFS.crashDropUnsynced(root)
			if _, err := Inspect(context.Background(), storeDir, Options{FS: ConfinedFS(root, badCrashed)}); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("negative control Inspect err = %v, want fs.ErrNotExist when root sync is elided", err)
			}
			_ = badSt.Close()
		})
	}
}

type activeSyncCoverEvent struct {
	seamIdx    int
	coveredSeq uint64
}

type pipelinedCoverFS struct {
	FS
	cfs      *crashFS
	writeSeq func() uint64
	mu       sync.Mutex
	files    []*pipelinedCoverFile
	covers   []activeSyncCoverEvent
}

func (p *pipelinedCoverFS) Unwrap() FS { return p.FS }

func (p *pipelinedCoverFS) Create(name string) (File, error) {
	f, err := p.FS.Create(name)
	if err != nil {
		return nil, err
	}
	cf := &pipelinedCoverFile{File: f, parent: p, name: name}
	p.mu.Lock()
	p.files = append(p.files, cf)
	p.mu.Unlock()
	return cf, nil
}

func (p *pipelinedCoverFS) OpenWrite(name string) (File, error) {
	f, err := p.FS.OpenWrite(name)
	if err != nil {
		return nil, err
	}
	cf := &pipelinedCoverFile{File: f, parent: p, name: name}
	p.mu.Lock()
	p.files = append(p.files, cf)
	p.mu.Unlock()
	return cf, nil
}

func (p *pipelinedCoverFS) Rename(oldname, newname string) error {
	if err := p.FS.Rename(oldname, newname); err != nil {
		return err
	}
	p.mu.Lock()
	for _, cf := range p.files {
		if cf.name == oldname {
			cf.name = newname
		}
	}
	p.mu.Unlock()
	return nil
}

func (p *pipelinedCoverFS) coveredAt(k int) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	var cov uint64
	for _, ev := range p.covers {
		if ev.seamIdx <= k && ev.coveredSeq > cov {
			cov = ev.coveredSeq
		}
	}
	return cov
}

type pipelinedCoverFile struct {
	File
	parent *pipelinedCoverFS
	name   string
}

func (f *pipelinedCoverFile) Datasync() error {
	f.parent.mu.Lock()
	isSeg := filepath.Ext(f.name) == ".seg"
	f.parent.mu.Unlock()
	var preSeq uint64
	if isSeg && f.parent.writeSeq != nil {
		preSeq = f.parent.writeSeq()
	}
	if err := f.File.Datasync(); err != nil {
		return err
	}
	if isSeg && preSeq > 0 {
		seamIdx := f.parent.cfs.opCount()
		f.parent.mu.Lock()
		f.parent.covers = append(f.parent.covers, activeSyncCoverEvent{
			seamIdx:    seamIdx,
			coveredSeq: preSeq,
		})
		f.parent.mu.Unlock()
	}
	return nil
}

type streamPrefixStep struct {
	submitStart int
	ackSeam     int
	seq         uint64
	state       *ackedState
}

// TestCrashSchedulesPipelinedAsyncPrefix verifies REQ-wal-acked-durable for
// pipelined multi-in-flight AppendAsync workloads across rotations, rewinds,
// cell revisions, lazy cell writes, SetFloor, Install, Remove + recreation,
// Seal, page/prefix tears, and the flush-to-publication window:
//   - every append covered by a completed flush barrier (even before its done
//     channel is read or published) or observed via DurableSeq survives every
//     crash point;
//   - beyond the mandatory flush-covered floor, zero or more subsequent
//     pipelined appends survive strictly as a whole-record ordered prefix per
//     stream (never gapped like A, C without B, and never partial).
func TestCrashSchedulesPipelinedAsyncPrefix(t *testing.T) {
	streams := []uint64{1, 2, 3}
	for _, arm := range []struct {
		name string
		opts Options
	}{
		{"wave", Options{SegmentSize: 1024}},
		{"pipe+prewarm", Options{SegmentSize: 1024, Pipe: true, Prewarm: true}},
		{"encrypted-wave", Options{SegmentSize: 1024, EncryptionKey: testEncKey(0x61)}},
		{"encrypted-pipe+prewarm", Options{SegmentSize: 1024, Pipe: true, Prewarm: true, EncryptionKey: testEncKey(0x63)}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			cfs := newCrashFS()
			var st *Store
			pfs := &pipelinedCoverFS{
				FS:  cfs,
				cfs: cfs,
				writeSeq: func() uint64 {
					if st == nil {
						return 0
					}
					return st.seg.writeSeq.Load()
				},
			}
			o := arm.opts
			o.CacheBytes = -1
			o.FS = pfs

			var err error
			st, err = Open(context.Background(), filepath.Join(os.TempDir(), "wal-pipe-crash"), o)
			if err != nil {
				t.Fatalf("open: %v", err)
			}

			perStream := map[uint64][]streamPrefixStep{}
			cur := map[uint64]*ackedState{}
			for _, g := range streams {
				base := newAckedState()
				cur[g] = base
				perStream[g] = []streamPrefixStep{{submitStart: 0, ackSeam: 0, seq: 0, state: base.clone()}}
			}

			type waiter struct {
				g       uint64
				stepIdx int
				done    <-chan error
			}
			var pending []waiter

			// Hold flushes during pipelined bursts so 3-4 consecutive appends per
			// stream share a single barrier and straddle volatile/torn crash points.
			var holdMu sync.Mutex
			var holdCh chan struct{}
			st.seg.flushGate = func() {
				holdMu.Lock()
				ch := holdCh
				holdMu.Unlock()
				if ch != nil {
					<-ch
				}
			}
			beginBurst := func() {
				holdMu.Lock()
				if holdCh == nil {
					holdCh = make(chan struct{})
				}
				holdMu.Unlock()
			}
			drainBurst := func() {
				holdMu.Lock()
				ch := holdCh
				holdCh = nil
				holdMu.Unlock()
				if ch != nil {
					close(ch)
				}
				for _, w := range pending {
					if err := <-w.done; err != nil {
						t.Fatalf("async waiter s%d step %d: %v", w.g, w.stepIdx, err)
					}
					ackAt := cfs.opCount()
					step := &perStream[w.g][w.stepIdx]
					if ackAt < step.ackSeam {
						step.ackSeam = ackAt
					}
				}
				pending = pending[:0]
			}

			submitAsync := func(g uint64, ents []Entry, cell *Cell) {
				if wl, ok := appendWireLen(ents, cell != nil, st.seg.cipher != nil); ok {
					st.seg.mu.Lock()
					rem := st.seg.maxSize - st.seg.size
					st.seg.mu.Unlock()
					if wl > rem {
						drainBurst()
						beginBurst()
					}
				}
				start := cfs.opCount()
				seq, done, err := st.AppendAsync(g, ents, cell)
				if err != nil {
					t.Fatalf("AppendAsync s%d: %v", g, err)
				}
				nextState := cur[g].clone()
				nextState.applyAppend(g, ents, cell, Durable)
				cur[g] = nextState
				idx := len(perStream[g])
				perStream[g] = append(perStream[g], streamPrefixStep{
					submitStart: start,
					ackSeam:     math.MaxInt,
					seq:         seq,
					state:       nextState.clone(),
				})
				pending = append(pending, waiter{g: g, stepIdx: idx, done: done})
			}
			runSync := func(g uint64, isLazy bool, fn func() error, apply func(*ackedState)) {
				start := cfs.opCount()
				if err := fn(); err != nil {
					t.Fatalf("sync op s%d: %v", g, err)
				}
				end := cfs.opCount()
				nextState := cur[g].clone()
				apply(nextState)
				cur[g] = nextState
				ackSeam := end
				var seq uint64
				if isLazy {
					// Lazy cell writes carry no durability ack until a later barrier.
					ackSeam = math.MaxInt
					seq = math.MaxUint64
				} else {
					seq = st.seg.writeSeq.Load()
				}
				perStream[g] = append(perStream[g], streamPrefixStep{
					submitStart: start,
					ackSeam:     ackSeam,
					seq:         seq,
					state:       nextState.clone(),
				})
			}

			// Burst 1: 4 pipelined appends per stream across rotations + lazy cell.
			beginBurst()
			for i := uint64(1); i <= 4; i++ {
				for _, g := range streams {
					submitAsync(g, []Entry{
						ent(i, 1, bytes.Repeat([]byte{byte(g), byte(i)}, 28)),
					}, cellOf(1, g, i))
				}
			}
			runSync(1, true,
				func() error {
					if wl, ok := appendWireLen(nil, true, st.seg.cipher != nil); ok {
						st.seg.mu.Lock()
						rem := st.seg.maxSize - st.seg.size
						st.seg.mu.Unlock()
						if wl > rem {
							drainBurst()
							beginBurst()
						}
					}
					return st.Append(1, nil, cellOf(1, 1, 99), Lazy)
				},
				func(a *ackedState) { a.applyAppend(1, nil, cellOf(1, 1, 99), Lazy) })
			drainBurst()

			// Burst 2: pipelined rewind + extension on stream 2, floor raise on
			// stream 1, and Remove + Install-above-1 + pipelined appends on stream 3.
			runSync(1, false,
				func() error { return st.SetFloor(1, 2, []byte("f2")) },
				func(a *ackedState) { a.applyFloor(1, 2, []byte("f2")) })
			runSync(3, false,
				func() error { return st.Remove(3) },
				func(a *ackedState) { a.applyRemove(3) })
			runSync(3, false,
				func() error { return st.Install(3, 5, 3, []byte("inst5")) },
				func(a *ackedState) { a.applyInstall(3, 5, 3, []byte("inst5")) })

			beginBurst()
			submitAsync(2, []Entry{ent(3, 2, []byte("rw3")), ent(4, 2, []byte("rw4"))}, cellOf(2, 2, 4))
			submitAsync(2, []Entry{ent(5, 2, []byte("rw5"))}, nil)
			submitAsync(2, []Entry{ent(6, 2, []byte("rw6"))}, cellOf(2, 2, 6))
			submitAsync(1, []Entry{ent(5, 1, bytes.Repeat([]byte{0x51}, 36))}, cellOf(1, 1, 5))
			submitAsync(1, []Entry{ent(6, 1, bytes.Repeat([]byte{0x61}, 36))}, nil)
			submitAsync(3, []Entry{ent(6, 3, []byte("s3-6"))}, cellOf(3, 3, 6))
			submitAsync(3, []Entry{ent(7, 3, []byte("s3-7"))}, cellOf(3, 3, 7))
			drainBurst()

			runSync(2, false,
				func() error { return st.Seal(2) },
				func(a *ackedState) { a.applySeal(2) })
			st.seg.flushGate = nil
			finalWriteSeq := st.seg.writeSeq.Load()
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			total := len(cfs.events)
			if gotCov := pfs.coveredAt(total); gotCov < finalWriteSeq {
				t.Fatalf("pipelinedCoverFS tracked covSeq=%d at end of workload, want >= %d (prewarm rename tracking broken)", gotCov, finalWriteSeq)
			}
			observedMidBurstPrefix := false
			for _, mode := range []struct {
				name string
				pick func(int) int
				tear func(i, n int) int
			}{
				{"survive-all", func(n int) int { return n }, func(_, n int) int { return n }},
				{"vanish-none", func(int) int { return 0 }, func(_, _ int) int { return 0 }},
				{"torn-half", func(n int) int { return n / 2 }, func(i, n int) int { return (i*37 + 13) % (n + 1) }},
				{"keep-prefix-tear-tail", func(n int) int { return n }, func(i, n int) int {
					if i%2 == 0 {
						return n
					}
					return n / 2
				}},
			} {
				for k := 1; k <= total; k++ {
					walDir := filepath.Join(testStoreDir(t), "wal")
					if err := os.MkdirAll(walDir, 0o755); err != nil {
						t.Fatalf("mkdir: %v", err)
					}
					if err := materializeCrash(walDir, cfs.events, k, mode.pick, mode.tear); err != nil {
						t.Fatalf("materialize %s k=%d: %v", mode.name, k, err)
					}
					rec, err := Open(context.Background(), walDir, testOptions(Options{
						SegmentSize:   arm.opts.SegmentSize,
						CacheBytes:    -1,
						EncryptionKey: arm.opts.EncryptionKey,
					}))
					if err != nil {
						t.Fatalf("%s crash op %d: reopen refused: %v", mode.name, k, err)
					}

					covSeq := pfs.coveredAt(k)
					for _, g := range streams {
						steps := perStream[g]
						minIdx := 0
						maxIdx := 0
						for idx, sp := range steps {
							if sp.submitStart < k {
								maxIdx = idx
							}
							if idx > 0 && (sp.ackSeam <= k || (sp.seq != math.MaxUint64 && sp.seq <= covSeq)) {
								minIdx = idx
							}
						}
						matched := -1
						for idx := minIdx; idx <= maxIdx; idx++ {
							if matchStreamReadOnly(rec, g, steps[idx].state) == nil {
								matched = idx
								break
							}
							// §4.3 split-cell candidate: pin-refresh may durably
							// re-emit step idx+1's cell ahead of its entries.
							if idx+1 <= maxIdx {
								if split := splitCellCandidate(steps[idx].state, steps[idx+1].state, g); split != nil {
									if matchStreamReadOnly(rec, g, split) == nil {
										matched = idx
										break
									}
								}
							}
						}
						if matched < 0 {
							errMin := matchStreamReadOnly(rec, g, steps[minIdx].state)
							errMax := matchStreamReadOnly(rec, g, steps[maxIdx].state)
							_ = rec.Close()
							t.Fatalf("%s crash op %d stream %d (covSeq=%d): recovered state matches no ordered prefix in [%d..%d]:\n min(%d): %v\n max(%d): %v",
								mode.name, k, g, covSeq, minIdx, maxIdx, minIdx, errMin, maxIdx, errMax)
						}
						if matched > minIdx && matched < maxIdx {
							observedMidBurstPrefix = true
						}
					}
					if err := rec.Close(); err != nil {
						t.Fatalf("%s crash op %d close: %v", mode.name, k, err)
					}
					_ = os.RemoveAll(filepath.Dir(walDir))
				}
			}
			if !observedMidBurstPrefix {
				t.Fatal("pipelined crash sweep never exercised an intermediate surviving prefix strictly between minIdx and maxIdx")
			}
		})
	}
}

// matchStreamReadOnly checks whether st's state for stream g equals cand
// without issuing mutating probe appends on sealed streams.
func matchStreamReadOnly(st *Store, g uint64, cand *ackedState) error {
	sealed, err := st.Sealed(g)
	if err != nil {
		return fmt.Errorf("s%d Sealed: %v", g, err)
	}
	gr := cand.streams[g]
	wantSealed := gr != nil && gr.sealed
	if sealed != wantSealed {
		return fmt.Errorf("s%d Sealed=%v want %v", g, sealed, wantSealed)
	}
	clone := cand.clone()
	if cgr := clone.streams[g]; cgr != nil {
		cgr.sealed = false
	}
	return clone.matches(st, []uint64{g})
}

func splitCellCandidate(base, next *ackedState, g uint64) *ackedState {
	igr, ok := next.streams[g]
	if !ok || !igr.hasCell {
		return nil
	}
	cand := base.clone()
	cgr := cand.stream(g)
	cgr.cell.Words[0], cgr.cell.Words[1] = igr.cell.Words[0], igr.cell.Words[1]
	cgr.hasCell = true
	cgr.removed = false
	if igr.cell.Words[2] > cgr.cell.Words[2] {
		cgr.cell.Words[2] = igr.cell.Words[2]
	}
	if igr.cell.Words[2] < cgr.durW2 {
		cgr.durW2 = igr.cell.Words[2]
	}
	return cand
}

func TestCrashFSGlobCrossPlatformSeparators(t *testing.T) {
	disk := newCrashFS()
	keys := []string{
		"wal/0000000000000001.seg",
		`wal\0000000000000002.pool`,
		`wal\0000000000000003.seg`,
		`wal\sub\0000000000000004.pool`,
		`other\0000000000000005.pool`,
	}
	for _, k := range keys {
		f, err := disk.Create(k)
		if err != nil {
			t.Fatalf("Create(%q): %v", k, err)
		}
		_ = f.Close()
	}

	gotPools := disk.globTest("wal/*.pool")
	if len(gotPools) != 1 || gotPools[0] != `wal\0000000000000002.pool` {
		t.Fatalf("globTest(wal/*.pool) = %v, want [wal\\0000000000000002.pool]", gotPools)
	}
	gotWinPools := disk.globTest(`wal\*.pool`)
	if len(gotWinPools) != 1 || gotWinPools[0] != `wal\0000000000000002.pool` {
		t.Fatalf("globTest(wal\\*.pool) = %v, want [wal\\0000000000000002.pool]", gotWinPools)
	}
	gotSegs := disk.globTest("wal/*.seg")
	sort.Strings(gotSegs)
	if len(gotSegs) != 2 || gotSegs[0] != "wal/0000000000000001.seg" || gotSegs[1] != `wal\0000000000000003.seg` {
		t.Fatalf("globTest(wal/*.seg) = %v", gotSegs)
	}
	if bad := disk.globTest("wal/[*.pool"); len(bad) != 0 {
		t.Fatalf("malformed glob pattern matched %v, want empty", bad)
	}
}
