package wal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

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
//     candidate in dstbubble_test.go).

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

func (c *crashFS) OpenDir(name string) (File, error) {
	return &crashHandle{fs: c, id: -1}, nil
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

func (c *crashFS) Glob(pattern string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for name := range c.names {
		if ok, _ := filepath.Match(pattern, name); ok {
			out = append(out, name)
		}
	}
	return out, nil
}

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

func (h *crashHandle) Close() error   { return nil }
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

var crashStreams = []uint64{1, 2, 3}

// verifyStreams adds the never-written id the workload preemptively
// seals: it must verify (empty + sealed) at every crash point without
// ever being appended to.
var verifyStreams = []uint64{1, 2, 3, 4}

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
	st, err := Open(filepath.Join(os.TempDir(), "wal-crash-nominal"), o)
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
		for _, g := range crashStreams {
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
		for _, g := range crashStreams {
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
	st, err := Open(wal, testOptions(Options{SegmentSize: segSize, CacheBytes: -1, EncryptionKey: o.EncryptionKey}))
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
	errA := acked.matches(st, verifyStreams)
	if errA == nil {
		return
	}
	if inflight != nil {
		if errB := inflight.matches(st, verifyStreams); errB == nil {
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
	for name, o := range map[string]Options{
		"wave":           {},
		"pipe+prewarm":   {Pipe: true, Prewarm: true},
		"encrypted-wave": {SegmentSize: 768, EncryptionKey: testEncKey(0x55)},
	} {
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
					st, err := Open(nominal, testOptions(Options{SegmentSize: o.SegmentSize, CacheBytes: -1, FS: cfs2, EncryptionKey: o.EncryptionKey}))
					if err != nil {
						t.Fatalf("k=%d %s: second-life open refused: %v", k, arm, err)
					}
					seed := observeAckedState(t, st, verifyStreams)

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
					for _, g := range crashStreams {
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
