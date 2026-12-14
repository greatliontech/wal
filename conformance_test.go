package wal

import (
	"context"
	"errors"
	"math"
	"os"
	"reflect"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// The conformance property (docs/specs/wal.md §2): any op sequence —
// appends (including rewinds and cell-only writes of both classes),
// floor raises, stream removals (with fresh recreation under the same
// id), reopens — leaves the store observably equal to a pure in-memory
// model, stream by stream: First, Last, Epoch over [First-1, Last],
// Entries over the full range with maxBytes probes, and the cell.

// Tiny segments so rotation and reclamation fire across the rapid corpus
// (not necessarily within every individual case).
const testSegSize = 4 << 10

type openFn func(dir string) (*Store, error)

type storeCandidate struct {
	name string
	open openFn
}

func storeCandidates() []storeCandidate {
	return []storeCandidate{
		{
			name: "wave",
			open: func(dir string) (*Store, error) {
				return Open(context.Background(), dir, testOptions(Options{SegmentSize: testSegSize, Prewarm: true}))
			},
		},
		{
			name: "pipe",
			open: func(dir string) (*Store, error) {
				return Open(context.Background(), dir, testOptions(Options{SegmentSize: testSegSize, Pipe: true, Prewarm: true}))
			},
		},
		{
			name: "cold",
			open: func(dir string) (*Store, error) {
				return Open(context.Background(), dir, testOptions(Options{SegmentSize: testSegSize, CacheBytes: -1}))
			},
		},
		{
			name: "encrypted-wave",
			open: func(dir string) (*Store, error) {
				return Open(context.Background(), dir, testOptions(Options{SegmentSize: testSegSize, Prewarm: true, EncryptionKey: testEncKey(0x99)}))
			},
		},
		{
			name: "encrypted-pipe",
			open: func(dir string) (*Store, error) {
				return Open(context.Background(), dir, testOptions(Options{SegmentSize: testSegSize, Pipe: true, Prewarm: true, EncryptionKey: testEncKey(0x9b)}))
			},
		},
		{
			name: "encrypted-cold",
			open: func(dir string) (*Store, error) {
				return Open(context.Background(), dir, testOptions(Options{SegmentSize: testSegSize, CacheBytes: -1, EncryptionKey: testEncKey(0x9a)}))
			},
		},
	}
}

// model is the pure in-memory reference the store must equal observably.
type model struct{ streams map[uint64]*modelStream }

type modelStream struct {
	base       uint64 // index of ents[0]
	ents       []Entry
	floor      uint64
	floorEpoch uint64
	cell       *Cell
	epoch      uint64 // the generator's current write epoch for the stream
	sealed     bool
	floorMeta  []byte // newest floor metadata — install or floor raise (nil = none)
}

func newModel() *model { return &model{streams: map[uint64]*modelStream{}} }

func (m *model) get(s uint64) *modelStream {
	ms := m.streams[s]
	if ms == nil {
		ms = &modelStream{epoch: 1}
		m.streams[s] = ms
	}
	return ms
}

func (ms *modelStream) first() uint64 { return ms.floor + 1 }

func (ms *modelStream) last() uint64 {
	if len(ms.ents) == 0 {
		return ms.floor
	}
	return ms.base + uint64(len(ms.ents)) - 1
}

func (ms *modelStream) isLive() bool {
	return ms.last() > 0 || ms.floorMeta != nil || ms.cell != nil || ms.sealed
}

func (m *model) liveStreams() []uint64 {
	var out []uint64
	for s, ms := range m.streams {
		if ms.isLive() {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func (ms *modelStream) append(ents []Entry) {
	lo := ents[0].Index
	switch {
	case len(ms.ents) == 0 || lo < ms.base:
		ms.ents, ms.base = append([]Entry(nil), ents...), lo
	default:
		ms.ents = append(ms.ents[:lo-ms.base], ents...)
	}
}

func (ms *modelStream) setFloor(idx uint64, meta []byte) {
	if idx <= ms.floor {
		return
	}
	e, err := ms.epochAt(idx)
	if err != nil {
		panic(err)
	}
	// Presence is part of the contract, as with installs: a floor
	// raise with empty metadata records an empty summary, not "none".
	ms.floorMeta = append(make([]byte, 0, len(meta)), meta...)
	ms.floorEpoch = e
	ms.floor = idx
	if len(ms.ents) > 0 && idx+1 > ms.base {
		drop := min(idx+1-ms.base, uint64(len(ms.ents)))
		ms.ents, ms.base = ms.ents[drop:], idx+1
	}
}

// install applies REQ-wal-install: a monotone floor raise with the
// supplied epoch — past last, the floor becomes the last — plus the
// metadata; entries above idx and the cell are untouched.
func (ms *modelStream) install(idx, epoch uint64, meta []byte) {
	// Presence is part of the contract: an installation with empty
	// metadata is an installation, not "none" — non-nil marks it.
	ms.floorMeta = append(make([]byte, 0, len(meta)), meta...)
	if idx <= ms.floor {
		return
	}
	ms.floorEpoch = epoch
	ms.floor = idx
	if len(ms.ents) > 0 && idx+1 > ms.base {
		drop := min(idx+1-ms.base, uint64(len(ms.ents)))
		ms.ents, ms.base = ms.ents[drop:], idx+1
	}
	ms.epoch = max(ms.epoch, epoch)
}

func (ms *modelStream) epochAt(i uint64) (uint64, error) {
	switch {
	case i < ms.floor:
		return 0, ErrCompacted
	case i == ms.floor:
		return ms.floorEpoch, nil
	case i > ms.last():
		return 0, ErrUnavailable
	}
	return ms.ents[i-ms.base].Epoch, nil
}

func (ms *modelStream) entries(lo, hi uint64, maxBytes int64) ([]Entry, error) {
	switch {
	case lo <= ms.floor:
		return nil, ErrCompacted
	case ms.last() == ms.floor || hi-1 > ms.last():
		return nil, ErrUnavailable
	}
	var out []Entry
	var size int64
	for i := lo; i < hi; i++ {
		e := ms.ents[i-ms.base]
		s := entStoredSize(e)
		if len(out) != 0 && size+s > maxBytes {
			break
		}
		out = append(out, e)
		size += s
	}
	return out, nil
}

func TestConformance(t *testing.T) {
	for _, cand := range storeCandidates() {
		t.Run(cand.name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				dir := testStoreDir(t)
				checkConformance(rt, dir, cand.open)
				// Reclaim per-case dirs eagerly: rapid retains every case's
				// TempDir until the test ends.
				_ = os.RemoveAll(dir)
			})
		})
	}
}

func checkConformance(t *rapid.T, dir string, open openFn) {
	st, err := open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() {
		if st != nil {
			_ = st.Close()
		}
	}()

	m := newModel()
	streams := []uint64{1, 2, 7}

	n := rapid.IntRange(1, 40).Draw(t, "ops")
	for range n {
		g := rapid.SampledFrom(streams).Draw(t, "g")
		ms := m.get(g)
		first, last := ms.first(), ms.last()

		switch rapid.IntRange(0, 13).Draw(t, "op") {
		case 0, 1, 2, 3, 4: // entries, sometimes with a cell
			if ms.sealed { // the fence refuses every Append and AppendAsync shape
				if rapid.Bool().Draw(t, "asyncSealed") {
					if seq, done, err := st.AppendAsync(g, []Entry{ent(last+1, ms.epoch, nil)}, nil); !errors.Is(err, ErrSealed) || seq != 0 || done != nil {
						t.Fatalf("sealed stream accepted async entries: (%d, %v, %v)", seq, done, err)
					}
				} else if err := st.Append(g, []Entry{ent(last+1, ms.epoch, nil)}, nil, Durable); !errors.Is(err, ErrSealed) {
					t.Fatalf("sealed stream accepted entries: %v", err)
				}
				continue
			}
			// Starting past last+1 (including > 1 on a fresh or just-Removed
			// stream) must refuse with zero mutation.
			if rapid.IntRange(0, 4).Draw(t, "gapProbe") == 0 {
				gapIdx := last + 2
				if rapid.Bool().Draw(t, "asyncGap") {
					if seq, done, err := st.AppendAsync(g, []Entry{ent(gapIdx, ms.epoch, []byte("g"))}, cellOf(9, 9, 9)); err == nil || seq != 0 || done != nil {
						t.Fatalf("gap AppendAsync(%d > %d+1) accepted: (%d, %v, %v)", gapIdx, last, seq, done, err)
					}
				} else if err := st.Append(g, []Entry{ent(gapIdx, ms.epoch, []byte("g"))}, cellOf(9, 9, 9), Durable); err == nil {
					t.Fatalf("gap Append(%d > %d+1) accepted", gapIdx, last)
				}
			}
			start := rapid.Uint64Range(first, last+1).Draw(t, "start")
			if start <= last {
				ms.epoch++ // a rewind comes from a newer epoch
			}
			cnt := rapid.IntRange(1, 4).Draw(t, "cnt")
			ents := make([]Entry, cnt)
			for j := range ents {
				var data []byte
				if dl := rapid.IntRange(0, 16).Draw(t, "dlen"); dl > 0 {
					data = rapid.SliceOfN(rapid.Byte(), dl, dl).Draw(t, "data")
				}
				ents[j] = Entry{
					Index: start + uint64(j),
					Epoch: ms.epoch,
					// The tag domain spans the whole discriminator byte:
					// small application tags, mid-range control tags such as
					// 64..127, and outer boundary values — the store persists
					// every tag uninterpreted (docs/specs/wal.md §3.1).
					Tag:     rapid.SampledFrom([]byte{0, 1, 2, 3, 63, 64, 65, 127, 128, 255}).Draw(t, "tag"),
					Payload: data,
				}
			}
			var cell *Cell
			if rapid.Bool().Draw(t, "withcell") {
				cell = &Cell{Words: [5]uint64{
					ms.epoch,
					rapid.Uint64Range(0, 3).Draw(t, "vote"),
					rapid.Uint64Range(first-1, ents[cnt-1].Index).Draw(t, "commit"),
					rapid.Uint64Range(0, 3).Draw(t, "lead"),
					rapid.Uint64Range(0, 9).Draw(t, "leadEpoch"),
				}}
			}
			if rapid.Bool().Draw(t, "useAsync") {
				seq, done, err := st.AppendAsync(g, ents, cell)
				if err != nil {
					t.Fatalf("appendAsync: %v", err)
				}
				if seq == 0 || done == nil {
					t.Fatalf("appendAsync returned (%d, %v), want (>0, non-nil)", seq, done)
				}
				if err := <-done; err != nil {
					t.Fatalf("appendAsync done: %v", err)
				}
				if got := st.DurableSeq(); got < seq {
					t.Fatalf("DurableSeq = %d after AppendAsync seq=%d, want >= %d", got, seq, seq)
				}
			} else if err := st.Append(g, ents, cell, Durable); err != nil {
				t.Fatalf("append: %v", err)
			}
			ms.append(ents)
			if cell != nil {
				c := *cell
				ms.cell = &c
			}

		case 5, 6: // cell only, exercising both durability classes: a
			// vote-class word change writes Durable, an unchanged vote-class
			// prefix rides Lazy — and clean Close+reopen keeps lazy writes
			// visible (docs/specs/wal.md §2 Close), so the model still
			// compares equal across the reopen op.
			if ms.sealed {
				if err := st.Append(g, nil, cellOf(1, 1, 1), Durable); !errors.Is(err, ErrSealed) {
					t.Fatalf("sealed stream accepted a cell: %v", err)
				}
				continue
			}
			cell := &Cell{Words: [5]uint64{
				ms.epoch,
				rapid.Uint64Range(0, 3).Draw(t, "vote"),
				rapid.Uint64Range(first-1, last).Draw(t, "commit"),
				rapid.Uint64Range(0, 3).Draw(t, "lead"),
				rapid.Uint64Range(0, 9).Draw(t, "leadEpoch"),
			}}
			// Lazy only when every vote-class word (all but w2) is unchanged.
			class := Durable
			if ms.cell != nil && ms.cell.Words[0] == cell.Words[0] && ms.cell.Words[1] == cell.Words[1] &&
				ms.cell.Words[3] == cell.Words[3] && ms.cell.Words[4] == cell.Words[4] {
				class = Lazy
			}
			if class == Durable && rapid.Bool().Draw(t, "useAsyncCell") {
				seq, done, err := st.AppendAsync(g, nil, cell)
				if err != nil {
					t.Fatalf("appendAsync cell: %v", err)
				}
				if err := <-done; err != nil {
					t.Fatalf("appendAsync cell done: %v", err)
				}
				if got := st.DurableSeq(); got < seq {
					t.Fatalf("DurableSeq = %d after cell seq=%d, want >= %d", got, seq, seq)
				}
			} else if err := st.Append(g, nil, cell, class); err != nil {
				t.Fatalf("append cell: %v", err)
			}
			c := *cell
			ms.cell = &c

		case 7, 8: // floor raise
			if last < first {
				continue
			}
			idx := rapid.Uint64Range(first, last).Draw(t, "fidx")
			var fmeta []byte
			if ml := rapid.IntRange(0, 24).Draw(t, "fmlen"); ml > 0 {
				fmeta = rapid.SliceOfN(rapid.Byte(), ml, ml).Draw(t, "fmeta")
			}
			if err := st.SetFloor(g, idx, fmeta); err != nil {
				t.Fatalf("setfloor(%d): %v", idx, err)
			}
			ms.setFloor(idx, fmeta)

		case 9: // reopen
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if st, err = open(dir); err != nil {
				t.Fatalf("reopen: %v", err)
			}

		case 10: // remove the stream; it must read as never-written
			if err := st.Remove(g); err != nil {
				t.Fatalf("remove: %v", err)
			}
			delete(m.streams, g)

		case 12: // install: floor past last with metadata (REQ-wal-install)
			if ms.sealed {
				if err := st.Install(g, last+1, ms.epoch, []byte("m")); !errors.Is(err, ErrSealed) {
					t.Fatalf("sealed stream accepted an install: %v", err)
				}
				continue
			}
			// Anywhere above the floor is legal — inside the log, at
			// last, or arbitrarily past it.
			idx := rapid.Uint64Range(first, last+8).Draw(t, "iidx")
			epoch := ms.epoch + rapid.Uint64Range(0, 2).Draw(t, "iepoch")
			var meta []byte
			if ml := rapid.IntRange(0, 24).Draw(t, "imlen"); ml > 0 {
				meta = rapid.SliceOfN(rapid.Byte(), ml, ml).Draw(t, "imeta")
			}
			if err := st.Install(g, idx, epoch, meta); err != nil {
				t.Fatalf("install(%d): %v", idx, err)
			}
			ms.install(idx, epoch, meta)
			// At-or-below the new floor refuses as already-compacted.
			if err := st.Install(g, idx, epoch, nil); !errors.Is(err, ErrCompacted) {
				t.Fatalf("install at the floor accepted: %v", err)
			}

		case 11: // seal: the fence holds until removal (case 10 clears it)
			if err := st.Seal(g); err != nil {
				t.Fatalf("seal: %v", err)
			}
			ms.sealed = true

		case 13: // scrub: observationally pure on a healthy store
			// (REQ-wal-scrub) — the model is untouched and every
			// subsequent comparison must still hold; a clean tree
			// yields no findings.
			rep, err := st.Scrub(context.Background())
			if err != nil {
				t.Fatalf("scrub: %v", err)
			}
			if len(rep.Findings) != 0 || len(rep.Errors) != 0 {
				t.Fatalf("scrub over a healthy store reported: %+v", rep)
			}
		}
		compareStream(t, st, m, g)
		compareProbe(t, st, m, g)
		compareStoreWide(t, st, m)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("final close: %v", err)
	}
	if st, err = open(dir); err != nil {
		t.Fatalf("final reopen: %v", err)
	}
	for _, g := range streams {
		// Every stream compares, untouched and removed ones included: a
		// removed stream must replay as never-written (fresh model).
		compareStream(t, st, m, g)
	}
	compareStoreWide(t, st, m)
}

func compareStoreWide(t *rapid.T, st *Store, m *model) {
	gotStreams, err := st.Streams()
	if err != nil {
		t.Fatalf("Streams: %v", err)
	}
	wantStreams := m.liveStreams()
	if !slices.Equal(gotStreams, wantStreams) {
		t.Fatalf("Streams: got %v, want %v", gotStreams, wantStreams)
	}

	scanGot := map[uint64][]Entry{}
	if err := st.ScanLive(context.Background(), func(stream uint64, ents []Entry) error {
		if len(ents) == 0 {
			t.Fatalf("ScanLive emitted empty batch for stream %d", stream)
		}
		prev := scanGot[stream]
		for k, e := range ents {
			if k == 0 && len(prev) > 0 && e.Index != prev[len(prev)-1].Index+1 {
				t.Fatalf("ScanLive stream %d batch gap: %d -> %d", stream, prev[len(prev)-1].Index, e.Index)
			}
			if k > 0 && e.Index != ents[k-1].Index+1 {
				t.Fatalf("ScanLive stream %d non-contiguous batch: %d -> %d", stream, ents[k-1].Index, e.Index)
			}
		}
		scanGot[stream] = append(prev, ents...)
		return nil
	}); err != nil {
		t.Fatalf("ScanLive: %v", err)
	}
	for s, ms := range m.streams {
		of, ol := ms.first(), ms.last()
		got := scanGot[s]
		if ol < of {
			if len(got) != 0 {
				t.Fatalf("ScanLive emitted %d entries for empty/compacted/removed stream %d", len(got), s)
			}
			continue
		}
		want, oerr := ms.entries(of, ol+1, math.MaxInt64)
		if oerr != nil {
			t.Fatalf("model entries(%d): %v", s, oerr)
		}
		if len(got) != len(want) {
			t.Fatalf("ScanLive s%d len=%d, want %d", s, len(got), len(want))
		}
		for i := range want {
			if !entryEqual(want[i], got[i]) {
				t.Fatalf("ScanLive s%d entry %d: got %+v, want %+v", s, i, got[i], want[i])
			}
		}
		delete(scanGot, s)
	}
	for s, extra := range scanGot {
		if len(extra) > 0 {
			t.Fatalf("ScanLive emitted %d entries for unknown/removed stream %d", len(extra), s)
		}
	}

	var blockerBuf [4]uint64
	blockers, sealedN, err := st.ReclaimBlockers(blockerBuf[:0])
	if err != nil {
		t.Fatalf("ReclaimBlockers: %v", err)
	}
	if sealedN == 0 && len(blockers) != 0 {
		t.Fatalf("ReclaimBlockers returned %v when sealedSegments==0", blockers)
	}
	if !slices.IsSorted(blockers) {
		t.Fatalf("ReclaimBlockers unsorted: %v", blockers)
	}
	for _, b := range blockers {
		ms := m.streams[b]
		if ms == nil || ms.last() < ms.first() {
			t.Fatalf("ReclaimBlockers reported stream %d with no live uncompacted entries", b)
		}
	}
}

// compareProbe drives one randomized Entries sub-range with a randomized
// maxBytes and compares against the model INCLUDING error identity —
// ErrCompacted/ErrUnavailable and the always-include-the-first-entry
// maxBytes rule are contract, not incidentals, and the full-range compare
// in compareStream can't see them.
func compareProbe(t *rapid.T, st *Store, m *model, g uint64) {
	ms := m.get(g)
	of, ol := ms.first(), ms.last()
	// lo may dip to the compacted region (of-1 → ErrCompacted); hi may
	// also step past last+1 (→ ErrUnavailable).
	lo := rapid.Uint64Range(of-1, ol+1).Draw(t, "plo")
	hi := rapid.Uint64Range(lo, ol+2).Draw(t, "phi")
	var maxBytes int64 = math.MaxInt64
	if rapid.Bool().Draw(t, "pcap") {
		maxBytes = rapid.Int64Range(0, 96).Draw(t, "pmax")
	}
	oe, oerr := ms.entries(lo, hi, maxBytes)
	ce, cerr := st.Entries(g, lo, hi, maxBytes)
	if !errors.Is(cerr, oerr) && !(oerr == nil && cerr == nil) {
		t.Fatalf("s%d Entries(%d,%d,%d): err %v want %v", g, lo, hi, maxBytes, cerr, oerr)
	}
	if len(oe) != len(ce) {
		t.Fatalf("s%d Entries(%d,%d,%d): got %d entries want %d", g, lo, hi, maxBytes, len(ce), len(oe))
	}
	for i := range oe {
		if !entryEqual(oe[i], ce[i]) {
			t.Fatalf("s%d Entries(%d,%d,%d) entry %d: got %+v want %+v", g, lo, hi, maxBytes, i, ce[i], oe[i])
		}
	}
}

func compareStream(t *rapid.T, st *Store, m *model, g uint64) {
	ms := m.get(g)
	of, ol := ms.first(), ms.last()

	sf, err := st.First(g)
	if err != nil || sf != of {
		t.Fatalf("s%d First: got (%d,%v) want %d", g, sf, err, of)
	}
	sl, err := st.Last(g)
	if err != nil || sl != ol {
		t.Fatalf("s%d Last: got (%d,%v) want %d", g, sl, err, ol)
	}
	for i := of - 1; i <= ol; i++ {
		oe, oerr := ms.epochAt(i)
		ce, cerr := st.Epoch(g, i)
		if oe != ce || (oerr == nil) != (cerr == nil) {
			t.Fatalf("s%d Epoch(%d): got (%d,%v) want (%d,%v)", g, i, ce, cerr, oe, oerr)
		}
	}
	if ol >= of {
		oe, oerr := ms.entries(of, ol+1, math.MaxInt64)
		ce, cerr := st.Entries(g, of, ol+1, math.MaxInt64)
		if oerr != nil || cerr != nil {
			t.Fatalf("s%d Entries: model err %v store err %v", g, oerr, cerr)
		}
		if len(oe) != len(ce) {
			t.Fatalf("s%d Entries: got %d want %d", g, len(ce), len(oe))
		}
		for i := range oe {
			if !entryEqual(oe[i], ce[i]) {
				t.Fatalf("s%d entry %d: got %+v want %+v", g, i, ce[i], oe[i])
			}
		}
	}
	// Past last+1 (and on empty streams above the floor), Entries reports
	// ErrUnavailable rather than panicking (REQ-wal-reads).
	if _, err := st.Entries(g, of, ol+2, math.MaxInt64); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("s%d Entries(%d,%d) past last(%d): err %v, want ErrUnavailable", g, of, ol+2, ol, err)
	}
	sealed, err := st.Sealed(g)
	if err != nil || sealed != ms.sealed {
		t.Fatalf("s%d Sealed: got (%v,%v) want %v", g, sealed, err, ms.sealed)
	}
	if ms.sealed {
		if err := st.Append(g, nil, cellOf(1, 1, 1), Durable); !errors.Is(err, ErrSealed) {
			t.Fatalf("s%d sealed in model but the store accepted an append: %v", g, err)
		}
	}
	cmeta, cok, err := st.FloorMeta(g)
	if err != nil {
		t.Fatalf("s%d FloorMeta: %v", g, err)
	}
	ook := ms.floorMeta != nil
	if ook != cok || (ook && len(ms.floorMeta) != len(cmeta)) || (len(cmeta) > 0 && !reflect.DeepEqual(ms.floorMeta, cmeta)) {
		t.Fatalf("s%d floor meta: got (%v,%v) want (%v,%v)", g, cmeta, cok, ms.floorMeta, ook)
	}
	ocell, ook := ms.cell, ms.cell != nil
	ccell, cok, err := st.CellOf(g)
	if err != nil {
		t.Fatalf("s%d CellOf: %v", g, err)
	}
	if ook != cok || (ook && *ocell != ccell) {
		t.Fatalf("s%d cell: got (%v,%v) want (%v,%v)", g, ccell, cok, ocell, ook)
	}
}
