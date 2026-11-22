package wal

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
)

// §2 append rejections (docs/specs/wal.md): a gap above last, and entries
// wholly at or below the floor, error WITHOUT mutating the stream — an
// accepted gap record would be durably written before the fold errors,
// and replay would then refuse a log the live store acked.
func TestAppendRejections(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ents := make([]Entry, 5)
	for i := range ents {
		ents[i] = ent(uint64(i+1), 1, []byte{byte(i + 1)})
	}
	if err := st.Append(1, ents, cellOf(1, 1, 5), Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}

	if err := st.Append(1, []Entry{ent(7, 1, nil)}, nil, Durable); err == nil {
		t.Fatal("gap append (first 7 > last+1 6) accepted")
	}
	if err := st.SetFloor(1, 3, nil); err != nil {
		t.Fatalf("setfloor: %v", err)
	}
	if err := st.Append(1, []Entry{ent(2, 1, nil), ent(3, 1, nil)}, nil, Durable); err == nil {
		t.Fatal("append wholly at-or-below the floor accepted")
	}

	// The rejections mutated nothing.
	if last, _ := st.Last(1); last != 5 {
		t.Fatalf("Last after rejections: got %d want 5", last)
	}
	if first, _ := st.First(1); first != 4 {
		t.Fatalf("First after rejections: got %d want 4", first)
	}

	// Boundary legals: a rewind overlapping the floor but ending above it,
	// and an append at exactly last+1.
	if err := st.Append(1, []Entry{ent(3, 2, nil), ent(4, 2, nil), ent(5, 2, nil), ent(6, 2, nil)}, nil, Durable); err != nil {
		t.Fatalf("floor-overlapping rewind rejected: %v", err)
	}
	if err := st.Append(1, []Entry{ent(7, 2, nil)}, nil, Durable); err != nil {
		t.Fatalf("append at last+1 rejected: %v", err)
	}
	if last, _ := st.Last(1); last != 7 {
		t.Fatalf("Last: got %d want 7", last)
	}

	// Replay accepts exactly what the live store acked.
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if last, _ := st2.Last(1); last != 7 {
		t.Fatalf("Last after reopen: got %d want 7", last)
	}
}

// §3.1 single-opener exclusion: a live directory refuses a second
// opener — recovery mutates the directory, so a concurrent open could
// durably destroy bytes the first opener is about to ack. The lock dies
// with the handle: after Close (or opener death) the directory opens.
func TestSecondOpenerRefused(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	if st2, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10})); err == nil {
		_ = st2.Close()
		t.Fatal("second opener admitted on a live directory")
	}
	// The refused open mutated nothing the first opener misses.
	if err := st.Append(1, []Entry{ent(2, 1, []byte{2})}, nil, Durable); err != nil {
		t.Fatalf("append after refused second open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st3, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen after Close refused: %v", err)
	}
	defer func() { _ = st3.Close() }()
	if last, _ := st3.Last(1); last != 2 {
		t.Fatalf("Last: got %d want 2", last)
	}
}

// §7 under the race detector: different-stream operations run fully
// concurrently (one writer goroutine per stream — same-stream calls stay
// caller-serialized, per contract) with floor raises interleaved, while
// reader goroutines race Last/First/Entries/CellOf across every stream.
// Both sync modes; the final state (and its replay) must be exactly each
// stream's sequential history.
func TestConcurrentStreams(t *testing.T) {
	streams := []uint64{1, 2, 3, 7}
	const perStream = 120
	for _, mode := range []struct {
		name       string
		pipe       bool
		cacheBytes int64
		key        *[32]byte
		scrub      bool
	}{
		{name: "wave", pipe: false},
		{name: "pipe", pipe: true},
		{name: "encrypted-cold-scrub", pipe: false, cacheBytes: -1, key: testEncKey(0x6d), scrub: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			dir := testStoreDir(t)
			open := func() *Store {
				st, err := Open(dir, testOptions(Options{
					SegmentSize:   2 << 10,
					Pipe:          mode.pipe,
					Prewarm:       true,
					CacheBytes:    mode.cacheBytes,
					EncryptionKey: mode.key,
				}))
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				return st
			}
			st := open()

			var wg sync.WaitGroup
			stop := make(chan struct{})
			errs := make(chan error, len(streams)+1)
			if mode.scrub {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						rep, err := st.Scrub()
						if err != nil {
							errs <- fmt.Errorf("concurrent scrub: %w", err)
							return
						}
						if len(rep.Findings) > 0 {
							errs <- fmt.Errorf("concurrent scrub findings: %+v", rep.Findings)
							return
						}
					}
				}()
			}
			for r := 0; r < 2; r++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						for _, g := range streams {
							last, err := st.Last(g)
							if err != nil || last == 0 {
								continue
							}
							first, _ := st.First(g)
							if first <= last {
								_, _ = st.Entries(g, first, last+1, 1<<20)
								_, _ = st.Epoch(g, last)
							}
							_, _, _ = st.CellOf(g)
						}
					}
				}()
			}
			for _, g := range streams {
				wg.Add(1)
				go func(g uint64) {
					defer wg.Done()
					for i := uint64(1); i <= perStream; i++ {
						if err := st.Append(g, []Entry{ent(i, 1, []byte{byte(g), byte(i), byte(i >> 8)})}, cellOf(1, g, i), Durable); err != nil {
							errs <- fmt.Errorf("stream %d append %d: %w", g, i, err)
							return
						}
						if i%25 == 0 {
							if err := st.SetFloor(g, i-1, nil); err != nil {
								errs <- fmt.Errorf("stream %d floor %d: %w", g, i-1, err)
								return
							}
						}
					}
					errs <- nil
				}(g)
			}
			var firstErr error
			for range streams {
				if err := <-errs; err != nil && firstErr == nil {
					firstErr = err
				}
			}
			close(stop)
			wg.Wait()
			select {
			case err := <-errs:
				if err != nil && firstErr == nil {
					firstErr = err
				}
			default:
			}
			if firstErr != nil {
				t.Fatal(firstErr)
			}

			check := func(st *Store, when string) {
				for _, g := range streams {
					last, err := st.Last(g)
					if err != nil || last != perStream {
						t.Fatalf("%s stream %d Last: got (%d,%v) want %d", when, g, last, err, perStream)
					}
					first, _ := st.First(g)
					got, err := st.Entries(g, first, last+1, math.MaxInt64)
					if err != nil {
						t.Fatalf("%s stream %d Entries: %v", when, g, err)
					}
					for _, e := range got {
						want := []byte{byte(g), byte(e.Index), byte(e.Index >> 8)}
						if e.Epoch != 1 || len(e.Payload) != 3 || e.Payload[0] != want[0] || e.Payload[1] != want[1] || e.Payload[2] != want[2] {
							t.Fatalf("%s stream %d entry %d: got %+v", when, g, e.Index, e)
						}
					}
					cell, ok, err := st.CellOf(g)
					if err != nil || !ok || cell != (Cell{Words: [5]uint64{1, g, perStream}}) {
						t.Fatalf("%s stream %d cell: got (%v,%v,%v)", when, g, cell, ok, err)
					}
				}
			}
			check(st, "live")
			if err := st.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			st2 := open()
			defer func() { _ = st2.Close() }()
			check(st2, "replayed")
		})
	}
}

// TestOpenRequiresSegmentSize: SegmentSize has no zero-value default —
// deliberately, every size being a measured choice — so a zero or
// header-sized value must refuse loudly at Open, never surface as a
// raw preallocation errno downstream.
func TestOpenRequiresSegmentSize(t *testing.T) {
	for _, sz := range []int64{0, headerLen} {
		_, err := Open(testStoreDir(t), Options{SegmentSize: sz})
		if err == nil || !strings.Contains(err.Error(), "SegmentSize") {
			t.Fatalf("SegmentSize=%d: err=%v, want a loud SegmentSize requirement", sz, err)
		}
	}
}

// REQ-wal-close: a released store is a refusal state — a write after
// Close errors distinguishably, never undefined behavior.
func TestWriteAfterCloseRefuses(t *testing.T) {
	st, err := Open(testStoreDir(t), Options{SegmentSize: 4 << 10})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Append(1, []Entry{ent(1, 1, []byte("a"))}, cellOf(1, 1, 1), Durable); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := st.Append(1, []Entry{ent(2, 1, []byte("b"))}, nil, Durable); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after close = %v, want ErrClosed", err)
	}
}

// REQ-wal-install: installation is a monotone floor raise — past last
// legal with the supplied epoch — carrying metadata that survives
// replay; entries above the index and the state cell are untouched,
// and appends continue contiguously above the installed floor.
func TestInstallContract(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	// Install on a never-written stream, past last.
	if err := st.Install(1, 10, 7, []byte("cs-1")); err != nil {
		t.Fatalf("install: %v", err)
	}
	if f, _ := st.First(1); f != 11 {
		t.Fatalf("First = %d, want 11", f)
	}
	if l, _ := st.Last(1); l != 10 {
		t.Fatalf("Last = %d, want 10", l)
	}
	if e, err := st.Epoch(1, 10); err != nil || e != 7 {
		t.Fatalf("Epoch(10) = (%d, %v), want 7", e, err)
	}
	// Contiguity resumes at index+1; the cell is untouched by install.
	if err := st.Append(1, []Entry{ent(11, 7, []byte("a"))}, cellOf(7, 1, 10), Durable); err != nil {
		t.Fatalf("post-install append: %v", err)
	}
	// At-or-below the floor refuses as already-compacted.
	if err := st.Install(1, 10, 7, nil); !errors.Is(err, ErrCompacted) {
		t.Fatalf("install at the floor = %v, want ErrCompacted", err)
	}
	// A newer installation replaces the metadata.
	if err := st.Install(1, 20, 9, []byte("cs-2")); err != nil {
		t.Fatalf("second install: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if m, ok, err := st.FloorMeta(1); err != nil || !ok || string(m) != "cs-2" {
		t.Fatalf("replayed meta = (%q, %v, %v), want cs-2", m, ok, err)
	}
	if l, _ := st.Last(1); l != 20 {
		t.Fatalf("replayed Last = %d, want 20", l)
	}
	if e, err := st.Epoch(1, 20); err != nil || e != 9 {
		t.Fatalf("replayed Epoch(20) = (%d, %v), want 9", e, err)
	}
}

// Pin-refresh re-emissions of install records land in file order
// after records that logically followed the original install; the
// order-independent folds (floor: monotone index; metadata: highest
// install index) mean replay can never let them displace newer
// appends or a newer installation (REQ-wal-install).
func TestInstallReplayOrderRobust(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(2, 1, 1, []byte("m1")); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(2, []Entry{ent(2, 1, nil), ent(3, 1, nil)}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	// The real refresh path: a duplicate of install(1, m1) now sits in
	// file order AFTER the appends.
	if err := st.ReemitInstallForTest(2); err != nil {
		t.Fatalf("reemit: %v", err)
	}
	// A newer installation after the stale-ordered duplicate.
	if err := st.Install(2, 10, 2, []byte("m2")); err != nil {
		t.Fatal(err)
	}
	// And a stale duplicate of the OLD triple after the newer install:
	// impossible via the public API post-fix, but replay must tolerate
	// any file order a refresh race could historically produce — the
	// metadata fold's install-index rule rejects it.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if l, _ := st.Last(2); l != 10 {
		t.Fatalf("replayed Last = %d, want 10", l)
	}
	if m, ok, err := st.FloorMeta(2); err != nil || !ok || string(m) != "m2" {
		t.Fatalf("replayed meta = (%q, %v, %v), want m2", m, ok, err)
	}
}

// The floor-metadata fold resolves by highest record index, never
// file order (REQ-wal-install, REQ-wal-setfloor): a stale-ordered
// floor-raising record can never displace a newer record's metadata.
// This is the fold's own pin — the only deterministic probe of the
// rule, since the public API cannot produce stale-after-newer
// records post-fix.
func TestFloorMetaFoldIsIndexGated(t *testing.T) {
	ix := newIndex(testStoreDir(t), 0, OSFS())
	ix.noteFloor(1, 10, 2, []byte("new"))
	ix.noteFloor(1, 1, 1, []byte("stale")) // file-order-later, index-older
	idx, epoch, meta, ok := ix.floorMeta(1)
	if !ok || idx != 10 || epoch != 2 || string(meta) != "new" {
		t.Fatalf("fold served (%d, %d, %q, %v), want the index-newest (10, 2, new)", idx, epoch, meta, ok)
	}
}

// A compaction floor raised past an installation supersedes its
// metadata in the shared fold (REQ-wal-setfloor): FloorMeta serves
// the newest floor-raising record's summary — live and across
// reopen — never a stale installation's, and the pin-refresh
// re-emission of the floor carries the summary with it.
func TestFloorMetaSupersedesInstallMeta(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(2, 1, 1, []byte("install-m")); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(2, []Entry{ent(2, 1, nil), ent(3, 1, nil), ent(4, 1, nil)}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFloor(2, 3, []byte("floor-m")); err != nil {
		t.Fatal(err)
	}
	if m, ok, err := st.FloorMeta(2); err != nil || !ok || string(m) != "floor-m" {
		t.Fatalf("live meta = (%q, %v, %v), want the floor's", m, ok, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st.Close() }()
	if m, ok, err := st.FloorMeta(2); err != nil || !ok || string(m) != "floor-m" {
		t.Fatalf("replayed meta = (%q, %v, %v), want the floor's", m, ok, err)
	}
	if f, _ := st.First(2); f != 4 {
		t.Fatalf("replayed First = %d, want 4", f)
	}
}
