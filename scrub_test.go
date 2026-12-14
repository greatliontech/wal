package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	iofs "io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// scrubStore opens a small-segment store and appends enough payload
// to seal at least two segments, returning the store and its dir.
func scrubStore(t *testing.T, o Options) (*Store, string) {
	t.Helper()
	dir := testStoreDir(t)
	if o.SegmentSize == 0 {
		o.SegmentSize = 4096
	}
	w, err := Open(context.Background(), dir, testOptions(o))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	payload := make([]byte, 512)
	for i := uint64(1); i <= 24; i++ {
		if err := w.Append(7, []Entry{{Index: i, Epoch: 1, Payload: payload}}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	return w, dir
}

// sealedSegPaths lists the in-service sealed segment files (every
// .seg except the highest seq — the active one), ascending.
func sealedSegPaths(t *testing.T, dir string) []string {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var segs []string
	for _, de := range des {
		if strings.HasSuffix(de.Name(), ".seg") {
			segs = append(segs, filepath.Join(dir, de.Name()))
		}
	}
	sort.Strings(segs)
	if len(segs) < 2 {
		t.Fatalf("want >=2 segments, have %d", len(segs))
	}
	return segs[:len(segs)-1]
}

// flipRecordByte corrupts one payload byte of the segment's first
// record — inside the record area, below the seal point — refuting
// the digest chain exactly as latent media rot would.
func flipRecordByte(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	off := int64(headerLen + recHdrLen)
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, off); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0xFF
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatal(err)
	}
}

// TestScrubCleanPassIsPure pins REQ-wal-scrub's healthy-path shape:
// a pass over intact sealed segments verifies every one, changes no
// served state, latches nothing, and reports through the metrics
// surface alone.
func TestScrubCleanPassIsPure(t *testing.T) {
	w, dir := scrubStore(t, Options{})
	sealed := sealedSegPaths(t, dir)
	rep, err := w.Scrub(context.Background())
	if err != nil {
		t.Fatalf("clean scrub: %v", err)
	}
	if rep.Segments != len(sealed)+1 || len(rep.Findings) != 0 || len(rep.Errors) != 0 {
		t.Fatalf("clean scrub report: %+v, want %d clean segments (sealed + active) and nothing else", rep, len(sealed)+1)
	}
	if rep.Bytes == 0 {
		t.Fatal("clean scrub verified zero bytes over sealed segments")
	}
	if w.Poisoned() {
		t.Fatal("clean scrub latched the store")
	}
	// Served state unchanged: the whole live window still reads.
	ents, err := w.Entries(7, 1, 25, 1<<20)
	if err != nil || len(ents) != 24 {
		t.Fatalf("post-scrub read: %d entries, %v", len(ents), err)
	}
	m := w.Metrics()
	if m.Scrubs != 1 || m.ScrubBytes != rep.Bytes || m.ScrubFindings != 0 {
		t.Fatalf("scrub metrics: %+v", m)
	}
	// And writes still land.
	if err := w.Append(7, []Entry{{Index: 25, Epoch: 1, Payload: []byte("x")}}, nil, Durable); err != nil {
		t.Fatalf("post-scrub append: %v", err)
	}
}

// TestScrubRefutationOnLoadBearingSegmentPoisons pins the verdict's
// latching half (REQ-wal-scrub-verdict): rot under a sealed segment
// still holding live entries refutes the durable backing of served
// state — the pass latches the store with the finding, and every
// subsequent operation fails with that original error.
func TestScrubRefutationOnLoadBearingSegmentPoisons(t *testing.T) {
	w, dir := scrubStore(t, Options{})
	sealed := sealedSegPaths(t, dir)
	flipRecordByte(t, sealed[0])
	rep, err := w.Scrub(context.Background())
	if err == nil {
		t.Fatalf("scrub over rotted live segment: nil error, report %+v", rep)
	}
	var refutation *refutationError
	if !errors.As(err, &refutation) {
		t.Fatalf("scrub error is not a refutation: %v", err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Dead {
		t.Fatalf("findings: %+v, want one load-bearing finding", rep.Findings)
	}
	if !w.Poisoned() {
		t.Fatal("load-bearing refutation did not latch")
	}
	// The latch carries the ORIGINAL error to every operation.
	if aerr := w.Append(7, []Entry{{Index: 25, Epoch: 1, Payload: []byte("x")}}, nil, Durable); !errors.Is(aerr, err) && aerr.Error() != err.Error() {
		t.Fatalf("post-latch append error %v, want the finding %v", aerr, err)
	}
	if _, rerr := w.Scrub(context.Background()); rerr == nil || rerr.Error() != err.Error() {
		t.Fatalf("post-latch scrub error %v, want the finding %v", rerr, err)
	}
	if m := w.Metrics(); !m.Poisoned || m.ScrubFindings != 1 {
		t.Fatalf("post-latch metrics: %+v", m)
	}
}

// TestScrubRefutationOnDeadSegmentReportsWithoutLatch pins the
// verdict's other half: a refuted segment nothing served depends on
// (tombstone-dead, present only because its reclamation rename
// failed and is awaiting retry) reports the finding and latches
// nothing — the same discrimination that keeps cold reads latch-free.
func TestScrubRefutationOnDeadSegmentReportsWithoutLatch(t *testing.T) {
	dir := testStoreDir(t)
	ffs := newFaultFS()
	w, err := Open(context.Background(), dir, Options{SegmentSize: 4096, FS: ffs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	payload := make([]byte, 512)
	for i := uint64(1); i <= 24; i++ {
		if err := w.Append(7, []Entry{{Index: i, Epoch: 1, Payload: payload}}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	// A second, live stream keeps the STORE busy while stream 7 dies:
	// the dead segments must be judged per-segment, not per-store.
	if err := w.Append(9, []Entry{{Index: 1, Epoch: 1, Payload: []byte("live")}}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	sealed := sealedSegPaths(t, dir)
	// Block reclamation's pool rename: the removal's reclaim errors
	// (retried later, latching nothing, REQ-wal-poison-latch) and the
	// dead segments stay on disk.
	ffs.arm("rename", func(name string) error {
		if strings.HasSuffix(name, ".pool") {
			return fmt.Errorf("injected: no pool rename")
		}
		return nil
	})
	// Remove's tombstone lands durably; the blocked reclaim's error is
	// RETURNED (retried on a later pass, latching nothing) — exactly
	// the state that leaves a dead segment on disk.
	if err := w.Remove(7); err != nil && !strings.Contains(err.Error(), "injected") {
		t.Fatalf("remove: %v", err)
	}
	if w.Poisoned() {
		t.Fatal("a failed reclamation rename latched the store")
	}
	flipRecordByte(t, sealed[0])
	rep, err := w.Scrub(context.Background())
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("scrub with dead rot: err = %v, want ErrCorrupt (report %+v)", err, rep)
	}
	if len(rep.Findings) != 1 || !rep.Findings[0].Dead {
		t.Fatalf("findings: %+v, want one dead finding", rep.Findings)
	}
	if w.Poisoned() {
		t.Fatal("dead-segment refutation latched the store")
	}
	// The store still serves and accepts writes.
	if ents, rerr := w.Entries(9, 1, 2, 1<<20); rerr != nil || len(ents) != 1 {
		t.Fatalf("post-finding read: %d entries, %v", len(ents), rerr)
	}
	if err := w.Append(9, []Entry{{Index: 2, Epoch: 1, Payload: []byte("x")}}, nil, Durable); err != nil {
		t.Fatalf("post-finding append: %v", err)
	}
	if m := w.Metrics(); m.ScrubFindings != 1 || m.Poisoned {
		t.Fatalf("metrics: %+v", m)
	}
}

// TestScrubRefusesRegressedStampLikeOpen pins the judgment-equality
// clause (REQ-wal-scrub): the scrub runs open's BOTH-direction
// seal-point verdict, so a stamp regressed onto an earlier record
// boundary — hiding records that verified at seal time — refutes,
// exactly as the next open would refuse it. A chain-only scrub would
// pass this segment.
func TestScrubRefusesRegressedStampLikeOpen(t *testing.T) {
	w, dir := scrubStore(t, Options{})
	sealed := sealedSegPaths(t, dir)
	f, err := os.OpenFile(sealed[0], os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// The first record's end is a legal earlier boundary: regress the
	// stamp onto it, leaving verifying records past the stamp.
	hdr := make([]byte, recHdrLen)
	if _, err := f.ReadAt(hdr, int64(headerLen)); err != nil {
		t.Fatal(err)
	}
	firstEnd := uint64(headerLen + recHdrLen + int(binary.LittleEndian.Uint32(hdr)))
	stamp := make([]byte, 8)
	binary.LittleEndian.PutUint64(stamp, firstEnd)
	if _, err := f.WriteAt(stamp, sealOff); err != nil {
		t.Fatal(err)
	}
	rep, serr := w.Scrub(context.Background())
	if serr == nil {
		t.Fatalf("scrub over regressed stamp: nil error, report %+v", rep)
	}
	if !strings.Contains(serr.Error(), "past its seal point") {
		t.Fatalf("refutation cause: %v, want the regression verdict", serr)
	}
	if !w.Poisoned() {
		t.Fatal("regressed stamp on a live segment did not latch")
	}
}

// TestScrubBackgroundCadence pins the configured loop
// (Options.ScrubEvery): passes run without a caller, and Close stops
// the loop cleanly.
func TestScrubBackgroundCadence(t *testing.T) {
	dir := testStoreDir(t)
	w, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4096, ScrubEvery: 2 * time.Millisecond}))
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 512)
	for i := uint64(1); i <= 24; i++ {
		if err := w.Append(7, []Entry{{Index: i, Epoch: 1, Payload: payload}}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for w.Metrics().Scrubs < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("background scrub never ran twice: %+v", w.Metrics())
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close with scrub loop: %v", err)
	}
	// Idempotent close with the loop already stopped.
	_ = w.Close()
}

// TestScrubReadFailureReportsAndNeverLatches pins the discrimination
// between a verified refutation and a failure to read
// (REQ-wal-scrub-verdict, §8): an injected read error on a sealed
// segment lands in the report's Errors — retried next pass — and
// neither latches nor counts as a finding, whatever the segment
// backs.
func TestScrubReadFailureReportsAndNeverLatches(t *testing.T) {
	dir := testStoreDir(t)
	ffs := newFaultFS()
	w, err := Open(context.Background(), dir, Options{SegmentSize: 4096, FS: ffs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	payload := make([]byte, 512)
	for i := uint64(1); i <= 24; i++ {
		if err := w.Append(7, []Entry{{Index: i, Epoch: 1, Payload: payload}}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	sealed := sealedSegPaths(t, dir)
	ffs.arm("openread", func(name string) error {
		if name == sealed[0] {
			return fmt.Errorf("injected: unreadable segment")
		}
		return nil
	})
	rep, err := w.Scrub(context.Background())
	if err == nil || errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "injected: unreadable segment") {
		t.Fatalf("scrub with unreadable segment: err = %v, want wrapped read error without ErrCorrupt", err)
	}
	if len(rep.Errors) != 1 || len(rep.Findings) != 0 {
		t.Fatalf("report: %+v, want one read error and no findings", rep)
	}
	if w.Poisoned() {
		t.Fatal("a read failure latched the store")
	}
	if m := w.Metrics(); m.ScrubFindings != 0 {
		t.Fatalf("a read failure counted as a finding: %+v", m)
	}
}

// TestScrubSkipsVanishedSegment pins the reclaimed-mid-pass read side
// (REQ-wal-scrub): a target whose file disappears because reclamation
// genuinely retired it from service is skipped silently (no finding, no
// error, no latch), whereas fs.ErrNotExist on a sealed or active segment
// that is STILL in service is recorded in rep.Errors and returned as a read
// failure without latching.
func TestScrubSkipsVanishedSegment(t *testing.T) {
	t.Run("retired-by-reclamation-skipped", func(t *testing.T) {
		dir := testStoreDir(t)
		ffs := newFaultFS()
		w, err := Open(context.Background(), dir, Options{SegmentSize: 4096, FS: ffs})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = w.Close() })
		payload := make([]byte, 512)
		for i := uint64(1); i <= 24; i++ {
			if err := w.Append(7, []Entry{{Index: i, Epoch: 1, Payload: payload}}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		sealed := sealedSegPaths(t, dir)
		var retiredOnce sync.Once
		ffs.arm("openread", func(name string) error {
			if name == sealed[0] {
				retiredOnce.Do(func() {
					if rerr := w.Remove(7); rerr != nil {
						t.Errorf("concurrent Remove(7): %v", rerr)
					}
				})
			}
			return nil
		})
		rep, err := w.Scrub(context.Background())
		if err != nil {
			t.Fatalf("scrub with retired segment: %v (report %+v)", err, rep)
		}
		if len(rep.Findings) != 0 || len(rep.Errors) != 0 {
			t.Fatalf("report: %+v, want retired segments judged by neither side", rep)
		}
		if rep.Segments != 1 {
			t.Fatalf("segments verified: %d, want 1 (active segment only after sealed retirement)", rep.Segments)
		}
		if w.Poisoned() {
			t.Fatal("a retired segment latched the store")
		}
	})

	for _, activeTarget := range []bool{false, true} {
		name := "still-in-service-sealed-reports-error"
		if activeTarget {
			name = "still-in-service-active-reports-error"
		}
		t.Run(name, func(t *testing.T) {
			dir := testStoreDir(t)
			w, err := Open(context.Background(), dir, Options{SegmentSize: 4096})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = w.Close() })
			payload := make([]byte, 512)
			for i := uint64(1); i <= 24; i++ {
				if err := w.Append(7, []Entry{{Index: i, Epoch: 1, Payload: payload}}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}
			segs, gerr := filepath.Glob(filepath.Join(dir, "*.seg"))
			if gerr != nil || len(segs) < 2 {
				t.Fatalf("Glob segs = %v, %v", segs, gerr)
			}
			sort.Strings(segs)
			victim := segs[0]
			if activeTarget {
				victim = segs[len(segs)-1]
			}
			if rerr := os.Remove(victim); rerr != nil {
				t.Fatal(rerr)
			}
			rep, err := w.Scrub(context.Background())
			if !errors.Is(err, iofs.ErrNotExist) || errors.Is(err, ErrCorrupt) {
				t.Fatalf("scrub vanished in-service segment err = %v, want iofs.ErrNotExist without ErrCorrupt", err)
			}
			if len(rep.Errors) != 1 || len(rep.Findings) != 0 {
				t.Fatalf("report = %+v, want 1 read error and 0 findings", rep)
			}
			if w.Poisoned() {
				t.Fatal("vanished in-service segment read error latched the store")
			}
		})
	}
}

// TestScrubRefutationOnSegmentReclaimedBeforeVerdict pins the
// clause's verdict side: a refutation whose segment leaves service
// before the verdict runs (reclamation won the race — the shape a
// recycled file's fresh seq makes ordinary) is moot: no finding, no
// latch, and deletable is never consulted against a retired meta.
func TestScrubRefutationOnSegmentReclaimedBeforeVerdict(t *testing.T) {
	w, dir := scrubStore(t, Options{})
	sealed := sealedSegPaths(t, dir)
	flipRecordByte(t, sealed[0])
	w.scrubVerdictGate = func(path string) {
		if path != sealed[0] {
			return
		}
		// The stream dies in the gate: the tombstone lands and
		// reclamation retires every sealed segment before the
		// verdict re-checks the list.
		if err := w.Remove(7); err != nil {
			t.Errorf("gate remove: %v", err)
		}
	}
	rep, err := w.Scrub(context.Background())
	if err != nil {
		t.Fatalf("scrub racing reclamation: %v (report %+v)", err, rep)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("findings: %+v, want the retired segment's refutation judged moot", rep.Findings)
	}
	if w.Poisoned() {
		t.Fatal("a retired segment's refutation latched the store")
	}
	if m := w.Metrics(); m.ScrubFindings != 0 {
		t.Fatalf("a moot refutation counted as a finding: %+v", m)
	}
}

// TestScrubVerdictProperty is the scrub verdict's property driver
// (REQ-wal-scrub-verdict, for-all form): across generated worlds —
// rot position within the sealed corpus, the refuted segment's
// liveness (live entries, tombstone-dead awaiting a blocked
// reclaim, or clean), and the error class (verified refutation vs
// injected read failure) — the pass's verdict always matches the
// spec's table: latch iff a VERIFIED refutation hits a segment
// still backing served state; dead refutations report without
// latching; read failures report as errors, never findings, never
// latching; clean worlds verify everything and touch nothing.
func TestScrubVerdictProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		dir := t.TempDir()
		ffs := newFaultFS()
		w, err := Open(context.Background(), dir, Options{SegmentSize: 4096, FS: ffs})
		if err != nil {
			rt.Fatal(err)
		}
		defer w.Close()
		payload := make([]byte, 512)
		n := rapid.IntRange(12, 40).Draw(rt, "appends")
		for i := 1; i <= n; i++ {
			if err := w.Append(7, []Entry{{Index: uint64(i), Epoch: 1, Payload: payload}}, nil, Durable); err != nil {
				rt.Fatal(err)
			}
		}
		// A second stream so a dead-7 world still serves something.
		if err := w.Append(9, []Entry{{Index: 1, Epoch: 1, Payload: []byte("live")}}, nil, Durable); err != nil {
			rt.Fatal(err)
		}
		des, _ := os.ReadDir(dir)
		var segs []string
		for _, de := range des {
			if strings.HasSuffix(de.Name(), ".seg") {
				segs = append(segs, filepath.Join(dir, de.Name()))
			}
		}
		sort.Strings(segs)
		sealed := segs[:len(segs)-1]
		if len(sealed) == 0 {
			rt.Skip("no sealed segment this draw")
		}

		world := rapid.SampledFrom([]string{"clean", "rot-live", "rot-dead", "read-fail"}).Draw(rt, "world")
		target := rapid.SampledFrom(sealed).Draw(rt, "target")
		switch world {
		case "rot-live", "rot-dead":
			if world == "rot-dead" {
				// Stream 7 dies with reclamation blocked: the rotted
				// segment stays on disk, tombstone-dead.
				ffs.arm("rename", func(name string) error {
					if strings.HasSuffix(name, ".pool") {
						return fmt.Errorf("injected: no pool rename")
					}
					return nil
				})
				if err := w.Remove(7); err != nil && !strings.Contains(err.Error(), "injected") {
					rt.Fatal(err)
				}
			}
			// Rot at a generated record-area position: any byte flip
			// below the seal point refutes the chain at or before it.
			f, err := os.OpenFile(target, os.O_RDWR, 0)
			if err != nil {
				rt.Fatal(err)
			}
			hdr := make([]byte, 8)
			if _, err := f.ReadAt(hdr, sealOff); err != nil {
				f.Close()
				rt.Fatal(err)
			}
			sealPt := int64(binary.LittleEndian.Uint64(hdr))
			off := rapid.Int64Range(int64(headerLen), sealPt-1).Draw(rt, "rotoff")
			b := make([]byte, 1)
			if _, err := f.ReadAt(b, off); err != nil {
				f.Close()
				rt.Fatal(err)
			}
			flip := byte(rapid.IntRange(1, 255).Draw(rt, "flip"))
			b[0] ^= flip
			if _, err := f.WriteAt(b, off); err != nil {
				f.Close()
				rt.Fatal(err)
			}
			f.Close()
		case "read-fail":
			ffs.arm("openread", func(name string) error {
				if name == target {
					return fmt.Errorf("injected: unreadable")
				}
				return nil
			})
		}

		rep, serr := w.Scrub(context.Background())
		switch world {
		case "clean":
			if serr != nil || len(rep.Findings) != 0 || len(rep.Errors) != 0 || w.Poisoned() {
				rt.Fatalf("clean world: rep=%+v err=%v poisoned=%v", rep, serr, w.Poisoned())
			}
			if rep.Segments != len(sealed)+1 {
				rt.Fatalf("clean world verified %d of %d", rep.Segments, len(sealed)+1)
			}
		case "rot-live":
			if serr == nil || !errors.Is(serr, ErrCorrupt) || !w.Poisoned() || len(rep.Findings) != 1 || rep.Findings[0].Dead {
				rt.Fatalf("live rot: rep=%+v err=%v poisoned=%v", rep, serr, w.Poisoned())
			}
		case "rot-dead":
			if !errors.Is(serr, ErrCorrupt) || w.Poisoned() {
				rt.Fatalf("dead rot: rep=%+v err=%v poisoned=%v, want ErrCorrupt without latch", rep, serr, w.Poisoned())
			}
			if len(rep.Findings) != 1 || !rep.Findings[0].Dead {
				rt.Fatalf("dead rot findings: %+v", rep.Findings)
			}
		case "read-fail":
			if serr == nil || errors.Is(serr, ErrCorrupt) || w.Poisoned() || len(rep.Findings) != 0 {
				rt.Fatalf("read failure judged: rep=%+v err=%v poisoned=%v", rep, serr, w.Poisoned())
			}
			if len(rep.Errors) != 1 {
				rt.Fatalf("read failure errors: %+v", rep.Errors)
			}
		}
	})
}

// Two plain cell records fit per segment. The second seal makes cell 4
// durable, displacing segment 1, while cell 5 is still volatile. Scrub's
// dead-segment judgment must reflect coverage published by segment seals.
func TestRotationSealCoverageForScrub(t *testing.T) {
	frame, ok := appendWireLen(nil, true, false)
	if !ok || (MinSegmentSize-headerLen)/frame != 2 {
		t.Fatalf("expected room for exactly two %d-byte cells per segment", frame)
	}
	for _, tc := range []struct {
		name string
		seg  int
		dead bool
	}{{"obsolete", 1, true}, {"last-covered", 2, false}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			disk := newCrashFS()
			st, err := Open(ctx, "wal", Options{FS: disk, SegmentSize: MinSegmentSize})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			var watermarks [5]uint64
			for i, class := range []Class{Durable, Lazy, Lazy, Lazy, Lazy} {
				if err := st.Append(7, nil, cellOf(0, 0, uint64(i+1)), class); err != nil {
					t.Fatalf("write cell %d: %v", i+1, err)
				}
				watermarks[i] = st.DurableSeq()
			}
			if _, n, err := st.ReclaimBlockers(nil); err != nil || n != 2 {
				t.Fatalf("sealed segments = %d, %v; want two", n, err)
			}
			// Independently identify the last covered cell. Drop every
			// volatile write, with no Close or further durability request.
			dir := testStoreDir(t)
			if err := materializeCrash(dir, disk.events, len(disk.events), func(int) int { return 0 }, func(int, int) int { return 0 }); err != nil {
				t.Fatal(err)
			}
			image, err := Inspect(ctx, dir, Options{SegmentSize: MinSegmentSize})
			if s := image.Streams[7]; err != nil || !s.HasCell || s.Cell != *cellOf(0, 0, 4) {
				t.Fatalf("drop-all-volatile replay: stream=%+v err=%v; want cell 4", s, err)
			}
			if watermarks != [5]uint64{1, 1, 2, 2, 4} {
				t.Errorf("watermarks after cells 1–5 = %v; seals cover through 2 and 4, crash replay retained cell 4", watermarks)
			}

			// No background writer in wave mode. Damage only the live
			// in-memory disk, after independently replaying its crash image.
			path := segFilePath("wal", tc.seg)
			id, ok := disk.names[path]
			if !ok || len(disk.content[id]) <= headerLen+recHdrLen {
				t.Fatalf("missing first record of %s", path)
			}
			disk.content[id][headerLen+recHdrLen] ^= 0xff
			rep, err := st.Scrub(ctx)
			if !errors.Is(err, ErrCorrupt) || len(rep.Errors) != 0 || len(rep.Findings) != 1 || rep.Findings[0].Segment != path {
				t.Fatalf("Scrub = %+v, %v; want one corruption finding for %s", rep, err, path)
			}
			if dead := rep.Findings[0].Dead; dead != tc.dead || st.Poisoned() != !tc.dead {
				t.Errorf("segment %d: Dead=%v poisoned=%v; want Dead=%v poisoned=%v", tc.seg, dead, st.Poisoned(), tc.dead, !tc.dead)
			}
			cell, ok, err := st.CellOf(7)
			if tc.dead {
				if err != nil || !ok || cell != *cellOf(0, 0, 5) {
					t.Errorf("after obsolete damage: cell=%v ok=%v err=%v; want live cell 5", cell, ok, err)
				}
			} else if !errors.Is(err, ErrCorrupt) {
				t.Errorf("after damage to last covered cell: read error=%v, want ErrCorrupt", err)
			}
		})
	}
}
