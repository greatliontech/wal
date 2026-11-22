package wal

import (
	"errors"
	"fmt"
	iofs "io/fs"
	"time"
)

// ScrubFinding is one verified integrity refutation
// (docs/specs/wal.md REQ-wal-scrub): a sealed in-service segment
// whose content contradicts the format's promises under exactly the
// open-time judgment. Dead marks a finding against a fully-dead
// segment (reclaimable; nothing served depends on it) — reported
// without latching. A finding with Dead false latched the store.
type ScrubFinding struct {
	Segment string
	Err     error
	Dead    bool
}

// ScrubReport is one scrub pass's outcome.
type ScrubReport struct {
	// Segments and Bytes count the sealed segments (and their verified
	// record bytes) that passed the judgment clean.
	Segments int
	Bytes    int64
	// Findings are the verified refutations (REQ-wal-scrub-verdict). A
	// load-bearing finding latches the store and ends the pass; it is
	// the report's last entry and the returned error.
	Findings []ScrubFinding
	// Errors are read failures — an unreadable segment proves nothing
	// about its content (REQ-wal-cold-read's discipline); the next
	// pass retries.
	Errors []error
}

type scrubTarget struct {
	seq  int
	path string
}

// Scrub runs one integrity pass over the sealed in-service segments
// (docs/specs/wal.md REQ-wal-scrub): each is re-verified against
// exactly the open-time sealed-segment judgment — header, encryption
// identity and per-record AEAD authentication when encrypted, digest
// chain, and the both-direction exact-stop verdict at the seal stamp.
// The pass is observationally pure on healthy segments: it serves,
// folds, repairs, and writes nothing, and reads run concurrent with
// appends (§7). A verified refutation against a segment still backing
// served state — live entries above a floor, or a pin — latches the
// store with the finding as cause (REQ-wal-scrub-verdict) and ends
// the pass; a refutation against a fully-dead segment is reported
// without latching. Passes serialize among themselves; scheduling is
// the caller's, or Options.ScrubEvery's background loop.
func (w *Store) Scrub() (ScrubReport, error) {
	w.scrubMu.Lock()
	defer w.scrubMu.Unlock()
	var rep ScrubReport
	s := w.seg
	if err := s.poisonErr(); err != nil {
		return rep, err
	}
	s.mu.Lock()
	if s.f == nil {
		s.mu.Unlock()
		return rep, ErrClosed
	}
	targets := w.scrubTargets[:0]
	for _, m := range s.sealed {
		targets = append(targets, scrubTarget{seq: m.seq, path: m.path})
	}
	w.scrubTargets = targets
	s.mu.Unlock()
	defer func() {
		clear(w.scrubTargets)
		w.scrubTargets = w.scrubTargets[:0]
	}()

	for _, t := range targets {
		// A store latched mid-pass (a concurrent append's device
		// fault) fails every operation, this pass included (§8).
		if err := s.poisonErr(); err != nil {
			return rep, err
		}
		valid, err := walkSealed(s.fs, t.path, t.seq, s.maxSize, s.cipher, &w.scrubBuf, nil, nil, nil, nil, nil)
		if err == nil {
			rep.Segments++
			rep.Bytes += int64(valid)
			s.scrubBytes.Add(int64(valid))
			continue
		}
		var refutation *refutationError
		if !errors.As(err, &refutation) {
			// A read failure, never a verdict. A vanished file is a
			// segment reclaimed while the pass ran — dead by
			// definition, judged by neither side.
			if errors.Is(err, iofs.ErrNotExist) {
				continue
			}
			rep.Errors = append(rep.Errors, fmt.Errorf("wal: scrub read of segment %q: %w", t.path, err))
			continue
		}
		// A verified refutation. The verdict judges the segment's
		// CURRENT standing: reclaimed while the pass ran means dead
		// and no finding; otherwise the reclamation calculus decides
		// whether anything served still rests on it
		// (REQ-wal-scrub-verdict).
		if w.scrubVerdictGate != nil {
			w.scrubVerdictGate(t.path)
		}
		s.mu.Lock()
		var m *segMeta
		for _, sm := range s.sealed {
			if sm.seq == t.seq {
				m = sm
				break
			}
		}
		if m == nil {
			s.mu.Unlock()
			continue
		}
		snap := make(map[uint64]streamState, len(s.streams))
		for g, st := range s.streams {
			snap[g] = *st
		}
		dead := deletable(m, snap)
		s.mu.Unlock()
		s.scrubFindings.Add(1)
		if !dead {
			s.poison(err)
			rep.Findings = append(rep.Findings, ScrubFinding{Segment: t.path, Err: err})
			return rep, err
		}
		rep.Findings = append(rep.Findings, ScrubFinding{Segment: t.path, Err: err, Dead: true})
	}
	s.scrubs.Add(1)
	return rep, nil
}

// scrubLoop is the configured cadence's driver (Options.ScrubEvery):
// one pass per tick, findings reported through the pass's own
// channels (metrics, the poison latch). It keeps ticking on a
// latched store — every pass then fails fast at the gate — and stops
// at Close.
func (w *Store) scrubLoop(every time.Duration) {
	defer close(w.scrubDone)
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-w.scrubStop:
			return
		case <-tk.C:
			_, _ = w.Scrub()
		}
	}
}
