package wal

import (
	"context"
	"errors"
	"fmt"
	iofs "io/fs"
	"time"
)

// ScrubFinding is one verified integrity refutation: an in-service segment
// whose content contradicts the format's header, encryption, chain, AEAD,
// payload, or seal-point invariants. Dead marks a finding against a sealed
// segment whose superseding unpinning state is already flush-covered
// (reclaimable on disk, with nothing served or crash-recoverable depending on it) —
// reported without latching. A finding with Dead false latched the store.
type ScrubFinding struct {
	Segment string
	Err     error
	Dead    bool
}

// ScrubReport is one scrub pass's outcome.
type ScrubReport struct {
	// Segments and Bytes count the in-service segments (sealed plus active)
	// and their verified record bytes that passed the judgment clean.
	Segments int
	Bytes    int64
	// Findings are the verified refutations (wrapping ErrCorrupt). A
	// load-bearing finding latches the store and ends the pass, while
	// dead-segment findings do not latch, and any finding causes Scrub to
	// return a non-nil error wrapping ErrCorrupt.
	Findings []ScrubFinding
	// Errors are read failures — an unreadable segment proves nothing about
	// its content and never latches, and any read failure causes Scrub to
	// return a non-nil error.
	Errors []error
}

type scrubTarget struct {
	seq       int
	path      string
	activeEnd int64 // > 0 for the snapshotted active segment prefix [0, activeEnd)
}

func scrubResultErr(rep ScrubReport) error {
	nf, ne := len(rep.Findings), len(rep.Errors)
	switch {
	case nf == 0 && ne == 0:
		return nil
	case nf == 1 && ne == 0:
		return rep.Findings[0].Err
	case nf == 0 && ne == 1:
		return rep.Errors[0]
	default:
		errs := make([]error, 0, nf+ne)
		for _, f := range rep.Findings {
			errs = append(errs, f.Err)
		}
		errs = append(errs, rep.Errors...)
		return errors.Join(errs...)
	}
}

func scrubAbortErr(rep ScrubReport, cause error) error {
	if rerr := scrubResultErr(rep); rerr != nil {
		return errors.Join(cause, rerr)
	}
	return cause
}

// Scrub runs one integrity pass over all in-service segments: each sealed
// segment is re-verified against the open-time sealed-segment judgment
// (header, encryption identity, digest chain, per-record AEAD authentication
// and payload parse, and both-direction exact-stop verdict at the seal stamp),
// and the active segment's snapshotted written prefix ([0, activeEnd)) is
// verified for header, encryption identity, exact chain coverage, and
// AEAD/payload validity.
//
// The pass is observationally pure on healthy segments: it serves, folds,
// repairs, and writes nothing, and reads run concurrent with appends. A
// verified refutation against the active segment or a sealed segment still
// durably backing served state latches the store with the finding as cause and
// ends the pass, whereas a refutation against a sealed segment whose superseding
// unpinning state is fully flush-covered is reported with Dead: true without
// latching. Scrub returns a non-nil error whenever any finding or read failure
// is recorded (wrapping ErrCorrupt when findings exist).
func (w *Store) Scrub(ctx context.Context) (ScrubReport, error) {
	w.checkInit()
	if ctx == nil {
		ctx = context.Background()
	}
	var rep ScrubReport
	s := w.seg
	if err := s.readErr(); err != nil {
		return rep, err
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	w.scrubRan.Store(true)
	if err := s.readErr(); err != nil {
		return rep, err
	}
	select {
	case w.scrubSem <- struct{}{}:
		defer func() { <-w.scrubSem }()
	case <-ctx.Done():
		if err := s.readErr(); err != nil {
			return rep, err
		}
		return rep, ctx.Err()
	}
	if err := s.readErr(); err != nil {
		return rep, err
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}

	s.mu.Lock()
	if s.f == nil || s.closed.Load() {
		s.mu.Unlock()
		if err := s.poisonErr(); err != nil {
			return rep, err
		}
		return rep, ErrClosed
	}
	targets := w.scrubTargets[:0]
	for _, m := range s.sealed {
		targets = append(targets, scrubTarget{seq: m.seq, path: m.path})
	}
	if s.active != nil {
		targets = append(targets, scrubTarget{
			seq:       s.active.seq,
			path:      s.active.path,
			activeEnd: s.size,
		})
	}
	w.scrubTargets = targets
	s.mu.Unlock()
	defer func() {
		clear(w.scrubTargets)
		w.scrubTargets = w.scrubTargets[:0]
	}()

	for _, t := range targets {
		if err := s.readErr(); err != nil {
			return rep, scrubAbortErr(rep, err)
		}
		if err := ctx.Err(); err != nil {
			return rep, scrubAbortErr(rep, err)
		}
		var (
			valid int
			err   error
		)
		if t.activeEnd > 0 {
			valid, err = walkActivePrefix(ctx, s.fs, t.path, t.seq, t.activeEnd, s.maxSize, s.cipher, &w.scrubBuf)
		} else {
			valid, err = walkSealed(ctx, s.fs, t.path, t.seq, s.maxSize, s.cipher, &w.scrubBuf, nil, nil, nil, nil, nil)
		}
		if err == nil {
			rep.Segments++
			rep.Bytes += int64(valid)
			s.scrubBytes.Add(int64(valid))
			continue
		}
		var refutation *refutationError
		if !errors.As(err, &refutation) {
			if rerr := s.readErr(); rerr != nil {
				return rep, scrubAbortErr(rep, rerr)
			}
			if cerr := ctx.Err(); cerr != nil && errors.Is(err, cerr) {
				return rep, scrubAbortErr(rep, cerr)
			}
			if errors.Is(err, iofs.ErrNotExist) {
				s.mu.Lock()
				if perr := s.poisonErr(); perr != nil {
					s.mu.Unlock()
					return rep, scrubAbortErr(rep, perr)
				}
				if s.f == nil || s.closed.Load() {
					s.mu.Unlock()
					return rep, scrubAbortErr(rep, ErrClosed)
				}
				inService := s.active != nil && s.active.seq == t.seq
				if !inService {
					for _, sm := range s.sealed {
						if sm.seq == t.seq {
							inService = true
							break
						}
					}
				}
				s.mu.Unlock()
				if !inService {
					continue
				}
			}
			rep.Errors = append(rep.Errors, fmt.Errorf("wal: scrub read of segment %q: %w", t.path, err))
			continue
		}
		if w.scrubVerdictGate != nil {
			w.scrubVerdictGate(t.path)
		}
		s.mu.Lock()
		if perr := s.poisonErr(); perr != nil {
			s.mu.Unlock()
			return rep, scrubAbortErr(rep, perr)
		}
		if s.f == nil || s.closed.Load() {
			s.mu.Unlock()
			return rep, scrubAbortErr(rep, ErrClosed)
		}
		inService := false
		dead := false
		if s.active != nil && s.active.seq == t.seq {
			inService = true
			dead = false
		} else {
			for _, sm := range s.sealed {
				if sm.seq == t.seq {
					inService = true
					dead = s.deletableDurableLocked(sm)
					break
				}
			}
		}
		s.mu.Unlock()
		if !inService {
			continue
		}
		s.scrubFindings.Add(1)
		if !dead {
			s.poison(err)
			rep.Findings = append(rep.Findings, ScrubFinding{Segment: t.path, Err: err})
			return rep, err
		}
		rep.Findings = append(rep.Findings, ScrubFinding{Segment: t.path, Err: err, Dead: true})
	}
	s.scrubs.Add(1)
	return rep, scrubResultErr(rep)
}

// scrubLoop is Options.ScrubEvery's background driver: one pass per tick,
// aborting promptly when Close cancels ctx.
func (w *Store) scrubLoop(ctx context.Context, every time.Duration) {
	defer close(w.scrubDone)
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			_, _ = w.Scrub(ctx)
		}
	}
}
