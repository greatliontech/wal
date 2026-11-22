package wal

import (
	"runtime"
	"sync"
	"testing"
	"time"
)

// delaySyncFS injects a fixed Datasync latency: the wave-formation
// clock keys off observed flush duration, so the witness gives it a
// real (but fast) flush to observe.
type delaySyncFS struct {
	FS
	d time.Duration
}

func (f delaySyncFS) Create(name string) (File, error)    { return f.wrap(f.FS.Create(name)) }
func (f delaySyncFS) OpenWrite(name string) (File, error) { return f.wrap(f.FS.OpenWrite(name)) }
func (f delaySyncFS) wrap(fl File, err error) (File, error) {
	if err != nil {
		return nil, err
	}
	return delaySyncFile{File: fl, d: f.d}, nil
}

type delaySyncFile struct {
	File
	d time.Duration
}

func (f delaySyncFile) Datasync() error {
	time.Sleep(f.d)
	return f.File.Datasync()
}

// Lockstep concurrent appenders coalesce into FULL waves: one flush
// covers the whole round, not a 1+(N-1) split — the wave-formation
// window closes on arrival stability (REQ-wal-flush-progress permits
// exactly this: a window bounded by observed flush activity, never by
// later arrivals). The bound allows the first eager waves and ragged
// tail rounds; the pre-formation shape (~2 flushes per round) sits
// far outside it.
func TestWaveFormationCoalescesLockstepRounds(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{
		SegmentSize: 1 << 20,
		FS:          delaySyncFS{FS: testFS(), d: 4 * time.Millisecond},
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	const groups, per = 16, 30
	pay := make([]byte, 256)
	var wg sync.WaitGroup
	for g := 1; g <= groups; g++ {
		wg.Add(1)
		go func(g uint64) {
			defer wg.Done()
			for i := uint64(1); i <= per; i++ {
				if err := st.Append(g, []Entry{ent(i, 1, pay)}, nil, Durable); err != nil {
					t.Error(err)
					return
				}
			}
		}(uint64(g))
	}
	wg.Wait()
	const ops = groups * per
	ideal := int64(ops / groups)
	flushes := st.Metrics().Flushes
	limit := ideal + ideal/4 + 2
	if raceEnabled {
		// The race runtime stretches the wake stagger past the
		// formation windows; only the catastrophic split must fail.
		limit = ideal * 7 / 4
	}
	if flushes > limit {
		t.Fatalf("%d flushes for %d lockstep ops in %d groups; want near %d (limit %d) — the wave split",
			flushes, ops, groups, ideal, limit)
	}
	for g := uint64(1); g <= groups; g++ {
		if last, err := st.Last(g); err != nil || last != per {
			t.Fatalf("stream %d last = %d, %v; want %d", g, last, err, per)
		}
	}
}

// A continuous arrival trickle never goes quiet — only the
// EMA-derived deadline may close the formation (§9: the window is a
// fraction of observed flush duration). The poll cap is the
// deterministic-scheduler backstop and runs ~25x longer; a formation
// that outlives the deadline bound has lost the clock exit.
func TestWaveFormationDeadlineBoundsTrickle(t *testing.T) {
	if raceEnabled {
		t.Skip("wall-clock bound; the race runtime distorts both exits")
	}
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{
		SegmentSize: 1 << 20,
		FS:          delaySyncFS{FS: testFS(), d: time.Millisecond},
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	// Prime the flush EMA (~1ms): limit = EMA/8 = ~125us.
	if err := st.Append(1, []Entry{ent(1, 1, make([]byte, 64))}, nil, Durable); err != nil {
		t.Fatalf("append: %v", err)
	}
	st.seg.lastBatch.Store(8) // evident concurrency: the guard admits
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the trickle: growth on every poll, quiet never fires
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				st.seg.writeSeq.Add(1)
				runtime.Gosched()
			}
		}
	}()
	t0 := time.Now()
	st.seg.waveFormation()
	el := time.Since(t0)
	close(stop)
	wg.Wait()
	// Deadline exit: ~125us (+ scheduler slack). Cap exit under the
	// contending trickle: >=3ms. The gate sits far from both.
	if el > 1500*time.Microsecond {
		t.Fatalf("formation ran %v under a continuous trickle; the deadline bound (~125us) did not close it", el)
	}
}
