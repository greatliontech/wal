package wal

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// The flush-progress witness (REQ-wal-flush-progress), sequential
// half: a durable append on an otherwise-idle store reaches its
// barrier with NO future work — for every reachable store state a
// single-goroutine sequence can build, each durable Append returns
// with a covering flush already issued. A store that waited on later
// appends to form its batch would hang here (nothing else ever
// arrives), and a store that returned WITHOUT the covering flush
// shows a non-advanced flush counter. Both sync modes swept.
func TestFlushProgressProperty(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 1 << 20, Pipe: mode.pipe}))
				if err != nil {
					rt.Fatalf("open: %v", err)
				}
				defer func() { _ = st.Close() }()
				next := map[uint64]uint64{}
				ops := rapid.IntRange(1, 24).Draw(rt, "ops")
				for i := 0; i < ops; i++ {
					stream := rapid.Uint64Range(1, 3).Draw(rt, "stream")
					durable := rapid.Bool().Draw(rt, "durable")
					cell := &Cell{Words: [5]uint64{uint64(i) + 1}}
					var ents []Entry
					class := Lazy
					if durable {
						class = Durable
						if rapid.Bool().Draw(rt, "entries") {
							next[stream]++
							ents = []Entry{{Index: next[stream], Epoch: 1, Payload: []byte{byte(i)}}}
						}
					}
					before := st.Stats().Flushes
					if err := st.Append(stream, ents, cell, class); err != nil {
						rt.Fatalf("op %d append: %v", i, err)
					}
					if durable && st.Stats().Flushes <= before {
						rt.Fatalf("op %d: durable append returned without a covering flush (%d)", i, before)
					}
				}
			})
		})
	}
}

// The concurrent half: a burst of durable appends across streams all
// reach their barriers with no trailing work — batching windows are
// bounded by observed flush activity, never by the arrival of later
// appends, so no straggler is left waiting for an append that never
// comes.
func TestFlushProgressConcurrentBurst(t *testing.T) {
	for _, mode := range []struct {
		name string
		pipe bool
	}{{"wave", false}, {"pipe", true}} {
		t.Run(mode.name, func(t *testing.T) {
			st, err := Open(testStoreDir(t), testOptions(Options{SegmentSize: 1 << 20, Pipe: mode.pipe}))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = st.Close() }()
			const writers = 8
			var wg sync.WaitGroup
			errs := make(chan error, writers)
			for w := 0; w < writers; w++ {
				wg.Add(1)
				go func(stream uint64) {
					defer wg.Done()
					for i := uint64(1); i <= 4; i++ {
						if err := st.Append(stream, []Entry{{Index: i, Epoch: 1, Payload: []byte{byte(i)}}}, nil, Durable); err != nil {
							errs <- fmt.Errorf("stream %d append %d: %w", stream, i, err)
							return
						}
					}
				}(uint64(w + 1))
			}
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("durable appends stalled: a batching window waited on future work")
			}
			close(errs)
			for err := range errs {
				t.Error(err)
			}
		})
	}
}
