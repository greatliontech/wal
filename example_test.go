package wal_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"os"

	"github.com/greatliontech/wal"
)

func ExampleOpen() {
	dir, err := os.MkdirTemp("", "wal-example-open-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	ctx := context.Background()
	st, err := wal.Open(ctx, dir, wal.Options{SegmentSize: 1 << 20})
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()

	// Append two entries and update stream 1's five-word state cell atomically.
	cell := wal.Cell{Words: [5]uint64{1, 0, 2, 0, 0}}
	err = st.Append(1, []wal.Entry{
		{Index: 1, Epoch: 1, Tag: 1, Payload: []byte("alpha")},
		{Index: 2, Epoch: 1, Tag: 1, Payload: []byte("bravo")},
	}, &cell, wal.Durable)
	if err != nil {
		log.Fatal(err)
	}

	first, _ := st.First(1)
	last, _ := st.Last(1)
	ents, err := st.Entries(1, first, last+1, math.MaxInt64)
	if err != nil {
		log.Fatal(err)
	}
	gotCell, hasCell, _ := st.CellOf(1)
	fmt.Printf("bounds=[%d,%d] entries=%d first=%s second=%s cell=%v:%d\n",
		first, last, len(ents), ents[0].Payload, ents[1].Payload, hasCell, gotCell.Words[2])
	// Output:
	// bounds=[1,2] entries=2 first=alpha second=bravo cell=true:2
}

func ExampleStore_AppendAsync() {
	dir, err := os.MkdirTemp("", "wal-example-async-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	ctx := context.Background()
	st, err := wal.Open(ctx, dir, wal.Options{SegmentSize: 1 << 20})
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()

	// Submit back-to-back async appends on the same stream without waiting
	// for the first flush before submitting the second.
	_, done1, err := st.AppendAsync(7, []wal.Entry{{Index: 1, Epoch: 1, Payload: []byte("m1")}}, nil, wal.Durable)
	if err != nil {
		log.Fatal(err)
	}
	seq2, done2, err := st.AppendAsync(7, []wal.Entry{{Index: 2, Epoch: 1, Payload: []byte("m2")}}, nil, wal.Durable)
	if err != nil {
		log.Fatal(err)
	}
	if err := <-done1; err != nil {
		log.Fatal(err)
	}
	if err := <-done2; err != nil {
		log.Fatal(err)
	}

	fmt.Printf("durable=%v poisoned=%v\n", st.DurableSeq() >= seq2, st.Poisoned())
	// Output:
	// durable=true poisoned=false
}

func ExampleStore_SetFloor() {
	dir, err := os.MkdirTemp("", "wal-example-lifecycle-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	ctx := context.Background()
	st, err := wal.Open(ctx, dir, wal.Options{SegmentSize: 1 << 20})
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()

	for i := uint64(1); i <= 3; i++ {
		if err := st.Append(1, []wal.Entry{{Index: i, Epoch: 2, Payload: []byte("entry")}}, nil, wal.Durable); err != nil {
			log.Fatal(err)
		}
	}

	// Compact through index 2 and attach opaque recovery metadata at the floor.
	if err := st.SetFloor(1, 2, []byte("members=n1,n2,n3")); err != nil {
		log.Fatal(err)
	}
	_, compactedErr := st.Entries(1, 2, 3, math.MaxInt64)
	floorEpoch, _ := st.Epoch(1, 2)
	meta, ok, _ := st.FloorMeta(1)
	fmt.Printf("compacted=%v floorEpoch=%d meta=%v:%s\n",
		errors.Is(compactedErr, wal.ErrCompacted), floorEpoch, ok, meta)

	// Install a snapshot past the current tail, then fence and retire the stream.
	if err := st.Install(1, 100, 5, []byte("snapshot-100")); err != nil {
		log.Fatal(err)
	}
	if err := st.Seal(1); err != nil {
		log.Fatal(err)
	}
	sealedErr := st.Append(1, []wal.Entry{{Index: 101, Epoch: 5, Payload: []byte("blocked")}}, nil, wal.Durable)
	if err := st.Remove(1); err != nil {
		log.Fatal(err)
	}
	streams, _ := st.Streams()
	fmt.Printf("sealedRefused=%v liveStreams=%d\n", errors.Is(sealedErr, wal.ErrSealed), len(streams))
	// Output:
	// compacted=true floorEpoch=2 meta=true:members=n1,n2,n3
	// sealedRefused=true liveStreams=0
}

func ExampleOpen_encrypted() {
	dir, err := os.MkdirTemp("", "wal-example-enc-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef") // 32-byte key (use crypto/rand in production)

	st, err := wal.Open(ctx, dir, wal.Options{
		SegmentSize:   1 << 20,
		EncryptionKey: key,
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := st.Append(1, []wal.Entry{{Index: 1, Epoch: 1, Payload: []byte("secret-record")}}, nil, wal.Durable); err != nil {
		log.Fatal(err)
	}
	if err := st.Close(); err != nil {
		log.Fatal(err)
	}

	// Opening without the matching 32-byte key fails with ErrInvalidKey.
	_, wrongErr := wal.Open(ctx, dir, wal.Options{SegmentSize: 1 << 20})

	// Reopening with the matching key recovers and decrypts transparently.
	st2, err := wal.Open(ctx, dir, wal.Options{
		SegmentSize:   1 << 20,
		EncryptionKey: key,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer st2.Close()

	ents, err := st2.Entries(1, 1, 2, math.MaxInt64)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("missingKey=%v payload=%s\n", errors.Is(wrongErr, wal.ErrInvalidKey), ents[0].Payload)
	// Output:
	// missingKey=true payload=secret-record
}

func ExampleInspect() {
	dir, err := os.MkdirTemp("", "wal-example-inspect-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	ctx := context.Background()
	st, err := wal.Open(ctx, dir, wal.Options{SegmentSize: 1 << 20})
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	if err := st.Append(10, []wal.Entry{
		{Index: 1, Epoch: 1, Payload: []byte("a")},
		{Index: 2, Epoch: 1, Payload: []byte("b")},
	}, &wal.Cell{Words: [5]uint64{3, 1, 2}}, wal.Durable); err != nil {
		log.Fatal(err)
	}

	// Inspect runs strictly read-only without conflicting with the live opener's lock.
	sum, err := wal.Inspect(ctx, dir, wal.Options{})
	if err != nil {
		log.Fatal(err)
	}
	s10 := sum.Streams[10]
	fmt.Printf("inspect last=%d floor=%d hasCell=%v\n", s10.Last, s10.Floor, s10.HasCell)

	// ScanLive streams all live entries across streams in a single sequential pass.
	if err := st.ScanLive(ctx, func(stream uint64, ents []wal.Entry) error {
		fmt.Printf("scan stream=%d count=%d\n", stream, len(ents))
		return nil
	}); err != nil {
		log.Fatal(err)
	}
	// Output:
	// inspect last=2 floor=0 hasCell=true
	// scan stream=10 count=2
}
