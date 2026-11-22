package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	iofs "io/fs"
	"os"
	"reflect"
	"testing"

	"github.com/zeebo/xxh3"
	"pgregory.net/rapid"
)

// FuzzParsePayloadAndPeekAppend fuzzes the internal WAL record codec
// (parsePayloadInto + peekAppend), verifying:
//  1. Total decoding (zero panics or OOMs on arbitrary/truncated/oversized counts).
//  2. Exact acceptance agreement between the callback replay path and the
//     nil-callback scrub path.
//  3. Exact agreement between peekAppend and parsePayloadInto on entry-bearing
//     append records (and rejection on all other record shapes).
//  4. Byte-for-byte canonical round-trip re-encoding for every accepted record.
func FuzzParsePayloadAndPeekAppend(f *testing.F) {
	f.Add([]byte{})
	f.Add(appendPayload(nil, 1, nil, &Cell{Words: [5]uint64{1, 2, 3, 4, 5}}, 7))
	f.Add(appendPayload(nil, 2, []Entry{
		{Index: 10, Epoch: 3, Tag: 1, Payload: []byte("alpha")},
		{Index: 11, Epoch: 3, Tag: 0, Payload: nil},
	}, &Cell{Words: [5]uint64{3, 1, 11, 2, 9}}, 12))
	f.Add(floorPayload(nil, 3, 50, 4, []byte("floor-meta")))
	f.Add(installPayload(nil, 4, 100, 5, []byte("snap-meta")))
	f.Add(tombstonePayload(nil, 5))
	f.Add(sealPayload(nil, 6))
	f.Add(adoptPayload(nil, 0xdeadbeefcafebabe))

	// Forged huge entry count with zero backing bytes (OOM guard).
	var forged []byte
	forged = append(forged, kindAppend)
	forged = binary.LittleEndian.AppendUint64(forged, 1)
	forged = append(forged, 0)
	forged = binary.LittleEndian.AppendUint32(forged, 0xffffffff)
	f.Add(forged)

	var scratch []Entry
	f.Fuzz(func(t *testing.T, raw []byte) {
		p := bytes.Clone(raw)

		// Nil-callback scrub path must agree with the callback replay path on validity.
		_, scrubErr := parsePayloadInto(p, nil, nil, nil, nil, nil, nil)

		var (
			gotKind   byte
			gotApp    appendRec
			gotFloor  floorRec
			gotInst   installRec
			gotStream uint64
			calls     int
		)
		var cbErr error
		scratch, cbErr = parsePayloadInto(p, scratch[:0],
			func(r appendRec) error {
				calls++
				gotKind = kindAppend
				r.ents = cloneEntries(r.ents)
				gotApp = r
				return nil
			},
			func(r floorRec) error {
				calls++
				gotKind = kindFloor
				r.meta = bytes.Clone(r.meta)
				gotFloor = r
				return nil
			},
			func(s uint64) error {
				calls++
				gotKind = kindTombstone
				gotStream = s
				return nil
			},
			func(s uint64) error {
				calls++
				gotKind = kindSeal
				gotStream = s
				return nil
			},
			func(r installRec) error {
				calls++
				gotKind = kindInstall
				r.meta = bytes.Clone(r.meta)
				gotInst = r
				return nil
			},
		)

		if (scrubErr == nil) != (cbErr == nil) {
			t.Fatalf("scrub vs replay parse disagreement: scrubErr=%v cbErr=%v", scrubErr, cbErr)
		}
		if cbErr != nil {
			// Even on malformed payloads, peekAppend must never panic.
			_, _, _, _ = peekAppend(p)
			return
		}

		pkStream, pkFirst, pkCount, pkOK := peekAppend(p)
		if gotKind == kindAppend && len(gotApp.ents) > 0 {
			if !pkOK || pkStream != gotApp.stream || pkFirst != gotApp.ents[0].Index || pkCount != len(gotApp.ents) {
				t.Fatalf("peekAppend(%x) = (%d, %d, %d, %v), want (%d, %d, %d, true)",
					p, pkStream, pkFirst, pkCount, pkOK, gotApp.stream, gotApp.ents[0].Index, len(gotApp.ents))
			}
		} else if pkOK {
			t.Fatalf("peekAppend(%x) = true on non-entry-bearing record kind=%d", p, gotKind)
		}

		var re []byte
		switch {
		case calls == 0 && len(p) == 9 && p[0] == kindAdopt:
			nonce := binary.LittleEndian.Uint64(p[1:9])
			re = adoptPayload(nil, nonce)
		case calls == 1 && gotKind == kindAppend:
			var cp *Cell
			if gotApp.hasCell {
				c := gotApp.cell
				cp = &c
			}
			re = appendPayload(nil, gotApp.stream, gotApp.ents, cp, gotApp.rev)
		case calls == 1 && gotKind == kindFloor:
			re = floorPayload(nil, gotFloor.stream, gotFloor.index, gotFloor.epoch, gotFloor.meta)
		case calls == 1 && gotKind == kindInstall:
			re = installPayload(nil, gotInst.stream, gotInst.index, gotInst.epoch, gotInst.meta)
		case calls == 1 && gotKind == kindTombstone:
			re = tombstonePayload(nil, gotStream)
		case calls == 1 && gotKind == kindSeal:
			re = sealPayload(nil, gotStream)
		default:
			t.Fatalf("unexpected callback count %d for accepted payload %x", calls, p)
		}
		if !bytes.Equal(re, p) {
			t.Fatalf("non-canonical record accepted:\n in: %x\nout: %x", p, re)
		}
	})
}

func cloneEntries(in []Entry) []Entry {
	if len(in) == 0 {
		return nil
	}
	out := make([]Entry, len(in))
	for i, e := range in {
		e.Payload = bytes.Clone(e.Payload)
		out[i] = e
	}
	return out
}

// TestAppendAsyncEncryptedPipeProperty exercises AppendAsync monotonic sequence
// assignment, DurableSeq watermarks, segment rotation, cold reads (CacheBytes: -1),
// Scrub, and Close/Open replay under encrypted Pipe mode.
func TestAppendAsyncEncryptedPipeProperty(t *testing.T) {
	baseDir := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		dir, err := os.MkdirTemp(baseDir, "encpipe-*")
		if err != nil {
			rt.Fatalf("MkdirTemp: %v", err)
		}
		defer os.RemoveAll(dir)
		key := testEncKey(byte(rapid.Uint8().Draw(rt, "keyByte")))
		opts := testOptions(Options{
			SegmentSize:   1024,
			CacheBytes:    -1,
			Pipe:          rapid.Bool().Draw(rt, "pipe"),
			EncryptionKey: key,
		})
		st, err := Open(dir, opts)
		if err != nil {
			rt.Fatalf("Open: %v", err)
		}
		closed := false
		defer func() {
			if !closed {
				_ = st.Close()
			}
		}()

		type pending struct {
			seq  uint64
			done <-chan error
		}
		var (
			waiters []pending
			prevSeq uint64
			want    = map[uint64][]Entry{}
			cells   = map[uint64]Cell{}
		)

		steps := rapid.IntRange(4, 24).Draw(rt, "steps")
		for range steps {
			stream := rapid.Uint64Range(1, 3).Draw(rt, "stream")
			cur := want[stream]
			nextIdx := uint64(len(cur) + 1)
			nEnts := rapid.IntRange(0, 3).Draw(rt, "nEnts")
			var ents []Entry
			if nEnts > 0 {
				ents = make([]Entry, nEnts)
				for i := range ents {
					plen := rapid.IntRange(0, 96).Draw(rt, "plen")
					var pay []byte
					if plen > 0 {
						pay = bytes.Repeat([]byte{byte(nextIdx) + byte(i)}, plen)
					}
					ents[i] = Entry{
						Index:   nextIdx + uint64(i),
						Epoch:   rapid.Uint64Range(1, 5).Draw(rt, "epoch"),
						Tag:     byte(rapid.IntRange(0, 2).Draw(rt, "tag")),
						Payload: pay,
					}
				}
			}
			var cell *Cell
			if nEnts == 0 || rapid.Bool().Draw(rt, "hasCell") {
				c := Cell{Words: [5]uint64{
					rapid.Uint64Range(1, 100).Draw(rt, "w0"),
					stream,
					nextIdx + uint64(max(nEnts, 1)) - 1,
					1,
					rapid.Uint64Range(0, 50).Draw(rt, "w4"),
				}}
				cell = &c
			}
			class := Durable
			if nEnts == 0 && rapid.Bool().Draw(rt, "lazy") {
				class = Lazy
			}
			seq, done, err := st.AppendAsync(stream, ents, cell, class)
			if err != nil {
				rt.Fatalf("AppendAsync: %v", err)
			}
			want[stream] = append(cur, cloneEntries(ents)...)
			if cell != nil {
				cells[stream] = *cell
			}
			if class == Durable {
				if seq <= prevSeq {
					rt.Fatalf("non-monotonic Durable AppendAsync seq: %d <= %d", seq, prevSeq)
				}
				prevSeq = seq
				waiters = append(waiters, pending{seq: seq, done: done})
			} else {
				if seq != 0 || done == nil {
					rt.Fatalf("Lazy AppendAsync returned (seq=%d, done=%v), want (0, non-nil ready ch)", seq, done)
				}
				if lerr := <-done; lerr != nil {
					rt.Fatalf("Lazy AppendAsync done err = %v, want nil", lerr)
				}
			}
		}

		for _, w := range waiters {
			if err := <-w.done; err != nil {
				rt.Fatalf("waiter seq=%d failed: %v", w.seq, err)
			}
			if got := st.DurableSeq(); got < w.seq {
				rt.Fatalf("DurableSeq = %d after seq=%d resolved, want >= %d", got, w.seq, w.seq)
			}
		}

		if _, err := st.Scrub(); err != nil {
			rt.Fatalf("Scrub: %v", err)
		}
		if err := st.Close(); err != nil {
			rt.Fatalf("Close: %v", err)
		}
		closed = true

		// Wrong key must fail with ErrInvalidKey before reopening with the right key.
		wrongKey := *key
		wrongKey[0] ^= 0xff
		if _, err := Open(dir, testOptions(Options{SegmentSize: 1024, EncryptionKey: &wrongKey})); !errors.Is(err, ErrInvalidKey) {
			rt.Fatalf("Open with wrong key = %v, want ErrInvalidKey", err)
		}

		st2, err := Open(dir, opts)
		if err != nil {
			rt.Fatalf("Reopen: %v", err)
		}
		defer st2.Close()

		for stream, wantEnts := range want {
			if len(wantEnts) > 0 {
				gotEnts, err := st2.Entries(stream, 1, uint64(len(wantEnts)+1), 1<<20)
				if err != nil {
					rt.Fatalf("Entries(%d): %v", stream, err)
				}
				if !reflect.DeepEqual(gotEnts, wantEnts) {
					rt.Fatalf("Entries(%d) mismatch after encrypted replay:\ngot:  %+v\nwant: %+v", stream, gotEnts, wantEnts)
				}
			}
			if wantCell, ok := cells[stream]; ok {
				gotCell, gotOK, err := st2.CellOf(stream)
				if err != nil || !gotOK || gotCell != wantCell {
					rt.Fatalf("CellOf(%d) = (%+v, %v, %v), want (%+v, true, nil)", stream, gotCell, gotOK, err, wantCell)
				}
			}
		}
	})
}

type memReadFS struct{ data []byte }

func (m memReadFS) MkdirAll(string) error         { return errors.ErrUnsupported }
func (m memReadFS) OpenDir(string) (File, error)  { return nil, errors.ErrUnsupported }
func (m memReadFS) Create(string) (File, error)   { return nil, errors.ErrUnsupported }
func (m memReadFS) OpenWrite(string) (File, error) { return nil, errors.ErrUnsupported }
func (m memReadFS) Rename(string, string) error   { return errors.ErrUnsupported }
func (m memReadFS) Remove(string) error           { return errors.ErrUnsupported }
func (m memReadFS) Glob(string) ([]string, error) { return nil, errors.ErrUnsupported }
func (m memReadFS) OpenRead(string) (File, error) { return &memReadFile{r: bytes.NewReader(m.data)}, nil }

type memReadFile struct{ r *bytes.Reader }

func (f *memReadFile) ReadAt(p []byte, off int64) (int, error) { return f.r.ReadAt(p, off) }
func (f *memReadFile) WriteAt([]byte, int64) (int, error)      { return 0, iofs.ErrPermission }
func (f *memReadFile) Close() error                            { return nil }
func (f *memReadFile) Fallocate(int64) error                   { return iofs.ErrPermission }
func (f *memReadFile) Datasync() error                         { return nil }
func (f *memReadFile) Sync() error                             { return nil }
func (f *memReadFile) TryLock() error                          { return nil }
func (f *memReadFile) eof(n int) bool                          { return int64(n) >= f.r.Size() }

// FuzzWalkSealedAndScanFinal fuzzes segment-header, chained-frame, seal-stamp,
// and stamp-regression verification across arbitrary/forged byte images
// (including frames forged with valid XXH3 digests over arbitrary payloads),
// verifying zero panics/OOMs and exact agreement between replay and scrub
// passes on sealed segments.
func FuzzWalkSealedAndScanFinal(f *testing.F) {
	// Seed 1: valid unencrypted sealed segment with 2 records + zero sentinel.
	buildValidSeg := func(seq uint64, payloads ...[]byte) []byte {
		var seg []byte
		var hdr [headerLen]byte
		binary.LittleEndian.PutUint64(hdr[:], segMagic)
		binary.LittleEndian.PutUint16(hdr[8:], formatVer)
		binary.LittleEndian.PutUint64(hdr[epochOff:], seq)
		seg = append(seg, hdr[:]...)
		seed := seq
		for _, pl := range payloads {
			start := len(seg)
			seg = append(seg, make([]byte, recHdrLen)...)
			seg = append(seg, pl...)
			seg, seed = sealFrame(seg, start, seed)
		}
		binary.LittleEndian.PutUint64(seg[sealOff:], uint64(len(seg)))
		seg = append(seg, make([]byte, 32)...) // zero sentinel slack
		return seg
	}
	f.Add(buildValidSeg(1,
		appendPayload(nil, 1, []Entry{{Index: 1, Epoch: 1, Payload: []byte("abc")}}, nil, 0),
		floorPayload(nil, 1, 1, 1, []byte("m")),
	), true)
	// Seed 2: valid header + chain-verified frame with malformed payload.
	f.Add(buildValidSeg(1, []byte{99, 1, 2, 3, 4, 5, 6, 7, 8}), false)
	// Seed 3: stamp regressed onto first record boundary while second record verifies!
	reg := buildValidSeg(1,
		sealPayload(nil, 7),
		tombstonePayload(nil, 7),
	)
	binary.LittleEndian.PutUint64(reg[sealOff:], uint64(headerLen+recHdrLen+9))
	f.Add(reg, false)

	var scratch []byte
	f.Fuzz(func(t *testing.T, raw []byte, ForgeDigest bool) {
		img := bytes.Clone(raw)
		// Optionally forge a valid header + XXH3 digest on the first frame so
		// the fuzzer reaches deep inside verified-frame parsing and stamp checks.
		if ForgeDigest && len(img) >= headerLen+recHdrLen+1 {
			binary.LittleEndian.PutUint64(img[0:8], segMagic)
			binary.LittleEndian.PutUint16(img[8:10], formatVer)
			img[10] &= 1
			img[11] = 0
			clear(img[12:48])
			binary.LittleEndian.PutUint64(img[epochOff:], 1)
			maxPlen := len(img) - headerLen - recHdrLen
			plen := int(binary.LittleEndian.Uint32(img[headerLen:])) % (maxPlen + 1)
			if plen > 0 {
				d := xxh3.HashSeed(img[headerLen+recHdrLen:headerLen+recHdrLen+plen], 1)
				binary.LittleEndian.PutUint32(img[headerLen:], uint32(plen))
				binary.LittleEndian.PutUint64(img[headerLen+4:], d)
			}
		}

		mfs := memReadFS{data: img}
		const maxSz = 1 << 20
		// Scrub (nil callbacks) vs replay (non-nil callbacks) must agree on
		// acceptance and verified byte length.
		vScrub, errScrub := walkSealed(mfs, "0000000000000001.seg", 1, maxSz, nil, &scratch, nil, nil, nil, nil, nil)
		vReplay, errReplay := walkSealed(mfs, "0000000000000001.seg", 1, maxSz, nil, &scratch,
			func(appendRec, int64, uint64, uint64) error { return nil },
			func(floorRec) error { return nil },
			func(uint64) error { return nil },
			func(uint64) error { return nil },
			func(installRec) error { return nil },
		)
		if (errScrub == nil) != (errReplay == nil) || (errScrub == nil && vScrub != vReplay) {
			t.Fatalf("walkSealed scrub (%d, %v) != replay (%d, %v)", vScrub, errScrub, vReplay, errReplay)
		}
		if len(img) >= headerLen {
			mf := &memReadFile{r: bytes.NewReader(img)}
			initCap := min(len(img)-headerLen, 256)
			initial := bytes.Clone(img[headerLen : headerLen+initCap])
			_, _, _, err := scanFinal(mf, 1, 1, nil, initial, headerLen+initCap >= len(img),
				func(appendRec, int64, uint64, uint64) error { return nil },
				func(floorRec) error { return nil },
				func(uint64) error { return nil },
				func(uint64) error { return nil },
				func(installRec) error { return nil },
			)
			if err != nil && errors.Is(err, io.EOF) {
				t.Fatalf("scanFinal leaked raw io.EOF: %v", err)
			}
		}
	})
}
