package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"unsafe"

	"github.com/zeebo/xxh3"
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

type memReadFS struct{ data []byte }

func (m memReadFS) MkdirAll(string) error { return errors.ErrUnsupported }

func (m memReadFS) OpenDir(string) (Dir, error) { return nil, errors.ErrUnsupported }

func (m memReadFS) Create(string) (File, error) { return nil, errors.ErrUnsupported }

func (m memReadFS) OpenWrite(string) (File, error) { return nil, errors.ErrUnsupported }

func (m memReadFS) Rename(string, string) error { return errors.ErrUnsupported }

func (m memReadFS) Remove(string) error { return errors.ErrUnsupported }

func (m memReadFS) OpenRead(string) (File, error) {
	return &memReadFile{r: bytes.NewReader(m.data)}, nil
}

type memReadFile struct{ r *bytes.Reader }

func (f *memReadFile) ReadAt(p []byte, off int64) (int, error) { return f.r.ReadAt(p, off) }

func (f *memReadFile) WriteAt([]byte, int64) (int, error) { return 0, iofs.ErrPermission }

func (f *memReadFile) Close() error { return nil }

func (f *memReadFile) Fallocate(int64) error { return iofs.ErrPermission }

func (f *memReadFile) Datasync() error { return nil }

func (f *memReadFile) Sync() error { return nil }

func (f *memReadFile) TryLock() error { return nil }

// FuzzWalkSealedAndScanFinal fuzzes segment-header, chained-frame, seal-stamp,
// and stamp-regression verification across arbitrary/forged byte images
// (including frames forged with valid XXH3 digests over arbitrary payloads),
// verifying zero panics/OOMs and exact agreement between replay and scrub
// passes on sealed segments.
func FuzzWalkSealedAndScanFinal(f *testing.F) {
	// Seed 1: valid unencrypted sealed segment with 2 records + zero sentinel.
	const fuzzSegMaxSz int64 = 1 << 20
	const fuzzChainSeed uint64 = 0x517cc1b727220a95
	buildValidSeg := func(seq uint64, payloads ...[]byte) []byte {
		var seg []byte
		var hdr [headerLen]byte
		encodeSegmentHeader(&hdr, false, nil, fuzzChainSeed, fuzzSegMaxSz, seq)
		seg = append(seg, hdr[:]...)
		seed := initialChainSeed(fuzzChainSeed, seq)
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
		const maxSz = fuzzSegMaxSz
		// Optionally forge a valid header + XXH3 digest on the first frame so
		// the fuzzer reaches deep inside verified-frame parsing and stamp checks.
		if ForgeDigest && len(img) >= headerLen+recHdrLen+1 && int64(len(img)) <= maxSz {
			recycled := (img[10] & 1) == 1
			cSeed := binary.LittleEndian.Uint64(img[chainSeedOff:segSizeOff])
			sealKeep := binary.LittleEndian.Uint64(img[sealOff:chainSeedOff])
			var hdr [headerLen]byte
			encodeSegmentHeader(&hdr, recycled, nil, cSeed, maxSz, 1)
			binary.LittleEndian.PutUint64(hdr[sealOff:chainSeedOff], sealKeep)
			copy(img[:headerLen], hdr[:])
			root := initialChainSeed(cSeed, 1)
			maxPlen := len(img) - headerLen - recHdrLen
			plen := int(binary.LittleEndian.Uint32(img[headerLen:])) % (maxPlen + 1)
			if plen > 0 {
				d := xxh3.HashSeed(img[headerLen+recHdrLen:headerLen+recHdrLen+plen], root)
				binary.LittleEndian.PutUint32(img[headerLen:], uint32(plen))
				binary.LittleEndian.PutUint64(img[headerLen+4:], d)
			}
		}

		mfs := memReadFS{data: img}
		// Scrub (nil callbacks) vs replay (non-nil callbacks) must agree on
		// acceptance and verified byte length, and every in-memory refutation
		// must wrap ErrCorrupt.
		vScrub, errScrub := walkSealed(context.Background(), mfs, "0000000000000001.seg", 1, maxSz, nil, &scratch, nil, nil, nil, nil, nil)
		vReplay, errReplay := walkSealed(context.Background(), mfs, "0000000000000001.seg", 1, maxSz, nil, &scratch,
			func(appendRec, int64, uint64, uint64) error { return nil },
			func(floorRec) error { return nil },
			func(uint64) error { return nil },
			func(uint64) error { return nil },
			func(installRec) error { return nil },
		)
		if (errScrub == nil) != (errReplay == nil) || (errScrub == nil && vScrub != vReplay) {
			t.Fatalf("walkSealed scrub (%d, %v) != replay (%d, %v)", vScrub, errScrub, vReplay, errReplay)
		}
		if errScrub != nil && !errors.Is(errScrub, ErrCorrupt) {
			t.Fatalf("walkSealed refutation did not wrap ErrCorrupt: %v", errScrub)
		}
		if len(img) >= headerLen {
			activeEnd := int64(len(img))
			if _, aerr := walkActivePrefix(context.Background(), mfs, "0000000000000001.seg", 1, activeEnd, maxSz, nil, &scratch); aerr != nil && !errors.Is(aerr, ErrCorrupt) {
				t.Fatalf("walkActivePrefix refutation did not wrap ErrCorrupt: %v", aerr)
			}
			mf := &memReadFile{r: bytes.NewReader(img)}
			initCap := min(len(img)-headerLen, 256)
			initial := bytes.Clone(img[headerLen : headerLen+initCap])
			root := initialChainSeed(binary.LittleEndian.Uint64(img[chainSeedOff:segSizeOff]), 1)
			_, _, _, _, err := scanFinal(context.Background(), mf, 1, root, nil, initial, headerLen+initCap >= len(img),
				func(appendRec, int64, uint64, uint64) error { return nil },
				func(floorRec) error { return nil },
				func(uint64) error { return nil },
				func(uint64) error { return nil },
				func(installRec) error { return nil },
			)
			if err != nil {
				if errors.Is(err, io.EOF) {
					t.Fatalf("scanFinal leaked raw io.EOF: %v", err)
				}
				if !errors.Is(err, ErrCorrupt) {
					t.Fatalf("scanFinal refutation did not wrap ErrCorrupt: %v", err)
				}
			}
		}

		// Encrypted arm: exercise cipher header & AEAD authentication under
		// walkSealed, walkActivePrefix, and scanFinal.
		encCiph, cerr := newXAESCipher([32]byte(testEncKey(0x5a)), [xaesWalIDSize]byte{1, 2, 3, 4})
		if cerr != nil {
			t.Fatal(cerr)
		}
		defer encCiph.zero()
		encImg := bytes.Clone(raw)
		if ForgeDigest && len(encImg) >= headerLen+recHdrLen+1 && int64(len(encImg)) <= maxSz {
			recycled := (encImg[10] & 1) == 1
			cSeed := binary.LittleEndian.Uint64(encImg[chainSeedOff:segSizeOff])
			sealKeep := binary.LittleEndian.Uint64(encImg[sealOff:chainSeedOff])
			var hdr [headerLen]byte
			encodeSegmentHeader(&hdr, recycled, encCiph, cSeed, maxSz, 1)
			binary.LittleEndian.PutUint64(hdr[sealOff:chainSeedOff], sealKeep)
			copy(encImg[:headerLen], hdr[:])
			root := initialChainSeed(cSeed, 1)
			maxPlen := len(encImg) - headerLen - recHdrLen
			plen := int(binary.LittleEndian.Uint32(encImg[headerLen:])) % (maxPlen + 1)
			if plen > 0 {
				d := xxh3.HashSeed(encImg[headerLen+recHdrLen:headerLen+recHdrLen+plen], root)
				binary.LittleEndian.PutUint32(encImg[headerLen:], uint32(plen))
				binary.LittleEndian.PutUint64(encImg[headerLen+4:], d)
				binary.LittleEndian.PutUint64(encImg[sealOff:], uint64(headerLen+recHdrLen+plen))
			}
		}
		emfs := memReadFS{data: encImg}
		ev1, eerr1 := walkSealed(context.Background(), emfs, "0000000000000001.seg", 1, maxSz, encCiph, &scratch, nil, nil, nil, nil, nil)
		ev2, eerr2 := walkSealed(context.Background(), emfs, "0000000000000001.seg", 1, maxSz, encCiph, &scratch,
			func(appendRec, int64, uint64, uint64) error { return nil },
			func(floorRec) error { return nil },
			func(uint64) error { return nil },
			func(uint64) error { return nil },
			func(installRec) error { return nil },
		)
		if (eerr1 == nil) != (eerr2 == nil) || (eerr1 == nil && ev1 != ev2) {
			t.Fatalf("encrypted walkSealed scrub (%d, %v) != replay (%d, %v)", ev1, eerr1, ev2, eerr2)
		}
		if eerr1 != nil && !errors.Is(eerr1, ErrCorrupt) {
			t.Fatalf("encrypted walkSealed refutation did not wrap ErrCorrupt: %v", eerr1)
		}
		if len(encImg) >= headerLen {
			if _, eaerr := walkActivePrefix(context.Background(), emfs, "0000000000000001.seg", 1, int64(len(encImg)), maxSz, encCiph, &scratch); eaerr != nil && !errors.Is(eaerr, ErrCorrupt) {
				t.Fatalf("encrypted walkActivePrefix refutation did not wrap ErrCorrupt: %v", eaerr)
			}
			emf := &memReadFile{r: bytes.NewReader(encImg)}
			initCap := min(len(encImg)-headerLen, 256)
			initial := bytes.Clone(encImg[headerLen : headerLen+initCap])
			root := initialChainSeed(binary.LittleEndian.Uint64(encImg[chainSeedOff:segSizeOff]), 1)
			_, _, _, _, err := scanFinal(context.Background(), emf, 1, root, encCiph, initial, headerLen+initCap >= len(encImg),
				func(appendRec, int64, uint64, uint64) error { return nil },
				func(floorRec) error { return nil },
				func(uint64) error { return nil },
				func(uint64) error { return nil },
				func(installRec) error { return nil },
			)
			if err != nil && !errors.Is(err, ErrCorrupt) {
				t.Fatalf("encrypted scanFinal refutation did not wrap ErrCorrupt: %v", err)
			}
		}
	})
}

// FuzzOpenUntrustedSegmentBytes feeds arbitrary untrusted segment images into
// Open, Entries, and Scrub across single-segment and multi-segment (sealed +
// final) topologies under unencrypted, matching-key, and wrong-key
// configurations, verifying absence of panics/OOMs and strict key-error typing.
func FuzzOpenUntrustedSegmentBytes(f *testing.F) {
	key1 := testEncKey(0x41)
	key2 := testEncKey(0x42)

	buildSeed := func(encKey []byte, rotate bool) []byte {
		dir := f.TempDir()
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512, EncryptionKey: encKey}))
		if err != nil {
			f.Fatal(err)
		}
		n := 2
		if rotate {
			n = 8
		}
		for i := 1; i <= n; i++ {
			if err := st.Append(1, []Entry{ent(uint64(i), 1, bytes.Repeat([]byte("alpha"), 12))}, cellOf(1, 1, uint64(i)), Durable); err != nil {
				f.Fatal(err)
			}
		}
		if err := st.SetFloor(1, 1, []byte("meta")); err != nil {
			f.Fatal(err)
		}
		if err := st.Close(); err != nil {
			f.Fatal(err)
		}
		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		sort.Strings(segs)
		raw, err := os.ReadFile(segs[0])
		if err != nil {
			f.Fatal(err)
		}
		return raw
	}

	f.Add(buildSeed(nil, false), byte(0))
	f.Add(buildSeed(key1, false), byte(1))
	f.Add(buildSeed(key1, false), byte(2))
	f.Add(buildSeed(nil, true), byte(4))
	f.Add(buildSeed(key1, true), byte(5))
	f.Add(make([]byte, headerLen), byte(1))

	// Seed a negative sealPt (bit 63 == 1) on a sealed segment.
	negSeal := bytes.Clone(buildSeed(key1, true))
	negSeal[sealOff+7] |= 0x80
	f.Add(negSeal, byte(5))

	// Also add a forged huge entry-count frame to pin OOM immunity.
	forged := make([]byte, 1024)
	var forgedHdr [headerLen]byte
	encodeSegmentHeader(&forgedHdr, false, nil, 0x9999, 1024, 1)
	copy(forged, forgedHdr[:])
	var pay []byte
	pay = append(pay, kindAppend)
	pay = binary.LittleEndian.AppendUint64(pay, 1)
	pay = append(pay, 0) // hasCell = 0
	pay = binary.LittleEndian.AppendUint32(pay, 0xffffffff)
	frame := append(make([]byte, recHdrLen), pay...)
	frame, _ = sealFrame(frame, 0, initialChainSeed(0x9999, 1))
	copy(forged[headerLen:], frame)
	f.Add(forged, byte(0))

	f.Fuzz(func(t *testing.T, segBytes []byte, mode byte) {
		if len(segBytes) > 64<<10 {
			return
		}
		dir := t.TempDir()
		segSize := max(int64(len(segBytes)), MinSegmentSize)
		if len(segBytes) >= headerLen {
			if rawSz := binary.LittleEndian.Uint64(segBytes[segSizeOff:epochOff]); rawSz >= uint64(segSize) && rawSz <= 64<<10 {
				segSize = int64(rawSz)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "0000000000000001.seg"), segBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		var encKey []byte
		switch mode & 3 {
		case 0:
			encKey = nil
		case 1:
			encKey = key1
		default:
			encKey = key2
		}
		twoSegs := (mode & 4) != 0
		if twoSegs {
			seg2 := make([]byte, segSize)
			var hdr2 [headerLen]byte
			var c2 *xaesCipher
			if encKey != nil && len(segBytes) >= headerLen && segBytes[11] == 1 {
				c2, _ = newXAESCipher([32]byte(encKey), [xaesWalIDSize]byte(segBytes[walIDOff:walIDOff+xaesWalIDSize]))
				encodeSegmentHeader(&hdr2, false, c2, 0x2222, segSize, 2)
				copy(hdr2[walIDOff:sealOff], segBytes[walIDOff:sealOff])
			} else if encKey != nil {
				c2, _ = newXAESCipher([32]byte(encKey), [xaesWalIDSize]byte{1, 2, 3})
				encodeSegmentHeader(&hdr2, false, c2, 0x2222, segSize, 2)
			} else {
				encodeSegmentHeader(&hdr2, false, nil, 0x2222, segSize, 2)
			}
			copy(seg2, hdr2[:])
			if c2 != nil {
				c2.zero()
			}
			if err := os.WriteFile(filepath.Join(dir, "0000000000000002.seg"), seg2, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		wantInvalidKey := false
		pHdr1, cls1, _ := classifySegmentHeader(segBytes[:min(len(segBytes), headerLen)], 1)
		if cls1 == headerOK && int64(len(segBytes)) <= pHdr1.segSize {
			hasKey := encKey != nil
			if pHdr1.encrypted != hasKey {
				wantInvalidKey = true
			} else if pHdr1.encrypted && hasKey {
				wantCiph, cerr := newXAESCipher([32]byte(encKey), [xaesWalIDSize]byte(segBytes[walIDOff:walIDOff+xaesWalIDSize]))
				if cerr == nil {
					if !wantCiph.verifyKeyCheck(segBytes[keyCheckOff : keyCheckOff+xaesKeyCheckSize]) {
						wantInvalidKey = true
					}
					wantCiph.zero()
				}
			}
		}

		reqSegSize := segSize
		if (mode&16) != 0 && cls1 == headerOK && pHdr1.segSize <= 64<<10 && (pHdr1.encrypted || pHdr1.zeroIDs || encKey != nil) {
			reqSegSize = 0
		}
		cacheBytes := int64(-1)
		if (mode & 8) != 0 {
			cacheBytes = 64 << 10
		}
		sum, ierr := Inspect(context.Background(), dir, testOptions(Options{
			SegmentSize:   reqSegSize,
			EncryptionKey: encKey,
		}))
		st, err := Open(context.Background(), dir, testOptions(Options{
			SegmentSize:   reqSegSize,
			CacheBytes:    cacheBytes,
			EncryptionKey: encKey,
		}))
		if (ierr == nil) != (err == nil) {
			if st != nil {
				_ = st.Close()
			}
			t.Fatalf("Inspect err (%v) != Open err (%v)", ierr, err)
		}
		if ierr != nil && errors.Is(ierr, ErrInvalidKey) != wantInvalidKey {
			t.Fatalf("Inspect err = %v (isInvalidKey=%v), wantInvalidKey=%v", ierr, errors.Is(ierr, ErrInvalidKey), wantInvalidKey)
		}
		if err != nil {
			if errors.Is(err, ErrInvalidKey) != wantInvalidKey {
				t.Fatalf("Open err = %v (isInvalidKey=%v), wantInvalidKey=%v", err, errors.Is(err, ErrInvalidKey), wantInvalidKey)
			}
			return
		}
		if wantInvalidKey {
			_ = st.Close()
			t.Fatal("Open succeeded when ErrInvalidKey was required")
		}
		defer func() { _ = st.Close() }()
		gotIDs, serr := st.Streams()
		if serr != nil || len(gotIDs) != len(sum.Streams) {
			t.Fatalf("Streams (%v, %v) != Summary.Streams (%v)", gotIDs, serr, sum.Streams)
		}
		for _, id := range gotIDs {
			ss, ok := sum.Streams[id]
			if !ok {
				t.Fatalf("missing stream %d in Summary.Streams", id)
			}
			last, _ := st.Last(id)
			first, _ := st.First(id)
			sealed, _ := st.Sealed(id)
			cell, hasCell, _ := st.CellOf(id)
			if ss.Last != last || ss.Floor != first-1 || ss.Sealed != sealed || ss.HasCell != hasCell || ss.Cell != cell {
				t.Fatalf("stream %d mismatch: summary=%+v store=(last=%d floor=%d sealed=%v cell=%+v hasCell=%v)",
					id, ss, last, first-1, sealed, cell, hasCell)
			}
		}
		_, _ = st.Scrub(context.Background())
		if last, err := st.Last(1); err == nil {
			if first, ferr := st.First(1); ferr == nil && last >= first {
				_, _ = st.Entries(1, first, min(last+1, first+16), 4096)
			}
		}
	})
}

// REQ-wal-frame & REQ-wal-chain: FuzzWritevAtSteppedAndVectoredAppend fuzzes
// scatter-gather iovec assembly (buildAppendIovs), streaming XXH3 frame
// sealing (sealVectoredFrame), and stepped writevAtStepped chunking across
// empty/non-empty payload mixes, maxIov limits (both stack splitScratch <= 8
// and heap > 8), mid-iovec short writes, and EINTR retries against the flat
// appendPayload + sealFrame reference oracle.
func FuzzWritevAtSteppedAndVectoredAppend(f *testing.F) {
	f.Add([]byte("alpha\x00\x00bravo\x00charlie"), true, uint64(1), uint8(3), []byte{0, 1, 7, 255, 13})
	f.Add([]byte{}, false, uint64(42), uint8(1), []byte{1, 1, 1})
	f.Add(bytes.Repeat([]byte("xyz"), 128), true, uint64(0xfeedfacecafebabe), uint8(10), []byte{5, 0, 19, 3})

	var hasher xxh3.Hasher
	f.Fuzz(func(t *testing.T, raw []byte, hasCell bool, seed uint64, maxIovRaw uint8, sched []byte) {
		var ents []Entry
		cur := raw
		for idx := uint64(1); idx <= 32; idx++ {
			if len(cur) == 0 && len(ents) > 0 {
				break
			}
			var pl []byte
			if len(cur) > 0 {
				take := int(cur[0]) % (len(cur) + 1)
				cur = cur[1:]
				if take > len(cur) {
					take = len(cur)
				}
				if take == 0 && idx%2 == 0 {
					pl = []byte{}
				} else if take > 0 {
					pl = cur[:take:take]
					cur = cur[take:]
				}
			}
			ents = append(ents, Entry{
				Index:   idx,
				Epoch:   (seed % 7) + 1,
				Tag:     uint8(idx),
				Payload: pl,
			})
			if len(cur) == 0 {
				break
			}
		}

		var cell *Cell
		var rev uint64
		if hasCell {
			cell = &Cell{Words: [5]uint64{seed, uint64(len(ents)), 99, 7, 1}}
			rev = (seed % 1000) + 1
		}

		wireLen, ok := appendWireLen(ents, hasCell, false)
		if !ok {
			t.Fatalf("appendWireLen failed for %d entries", len(ents))
		}

		// Reference oracle: flat appendPayload + sealFrame.
		flat := make([]byte, recHdrLen, wireLen)
		flat = appendPayload(flat, 77, ents, cell, rev)
		flat, wantDigest := sealFrame(flat, 0, seed)
		if int64(len(flat)) != wireLen {
			t.Fatalf("flat len = %d, want wireLen %d", len(flat), wireLen)
		}

		// Subject under test: buildAppendIovs + sealVectoredFrame.
		hdrBytes := recHdrLen + appendHeaderOnlyLen(len(ents), hasCell)
		hdrBuf := make([]byte, hdrBytes)
		iovs := buildAppendIovs(hdrBuf[:recHdrLen], nil, 77, ents, cell, rev)
		gotDigest := sealVectoredFrame(&hasher, iovs, int(wireLen)-recHdrLen, seed)
		if gotDigest != wantDigest {
			t.Fatalf("sealVectoredFrame digest = %#x, want %#x", gotDigest, wantDigest)
		}

		type sliceHdr struct {
			ptr *byte
			ln  int
			cp  int
		}
		orig := make([]sliceHdr, len(iovs))
		for i, b := range iovs {
			orig[i] = sliceHdr{ptr: unsafe.SliceData(b), ln: len(b), cp: cap(b)}
		}

		const baseOff = 64
		dst := make([]byte, baseOff+len(flat)+16)
		maxIov := int(maxIovRaw%12) + 1 // spans 1..12 (both <=8 stack and >8 heap splitScratch)
		step := 0
		eintrBudget := 8
		n, err := writevAtStepped(func(chunk [][]byte, off int64) (int, error) {
			if len(chunk) > maxIov {
				t.Fatalf("chunk len %d > maxIov %d", len(chunk), maxIov)
			}
			avail := 0
			for _, b := range chunk {
				avail += len(b)
			}
			if avail == 0 {
				return 0, nil
			}
			var s byte = 0xff
			if len(sched) > 0 {
				s = sched[step%len(sched)]
				step++
			}
			if s == 0 && eintrBudget > 0 {
				eintrBudget--
				return 0, syscall.EINTR
			}
			limit := avail
			if s != 0xff {
				limit = (int(s) % avail) + 1
			}
			written := 0
			for _, b := range chunk {
				if written >= limit {
					break
				}
				take := min(len(b), limit-written)
				copy(dst[int(off)+written:], b[:take])
				written += take
			}
			return written, nil
		}, iovs, baseOff, maxIov)
		if err != nil || n != len(flat) {
			t.Fatalf("writevAtStepped = (%d, %v), want (%d, nil)", n, err, len(flat))
		}
		if !bytes.Equal(dst[baseOff:baseOff+n], flat) {
			t.Fatal("vectored output bytes differ from flat reference frame")
		}
		for i, b := range iovs {
			got := sliceHdr{ptr: unsafe.SliceData(b), ln: len(b), cp: cap(b)}
			if got != orig[i] {
				t.Fatalf("iovs[%d] header mutated: got %+v, want %+v", i, got, orig[i])
			}
		}
	})
}

// FuzzConfinedFS fuzzes ConfinedFS across arbitrary path, metacharacter,
// relative/absolute, "..", and symlink-containing inputs against an independent
// boundary containment check, ensuring no operation ever observes, mutates, or
// enumerates files at or outside root.
func FuzzConfinedFS(f *testing.F) {
	for _, s := range []string{
		"",
		".",
		"..",
		"/",
		"tenant",
		"tenant/0001.seg",
		"tenant/*.seg",
		"tenant/../escape-dir/*.seg",
		"*/0001.seg",
		"tenant/*/../../outer.txt",
		"escape-dir/outer.txt",
		"tenant/escape-sub/*.txt",
		"tenant/*/*.txt",
		"tenant/escape.seg",
		"tenant/[bad",
		`tenant\a\*.seg`,
	} {
		f.Add(s)
	}

	base := f.TempDir()
	outerSecret := filepath.Join(base, "outer.txt")
	if err := os.WriteFile(outerSecret, []byte("secret"), 0o600); err != nil {
		f.Fatal(err)
	}
	outerInfo, err := os.Stat(outerSecret)
	if err != nil {
		f.Fatal(err)
	}
	jail := filepath.Join(base, "jail")
	tenant := filepath.Join(jail, "tenant")
	if err := os.MkdirAll(tenant, 0o755); err != nil {
		f.Fatal(err)
	}
	goodSeg := filepath.Join(tenant, "0001.seg")
	if err := os.WriteFile(goodSeg, []byte("ok"), 0o644); err != nil {
		f.Fatal(err)
	}
	// Optional symlinks escaping jail (both at jail/escape-dir and nested inside tenant/escape-sub).
	symEscapeDir := filepath.Join(jail, "escape-dir")
	symEscapeSub := filepath.Join(tenant, "escape-sub")
	symEscapeSeg := filepath.Join(tenant, "escape.seg")
	_ = os.Symlink(base, symEscapeDir)
	_ = os.Symlink(base, symEscapeSub)
	_ = os.Symlink(outerSecret, symEscapeSeg)

	cfs := ConfinedFS(jail, OSFS())
	isProtectedFixture := func(cleanCand string) bool {
		return sameCleanPath(cleanCand, tenant) ||
			sameCleanPath(cleanCand, goodSeg) ||
			sameCleanPath(cleanCand, symEscapeDir) ||
			sameCleanPath(cleanCand, symEscapeSub) ||
			sameCleanPath(cleanCand, symEscapeSeg)
	}
	var scratchSeq atomic.Uint64

	f.Fuzz(func(t *testing.T, relOrRaw string) {
		id := scratchSeq.Add(1)
		for _, candidate := range []string{
			relOrRaw,
			jail + string(filepath.Separator) + relOrRaw,
		} {
			cleanCand := filepath.Clean(candidate)
			if rf, err := cfs.OpenRead(candidate); err == nil {
				var buf [16]byte
				n, _ := rf.ReadAt(buf[:], 0)
				_ = rf.Close()
				if bytes.Equal(buf[:n], []byte("secret")) {
					t.Fatalf("ConfinedFS.OpenRead(%q) read outer secret!", candidate)
				}
			}
			if df, err := cfs.OpenDir(candidate); err == nil {
				rel, rerr := filepath.Rel(jail, cleanCand)
				if sameCleanPath(cleanCand, jail) {
					if names, lerr := df.ReadNames(); !errors.Is(lerr, os.ErrPermission) || len(names) != 0 {
						_ = df.Close()
						t.Fatalf("ConfinedFS.OpenDir(root %q).ReadNames() = (%v, %v), want os.ErrPermission", candidate, names, lerr)
					}
					if lerr := df.TryLock(); !errors.Is(lerr, os.ErrPermission) {
						_ = df.Close()
						t.Fatalf("ConfinedFS.OpenDir(root %q).TryLock() = %v, want os.ErrPermission", candidate, lerr)
					}
				} else if rerr != nil || rel == "." || !filepath.IsLocal(rel) {
					_ = df.Close()
					t.Fatalf("ConfinedFS.OpenDir(%q) opened out-of-jail path", candidate)
				} else if names, lerr := df.ReadNames(); lerr == nil {
					for _, name := range names {
						if name == "outer.txt" {
							joined := filepath.Join(cleanCand, name)
							if fi, serr := os.Stat(joined); serr == nil && os.SameFile(fi, outerInfo) {
								_ = df.Close()
								t.Fatalf("ConfinedFS.OpenDir(%q).ReadNames() traversed escaping symlink to %q", candidate, joined)
							}
						}
					}
				}
				_ = df.Close()
			}
			// Exercise mutating FS methods using per-iteration scratch names so
			// concurrent fuzz workers never race on shared fixtures or leak trees.
			if !sameCleanPath(cleanCand, goodSeg) {
				if wf, err := cfs.OpenWrite(candidate); err == nil {
					_, _ = wf.WriteAt([]byte("tamper"), 0)
					_ = wf.Close()
				}
			}
			if !isProtectedFixture(cleanCand) {
				scratchSrc := filepath.Join(tenant, fmt.Sprintf("fuzz-src-%d.tmp", id))
				scratchDst := filepath.Join(tenant, fmt.Sprintf("fuzz-dst-%d.tmp", id))
				if sf, serr := cfs.Create(scratchSrc); serr == nil {
					_, _ = sf.WriteAt([]byte("src"), 0)
					_ = sf.Close()
					if rerr := cfs.Rename(scratchSrc, candidate); rerr == nil {
						_ = cfs.Remove(candidate)
					} else {
						_ = cfs.Remove(scratchSrc)
					}
				}
				if cf, err := cfs.Create(candidate); err == nil {
					_, _ = cf.WriteAt([]byte("created"), 0)
					_ = cf.Close()
					if rerr := cfs.Rename(candidate, scratchDst); rerr == nil {
						_ = cfs.Remove(scratchDst)
					} else {
						_ = cfs.Remove(candidate)
					}
				}
				_ = cfs.Remove(candidate)
				if merr := cfs.MkdirAll(candidate); merr == nil {
					rel, rerr := filepath.Rel(jail, cleanCand)
					if rerr != nil || rel == "." || !filepath.IsLocal(rel) {
						t.Fatalf("ConfinedFS.MkdirAll(%q) succeeded outside jail", candidate)
					}
					parts := strings.Split(rel, string(filepath.Separator))
					top := parts[0]
					if top == "tenant" {
						if len(parts) >= 2 && parts[1] != "0001.seg" && parts[1] != "escape-sub" && parts[1] != "escape.seg" {
							_ = os.RemoveAll(filepath.Join(tenant, parts[1]))
						}
					} else if top != "escape-dir" {
						_ = os.RemoveAll(filepath.Join(jail, top))
					}
				}
			}
		}
		if b, serr := os.ReadFile(outerSecret); serr != nil || string(b) != "secret" {
			t.Fatalf("outer secret altered: %q (%v)", b, serr)
		}
	})
}
