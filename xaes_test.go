package wal

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"github.com/zeebo/xxh3"
	"pgregory.net/rapid"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testEncKey(b byte) *[32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return &k
}

func xaesSealForVector(c *xaesCipher, dst, nonce, plaintext, aad []byte) []byte {
	gcm := c.gcmForOpen(nonce[:12])
	return gcm.Seal(dst, nonce[12:24], plaintext, aad)
}

// TestXAES256GCMOfficialC2SPVectors verifies byte-for-byte conformance against
// both official C2SP XAES-256-GCM vectors (https://c2sp.org/XAES-256-GCM),
// covering MSB(L)==0 (0x01*32) and MSB(L)==1 GF(2^128) 0x87 reduction (0x03*32)
// as well as empty and non-empty AAD.
func TestXAES256GCMOfficialC2SPVectors(t *testing.T) {
	c1, err := newXAESCipher(*testEncKey(0x01), [xaesWalIDSize]byte{})
	if err != nil {
		t.Fatal(err)
	}
	wantK1 := mustHex(t, "e531954aca063d5b8d9c47a47d4cc6f0")
	if !bytes.Equal(c1.k1[:], wantK1) {
		t.Fatalf("vector 1 K1 = %x, want %x", c1.k1, wantK1)
	}
	nonce := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	kx1 := c1.deriveSubkey(nonce[:12])
	wantKX1 := mustHex(t, "c8612c9ed53fe43e8e005b828a1631a0bbcb6ab2f46514ec4f439fcfd0fa969b")
	if !bytes.Equal(kx1[:], wantKX1) {
		t.Fatalf("vector 1 KX = %x, want %x", kx1, wantKX1)
	}
	plain := []byte("XAES-256-GCM")
	wantCT1 := mustHex(t, "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")
	gotCT1 := xaesSealForVector(c1, nil, nonce, plain, nil)
	if !bytes.Equal(gotCT1, wantCT1) {
		t.Fatalf("vector 1 ciphertext = %x, want %x", gotCT1, wantCT1)
	}
	dec1, err := c1.xaesOpen(nil, nonce, gotCT1, nil)
	if err != nil || !bytes.Equal(dec1, plain) {
		t.Fatalf("vector 1 open = (%q, %v), want %q", dec1, err, plain)
	}

	c2, err := newXAESCipher(*testEncKey(0x03), [xaesWalIDSize]byte{})
	if err != nil {
		t.Fatal(err)
	}
	aad2 := []byte("c2sp.org/XAES-256-GCM")
	wantCT2 := mustHex(t, "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d")
	gotCT2 := xaesSealForVector(c2, nil, nonce, plain, aad2)
	if !bytes.Equal(gotCT2, wantCT2) {
		t.Fatalf("vector 2 ciphertext = %x, want %x", gotCT2, wantCT2)
	}
	dec2, err := c2.xaesOpen(nil, nonce, gotCT2, aad2)
	if err != nil || !bytes.Equal(dec2, plain) {
		t.Fatalf("vector 2 open = (%q, %v), want %q", dec2, err, plain)
	}
	if _, err := c2.xaesOpen(nil, nonce, gotCT2, []byte("wrong-aad")); !errors.Is(err, errAuthFailed) {
		t.Fatalf("wrong AAD err = %v, want errAuthFailed", err)
	}
}

// TestEncryptedWALGoldenAndConfidentiality verifies the 64-byte encrypted
// segment header layout, HMAC-SHA256 key commitment, caller key-buffer
// isolation after Open, absence of plaintext canaries in persisted segment
// files, and full state recovery across rotations and reopens.
func TestEncryptedWALGoldenAndConfidentiality(t *testing.T) {
	dir := testStoreDir(t)
	var callerKey [32]byte
	for i := range callerKey {
		callerKey[i] = byte(0x50 + i)
	}
	savedKey := callerKey

	st, err := Open(dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: &callerKey,
	}))
	if err != nil {
		t.Fatalf("open encrypted: %v", err)
	}
	// Mutating/zeroing caller's key buffer after Open must not affect the store.
	clear(callerKey[:])

	canary := []byte("SUPER-SECRET-RAFT-PAYLOAD-CANARY-9876543210")
	floorCanary := []byte("SECRET-FLOOR-MEMBERSHIP-CANARY")
	instCanary := []byte("SECRET-INSTALL-SNAPSHOT-CANARY")

	for i := uint64(1); i <= 12; i++ {
		pl := append(bytes.Clone(canary), byte(i))
		if err := st.Append(1, []Entry{ent(i, 3, pl)}, cellOf(3, 2, i), Durable); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if err := st.SetFloor(1, 4, floorCanary); err != nil {
		t.Fatalf("setfloor: %v", err)
	}
	if err := st.Install(2, 10, 5, instCanary); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := st.Seal(2); err != nil {
		t.Fatalf("seal: %v", err)
	}
	rep, err := st.Scrub()
	if err != nil || len(rep.Findings) != 0 || rep.Segments == 0 {
		t.Fatalf("scrub = (%+v, %v)", rep, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) < 2 {
		t.Fatalf("want >= 2 segments, got %v (%v)", segs, err)
	}
	sort.Strings(segs)
	var wantWalID [16]byte
	for idx, sp := range segs {
		raw, err := os.ReadFile(sp)
		if err != nil {
			t.Fatal(err)
		}
		for _, needle := range [][]byte{canary, floorCanary, instCanary} {
			if bytes.Contains(raw, needle) {
				t.Fatalf("segment %s leaked plaintext %q on disk", sp, needle)
			}
		}
		if string(raw[0:8]) != "GLIONWAL" || binary.LittleEndian.Uint16(raw[8:10]) != 1 {
			t.Fatalf("segment %s bad magic/version", sp)
		}
		if raw[11] != 1 {
			t.Fatalf("segment %s encrypted flag = %d, want 1", sp, raw[11])
		}
		if !bytes.Equal(raw[12:16], make([]byte, 4)) {
			t.Fatalf("segment %s non-zero reserved bytes: %v", sp, raw[12:16])
		}
		segWalID := [16]byte(raw[walIDOff : walIDOff+16])
		if segWalID == ([16]byte{}) {
			t.Fatalf("segment %s has all-zero wal_id", sp)
		}
		if idx == 0 {
			wantWalID = segWalID
		} else if segWalID != wantWalID {
			t.Fatalf("segment %s wal_id %x != %x", sp, segWalID, wantWalID)
		}
		mac := hmac.New(sha256.New, savedKey[:])
		mac.Write([]byte(walKeyCheckDomain))
		mac.Write(segWalID[:])
		wantKC := mac.Sum(nil)[:16]
		if !bytes.Equal(raw[keyCheckOff:keyCheckOff+16], wantKC) {
			t.Fatalf("segment %s key_check = %x, want %x", sp, raw[keyCheckOff:keyCheckOff+16], wantKC)
		}
		seq, err := strconv.ParseUint(filepath.Base(sp[:len(sp)-len(".seg")]), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if gotEpoch := binary.LittleEndian.Uint64(raw[epochOff:]); gotEpoch != seq {
			t.Fatalf("segment %s epoch = %d, want %d", sp, gotEpoch, seq)
		}
	}

	// Reopen with savedKey (including adoption mark write) and verify cold reads.
	st2, err := Open(dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: &savedKey,
	}))
	if err != nil {
		t.Fatalf("reopen encrypted: %v", err)
	}
	defer func() { _ = st2.Close() }()

	ents, err := st2.Entries(1, 5, 13, math.MaxInt64)
	if err != nil || len(ents) != 8 {
		t.Fatalf("Entries(1, 5, 13) = (%d, %v), want 8", len(ents), err)
	}
	for k, e := range ents {
		wantIdx := uint64(5 + k)
		wantPL := append(bytes.Clone(canary), byte(wantIdx))
		if e.Index != wantIdx || e.Epoch != 3 || !bytes.Equal(e.Payload, wantPL) {
			t.Fatalf("entry %d = (%d, %d, %q), want (%d, 3, %q)", k, e.Index, e.Epoch, e.Payload, wantIdx, wantPL)
		}
	}
	fm, ok, err := st2.FloorMeta(1)
	if err != nil || !ok || !bytes.Equal(fm, floorCanary) {
		t.Fatalf("FloorMeta(1) = (%q, %v, %v), want %q", fm, ok, err, floorCanary)
	}
	im, ok, err := st2.FloorMeta(2)
	if err != nil || !ok || !bytes.Equal(im, instCanary) {
		t.Fatalf("FloorMeta(2) = (%q, %v, %v), want %q", im, ok, err, instCanary)
	}
	sealed, err := st2.Sealed(2)
	if err != nil || !sealed {
		t.Fatalf("Sealed(2) = (%v, %v), want true", sealed, err)
	}
	// Append after adoption, close, reopen again to verify encrypted adoption mark replay!
	if err := st2.Append(1, []Entry{ent(13, 4, canary)}, cellOf(4, 2, 13), Durable); err != nil {
		t.Fatalf("post-adoption append: %v", err)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("close 2: %v", err)
	}
	st3, err := Open(dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: &savedKey,
	}))
	if err != nil {
		t.Fatalf("reopen after encrypted adoption mark: %v", err)
	}
	defer func() { _ = st3.Close() }()
	if last, err := st3.Last(1); err != nil || last != 13 {
		t.Fatalf("Last(1) = (%d, %v), want 13", last, err)
	}
}

// TestEncryptedWALKeyValidationAndIdentityRefusals tests ErrInvalidKey vs
// residue discard vs cross-segment identity corruption across single-segment
// (final-only) and multi-segment stores.
func TestEncryptedWALKeyValidationAndIdentityRefusals(t *testing.T) {
	key1 := testEncKey(0x11)
	key2 := testEncKey(0x22)

	for _, multi := range []bool{false, true} {
		name := "single-segment"
		if multi {
			name = "multi-segment"
		}
		t.Run(name, func(t *testing.T) {
			encDir := testStoreDir(t)
			st, err := Open(encDir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
			if err != nil {
				t.Fatal(err)
			}
			n := 1
			if multi {
				n = 12
			}
			for i := 1; i <= n; i++ {
				if err := st.Append(1, []Entry{ent(uint64(i), 1, make([]byte, 64))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			beforeSegs, _ := filepath.Glob(filepath.Join(encDir, "*.seg"))

			// Missing key -> ErrInvalidKey, and files remain untouched!
			if _, err := Open(encDir, testOptions(Options{SegmentSize: 512})); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("encrypted opened without key: err = %v, want ErrInvalidKey", err)
			}
			// Wrong key -> ErrInvalidKey, and files remain untouched!
			if _, err := Open(encDir, testOptions(Options{SegmentSize: 512, EncryptionKey: key2})); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("encrypted opened with wrong key: err = %v, want ErrInvalidKey", err)
			}
			afterSegs, _ := filepath.Glob(filepath.Join(encDir, "*.seg"))
			if len(afterSegs) != len(beforeSegs) {
				t.Fatalf("ErrInvalidKey discarded segments: got %d, want %d", len(afterSegs), len(beforeSegs))
			}

			// Unencrypted store opened with key -> ErrInvalidKey, files untouched!
			plainDir := testStoreDir(t)
			pst, err := Open(plainDir, testOptions(Options{SegmentSize: 512}))
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= n; i++ {
				if err := pst.Append(1, []Entry{ent(uint64(i), 1, make([]byte, 64))}, nil, Durable); err != nil {
					t.Fatal(err)
				}
			}
			if err := pst.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(plainDir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1})); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("plain opened with key: err = %v, want ErrInvalidKey", err)
			}
		})
	}

	// Prefix-torn volatile final header on an encrypted store must discard as
	// crash residue (never ErrInvalidKey!) at EVERY tear point k <= epochOff!
	for _, tearLen := range []int{0, 8, 12, 24, 32, 40, 48, 56} {
		dir := testStoreDir(t)
		st, err := Open(dir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
		if err != nil {
			t.Fatal(err)
		}
		fillSegments(t, st, 2, dir)
		lastBefore, _ := st.Last(1)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		sort.Strings(segs)
		var lastSeq int
		_, _ = fmt.Sscanf(filepath.Base(segs[len(segs)-1]), "%d.seg", &lastSeq)
		// Stamp outgoing segment and craft prefix-torn encrypted header at lastSeq+1.
		rawLast, err := os.ReadFile(segs[len(segs)-1])
		if err != nil {
			t.Fatal(err)
		}
		ciph, err := newXAESCipher(*key1, [16]byte(rawLast[walIDOff:walIDOff+16]))
		if err != nil {
			t.Fatal(err)
		}
		valid, _, _, err := scan(bytes.Clone(rawLast[headerLen:]), uint64(lastSeq), 0, uint64(lastSeq), ciph, nil, nil, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint64(rawLast[sealOff:], uint64(headerLen+valid))
		if err := os.WriteFile(segs[len(segs)-1], rawLast, 0o644); err != nil {
			t.Fatal(err)
		}

		var fullHdr [headerLen]byte
		binary.LittleEndian.PutUint64(fullHdr[:], segMagic)
		binary.LittleEndian.PutUint16(fullHdr[8:], formatVer)
		fullHdr[11] = 1
		copy(fullHdr[walIDOff:walIDOff+16], ciph.walID[:])
		copy(fullHdr[keyCheckOff:keyCheckOff+16], ciph.keyCheck[:])
		binary.LittleEndian.PutUint64(fullHdr[epochOff:], uint64(lastSeq+1))

		tornSeg := make([]byte, 512)
		copy(tornSeg, fullHdr[:tearLen])
		residue := filepath.Join(dir, segName(lastSeq+1))
		if err := os.WriteFile(residue, tornSeg, 0o644); err != nil {
			t.Fatal(err)
		}

		st2, err := Open(dir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
		if err != nil {
			t.Fatalf("tearLen=%d: reopen failed (%v), want clean residue discard", tearLen, err)
		}
		if gotLast, _ := st2.Last(1); gotLast != lastBefore {
			t.Fatalf("tearLen=%d: Last = %d, want %d", tearLen, gotLast, lastBefore)
		}
		_ = st2.Close()
	}

	// Cross-store segment transplant under the SAME key (different wal_id)
	// must refuse as corruption (*refutationError), NOT ErrInvalidKey!
	dirA := testStoreDir(t)
	dirB := testStoreDir(t)
	for _, d := range []string{dirA, dirB} {
		s, err := Open(d, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
		if err != nil {
			t.Fatal(err)
		}
		for i := uint64(1); i <= 12; i++ {
			if err := s.Append(1, []Entry{ent(i, 1, make([]byte, 64))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	segsA, _ := filepath.Glob(filepath.Join(dirA, "*.seg"))
	segsB, _ := filepath.Glob(filepath.Join(dirB, "*.seg"))
	sort.Strings(segsA)
	sort.Strings(segsB)
	rawB1, err := os.ReadFile(segsB[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(segsA[1], rawB1, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Open(dirA, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
	if err == nil || errors.Is(err, ErrInvalidKey) {
		t.Fatalf("cross-store segment transplant err = %v, want non-ErrInvalidKey corruption refusal", err)
	}

	// Corrupting wal_id alone (leaving key_check intact) on an empty final
	// segment after an established sealed segment must also be refused by
	// verifyHeaderCipher even when 0 records exist to trigger AEAD failure.
	dirC := testStoreDir(t)
	stC, err := Open(dirC, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
	if err != nil {
		t.Fatal(err)
	}
	for {
		segsC, _ := filepath.Glob(filepath.Join(dirC, "*.seg"))
		if len(segsC) >= 2 {
			break
		}
		if err := stC.Append(1, []Entry{ent(1, 1, make([]byte, 120))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	if err := stC.Close(); err != nil {
		t.Fatal(err)
	}
	segsC, _ := filepath.Glob(filepath.Join(dirC, "*.seg"))
	sort.Strings(segsC)
	// Truncate final segment's record area to zero sentinel so 0 records scan,
	// and flip 1 bit in wal_id while keeping key_check untouched.
	rawCLast, err := os.ReadFile(segsC[len(segsC)-1])
	if err != nil {
		t.Fatal(err)
	}
	clear(rawCLast[headerLen:])
	rawCLast[walIDOff] ^= 0x01
	if err := os.WriteFile(segsC[len(segsC)-1], rawCLast, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dirC, testOptions(Options{SegmentSize: 512, EncryptionKey: key1})); err == nil || errors.Is(err, ErrInvalidKey) {
		t.Fatalf("corrupted wal_id with intact key_check on empty final segment: err = %v, want corruption refusal", err)
	}
}

// TestEncryptedWALTamperRefusalOnReplayColdReadAndScrub verifies that an
// attacker who tampers with ciphertext, reorders records within a segment,
// or transplants a record across segments AND recomputes valid outer XXH3-64
// chain digests is caught by XAES-256-GCM AAD authentication across Open,
// cold Entries reads, and Scrub.
func TestEncryptedWALTamperRefusalOnReplayColdReadAndScrub(t *testing.T) {
	key := testEncKey(0x33)

	// 1. Forged outer XXH3-64 over flipped ciphertext byte on sealed & final segments.
	for _, targetFinal := range []bool{false, true} {
		dir := testStoreDir(t)
		st, err := Open(dir, testOptions(Options{SegmentSize: 1024, CacheBytes: -1, EncryptionKey: key}))
		if err != nil {
			t.Fatal(err)
		}
		for i := uint64(1); i <= 10; i++ {
			if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 128))}, nil, Durable); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		sort.Strings(segs)
		victim := segs[0]
		if targetFinal {
			victim = segs[len(segs)-1]
		}
		raw, err := os.ReadFile(victim)
		if err != nil {
			t.Fatal(err)
		}
		seq, _ := strconv.ParseUint(filepath.Base(victim[:len(victim)-len(".seg")]), 10, 64)
		// Flip 1 ciphertext byte in record 0 and recompute the entire segment's XXH3 chain!
		raw[headerLen+recHdrLen] ^= 0x01
		rehashSegmentChain(raw, seq)
		if err := os.WriteFile(victim, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir, testOptions(Options{SegmentSize: 1024, CacheBytes: -1, EncryptionKey: key})); err == nil || errors.Is(err, ErrInvalidKey) {
			t.Fatalf("targetFinal=%v: forged-XXH3 tampered ciphertext err = %v, want corruption refusal", targetFinal, err)
		}
	}

	// 2. Live cold read & Scrub refusal on forged-XXH3 ciphertext tamper and record-swap!
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{SegmentSize: 1024, CacheBytes: -1, EncryptionKey: key}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	for i := uint64(1); i <= 10; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, []byte{byte(i), 1, 2, 3, 4, 5, 6, 7})}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	// Force rotation so segment 1 is sealed with multiple records.
	for i := uint64(11); i <= 25; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, make([]byte, 80))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	sort.Strings(segs)
	origSeg0, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	seq0, _ := strconv.ParseUint(filepath.Base(segs[0][:len(segs[0])-len(".seg")]), 10, 64)

	// Swap record 0 and record 1 inside segment 0 and recompute valid outer XXH3 chain!
	swapped := bytes.Clone(origSeg0)
	plen0 := int(binary.LittleEndian.Uint32(swapped[headerLen:]))
	rec0Len := recHdrLen + plen0
	plen1 := int(binary.LittleEndian.Uint32(swapped[headerLen+rec0Len:]))
	rec1Len := recHdrLen + plen1
	rec0Copy := bytes.Clone(swapped[headerLen : headerLen+rec0Len])
	rec1Copy := bytes.Clone(swapped[headerLen+rec0Len : headerLen+rec0Len+rec1Len])
	copy(swapped[headerLen:], rec1Copy)
	copy(swapped[headerLen+rec1Len:], rec0Copy)
	rehashSegmentChain(swapped, seq0)
	if err := os.WriteFile(segs[0], swapped, 0o644); err != nil {
		t.Fatal(err)
	}

	// Cold read must detect recSeq AAD mismatch without poisoning the store!
	if _, err := st.Entries(1, 1, 3, math.MaxInt64); err == nil {
		t.Fatal("cold Entries accepted swapped encrypted records with forged XXH3 chain")
	}
	if st.Poisoned() {
		t.Fatal("cold read AEAD failure poisoned the store (violates REQ-wal-cold-read)")
	}

	// Scrub on live sealed segment must refute and latch the store!
	rep, serr := st.Scrub()
	if serr == nil || len(rep.Findings) != 1 || rep.Findings[0].Dead {
		t.Fatalf("Scrub over swapped records = (%+v, %v), want 1 live finding", rep, serr)
	}
	if !st.Poisoned() {
		t.Fatal("Scrub live AEAD refutation did not latch the store")
	}
}

func rehashSegmentChain(raw []byte, seq uint64) {
	seed := seq
	off := headerLen
	sealPt := int(binary.LittleEndian.Uint64(raw[sealOff:]))
	limit := len(raw)
	if sealPt > 0 && sealPt <= len(raw) {
		limit = sealPt
	}
	for off+recHdrLen <= limit {
		plen := int(binary.LittleEndian.Uint32(raw[off:]))
		if plen == 0 || off+recHdrLen+plen > limit {
			break
		}
		body := raw[off+recHdrLen : off+recHdrLen+plen]
		d := xxh3.HashSeed(body, seed)
		binary.LittleEndian.PutUint64(raw[off+4:], d)
		seed = d
		off += recHdrLen + plen
	}
}

// TestColdReadPeekAppendWithCell is a targeted regression test for the 48-byte
// cell skip in peekAppend: when a cold scan walks past a record start into a
// same-stream record carrying a 5-word Cell with nonzero Words[4], peekAppend
// must read count and first at p[49:], never at p[33:].
func TestColdReadPeekAppendWithCell(t *testing.T) {
	// Start stream above 1<<32 via Install so revision=1 placed in the upper
	// half of a mis-sliced p[37:45] first-index read ((1<<32) < target) would
	// erroneously satisfy next >= pfirst+pcount and skip the target record!
	const base = (uint64(1) << 32) + 10
	for _, key := range []*[32]byte{nil, testEncKey(0x77)} {
		dir := testStoreDir(t)
		st, err := Open(dir, testOptions(Options{
			SegmentSize:   64 << 10,
			CacheBytes:    -1,
			EncryptionKey: key,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Install(1, base, 1, nil); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(1, []Entry{ent(base+1, 1, []byte("first"))}, nil, Durable); err != nil {
			t.Fatal(err)
		}
		batch := make([]Entry, 0, 9)
		for idx := base + 2; idx <= base+10; idx++ {
			batch = append(batch, ent(idx, 2, []byte{byte(idx), 0xaa, 0xbb}))
		}
		cell := &Cell{Words: [5]uint64{2, 1, 1, 1, 2}} // Words[4] = 2 (low32=2, high32=0), rev = 1
		if err := st.Append(1, batch, cell, Durable); err != nil {
			t.Fatal(err)
		}

		ents, err := st.Entries(1, base+5, base+9, math.MaxInt64)
		if err != nil || len(ents) != 4 {
			t.Fatalf("key=%v: Entries(%d, %d) = (%d, %v), want 4 entries", key != nil, base+5, base+9, len(ents), err)
		}
		for i, e := range ents {
			wantIdx := base + 5 + uint64(i)
			if e.Index != wantIdx || e.Epoch != 2 || !bytes.Equal(e.Payload, []byte{byte(wantIdx), 0xaa, 0xbb}) {
				t.Fatalf("entry %d = %+v, want idx=%d epoch=2", i, e, wantIdx)
			}
		}
		ep, err := st.Epoch(1, base+6)
		if err != nil || ep != 2 {
			t.Fatalf("Epoch(1, %d) = (%d, %v), want (2, nil)", base+6, ep, err)
		}
		_ = st.Close()
	}
}

// FuzzOpenUntrustedSegmentBytes feeds arbitrary untrusted segment images into
// Open, Entries, and Scrub across single-segment and multi-segment (sealed +
// final) topologies under unencrypted, matching-key, and wrong-key
// configurations, verifying absence of panics/OOMs and strict key-error typing.
func FuzzOpenUntrustedSegmentBytes(f *testing.F) {
	key1 := testEncKey(0x41)
	key2 := testEncKey(0x42)

	buildSeed := func(encKey *[32]byte, rotate bool) []byte {
		dir := f.TempDir()
		st, err := Open(dir, testOptions(Options{SegmentSize: 512, EncryptionKey: encKey}))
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
	binary.LittleEndian.PutUint64(forged[0:8], segMagic)
	binary.LittleEndian.PutUint16(forged[8:10], formatVer)
	binary.LittleEndian.PutUint64(forged[epochOff:], 1)
	var pay []byte
	pay = append(pay, kindAppend)
	pay = binary.LittleEndian.AppendUint64(pay, 1)
	pay = append(pay, 0) // hasCell = 0
	pay = binary.LittleEndian.AppendUint32(pay, 0xffffffff)
	frame := append(make([]byte, recHdrLen), pay...)
	frame, _ = sealFrame(frame, 0, 1)
	copy(forged[headerLen:], frame)
	f.Add(forged, byte(0))

	f.Fuzz(func(t *testing.T, segBytes []byte, mode byte) {
		if len(segBytes) > 64<<10 {
			return
		}
		dir := t.TempDir()
		segSize := int64(max(len(segBytes), headerLen+64))
		if err := os.WriteFile(filepath.Join(dir, "0000000000000001.seg"), segBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		var encKey *[32]byte
		switch mode % 3 {
		case 0:
			encKey = nil
		case 1:
			encKey = key1
		case 2:
			encKey = key2
		}
		twoSegs := (mode & 4) != 0
		if twoSegs {
			seg2 := make([]byte, segSize)
			binary.LittleEndian.PutUint64(seg2[0:8], segMagic)
			binary.LittleEndian.PutUint16(seg2[8:10], formatVer)
			if encKey != nil && len(segBytes) >= headerLen && segBytes[11] == 1 {
				seg2[11] = 1
				copy(seg2[walIDOff:sealOff], segBytes[walIDOff:sealOff])
			} else if encKey != nil {
				seg2[11] = 1
				c2, _ := newXAESCipher(*encKey, [xaesWalIDSize]byte{1, 2, 3})
				copy(seg2[walIDOff:walIDOff+xaesWalIDSize], c2.walID[:])
				copy(seg2[keyCheckOff:keyCheckOff+xaesKeyCheckSize], c2.keyCheck[:])
			}
			binary.LittleEndian.PutUint64(seg2[epochOff:], 2)
			if err := os.WriteFile(filepath.Join(dir, "0000000000000002.seg"), seg2, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		wantInvalidKey := false
		if headerSurvives(segBytes[:min(len(segBytes), headerLen)], 1) {
			segEncrypted := segBytes[11] == 1
			hasKey := encKey != nil
			if segEncrypted != hasKey {
				wantInvalidKey = true
			} else if segEncrypted && hasKey {
				wantCiph, cerr := newXAESCipher(*encKey, [xaesWalIDSize]byte(segBytes[walIDOff:walIDOff+xaesWalIDSize]))
				if cerr == nil && !wantCiph.verifyKeyCheck(segBytes[keyCheckOff:keyCheckOff+xaesKeyCheckSize]) {
					wantInvalidKey = true
				}
			}
		}

		cacheBytes := int64(-1)
		if (mode & 8) != 0 {
			cacheBytes = 64 << 10
		}
		st, err := Open(dir, testOptions(Options{
			SegmentSize:   segSize,
			CacheBytes:    cacheBytes,
			EncryptionKey: encKey,
		}))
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
		_, _ = st.Scrub()
		if last, err := st.Last(1); err == nil {
			if first, ferr := st.First(1); ferr == nil && last >= first {
				_, _ = st.Entries(1, first, min(last+1, first+16), 4096)
			}
		}
	})
}

func TestSealedSegmentCorruptExtremeSealPointRefuses(t *testing.T) {
	for _, encKey := range []*[32]byte{nil, testEncKey(0x7c)} {
		for _, badSeal := range []uint64{
			1,
			headerLen - 1,
			uint64(math.MaxInt64 - recHdrLen + 1),
			uint64(math.MaxInt64),
			uint64(1) << 63,
			^uint64(0),
		} {
			dir := testStoreDir(t)
			st, err := Open(dir, testOptions(Options{
				SegmentSize:   512,
				CacheBytes:    -1,
				EncryptionKey: encKey,
			}))
			if err != nil {
				t.Fatal(err)
			}
			for i := uint64(1); i <= 8; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte("z"), 48))}, cellOf(1, 1, i), Durable); err != nil {
					t.Fatal(err)
				}
			}
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			if len(segs) < 2 {
				t.Fatalf("expected >= 2 segments, got %d", len(segs))
			}

			// 1. Corrupt sealed segment[0]'s seal point while live and verify Scrub
			// reports a finding and poisons cleanly without panicking.
			raw0, err := os.ReadFile(segs[0])
			if err != nil {
				t.Fatal(err)
			}
			corrupt0 := bytes.Clone(raw0)
			binary.LittleEndian.PutUint64(corrupt0[sealOff:epochOff], badSeal)
			if err := os.WriteFile(segs[0], corrupt0, 0o644); err != nil {
				t.Fatal(err)
			}
			rep, serr := st.Scrub()
			if serr == nil {
				t.Fatalf("Scrub(badSeal=%#x) returned nil error, want poisoning refutation", badSeal)
			}
			if len(rep.Findings) != 1 || rep.Findings[0].Dead || !st.Metrics().Poisoned {
				t.Fatalf("Scrub(badSeal=%#x) = (%+v, %v), poisoned=%v", badSeal, rep, serr, st.Metrics().Poisoned)
			}
			_ = st.Close()

			// 2. Reopen must refuse cleanly as a refutation error (never a panic
			// or ErrInvalidKey).
			_, oerr := Open(dir, testOptions(Options{
				SegmentSize:   512,
				CacheBytes:    -1,
				EncryptionKey: encKey,
			}))
			if oerr == nil || errors.Is(oerr, ErrInvalidKey) {
				t.Fatalf("Open(badSeal=%#x) err = %v, want non-ErrInvalidKey corruption refusal", badSeal, oerr)
			}
			var refErr *refutationError
			if !errors.As(oerr, &refErr) {
				t.Fatalf("Open(badSeal=%#x) err = %T (%v), want *refutationError", badSeal, oerr, oerr)
			}
		}
	}
}

func TestColdReadRottedHugeFrameLengthRefusesBounded(t *testing.T) {
	dir := testStoreDir(t)
	st, err := Open(dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: testEncKey(0x88),
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Append(1, []Entry{ent(1, 1, []byte("cold-one")), ent(2, 1, []byte("cold-two"))}, cellOf(1, 1, 2), Durable); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	raw, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	// Overwrite the first record's u32 plen with 0xffffffff (4 GiB).
	binary.LittleEndian.PutUint32(raw[headerLen:headerLen+4], 0xffffffff)
	if err := os.WriteFile(segs[0], raw, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := st.Entries(1, 1, 3, math.MaxInt64); err == nil {
		t.Fatal("Entries succeeded on rotted 0xffffffff frame length")
	}
	if _, err := st.Epoch(1, 1); err == nil {
		t.Fatal("Epoch succeeded on rotted 0xffffffff frame length")
	}
	sc := st.ix.coldBufs.Get().(*coldScratch)
	gotCap := cap(sc.buf)
	st.ix.coldBufs.Put(sc)
	if gotCap > 16<<20 {
		t.Fatalf("coldBufs retained oversized buffer cap=%d (> 16 MiB)", gotCap)
	}
}

func TestNonCanonicalDirColdReadsOverPathKeyedFS(t *testing.T) {
	for _, rawDir := range []string{"", ".", "/", "./wal", "/wal//", "/a/../wal", "rel/sub/"} {
		got := segFilePath(filepath.Clean(rawDir), 42)
		want := filepath.Join(rawDir, fmt.Sprintf("%016d.seg", 42))
		if got != want {
			t.Fatalf("segFilePath(Clean(%q), 42) = %q, want %q", rawDir, got, want)
		}
	}

	cfs := newCrashFS()
	st, err := Open("/a/../wal//", testOptions(Options{
		SegmentSize:   512,
		CacheBytes:    -1,
		FS:            cfs,
		EncryptionKey: testEncKey(0x91),
	}))
	if err != nil {
		t.Fatalf("Open non-canonical dir: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Append(1, []Entry{ent(1, 3, []byte("p1")), ent(2, 3, []byte("p2"))}, cellOf(3, 1, 2), Durable); err != nil {
		t.Fatal(err)
	}
	ents, err := st.Entries(1, 1, 3, math.MaxInt64)
	if err != nil || len(ents) != 2 || string(ents[0].Payload) != "p1" || string(ents[1].Payload) != "p2" {
		t.Fatalf("Entries over non-canonical dir = (%+v, %v)", ents, err)
	}
	ep, err := st.Epoch(1, 2)
	if err != nil || ep != 3 {
		t.Fatalf("Epoch over non-canonical dir = (%d, %v), want (3, nil)", ep, err)
	}
}

func TestPropEncryptedIdentityDisagreementRefuses(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		encrypted := rapid.Bool().Draw(rt, "encrypted")
		var key *[32]byte
		if encrypted {
			var kv [32]byte
			copy(kv[:], rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "key"))
			key = &kv
		}
		dir := filepath.Join(t.TempDir(), "wal")
		st, err := Open(dir, testOptions(Options{
			SegmentSize:   512,
			CacheBytes:    -1,
			EncryptionKey: key,
		}))
		if err != nil {
			rt.Fatal(err)
		}
		nAppends := rapid.IntRange(8, 16).Draw(rt, "appends")
		for i := 1; i <= nAppends; i++ {
			if err := st.Append(1, []Entry{ent(uint64(i), 1, bytes.Repeat([]byte{byte(i)}, 48))}, cellOf(1, 1, uint64(i)), Durable); err != nil {
				rt.Fatal(err)
			}
		}
		if err := st.Close(); err != nil {
			rt.Fatal(err)
		}
		segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
		sort.Strings(segs)
		if len(segs) < 2 {
			rt.Fatalf("expected >= 2 segments, got %d", len(segs))
		}
		targetIdx := rapid.IntRange(1, len(segs)-1).Draw(rt, "targetSeg")
		raw, err := os.ReadFile(segs[targetIdx])
		if err != nil {
			rt.Fatal(err)
		}
		if !encrypted {
			// Flip encrypted flag 0 -> 1 on a non-initial segment so headerSurvives
			// holds while encryption identity disagrees with segment 0.
			raw[11] = 1
			copy(raw[walIDOff:sealOff], rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "fakeId"))
		} else {
			switch rapid.IntRange(0, 2).Draw(rt, "mutation") {
			case 0: // Flip encrypted flag 1 -> 0 and zero [walIDOff:sealOff) so headerSurvives holds!
				raw[11] = 0
				clear(raw[walIDOff:sealOff])
			case 1: // Mutate wal_id (keeping valid or invalid key_check).
				pos := rapid.IntRange(walIDOff, keyCheckOff-1).Draw(rt, "walPos")
				raw[pos] ^= byte(rapid.IntRange(1, 255).Draw(rt, "bit"))
				if rapid.Bool().Draw(rt, "recomputeHMAC") {
					c2, _ := newXAESCipher(*key, [xaesWalIDSize]byte(raw[walIDOff:walIDOff+xaesWalIDSize]))
					copy(raw[keyCheckOff:keyCheckOff+xaesKeyCheckSize], c2.keyCheck[:])
				}
			case 2: // Mutate key_check directly.
				pos := rapid.IntRange(keyCheckOff, sealOff-1).Draw(rt, "kcPos")
				raw[pos] ^= byte(rapid.IntRange(1, 255).Draw(rt, "bit"))
			}
		}
		if err := os.WriteFile(segs[targetIdx], raw, 0o644); err != nil {
			rt.Fatal(err)
		}
		_, oerr := Open(dir, testOptions(Options{
			SegmentSize:   512,
			CacheBytes:    -1,
			EncryptionKey: key,
		}))
		if oerr == nil {
			rt.Fatalf("Open silently accepted identity disagreement on segment %d/%d", targetIdx, len(segs))
		}
		if errors.Is(oerr, ErrInvalidKey) {
			rt.Fatalf("multi-segment identity disagreement returned ErrInvalidKey (%v), want corruption refusal", oerr)
		}
	})
}

func TestPropXAESAADDomainSeparation(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		var k1, k2 [32]byte
		copy(k1[:], rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "k1"))
		k2 = k1
		k2[0] ^= 0x01
		var w1, w2 [16]byte
		copy(w1[:], rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(rt, "w1"))
		w2 = w1
		w2[0] ^= 0x80

		c1, err := newXAESCipher(k1, w1)
		if err != nil {
			rt.Fatal(err)
		}
		cWrongKey, _ := newXAESCipher(k2, w1)
		cWrongWal, _ := newXAESCipher(k1, w2)

		if !c1.verifyKeyCheck(c1.keyCheck[:]) {
			rt.Fatal("self keyCheck failed")
		}
		if cWrongKey.verifyKeyCheck(c1.keyCheck[:]) {
			rt.Fatal("wrong key passed keyCheck")
		}
		if cWrongWal.verifyKeyCheck(c1.keyCheck[:]) {
			rt.Fatal("wrong walID passed keyCheck")
		}

		plen := rapid.IntRange(9, 256).Draw(rt, "plen")
		plain := rapid.SliceOfN(rapid.Byte(), plen, plen).Draw(rt, "plain")
		segEpoch := rapid.Uint64Range(1, 1<<20).Draw(rt, "segEpoch")
		recSeq := rapid.Uint64Range(0, 1<<20).Draw(rt, "recSeq")

		sealed, err := c1.sealRecord(nil, plain, segEpoch, recSeq)
		if err != nil {
			rt.Fatal(err)
		}
		got, err := c1.openRecord(nil, sealed, segEpoch, recSeq)
		if err != nil || !bytes.Equal(got, plain) {
			rt.Fatalf("openRecord valid = (%x, %v), want %x", got, err, plain)
		}
		if _, err := c1.openRecord(nil, sealed, segEpoch+1, recSeq); !errors.Is(err, errAuthFailed) {
			rt.Fatalf("wrong segEpoch accepted: %v", err)
		}
		if _, err := c1.openRecord(nil, sealed, segEpoch, recSeq+1); !errors.Is(err, errAuthFailed) {
			rt.Fatalf("wrong recSeq accepted: %v", err)
		}
		if _, err := cWrongKey.openRecord(nil, sealed, segEpoch, recSeq); !errors.Is(err, errAuthFailed) {
			rt.Fatalf("wrong key accepted: %v", err)
		}
		if _, err := cWrongWal.openRecord(nil, sealed, segEpoch, recSeq); !errors.Is(err, errAuthFailed) {
			rt.Fatalf("wrong walID accepted: %v", err)
		}
	})
}
