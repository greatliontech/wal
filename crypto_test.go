package wal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"testing"

	"github.com/greatliontech/xaes"
	"pgregory.net/rapid"
)

// TestXAES256GCMOfficialC2SPVectors verifies byte-for-byte conformance against
// both official C2SP XAES-256-GCM vectors (https://c2sp.org/XAES-256-GCM),
// covering MSB(L)==0 (0x01*32) and MSB(L)==1 GF(2^128) 0x87 reduction (0x03*32)
// as well as empty and non-empty AAD.
func TestXAES256GCMOfficialC2SPVectors(t *testing.T) {
	c1, err := newXAESCipher([32]byte(testEncKey(0x01)), [xaesWalIDSize]byte{})
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	plain := []byte("XAES-256-GCM")
	wantCT1 := mustHex(t, "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")
	gotCT1 := c1.aead.SealWithNonce(nil, nonce, plain, nil)
	if !bytes.Equal(gotCT1, wantCT1) {
		t.Fatalf("vector 1 ciphertext = %x, want %x", gotCT1, wantCT1)
	}
	dec1, err := c1.aead.Open(nil, nonce, gotCT1, nil)
	if err != nil || !bytes.Equal(dec1, plain) {
		t.Fatalf("vector 1 open = (%q, %v), want %q", dec1, err, plain)
	}

	c2, err := newXAESCipher([32]byte(testEncKey(0x03)), [xaesWalIDSize]byte{})
	if err != nil {
		t.Fatal(err)
	}
	aad2 := []byte("c2sp.org/XAES-256-GCM")
	wantCT2 := mustHex(t, "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d")
	gotCT2 := c2.aead.SealWithNonce(nil, nonce, plain, aad2)
	if !bytes.Equal(gotCT2, wantCT2) {
		t.Fatalf("vector 2 ciphertext = %x, want %x", gotCT2, wantCT2)
	}
	dec2, err := c2.aead.Open(nil, nonce, gotCT2, aad2)
	if err != nil || !bytes.Equal(dec2, plain) {
		t.Fatalf("vector 2 open = (%q, %v), want %q", dec2, err, plain)
	}
	if _, err := c2.aead.Open(nil, nonce, gotCT2, []byte("wrong-aad")); !errors.Is(err, xaes.ErrOpen) {
		t.Fatalf("wrong AAD err = %v, want xaes.ErrOpen", err)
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

	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: callerKey[:],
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
	rep, err := st.Scrub(context.Background())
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
		mac.Write([]byte("greatliontech-wal-v1-keycheck"))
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
		// Independently decrypt the first record of the first segment against
		// literal "wal1" || walID[16] || segEpoch_le64 || recSeq_le64(0) AAD.
		if idx == 0 {
			recLen := binary.LittleEndian.Uint32(raw[headerLen : headerLen+4])
			recBody := raw[headerLen+recHdrLen : headerLen+recHdrLen+int(recLen)]
			var wantAAD [36]byte
			copy(wantAAD[0:4], "wal1")
			copy(wantAAD[4:20], segWalID[:])
			binary.LittleEndian.PutUint64(wantAAD[20:28], seq)
			binary.LittleEndian.PutUint64(wantAAD[28:36], 0)
			indepAEAD, aerr := xaes.New(savedKey[:])
			if aerr != nil {
				t.Fatal(aerr)
			}
			if _, oerr := indepAEAD.OpenSuffixNonce(nil, recBody, wantAAD[:]); oerr != nil {
				t.Fatalf("independent literal wal1 AAD decryption of record 0 failed: %v", oerr)
			}
		}
	}

	// Reopen with savedKey (including adoption mark write) and verify cold reads.
	st2, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: savedKey[:],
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
	st3, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: savedKey[:],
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
			st, err := Open(context.Background(), encDir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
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
			if _, err := Open(context.Background(), encDir, testOptions(Options{SegmentSize: 512})); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("encrypted opened without key: err = %v, want ErrInvalidKey", err)
			}
			// Wrong key -> ErrInvalidKey, and files remain untouched!
			if _, err := Open(context.Background(), encDir, testOptions(Options{SegmentSize: 512, EncryptionKey: key2})); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("encrypted opened with wrong key: err = %v, want ErrInvalidKey", err)
			}
			afterSegs, _ := filepath.Glob(filepath.Join(encDir, "*.seg"))
			if len(afterSegs) != len(beforeSegs) {
				t.Fatalf("ErrInvalidKey discarded segments: got %d, want %d", len(afterSegs), len(beforeSegs))
			}

			// Unencrypted store opened with key -> ErrInvalidKey, files untouched!
			plainDir := testStoreDir(t)
			pst, err := Open(context.Background(), plainDir, testOptions(Options{SegmentSize: 512}))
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
			if _, err := Open(context.Background(), plainDir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1})); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("plain opened with key: err = %v, want ErrInvalidKey", err)
			}
		})
	}

	// Prefix-torn volatile final header on an encrypted store must discard as
	// crash residue (never ErrInvalidKey!) at EVERY tear point k <= epochOff!
	for _, tearLen := range []int{0, 8, 12, 24, 32, 40, 48, 56} {
		dir := testStoreDir(t)
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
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
		ciph, err := newXAESCipher([32]byte(key1), [16]byte(rawLast[walIDOff:walIDOff+16]))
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

		st2, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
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
		s, err := Open(context.Background(), d, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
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
	_, err = Open(context.Background(), dirA, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
	if err == nil || errors.Is(err, ErrInvalidKey) {
		t.Fatalf("cross-store segment transplant err = %v, want non-ErrInvalidKey corruption refusal", err)
	}

	// Corrupting wal_id alone (leaving key_check intact) on an empty final
	// segment after an established sealed segment must also be refused by
	// verifyHeaderCipher even when 0 records exist to trigger AEAD failure.
	dirC := testStoreDir(t)
	stC, err := Open(context.Background(), dirC, testOptions(Options{SegmentSize: 512, EncryptionKey: key1}))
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
	if _, err := Open(context.Background(), dirC, testOptions(Options{SegmentSize: 512, EncryptionKey: key1})); err == nil || errors.Is(err, ErrInvalidKey) {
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
		st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1024, CacheBytes: -1, EncryptionKey: key}))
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
		if _, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1024, CacheBytes: -1, EncryptionKey: key})); err == nil || errors.Is(err, ErrInvalidKey) {
			t.Fatalf("targetFinal=%v: forged-XXH3 tampered ciphertext err = %v, want corruption refusal", targetFinal, err)
		}
	}

	// 2. Live cold read & Scrub refusal on forged-XXH3 ciphertext tamper and record-swap!
	dir := testStoreDir(t)
	st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 1024, CacheBytes: -1, EncryptionKey: key}))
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
	rep, serr := st.Scrub(context.Background())
	if serr == nil || len(rep.Findings) != 1 || rep.Findings[0].Dead {
		t.Fatalf("Scrub over swapped records = (%+v, %v), want 1 live finding", rep, serr)
	}
	if !st.Poisoned() {
		t.Fatal("Scrub live AEAD refutation did not latch the store")
	}
}

func TestPropEncryptedIdentityDisagreementRefuses(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		encrypted := rapid.Bool().Draw(rt, "encrypted")
		var key []byte
		if encrypted {
			key = rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "key")
		}
		dir := filepath.Join(t.TempDir(), "wal")
		st, err := Open(context.Background(), dir, testOptions(Options{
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
					c2, _ := newXAESCipher([32]byte(key), [xaesWalIDSize]byte(raw[walIDOff:walIDOff+xaesWalIDSize]))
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
		_, oerr := Open(context.Background(), dir, testOptions(Options{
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

// TestEncryptedCipherZeroingLifecycle verifies that xaesCipher schedules and
// key commitments are wiped on Close (both clean and poisoned), on
// key-commitment mismatch in establishCipherFromHeader, and on post-Close
// Store operations (which continue to fail cleanly with ErrClosed).
func TestEncryptedCipherZeroingLifecycle(t *testing.T) {
	var nilCipher *xaesCipher
	nilCipher.zero() // nil receiver must be a safe no-op

	keyA := testEncKey(0x91)
	keyB := testEncKey(0x92)

	// 1. Clean Open -> cold reads -> Scrub -> Close wipes xaesCipher.
	dir := testStoreDir(t)
	callerKey := bytes.Clone(keyA)
	st, err := Open(context.Background(), dir, testOptions(Options{
		SegmentSize:   1024,
		CacheBytes:    -1,
		EncryptionKey: callerKey,
	}))
	if err != nil {
		t.Fatalf("Open encrypted: %v", err)
	}
	if !bytes.Equal(callerKey, keyA) {
		t.Fatal("Open mutated caller's EncryptionKey slice")
	}
	for i := uint64(1); i <= 6; i++ {
		if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 120))}, cellOf(1, i, 0), Durable); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if _, err := st.Entries(1, 1, 7, math.MaxInt64); err != nil {
		t.Fatalf("cold Entries: %v", err)
	}
	if _, err := st.Scrub(context.Background()); err != nil {
		t.Fatalf("Scrub: %v", err)
	}

	ciph := st.seg.cipher
	if ciph == nil || ciph.keyCheck == ([xaesKeyCheckSize]byte{}) {
		t.Fatal("expected active non-zero xaesCipher before Close")
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if ciph.keyCheck != ([xaesKeyCheckSize]byte{}) {
		t.Fatalf("Close left non-zero keyCheck: %x", ciph.keyCheck)
	}
	if _, err := ciph.aead.SealAppendNonce(nil, []byte("probe"), nil, nil); !errors.Is(err, xaes.ErrZeroed) {
		t.Fatalf("zeroed aead SealAppendNonce err = %v, want xaes.ErrZeroed", err)
	}
	// Idempotent second Close and post-Close refusal surface on encrypted store.
	if err := st.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := st.Append(1, []Entry{ent(7, 1, []byte("after"))}, nil, Durable); !errors.Is(err, ErrClosed) {
		t.Fatalf("post-Close Append err = %v, want ErrClosed", err)
	}
	if err := st.Remove(1); !errors.Is(err, ErrClosed) {
		t.Fatalf("post-Close Remove err = %v, want ErrClosed", err)
	}
	if _, err := st.Scrub(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("post-Close Scrub err = %v, want ErrClosed", err)
	}

	// 2. Key-check mismatch in establishCipherFromHeader returns ErrInvalidKey
	// without mutating caller's key buffer.
	segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil || len(segs) == 0 {
		t.Fatalf("Glob segs: %v (%v)", segs, err)
	}
	sort.Strings(segs)
	hdr0, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	wrongCopy := [32]byte(keyB)
	if gotCiph, err := establishCipherFromHeader(hdr0[:headerLen], true, wrongCopy, segs[0]); !errors.Is(err, ErrInvalidKey) || gotCiph != nil {
		t.Fatalf("establishCipherFromHeader wrong key = (%v, %v), want (nil, ErrInvalidKey)", gotCiph, err)
	}
	if wrongCopy != [32]byte(keyB) {
		t.Fatal("establishCipherFromHeader mutated caller value copy")
	}

	// 3. Poisoned Close also wipes xaesCipher while returning the latched error.
	ffs := newFaultFS()
	stPoison := openFault(t, ffs, Options{
		SegmentSize:   1024,
		EncryptionKey: keyA,
	})
	ciphPoison := stPoison.seg.cipher
	ffs.arm("datasync", func(string) error { return errInjected })
	if err := stPoison.Append(1, []Entry{ent(1, 1, []byte("boom"))}, nil, Durable); !errors.Is(err, errInjected) {
		t.Fatalf("poisoning Append = %v, want %v", err, errInjected)
	}
	ffs.arm("datasync", nil)
	if err := stPoison.Close(); !errors.Is(err, errInjected) {
		t.Fatalf("poisoned Close = %v, want %v", err, errInjected)
	}
	if ciphPoison.keyCheck != ([xaesKeyCheckSize]byte{}) {
		t.Fatalf("poisoned Close left non-zero keyCheck: %x", ciphPoison.keyCheck)
	}
	if _, err := ciphPoison.aead.SealAppendNonce(nil, []byte("probe"), nil, nil); !errors.Is(err, xaes.ErrZeroed) {
		t.Fatalf("poisoned zeroed aead SealAppendNonce err = %v, want xaes.ErrZeroed", err)
	}

	// 4. Inspect (both clean and mid-replay failure) and Open failure after
	// establishing s.cipher on segment 0 execute their deferred zeroing cleanly.
	if sum, err := Inspect(context.Background(), dir, Options{EncryptionKey: keyA}); err != nil || sum.Streams[1].Last != 6 {
		t.Fatalf("Inspect encrypted dir = (%+v, %v), want Last=6", sum, err)
	}
	errAfterCiphDir := testStoreDir(t)
	copyDirContents(t, dir, errAfterCiphDir)
	errSegs, _ := filepath.Glob(filepath.Join(errAfterCiphDir, "*.seg"))
	sort.Strings(errSegs)
	// Corrupt final segment's wal_id so segment 0 establishes s.cipher and the
	// final segment triggers verifyHeaderCipher refusal in both Inspect and Open.
	rawFinal, err := os.ReadFile(errSegs[len(errSegs)-1])
	if err != nil {
		t.Fatal(err)
	}
	rawFinal[walIDOff] ^= 0x01
	if err := os.WriteFile(errSegs[len(errSegs)-1], rawFinal, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(context.Background(), errAfterCiphDir, Options{EncryptionKey: keyA}); err == nil || errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Inspect post-cipher failure = %v, want corruption refusal", err)
	}
	if stBad, err := Open(context.Background(), errAfterCiphDir, testOptions(Options{SegmentSize: 1024, EncryptionKey: keyA})); err == nil || errors.Is(err, ErrInvalidKey) {
		if stBad != nil {
			_ = stBad.Close()
		}
		t.Fatalf("Open post-cipher failure = %v, want corruption refusal", err)
	}

	// 5. Straddling manual Scrub() racing Close() (§7 caller breach) serializes
	// cleanly on scrubMu without data-racing on ciph.keyCheck zeroization.
	for trial := 0; trial < 12; trial++ {
		raceDir := testStoreDir(t)
		copyDirContents(t, dir, raceDir)
		stRace, err := Open(context.Background(), raceDir, testOptions(Options{
			SegmentSize:   1024,
			CacheBytes:    -1,
			EncryptionKey: keyA,
		}))
		if err != nil {
			t.Fatalf("Open stRace %d: %v", trial, err)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for g := 0; g < 3; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = stRace.Scrub(context.Background())
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = stRace.Close()
		}()
		close(start)
		wg.Wait()
	}
}
