package wal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	xaesKeySize      = 32
	xaesWalIDSize    = 16
	xaesKeyCheckSize = 16
	xaesNonceSize    = 24
	xaesTagSize      = 16
	xaesOverhead     = xaesTagSize + xaesNonceSize
	xaesAADSize      = 4 + xaesWalIDSize + 8 + 8

	walKeyCheckDomain = "greatliontech-wal-v1-keycheck"
	walAADMagic       = "wal1"
)

var errAuthFailed = errors.New("wal: record ciphertext authentication failed")

type xaesCachedGCM struct {
	n1   [12]byte
	aead cipher.AEAD
}

type xaesSealEpoch struct {
	n1    [12]byte
	fixed [4]byte
	aead  cipher.AEAD
	seq   atomic.Uint64
}

type xaesScratch struct {
	nonce [xaesNonceSize]byte
	aad   [xaesAADSize]byte
}

// xaesCipher implements C2SP XAES-256-GCM authenticated encryption bound to
// one store's 16-byte walID (docs/specs/wal.md REQ-wal-encryption). All
// scratch state is owned by the cipher instance (no package-level mutable
// globals). Safe for concurrent use across goroutines.
type xaesCipher struct {
	block    cipher.Block
	k1       [16]byte
	walID    [xaesWalIDSize]byte
	keyCheck [xaesKeyCheckSize]byte

	sealMu      sync.Mutex
	sealCur     atomic.Pointer[xaesSealEpoch]
	openLast    atomic.Pointer[xaesCachedGCM]
	scratchPool sync.Pool
}

func newXAESCipher(key [xaesKeySize]byte, walID [xaesWalIDSize]byte) (*xaesCipher, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		clear(key[:])
		return nil, err
	}

	// Derive CMAC subkey K1 = double(AES_K(0^128)) in GF(2^128) in constant time.
	var l [16]byte
	block.Encrypt(l[:], l[:])
	var k1 [16]byte
	var carry byte
	for i := 15; i >= 0; i-- {
		b := l[i]
		k1[i] = (b << 1) | carry
		carry = b >> 7
	}
	k1[15] ^= carry * 0x87

	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(walKeyCheckDomain))
	mac.Write(walID[:])
	sum := mac.Sum(nil)
	clear(key[:])

	c := &xaesCipher{
		block: block,
		k1:    k1,
		walID: walID,
	}
	c.scratchPool.New = func() any { return new(xaesScratch) }
	copy(c.keyCheck[:], sum[:xaesKeyCheckSize])
	if err := c.rotateSealEpoch(nil); err != nil {
		return nil, err
	}
	return c, nil
}

func newRandomXAESCipher(key [xaesKeySize]byte) (*xaesCipher, error) {
	var walID [xaesWalIDSize]byte
	if _, err := rand.Read(walID[:]); err != nil {
		clear(key[:])
		return nil, fmt.Errorf("wal: generate store id: %w", err)
	}
	return newXAESCipher(key, walID)
}

func (c *xaesCipher) verifyKeyCheck(got []byte) bool {
	return len(got) == xaesKeyCheckSize && subtle.ConstantTimeCompare(c.keyCheck[:], got) == 1
}

func (c *xaesCipher) rotateSealEpoch(prev *xaesSealEpoch) error {
	c.sealMu.Lock()
	defer c.sealMu.Unlock()
	if cur := c.sealCur.Load(); cur != prev {
		return nil
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("wal: generate XAES nonce epoch: %w", err)
	}
	ep := &xaesSealEpoch{}
	copy(ep.n1[:], rnd[0:12])
	copy(ep.fixed[:], rnd[12:16])
	ep.aead = c.newGCM(ep.n1[:])
	c.sealCur.Store(ep)
	c.openLast.Store(&xaesCachedGCM{n1: ep.n1, aead: ep.aead})
	return nil
}

func (c *xaesCipher) nextSealNonceInto(dst *[xaesNonceSize]byte) (cipher.AEAD, error) {
	for {
		ep := c.sealCur.Load()
		seq := ep.seq.Add(1)
		if seq <= 1<<32 {
			copy(dst[0:12], ep.n1[:])
			copy(dst[12:16], ep.fixed[:])
			binary.LittleEndian.PutUint64(dst[16:24], seq)
			return ep.aead, nil
		}
		if err := c.rotateSealEpoch(ep); err != nil {
			return nil, err
		}
	}
}

func (c *xaesCipher) gcmForOpen(n1 []byte) cipher.AEAD {
	prefix := [12]byte(n1[:12])
	if cur := c.openLast.Load(); cur != nil && cur.n1 == prefix {
		return cur.aead
	}
	aead := c.newGCM(prefix[:])
	c.openLast.Store(&xaesCachedGCM{n1: prefix, aead: aead})
	return aead
}

func (c *xaesCipher) deriveSubkey(n1 []byte) [32]byte {
	var m1, m2 [16]byte
	m1[1] = 0x01
	m1[2] = 'X'
	copy(m1[4:16], n1[:12])
	m2[1] = 0x02
	m2[2] = 'X'
	copy(m2[4:16], n1[:12])
	for i := 0; i < 16; i++ {
		m1[i] ^= c.k1[i]
		m2[i] ^= c.k1[i]
	}
	var kx [32]byte
	c.block.Encrypt(kx[0:16], m1[:])
	c.block.Encrypt(kx[16:32], m2[:])
	return kx
}

func (c *xaesCipher) newGCM(n1 []byte) cipher.AEAD {
	kx := c.deriveSubkey(n1)
	sub, err := aes.NewCipher(kx[:])
	clear(kx[:])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(sub)
	if err != nil {
		panic(err)
	}
	return gcm
}

func (c *xaesCipher) xaesOpen(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != xaesNonceSize {
		return nil, errAuthFailed
	}
	gcm := c.gcmForOpen(nonce[:12])
	out, err := gcm.Open(dst, nonce[12:24], ciphertext, aad)
	if err != nil {
		return nil, errAuthFailed
	}
	return out, nil
}

func (c *xaesCipher) putAAD(dst *[xaesAADSize]byte, segEpoch, recSeq uint64) []byte {
	copy(dst[0:4], walAADMagic)
	copy(dst[4:20], c.walID[:])
	binary.LittleEndian.PutUint64(dst[20:28], segEpoch)
	binary.LittleEndian.PutUint64(dst[28:36], recSeq)
	return dst[:]
}

// sealRecord appends ciphertext[len(plain)] || tag[16] || nonce[24] onto dst.
// When cap(dst)-len(dst) >= len(plain)+xaesOverhead and plain starts at
// dst[len(dst):], encryption executes in place with zero allocations.
func (c *xaesCipher) sealRecord(dst, plain []byte, segEpoch, recSeq uint64) ([]byte, error) {
	sc := c.scratchPool.Get().(*xaesScratch)
	out, err := c.sealRecordWithScratch(sc, dst, plain, segEpoch, recSeq)
	c.scratchPool.Put(sc)
	return out, err
}

func (c *xaesCipher) sealRecordWithScratch(sc *xaesScratch, dst, plain []byte, segEpoch, recSeq uint64) ([]byte, error) {
	gcm, err := c.nextSealNonceInto(&sc.nonce)
	if err != nil {
		return nil, err
	}
	aad := c.putAAD(&sc.aad, segEpoch, recSeq)
	need := len(dst) + len(plain) + xaesOverhead
	if cap(dst) < need {
		grown := make([]byte, len(dst), need)
		copy(grown, dst)
		dst = grown
	}
	out := gcm.Seal(dst, sc.nonce[12:24], plain, aad)
	out = append(out, sc.nonce[:]...)
	return out, nil
}

// openRecord authenticates and decrypts body (ciphertext || tag[16] || nonce[24])
// and appends the plaintext onto dst. Passing dst = body[:0] decrypts in place
// with zero allocations.
func (c *xaesCipher) openRecord(dst, body []byte, segEpoch, recSeq uint64) ([]byte, error) {
	sc := c.scratchPool.Get().(*xaesScratch)
	out, err := c.openRecordWithScratch(sc, dst, body, segEpoch, recSeq)
	c.scratchPool.Put(sc)
	return out, err
}

func (c *xaesCipher) openRecordWithScratch(sc *xaesScratch, dst, body []byte, segEpoch, recSeq uint64) ([]byte, error) {
	if len(body) < xaesOverhead {
		return nil, errAuthFailed
	}
	plainLen := len(body) - xaesOverhead
	nonce := body[plainLen+xaesTagSize : plainLen+xaesOverhead]
	aad := c.putAAD(&sc.aad, segEpoch, recSeq)
	out, err := c.xaesOpen(dst, nonce, body[:plainLen+xaesTagSize], aad)
	if err != nil {
		return nil, errAuthFailed
	}
	return out, nil
}
