package wal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/greatliontech/xaes"
)

const (
	xaesKeySize      = xaes.KeySize
	xaesWalIDSize    = 16
	xaesKeyCheckSize = 16
	xaesNonceSize    = xaes.NonceSize
	xaesTagSize      = xaes.TagSize
	xaesOverhead     = xaes.Overhead
	xaesAADSize      = 4 + xaesWalIDSize + 8 + 8

	walKeyCheckDomain = "greatliontech-wal-v1-keycheck"
	walAADMagic       = "wal1"
)

var errAuthFailed = errors.New("wal: record ciphertext authentication failed")

type xaesScratch struct {
	nonce [xaesNonceSize]byte
	aad   [xaesAADSize]byte
}

// xaesCipher implements store-level C2SP XAES-256-GCM authenticated encryption
// bound to one store's 16-byte walID (docs/specs/wal.md REQ-wal-encryption),
// delegating the XAES-256-GCM primitive, nonce-epoch sealer, and multi-prefix
// subkey cache to github.com/greatliontech/xaes. All scratch state is owned by
// the cipher instance (no package-level mutable globals).
type xaesCipher struct {
	aead        *xaes.Cipher
	walID       [xaesWalIDSize]byte
	keyCheck    [xaesKeyCheckSize]byte
	scratchPool sync.Pool
}

func newXAESCipher(key [xaesKeySize]byte, walID [xaesWalIDSize]byte) (*xaesCipher, error) {
	defer clear(key[:])
	aead, err := xaes.New(key[:])
	if err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(walKeyCheckDomain))
	mac.Write(walID[:])
	sum := mac.Sum(nil)
	defer clear(sum)

	c := &xaesCipher{
		aead:  aead,
		walID: walID,
	}
	c.scratchPool.New = func() any { return new(xaesScratch) }
	copy(c.keyCheck[:], sum[:xaesKeyCheckSize])
	return c, nil
}

func newRandomXAESCipher(key [xaesKeySize]byte) (*xaesCipher, error) {
	defer clear(key[:])
	var walID [xaesWalIDSize]byte
	if _, err := rand.Read(walID[:]); err != nil {
		return nil, fmt.Errorf("wal: generate store id: %w", err)
	}
	return newXAESCipher(key, walID)
}

func (c *xaesCipher) zero() {
	if c != nil {
		if c.aead != nil {
			c.aead.Zero()
		}
		clear(c.keyCheck[:])
	}
}

func (c *xaesCipher) verifyKeyCheck(got []byte) bool {
	return len(got) == xaesKeyCheckSize && subtle.ConstantTimeCompare(c.keyCheck[:], got) == 1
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
	aad := c.putAAD(&sc.aad, segEpoch, recSeq)
	return c.aead.SealAppendNonce(dst, plain, aad, &sc.nonce)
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
	aad := c.putAAD(&sc.aad, segEpoch, recSeq)
	out, err := c.aead.OpenSuffixNonce(dst, body, aad)
	if err != nil {
		return nil, errAuthFailed
	}
	return out, nil
}
