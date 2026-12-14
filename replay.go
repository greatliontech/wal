package wal

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/zeebo/xxh3"
)

// replayCell keeps the highest-REVISION cell seen during replay (not the
// last in file order): pin-refresh records re-emit older revisions and
// must never beat a newer real record they raced with (record.go).
type replayCell struct {
	cell Cell
	rev  uint64
}

// parseCanonicalSeqFile enforces the canonical %016d<suffix> directory naming
// contract: exactly 16 ASCII decimal digits followed by suffix, representing
// a strictly positive segment seq in [1, maxSegSeq].
func parseCanonicalSeqFile(path, suffix string) (int, error) {
	base := filepath.Base(path)
	if len(base) != 16+len(suffix) || !strings.HasSuffix(base, suffix) {
		return 0, fmt.Errorf("non-canonical name %q", base)
	}
	digits := base[:16]
	for i := 0; i < 16; i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("non-decimal digit in %q", base)
		}
	}
	u, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || u == 0 || u > maxSegSeqUint64 {
		return 0, fmt.Errorf("seq out of range in %q", base)
	}
	return int(u), nil
}

// Replay's read shape: sealed segments read exactly their stamped
// record area and the final segment reads only to its chain stop —
// the fallocated zero tail is never fetched (bytes past the stamp are
// dead and never judged, and the tail past the
// final chain stop decides nothing either — the stop is definitive
// from the bytes at hand). Every segment starts with ONE speculative
// read at offset zero covering header plus prefix — cold
// random preads cost real device round-trips, so the syscall count
// per segment matches the old whole-file read for small segments and
// beats it as soon as a zero tail exists.
// replayChunk is the demand-read step (doubling per step) and the cap
// on the speculative first read, which is sized min(SegmentSize,
// replayChunk): one pread covers header and record area outright for
// segments up to the chunk, while a larger segment's zero tail still
// costs at most one chunk of over-read. Cold random preads are device
// round-trips — the count per segment is the budget.
const replayChunk = 4 << 20

// readAtFull reads len(p) bytes at off, returning the prefix actually
// present: an io.EOF-class end is a short read, never an error — the
// chain-stop and exact-stop judgments own short files — while any
// other error is a device fault that refuses the open.
func readAtFull(f File, p []byte, off int64) (int, error) {
	total := 0
	for total < len(p) {
		n, err := f.ReadAt(p[total:], off+int64(total))
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return total, nil
			}
			return total, err
		}
		if n == 0 {
			return total, nil
		}
	}
	return total, nil
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func initialChainSeed(chainSeed, epoch uint64) uint64 {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:8], chainSeed)
	binary.LittleEndian.PutUint64(b[8:16], epoch)
	return xxh3.Hash(b[:])
}

func encodeSegmentHeader(dst *[headerLen]byte, recycled bool, ciph *xaesCipher, chainSeed uint64, segSize int64, epoch uint64) {
	*dst = [headerLen]byte{}
	binary.LittleEndian.PutUint64(dst[0:8], segMagic)
	binary.LittleEndian.PutUint16(dst[8:10], formatVer)
	if recycled {
		dst[10] = 1
	}
	if ciph != nil {
		dst[11] = 1
		copy(dst[walIDOff:walIDOff+xaesWalIDSize], ciph.walID[:])
		copy(dst[keyCheckOff:keyCheckOff+xaesKeyCheckSize], ciph.keyCheck[:])
	}
	binary.LittleEndian.PutUint64(dst[chainSeedOff:segSizeOff], chainSeed)
	binary.LittleEndian.PutUint64(dst[segSizeOff:epochOff], uint64(segSize))
	binary.LittleEndian.PutUint64(dst[epochOff:headerLen], epoch)
}

type headerClass uint8

const (
	headerOK headerClass = iota
	headerResidueOrBad
	headerUnknownVersion
	headerBadSegmentSize
)

type parsedHeader struct {
	recycled  bool
	encrypted bool
	zeroIDs   bool
	sealRaw   uint64
	chainSeed uint64
	segSize   int64
	segRaw    uint64
	epoch     uint64
	rootSeed  uint64
}

// classifySegmentHeader is the single segment-header decoder and classifier
// shared across open, inspect, fill-window peeking, and online scrub:
//   - any >=10-byte prefix with segMagic and a non-zero version != formatVer
//     refuses unconditionally as headerUnknownVersion (even on short or final
//     files, before any residue discard);
//   - short headers (< 80 bytes), version 0, wrong magic, invalid flag or
//     reserved bytes, or epoch != filename seq classify as headerResidueOrBad
//     (rotation residue on a final segment, corruption on non-final segments);
//   - surviving headers whose declared segment_size lies outside
//     [MinSegmentSize, math.MaxInt64] refuse unconditionally as
//     headerBadSegmentSize.
//
// Cipher identity and unencrypted zero-IDs checks run immediately after
// classification so an encrypted store whose final segment's encrypted flag
// flipped 1 -> 0 refuses via cipher identity rather than discarding as residue.
func classifySegmentHeader(hdr []byte, seq int) (parsedHeader, headerClass, uint16) {
	if len(hdr) >= minVerHdrLen && binary.LittleEndian.Uint64(hdr[:8]) == segMagic {
		if v := binary.LittleEndian.Uint16(hdr[8:10]); v != formatVer && v != 0 {
			return parsedHeader{}, headerUnknownVersion, v
		}
	}
	if len(hdr) < headerLen ||
		binary.LittleEndian.Uint64(hdr[:8]) != segMagic ||
		binary.LittleEndian.Uint16(hdr[8:10]) != formatVer ||
		hdr[10] > 1 || hdr[11] > 1 ||
		!isAllZero(hdr[12:16]) ||
		binary.LittleEndian.Uint64(hdr[epochOff:headerLen]) != uint64(seq) {
		return parsedHeader{}, headerResidueOrBad, 0
	}
	segRaw := binary.LittleEndian.Uint64(hdr[segSizeOff:epochOff])
	if segRaw < uint64(MinSegmentSize) || segRaw > math.MaxInt64 {
		return parsedHeader{segRaw: segRaw}, headerBadSegmentSize, 0
	}
	chainSeed := binary.LittleEndian.Uint64(hdr[chainSeedOff:segSizeOff])
	epoch := uint64(seq)
	return parsedHeader{
		recycled:  hdr[10] == 1,
		encrypted: hdr[11] == 1,
		zeroIDs:   isAllZero(hdr[walIDOff:sealOff]),
		sealRaw:   binary.LittleEndian.Uint64(hdr[sealOff:chainSeedOff]),
		chainSeed: chainSeed,
		segSize:   int64(segRaw),
		segRaw:    segRaw,
		epoch:     epoch,
		rootSeed:  initialChainSeed(chainSeed, epoch),
	}, headerOK, 0
}

func establishCipherFromHeader(hdr []byte, hasKey bool, keyVal [xaesKeySize]byte, path string) (*xaesCipher, error) {
	defer clear(keyVal[:])
	encrypted := hdr[11] == 1
	switch {
	case !encrypted && hasKey:
		return nil, fmt.Errorf("%w: segment %q is unencrypted", ErrInvalidKey, path)
	case encrypted && !hasKey:
		return nil, fmt.Errorf("%w: segment %q is encrypted", ErrInvalidKey, path)
	case !encrypted && !hasKey:
		return nil, nil
	}
	ciph, err := newXAESCipher(keyVal, [xaesWalIDSize]byte(hdr[walIDOff:walIDOff+xaesWalIDSize]))
	if err != nil {
		return nil, err
	}
	if !ciph.verifyKeyCheck(hdr[keyCheckOff : keyCheckOff+xaesKeyCheckSize]) {
		ciph.zero()
		return nil, fmt.Errorf("%w: key commitment mismatch in segment %q", ErrInvalidKey, path)
	}
	return ciph, nil
}

func verifyHeaderCipher(hdr []byte, ciph *xaesCipher, path string) error {
	if ciph == nil {
		if hdr[11] != 0 {
			return refutedf("wal: segment %q carries unexpected encrypted flag", path)
		}
		return nil
	}
	if hdr[11] != 1 {
		return refutedf("wal: segment %q missing encrypted flag", path)
	}
	if [xaesWalIDSize]byte(hdr[walIDOff:walIDOff+xaesWalIDSize]) != ciph.walID {
		return refutedf("wal: segment %q store id mismatch", path)
	}
	if !ciph.verifyKeyCheck(hdr[keyCheckOff : keyCheckOff+xaesKeyCheckSize]) {
		return refutedf("wal: segment %q key commitment mismatch", path)
	}
	return nil
}

// scanFinal scans the final segment's record area to its chain stop,
// starting from the speculative prefix (initial = record-area bytes
// already read, and eof reports whether that read already hit the file's
// end) and demand-reading further chunks. A stop is definitive only
// when the buffered bytes themselves refute continuation — the zero
// sentinel, or a fully buffered frame that failed the digest — or the
// file is exhausted, whereas a stop at the buffer's edge only means the frame
// needs more bytes. tornTail reports whether unconsumed non-zero bytes
// remain at the stop rather than EOF or an all-zero frame header
// sentinel. The consumed prefix slides in place as it folds —
// replay callbacks detach anything they retain (the tail cache fill
// copies its payloads) — so scan memory rides at one chunk plus one
// partial frame, with retained bytes charged to the cache budget.
func scanFinal(ctx context.Context, f File, segEpoch, seed uint64, ciph *xaesCipher, initial []byte, eof bool, onAppend func(appendRec, int64, uint64, uint64) error, onFloor func(floorRec) error, onTombstone, onSeal func(uint64) error, onInstall func(installRec) error) (int, uint64, uint64, bool, error) {
	var (
		buf    = initial
		base   int64 // record-area offset of buf[0]
		recSeq uint64
		chunk  = int(replayChunk)
	)
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return 0, 0, 0, false, err
			}
		}
		off := base
		adj := func(r appendRec, o int64, sd, rseq uint64) error { return onAppend(r, off+o, sd, rseq) }
		valid, sd, nextSeq, err := scan(buf, segEpoch, recSeq, seed, ciph, adj, onFloor, onTombstone, onSeal, onInstall)
		if err != nil {
			return 0, 0, 0, false, wrapRefutation(err)
		}
		seed = sd
		recSeq = nextSeq
		base += int64(valid)
		rem := copy(buf, buf[valid:])
		buf = buf[:rem]
		if len(buf) >= recHdrLen {
			plen := int64(binary.LittleEndian.Uint32(buf))
			if plen == 0 || int64(len(buf)-recHdrLen) >= plen {
				// Sentinel, or a fully present frame the chain refused.
				return int(base), seed, recSeq, !isAllZero(buf[:recHdrLen]), nil
			}
			if eof {
				return int(base), seed, recSeq, true, nil
			}
			// Guard against stale previous-life bytes at the chain stop of a
			// recycled active segment (whose random u32 plen is > replayChunk
			// ~99.9% of the time): probe EOF and stream-verify the XXH3 digest
			// in replayChunk steps before allocating a multi-MB frame buffer.
			if plen > int64(chunk) {
				if int64(headerLen)+base > math.MaxInt64-recHdrLen-plen {
					return int(base), seed, recSeq, true, nil
				}
				bodyOff := int64(headerLen) + base + recHdrLen
				var tailProbe [1]byte
				pgot, perr := readAtFull(f, tailProbe[:], bodyOff+plen-1)
				if perr != nil {
					return 0, 0, 0, false, perr
				}
				if pgot == 0 {
					return int(base), seed, recSeq, true, nil
				}
				d := binary.LittleEndian.Uint64(buf[4:])
				var h xxh3.Hasher
				h.ResetSeed(seed)
				already := buf[recHdrLen:]
				_, _ = h.Write(already)
				read := int64(len(already))
				stepBuf := buf[:cap(buf)]
				if len(stepBuf) == 0 {
					stepBuf = make([]byte, int(min(plen-read, int64(chunk))))
				}
				for read < plen {
					if ctx != nil {
						if err := ctx.Err(); err != nil {
							return 0, 0, 0, false, err
						}
					}
					step := int(min(plen-read, int64(len(stepBuf))))
					got, rerr := readAtFull(f, stepBuf[:step], bodyOff+read)
					if rerr != nil {
						return 0, 0, 0, false, rerr
					}
					if got < step {
						return int(base), seed, recSeq, true, nil
					}
					_, _ = h.Write(stepBuf[:got])
					read += int64(got)
				}
				if h.Sum64() != d {
					return int(base), seed, recSeq, true, nil
				}
				// Verified oversized frame in the active segment: read, parse,
				// and fold it in a transient slice so buf stays <= replayChunk.
				if recHdrLen+plen > int64(math.MaxInt) {
					return int(base), seed, recSeq, true, nil
				}
				bigFrame := make([]byte, int(recHdrLen+plen))
				gotBig, rerr := readAtFull(f, bigFrame, int64(headerLen)+base)
				if rerr != nil {
					return 0, 0, 0, false, rerr
				}
				if gotBig < len(bigFrame) {
					return int(base), seed, recSeq, true, nil
				}
				offBig := base
				adjBig := func(r appendRec, o int64, sd, rseq uint64) error { return onAppend(r, offBig+o, sd, rseq) }
				vBig, sdBig, nextSeqBig, serr := scan(bigFrame, segEpoch, recSeq, seed, ciph, adjBig, onFloor, onTombstone, onSeal, onInstall)
				if serr != nil {
					return 0, 0, 0, false, wrapRefutation(serr)
				}
				if vBig != len(bigFrame) {
					return int(base), seed, recSeq, true, nil
				}
				seed = sdBig
				recSeq = nextSeqBig
				base += int64(vBig)
				buf = stepBuf[:0]
			}
		}
		if eof {
			return int(base), seed, recSeq, !isAllZero(buf), nil
		}
		start := len(buf)
		if cap(buf)-start < chunk {
			newCap := max(cap(buf)*2, start+chunk)
			grown := make([]byte, start+chunk, newCap)
			copy(grown, buf)
			buf = grown
		} else {
			buf = buf[:start+chunk]
		}
		got, rerr := readAtFull(f, buf[start:start+chunk], int64(headerLen)+base+int64(start))
		buf = buf[:start+got]
		if rerr != nil {
			return 0, 0, 0, false, rerr
		}
		if got < chunk {
			eof = true
		}
	}
}

// stampRegressed reports whether a verifying record frame sits at a
// sealed segment's stamp — the stamp-regression signal. The bounded
// sealed read never fetches bytes past the stamp, so a stamp rotted
// or forged DOWN to an exact record boundary would otherwise read as
// a clean seal while records that verified at seal time sit hidden
// past it. One frame decides: the chain
// digest at the stop either verifies the next frame (the chain
// continued — the stamp regressed) or refutes it (previous-life
// bytes, the zero sentinel, or a short tail — the chain genuinely
// stopped), which is exactly the whole-tail scan's verdict at one
// frame's cost. fh is the frame-header slack the area read already
// fetched (possibly short), and the payload is hashed in bounded chunks
// only when a nonzero frame actually sits at the stamp.
func stampRegressed(ctx context.Context, f File, sealPt int64, chain uint64, fh []byte, bufScratch *[]byte) (bool, error) {
	if len(fh) < recHdrLen {
		var hdrBuf [recHdrLen]byte
		n0 := copy(hdrBuf[:], fh)
		n, err := readAtFull(f, hdrBuf[n0:], sealPt+int64(n0))
		if err != nil {
			return false, err
		}
		if n0+n < recHdrLen {
			return false, nil
		}
		fh = hdrBuf[:]
	}
	plen := int64(binary.LittleEndian.Uint32(fh))
	if plen == 0 {
		return false, nil
	}
	d := binary.LittleEndian.Uint64(fh[4:])
	if bufScratch != nil && int64(cap(*bufScratch)) >= plen {
		pay := (*bufScratch)[:plen]
		got, err := readAtFull(f, pay, sealPt+recHdrLen)
		if err != nil {
			return false, err
		}
		if int64(got) < plen {
			return false, nil
		}
		return xxh3.HashSeed(pay, chain) == d, nil
	}
	// Stream-hash in replayChunk windows so a large hidden record or a
	// garbage u32 length never allocates more than replayChunk.
	chunkCap := int(min(plen, replayChunk))
	var chunk []byte
	if bufScratch != nil && cap(*bufScratch) >= chunkCap {
		chunk = (*bufScratch)[:chunkCap]
	} else {
		chunk = make([]byte, chunkCap)
	}
	h := xxh3.NewSeed(chain)
	var read int64
	for read < plen {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return false, err
			}
		}
		step := int(min(plen-read, int64(len(chunk))))
		got, err := readAtFull(f, chunk[:step], sealPt+recHdrLen+read)
		if err != nil {
			return false, err
		}
		if got < step {
			return false, nil
		}
		_, _ = h.Write(chunk[:got])
		read += int64(got)
	}
	return h.Sum64() == d, nil
}

// scan walks records in data (past the header), verifying the digest
// chain rooted at seed (and decrypting/authenticating each verified
// frame in place inside data when ciph != nil). It returns the valid length consumed, the
// final chain value, and the next 0-based record ordinal in the
// segment. plen==0 is the end-of-log sentinel (a preallocated zeroed
// tail), while a digest mismatch is a torn tail or a recycled file's previous
// life — both mean "the log ends here". A frame whose outer digest
// verifies MUST pass AEAD authentication (when encrypted) and payload
// parsing — failure is structural corruption.
func scan(data []byte, segEpoch, recSeq, seed uint64, ciph *xaesCipher, onAppend func(appendRec, int64, uint64, uint64) error, onFloor func(floorRec) error, onTombstone, onSeal func(uint64) error, onInstall func(installRec) error) (int, uint64, uint64, error) {
	off := 0
	var entsScratch []Entry
	var xsc *xaesScratch
	if ciph != nil {
		xsc = ciph.scratchPool.Get().(*xaesScratch)
		defer ciph.scratchPool.Put(xsc)
	}
	for {
		if len(data)-off < recHdrLen {
			return off, seed, recSeq, nil
		}
		plen64 := uint64(binary.LittleEndian.Uint32(data[off:]))
		if plen64 == 0 {
			return off, seed, recSeq, nil
		}
		d := binary.LittleEndian.Uint64(data[off+4:])
		if uint64(len(data)-off-recHdrLen) < plen64 {
			return off, seed, recSeq, nil
		}
		plen := int(plen64)
		payload := data[off+recHdrLen : off+recHdrLen+plen]
		if xxh3.HashSeed(payload, seed) != d {
			return off, seed, recSeq, nil
		}
		if ciph != nil {
			plain, aerr := ciph.openRecordWithScratch(xsc, payload[:0], payload, segEpoch, recSeq)
			if aerr != nil {
				return off, seed, recSeq, refutedf("wal: record authentication failed in segment %d at record %d: %v", segEpoch, recSeq, aerr)
			}
			payload = plain
		}
		recOff, recSeed, curSeq := int64(off), seed, recSeq
		var apCb func(appendRec) error
		if onAppend != nil {
			apCb = func(r appendRec) error { return onAppend(r, recOff, recSeed, curSeq) }
		}
		var err error
		entsScratch, err = parsePayloadInto(payload, entsScratch, apCb, onFloor, onTombstone, onSeal, onInstall)
		if err != nil {
			return off, seed, recSeq, wrapRefutation(err)
		}
		seed = d
		recSeq++
		off += recHdrLen + plen
	}
}

// segOp is one pointer-free (noscan, 72-byte) buffered fold operation, in
// record order within its segment: multi-segment parallel sealed scans buffer
// their folds so the apply runs strictly in seq-then-chain order while rare
// cell values and floor/install metadata live in side slices on segScan.
type segOp struct {
	kind      byte // 'a' append, 'f' floor, 't' tombstone, 's' seal, 'i' install
	hasCell   bool
	skipCache bool
	hasEnts   bool
	auxIdx    int32 // index into segScan.cells ('a' with hasCell) or segScan.metas ('f'/'i'), or -1
	entStart  int32 // slice offset into segScan.entsSlab / segScan.slabsSlab when entLen > 0
	entLen    int32
	stream    uint64
	off       int64  // record-area offset (append)
	seed      uint64 // chain seed (append) or index (floor/install)
	recSeq    uint64 // 0-based segment record ordinal (append) or epoch (floor/install)
	loIdx     uint64 // first entry index (append when hasEnts)
	hiIdx     uint64 // last entry index (append when hasEnts)
	lastEpoch uint64 // last entry epoch (append when hasEnts)
}

// segScan is one sealed segment's parallel scan result: its ordered
// fold ops (detached — nothing aliases the scan buffer), the valid
// record-area length, or the refusal that ends the open. Errors are
// judged at apply time in seq order, so refusal stays deterministic
// regardless of worker completion order.
type segScan struct {
	valid     int
	chain     uint64
	recCount  uint64
	ops       []segOp
	entsSlab  []Entry
	slabsSlab []*cacheSlab
	cells     []replayCell
	metas     [][]byte
	err       error
}

// refutationError marks a sealed-segment integrity VERDICT — the
// segment's verified content contradicts the format's promises (bad
// header, chain stopping short of or running past the seal stamp,
// unparseable verified payload) — as opposed to a failure to read the
// file. The scrub's latch discrimination keys on it:
// only a verified refutation can latch, whereas read errors never do.
type refutationError struct{ msg string }

func (e *refutationError) Error() string { return e.msg }

func (e *refutationError) Unwrap() error { return ErrCorrupt }

func refutedf(format string, args ...any) error {
	return &refutationError{msg: fmt.Sprintf(format, args...)}
}

func wrapRefutation(err error) error {
	if err == nil {
		return nil
	}
	var ref *refutationError
	if errors.As(err, &ref) {
		return err
	}
	return &refutationError{msg: err.Error()}
}

// walkSealed is the sealed-segment judgment shared by open's replay
// and the background scrub: header validity, the digest chain rooted at
// the seq, and the both-direction exact-stop verdict at the seal
// stamp. Verified records stream to the callbacks, and the returned
// count is the verified record-area length. Judgment failures are
// *refutationError, while anything else is a read failure or context error.
func walkSealed(ctx context.Context, fs FS, p string, seq int, maxSize int64, ciph *xaesCipher, bufScratch *[]byte,
	onAppend func(appendRec, int64, uint64, uint64) error,
	onFloor func(floorRec) error,
	onTombstone, onSeal func(uint64) error,
	onInstall func(installRec) error) (int, error) {
	valid, _, _, err := walkSegmentPrefix(ctx, fs, p, seq, maxSize, 0, true, ciph, bufScratch,
		onAppend, onFloor, onTombstone, onSeal, onInstall)
	return valid, err
}

// walkActivePrefix verifies the active segment's snapshotted written prefix
// [0, activeEnd): header validity, encryption identity, exact chain coverage
// through activeEnd, and per-record AEAD/payload validity, without probing or
// constraining concurrent appends written at or past activeEnd.
func walkActivePrefix(ctx context.Context, fs FS, p string, seq int, activeEnd, maxSize int64, ciph *xaesCipher, bufScratch *[]byte) (int, error) {
	valid, _, _, err := walkSegmentPrefix(ctx, fs, p, seq, maxSize, activeEnd, false, ciph, bufScratch,
		nil, nil, nil, nil, nil)
	return valid, err
}

func walkSegmentPrefix(ctx context.Context, fs FS, p string, seq int, maxSize, exactStop int64, sealed bool, ciph *xaesCipher, bufScratch *[]byte,
	onAppend func(appendRec, int64, uint64, uint64) error,
	onFloor func(floorRec) error,
	onTombstone, onSeal func(uint64) error,
	onInstall func(installRec) error) (int, uint64, uint64, error) {
	return walkSegmentPrefixHint(ctx, fs, p, seq, maxSize, exactStop, sealed, ciph, bufScratch, nil,
		onAppend, onFloor, onTombstone, onSeal, onInstall)
}

func walkSegmentPrefixHint(ctx context.Context, fs FS, p string, seq int, maxSize, exactStop int64, sealed bool, ciph *xaesCipher, bufScratch *[]byte,
	onRecordSpan func(int64),
	onAppend func(appendRec, int64, uint64, uint64) error,
	onFloor func(floorRec) error,
	onTombstone, onSeal func(uint64) error,
	onInstall func(installRec) error) (int, uint64, uint64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, 0, 0, err
		}
	}
	sf, err := fs.OpenRead(p)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = sf.Close() }()
	specBound := maxSize
	if sealed && specBound < int64(replayChunk) {
		specBound++
	}
	if !sealed && exactStop < specBound {
		specBound = exactStop
	}
	specCap := int(min(max(specBound, headerLen), int64(replayChunk)))
	var spec []byte
	if bufScratch != nil {
		if cap(*bufScratch) < specCap {
			*bufScratch = make([]byte, specCap)
		}
		spec = (*bufScratch)[:specCap]
	} else {
		spec = make([]byte, specCap)
	}
	sn, err := readAtFull(sf, spec, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	specEOF := sn < len(spec)
	spec = spec[:sn]
	role := "active"
	if sealed {
		role = "sealed"
	}
	pHdr, cls, badVer := classifySegmentHeader(spec[:min(sn, headerLen)], seq)
	switch cls {
	case headerUnknownVersion:
		return 0, 0, 0, refutedf("wal: segment %q carries unknown format version %d", p, badVer)
	case headerResidueOrBad:
		return 0, 0, 0, refutedf("wal: bad header in %s segment %q", role, p)
	case headerBadSegmentSize:
		return 0, 0, 0, refutedf("wal: corrupt segment size %d in %s segment %q", pHdr.segRaw, role, p)
	}
	if pHdr.segSize != maxSize {
		return 0, 0, 0, refutedf("wal: segment %q declares segment size %d, store has %d", p, pHdr.segSize, maxSize)
	}
	if int64(sn) > pHdr.segSize {
		return 0, 0, 0, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
	}
	if (!specEOF || !sealed) && int64(sn) <= pHdr.segSize && pHdr.segSize < math.MaxInt64 {
		b0 := spec[0]
		on, oerr := readAtFull(sf, spec[:1], pHdr.segSize)
		spec[0] = b0
		if oerr != nil {
			return 0, 0, 0, oerr
		}
		if on > 0 {
			return 0, 0, 0, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
		}
	}
	if verr := verifyHeaderCipher(spec[:headerLen], ciph, p); verr != nil {
		return 0, 0, 0, verr
	}
	if !pHdr.encrypted && !pHdr.zeroIDs {
		return 0, 0, 0, refutedf("wal: bad header in %s segment %q", role, p)
	}
	var sealPt, need int64
	if sealed {
		sealRaw := pHdr.sealRaw
		if sealRaw == 0 {
			return 0, 0, 0, refutedf("wal: sealed segment %q carries no seal point", p)
		}
		if sealRaw < headerLen || sealRaw > uint64(pHdr.segSize) {
			return 0, 0, 0, refutedf("wal: corrupt seal point %d in sealed segment %q", sealRaw, p)
		}
		sealPt = int64(sealRaw)
		if sealPt <= pHdr.segSize-recHdrLen {
			need = sealPt + recHdrLen
		} else {
			need = pHdr.segSize
		}
	} else {
		if exactStop < headerLen || exactStop > pHdr.segSize {
			return 0, 0, 0, refutedf("wal: corrupt active end %d in segment %q", exactStop, p)
		}
		sealPt = exactStop
		need = exactStop
	}
	var fhBuf [recHdrLen]byte
	var fh []byte
	var valid int
	var chain, recCount uint64
	if onRecordSpan != nil && (specEOF || int64(sn) >= min(need, int64(replayChunk))) {
		onRecordSpan(sealPt - headerLen)
	}

	if specEOF || int64(sn) >= need {
		if sealed && int64(sn) > sealPt {
			fh = fhBuf[:copy(fhBuf[:], spec[sealPt:min(int64(sn), need)])]
		}
		scanEnd := max(min(int64(sn), sealPt), headerLen)
		var serr error
		valid, chain, recCount, serr = scan(spec[headerLen:scanEnd], uint64(seq), 0, pHdr.rootSeed, ciph,
			onAppend, onFloor, onTombstone, onSeal, onInstall)
		if bufScratch != nil {
			if cap(spec) <= maxRetainedScanBuf {
				*bufScratch = spec[:0]
			} else {
				*bufScratch = nil
			}
		}
		if serr != nil {
			return 0, 0, 0, wrapRefutation(serr)
		}
		if int64(headerLen)+int64(valid) != sealPt {
			if sealed {
				return 0, 0, 0, refutedf("wal: corrupt record in sealed segment %q: chain stops at %d, sealed at %d", p, headerLen+valid, sealPt)
			}
			return 0, 0, 0, refutedf("wal: corrupt record in active segment %q: chain stops at %d, expected %d", p, headerLen+valid, sealPt)
		}
	} else {
		targetValid := sealPt - headerLen
		fileOff := int64(sn)
		rem0 := copy(spec, spec[headerLen:min(int64(sn), need)])
		work := spec[:rem0]
		var base int64
		var recSeq uint64
		chain = pHdr.rootSeed
		eof := false
		for base < targetValid {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					if bufScratch != nil && cap(work) > maxRetainedScanBuf {
						*bufScratch = nil
					}
					return 0, 0, 0, err
				}
			}
			availRec := int(min(int64(len(work)), targetValid-base))
			offBase := base
			var adj func(appendRec, int64, uint64, uint64) error
			if onAppend != nil {
				adj = func(r appendRec, o int64, sd, rseq uint64) error {
					return onAppend(r, offBase+o, sd, rseq)
				}
			}
			v, sd, nextSeq, serr := scan(work[:availRec], uint64(seq), recSeq, chain, ciph,
				adj, onFloor, onTombstone, onSeal, onInstall)
			if serr != nil {
				if bufScratch != nil && cap(work) > maxRetainedScanBuf {
					*bufScratch = nil
				}
				return 0, 0, 0, wrapRefutation(serr)
			}
			chain = sd
			recSeq = nextSeq
			base += int64(v)
			rem := copy(work, work[v:])
			work = work[:rem]
			if base == targetValid {
				break
			}
			availRem := min(int64(len(work)), targetValid-base)
			if availRem >= recHdrLen {
				plen := int64(binary.LittleEndian.Uint32(work))
				if plen == 0 || recHdrLen+plen > targetValid-base || availRem >= recHdrLen+plen {
					if bufScratch != nil && cap(work) > maxRetainedScanBuf {
						*bufScratch = nil
					}
					if sealed {
						return 0, 0, 0, refutedf("wal: corrupt record in sealed segment %q: chain stops at %d, sealed at %d", p, headerLen+base, sealPt)
					}
					return 0, 0, 0, refutedf("wal: corrupt record in active segment %q: chain stops at %d, expected %d", p, headerLen+base, sealPt)
				}
			}
			if eof {
				if bufScratch != nil && cap(work) > maxRetainedScanBuf {
					*bufScratch = nil
				}
				if sealed {
					return 0, 0, 0, refutedf("wal: corrupt record in sealed segment %q: chain stops at %d, sealed at %d", p, headerLen+base, sealPt)
				}
				return 0, 0, 0, refutedf("wal: corrupt record in active segment %q: chain stops at %d, expected %d", p, headerLen+base, sealPt)
			}
			want := int(min(need-fileOff, int64(replayChunk)))
			start := len(work)
			if spare := cap(work) - start; spare >= int(replayChunk)/2 && spare < want {
				want = spare
			}
			if cap(work)-start < want {
				newCap := max(cap(work)*2, start+want)
				grown := make([]byte, start+want, newCap)
				copy(grown, work)
				work = grown
			} else {
				work = work[:start+want]
			}
			got, rerr := readAtFull(sf, work[start:start+want], fileOff)
			work = work[:start+got]
			fileOff += int64(got)
			if rerr != nil {
				if bufScratch != nil && cap(work) > maxRetainedScanBuf {
					*bufScratch = nil
				}
				return 0, 0, 0, rerr
			}
			if got < want || fileOff >= need {
				eof = true
			}
		}
		if sealed && len(work) > 0 {
			fh = fhBuf[:copy(fhBuf[:], work[:min(len(work), recHdrLen)])]
		}
		if bufScratch != nil {
			if cap(work) <= maxRetainedScanBuf {
				*bufScratch = work[:0]
			} else {
				*bufScratch = nil
			}
		}
		valid = int(base)
		recCount = recSeq
	}
	if sealed {
		regressed, rerr := stampRegressed(ctx, sf, sealPt, chain, fh, bufScratch)
		if rerr != nil {
			return 0, 0, 0, rerr
		}
		if regressed {
			return 0, 0, 0, refutedf("wal: sealed segment %q carries verifying records past its seal point %d", p, sealPt)
		}
	}
	return valid, chain, recCount, nil
}

// scanSealed reads and verifies one sealed segment — speculative read,
// header judgment, stamp-bounded scan, exact-stop check, stamp-
// regression probe — buffering its folds. fill says whether entry
// payloads are retained (detached) for the cache, while without it only
// index/epoch metadata survives the scan buffer.
func scanSealed(ctx context.Context, fs FS, p string, seq int, maxSize int64, ciph *xaesCipher, fill bool, cacheBytes, admitLimit int64, payChunkCap int, bufScratch *[]byte, sc *segScan) *segScan {
	if sc == nil {
		sc = &segScan{}
	}
	var payArena *cacheSlab
	var recordSpan int64
	sizedFromSample := false
	pushOp := func(op segOp, curOff int64) {
		if !sizedFromSample && len(sc.ops) == 64 && recordSpan > curOff && curOff > 0 {
			sizedFromSample = true
			avg := max(curOff/64, 24)
			est := int(min(recordSpan/avg+64, 1<<20))
			if est > cap(sc.ops) {
				grown := make([]segOp, len(sc.ops), est)
				copy(grown, sc.ops)
				sc.ops = grown
			}
		}
		sc.ops = append(sc.ops, op)
	}
	valid, chain, recCount, err := walkSegmentPrefixHint(ctx, fs, p, seq, maxSize, 0, true, ciph, bufScratch,
		func(span int64) { recordSpan = span },
		func(r appendRec, off int64, seed, recSeq uint64) error {
			// Detach from the scan buffer: payloads survive only for batches
			// admitted by the tail cache, whereas non-cached segments and
			// oversized batches retain only index bounds and final epoch
			// (avoiding both entry-slice and payload allocations during Open).
			op := segOp{
				kind:    'a',
				stream:  r.stream,
				hasCell: r.hasCell,
				auxIdx:  -1,
				off:     off,
				seed:    seed,
				recSeq:  recSeq,
			}
			if r.hasCell {
				op.auxIdx = int32(len(sc.cells))
				sc.cells = append(sc.cells, replayCell{cell: r.cell, rev: r.rev})
			}
			if len(r.ents) > 0 {
				op.hasEnts = true
				op.loIdx = r.ents[0].Index
				last := r.ents[len(r.ents)-1]
				op.hiIdx = last.Index
				op.lastEpoch = last.Epoch
				canSlice := int64(len(sc.entsSlab))+int64(len(r.ents)) <= math.MaxInt32
				doDetach := fill && admitLimit > 0 && canSlice && batchCacheCost(r.ents, cacheBytes) <= admitLimit
				if fill && !doDetach {
					op.skipCache = true
				}
				if doDetach {
					base := len(sc.entsSlab)
					sc.entsSlab = append(sc.entsSlab, r.ents...)
					ents := sc.entsSlab[base:len(sc.entsSlab):len(sc.entsSlab)]
					sc.slabsSlab = packDetachedPayloads(ents, sc.slabsSlab, &payArena, payChunkCap)
					op.entStart = int32(base)
					op.entLen = int32(len(ents))
				}
			}
			pushOp(op, off)
			return nil
		},
		func(c floorRec) error {
			meta := append(make([]byte, 0, len(c.meta)), c.meta...)
			idx := int32(len(sc.metas))
			sc.metas = append(sc.metas, meta)
			pushOp(segOp{kind: 'f', stream: c.stream, auxIdx: idx, seed: c.index, recSeq: c.epoch}, 0)
			return nil
		},
		func(stream uint64) error {
			pushOp(segOp{kind: 't', auxIdx: -1, stream: stream}, 0)
			return nil
		},
		func(stream uint64) error {
			pushOp(segOp{kind: 's', auxIdx: -1, stream: stream}, 0)
			return nil
		},
		func(r installRec) error {
			meta := append(make([]byte, 0, len(r.meta)), r.meta...)
			idx := int32(len(sc.metas))
			sc.metas = append(sc.metas, meta)
			pushOp(segOp{kind: 'i', stream: r.stream, auxIdx: idx, seed: r.index, recSeq: r.epoch}, 0)
			return nil
		})
	if err != nil {
		sc.err = err
		return sc
	}
	sc.valid = valid
	sc.chain = chain
	sc.recCount = recCount
	return sc
}

func foldReplayAppendMeta(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, fill bool, cacheBytes, admitLimit int64,
	stream uint64, hasEnts bool, loIdx, hiIdx, lastEpoch uint64, ents []Entry, slabs []*cacheSlab, skipCache bool,
	hasCell bool, cell Cell, rev uint64, off int64, seed, recSeq uint64) {
	if hasEnts {
		loc := recLoc{
			seg: seq, off: headerLen + off, seed: seed, recSeq: recSeq,
		}
		if fill {
			skip := skipCache
			if slabs == nil && (admitLimit <= 0 || batchCacheCost(ents, cacheBytes) > admitLimit) {
				skip = true
			}
			if skip {
				ix.noteAppendMeta(stream, loIdx, hiIdx, lastEpoch, loc, true)
			} else if slabs != nil {
				ix.noteAppendPreDetached(stream, ents, slabs, loc)
			} else {
				ix.commitAppend(stream, ents, loc, nil, 0)
			}
		} else {
			ix.noteAppendMeta(stream, loIdx, hiIdx, lastEpoch, loc, false)
		}
	}
	if hasCell {
		cur, had := cellsRS[stream]
		if !had || rev > cur.rev {
			cellsRS[stream] = replayCell{cell: cell, rev: rev}
		}
	}
	var touch writeTouch
	touch.stream = stream
	if hasEnts {
		touch.lastIdx = hiIdx
	}
	if hasCell {
		touch.hasCell = true
		touch.cellRev = rev
	}
	if touch.lastIdx > 0 || touch.hasCell {
		applyCoreTouch(meta, &s.stream(stream).cur, touch)
	}
}

func foldReplayStreamingAppend(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, fill bool, cacheBytes, admitLimit int64, r appendRec, off int64, seed, recSeq uint64) {
	var hasEnts bool
	var loIdx, hiIdx, lastEpoch uint64
	if len(r.ents) > 0 {
		hasEnts = true
		loIdx = r.ents[0].Index
		last := r.ents[len(r.ents)-1]
		hiIdx = last.Index
		lastEpoch = last.Epoch
	}
	foldReplayAppendMeta(s, ix, cellsRS, meta, seq, fill, cacheBytes, admitLimit,
		r.stream, hasEnts, loIdx, hiIdx, lastEpoch, r.ents, nil, false,
		r.hasCell, r.cell, r.rev, off, seed, recSeq)
}

func foldReplayFloor(s *segments, ix *index, meta *segMeta, stream, index, epoch uint64, floorMeta []byte) {
	ix.noteFloor(stream, index, epoch, floorMeta)
	applyCoreTouch(meta, &s.stream(stream).cur, writeTouch{stream: stream, floorIdx: index})
}

func foldReplayTombstone(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, stream uint64) {
	ix.removeStream(stream, seq)
	delete(cellsRS, stream)
	st := s.stream(stream)
	*st = streamState{}
	applyCoreTouch(meta, &st.cur, writeTouch{stream: stream, tombstone: true})
}

func foldReplaySeal(s *segments, ix *index, meta *segMeta, stream uint64) {
	ix.noteSeal(stream)
	applyCoreTouch(meta, &s.stream(stream).cur, writeTouch{stream: stream, seal: true})
}

func foldReplayInstall(s *segments, ix *index, meta *segMeta, stream, index, epoch uint64, installMeta []byte) {
	ix.noteInstall(stream, index, epoch, installMeta)
	applyCoreTouch(meta, &s.stream(stream).cur, writeTouch{stream: stream, floorIdx: index})
}

// applyOp folds one buffered record from a parallel sealed scan into replay
// state — byte for byte the fold live writes and streaming replay perform.
func applyOp(s *segments, ix *index, cellsRS map[uint64]replayCell, meta *segMeta, seq int, fill bool, cacheBytes, admitLimit int64, sc *segScan, op segOp) {
	switch op.kind {
	case 'a':
		var (
			ents  []Entry
			slabs []*cacheSlab
			rc    replayCell
		)
		if op.entLen > 0 {
			start := int(op.entStart)
			end := start + int(op.entLen)
			ents = sc.entsSlab[start:end]
			slabs = sc.slabsSlab[start:end]
		}
		if op.hasCell {
			rc = sc.cells[op.auxIdx]
		}
		foldReplayAppendMeta(s, ix, cellsRS, meta, seq, fill, cacheBytes, admitLimit,
			op.stream, op.hasEnts, op.loIdx, op.hiIdx, op.lastEpoch, ents, slabs, op.skipCache,
			op.hasCell, rc.cell, rc.rev, op.off, op.seed, op.recSeq)
	case 'f':
		foldReplayFloor(s, ix, meta, op.stream, op.seed, op.recSeq, sc.metas[op.auxIdx])
	case 't':
		foldReplayTombstone(s, ix, cellsRS, meta, seq, op.stream)
	case 's':
		foldReplaySeal(s, ix, meta, op.stream)
	case 'i':
		foldReplayInstall(s, ix, meta, op.stream, op.seed, op.recSeq, sc.metas[op.auxIdx])
	}
}

type adoptedFinal struct {
	path     string
	seq      int
	meta     *segMeta
	valid    int
	chain    uint64
	recCount uint64
}

func probeExactPoolSize(fsys FS, path string, wantSize int64) (ok, exists bool, err error) {
	pf, oerr := fsys.OpenRead(path)
	if oerr != nil {
		if errors.Is(oerr, fs.ErrNotExist) {
			return false, false, nil
		}
		return false, false, oerr
	}
	defer func() { _ = pf.Close() }()
	var b [1]byte
	n1, rerr := readAtFull(pf, b[:], wantSize-1)
	if rerr != nil {
		return false, true, rerr
	}
	if n1 != 1 {
		return false, true, nil
	}
	if wantSize < math.MaxInt64 {
		n2, rerr2 := readAtFull(pf, b[:], wantSize)
		if rerr2 != nil {
			return false, true, rerr2
		}
		if n2 != 0 {
			return false, true, nil
		}
	}
	return true, true, nil
}

// replay scans and folds existing segments in s.dir into s, ix, and cellsRS.
// Direct child entry names are enumerated literally once through s.dirf
// (locked for Open, read-only and closed immediately after listing for Inspect);
// any listing error fails replay before acting on partial names. When readOnly
// is true (Inspect), replay performs only that read-only OpenDir/ReadNames/Close
// listing and OpenRead operations — never removing residue files, opening
// segment write handles, writing adoption marks, sealing segments, or syncing
// directory handles. On Open (!readOnly), all directory and segment mutations
// (stale-spare removal, final-residue discard, colliding/unusable/excess .pool
// cleanup, and final-segment adoption or no-room seal) are deferred until after
// all segment headers, physical sizes, chains, payloads, provider contiguity,
// SegmentSize matching, and sequence bounds have passed validation.
func (s *segments) replay(ctx context.Context, ix *index, cacheBytes, requestedSegSize int64, hasKey bool, keyVal [xaesKeySize]byte, readOnly bool) (cellsRS map[uint64]replayCell, adopted, cipherEstablished, tornTail bool, err error) {
	defer clear(keyVal[:])
	if err := ctx.Err(); err != nil {
		return nil, false, false, false, err
	}
	names, err := s.dirf.ReadNames()
	if readOnly {
		cerr := s.dirf.Close()
		s.dirf = nil
		if err == nil && cerr != nil {
			err = cerr
		}
	}
	if err != nil {
		return nil, false, false, false, err
	}
	var pool, paths, spares []string
	for _, name := range names {
		if !isValidDirEntryNameForOS(name, runtime.GOOS) {
			return nil, false, false, false, fmt.Errorf("wal: invalid directory entry name %q", name)
		}
		switch {
		case strings.HasSuffix(name, ".pool"):
			pool = append(pool, filepath.Join(s.dir, name))
		case strings.HasSuffix(name, ".seg"):
			paths = append(paths, filepath.Join(s.dir, name))
		case strings.HasSuffix(name, ".spare"):
			spares = append(spares, filepath.Join(s.dir, name))
		}
	}
	sort.Strings(pool)
	// The seq watermark MUST cover pool origins, not just .seg files: a
	// crash after the crash-residue discard durably removes the highest
	// .seg before its replacement exists, and a pool file renamed back
	// onto its own old seq would reuse its old epoch.
	poolSeqs := make([]int, len(pool))
	prevPoolSeq := 0
	for i, pp := range pool {
		pseq, perr := parseCanonicalSeqFile(pp, ".pool")
		if perr != nil || pseq <= prevPoolSeq {
			return nil, false, false, false, refutedf("wal: bad pool name %q", pp)
		}
		prevPoolSeq = pseq
		poolSeqs[i] = pseq
		if pseq > s.seq {
			s.seq = pseq
		}
	}

	sort.Strings(paths)

	// Seq parse and watermark first: canonical %016d.seg refusals are
	// deterministic, sort order matches strictly ascending seq order,
	// and the recycled-pool watermark covers every segment.
	seqs := make([]int, len(paths))
	for i, p := range paths {
		seq, serr := parseCanonicalSeqFile(p, ".seg")
		if serr != nil || (i > 0 && seq <= seqs[i-1]) {
			return nil, false, false, false, refutedf("wal: bad segment name %q", p)
		}
		seqs[i] = seq
		if seq > s.seq {
			s.seq = seq
		}
	}

	cellsRS = map[uint64]replayCell{}
	var (
		hasSurvivor        bool
		diskSegSize        int64
		finalResiduePath   string
		finalAdopt         *adoptedFinal
		lastSealedChain    uint64
		lastSealedRecCount uint64
	)

	// Sealed segments scan in parallel — every chain is independently
	// seeded by its header's (chain_seed, epoch), so verification needs
	// nothing from its neighbors and workers only read and buffer.
	// Establish store identity (diskSegSize and cipher) from paths[0]
	// first so fillFrom and worker buffers size against diskSegSize.
	nSealed := max(len(paths)-1, 0)
	if nSealed > 0 {
		sf0, oerr := s.fs.OpenRead(paths[0])
		if oerr != nil {
			return nil, false, false, false, oerr
		}
		var hdr0 [headerLen]byte
		hn0, rerr := readAtFull(sf0, hdr0[:], 0)
		if rerr != nil {
			_ = sf0.Close()
			return nil, false, false, false, rerr
		}
		pHdr0, cls0, badVer0 := classifySegmentHeader(hdr0[:hn0], seqs[0])
		switch cls0 {
		case headerUnknownVersion:
			_ = sf0.Close()
			return nil, false, false, false, refutedf("wal: segment %q carries unknown format version %d", paths[0], badVer0)
		case headerResidueOrBad:
			_ = sf0.Close()
			return nil, false, false, false, refutedf("wal: bad header in sealed segment %q", paths[0])
		case headerBadSegmentSize:
			_ = sf0.Close()
			return nil, false, false, false, refutedf("wal: corrupt segment size %d in sealed segment %q", pHdr0.segRaw, paths[0])
		}
		if pHdr0.segSize < math.MaxInt64 {
			var over0 [1]byte
			on0, oerr0 := readAtFull(sf0, over0[:], pHdr0.segSize)
			if oerr0 != nil {
				_ = sf0.Close()
				return nil, false, false, false, oerr0
			}
			if on0 > 0 {
				_ = sf0.Close()
				return nil, false, false, false, refutedf("wal: segment %q exceeds declared segment size %d", paths[0], pHdr0.segSize)
			}
		}
		_ = sf0.Close()
		ciph, cerr := establishCipherFromHeader(hdr0[:], hasKey, keyVal, paths[0])
		if cerr != nil {
			return nil, false, false, false, cerr
		}
		if !pHdr0.encrypted && !pHdr0.zeroIDs {
			return nil, false, false, false, refutedf("wal: bad header in sealed segment %q", paths[0])
		}
		s.cipher = ciph
		ix.cipher = ciph
		cipherEstablished = true
		diskSegSize = pHdr0.segSize
		s.maxSize = diskSegSize
		hasSurvivor = true
	}

	// Replay-time cache fill, bounded to the tail the budget can keep:
	// when nSealed == 0, at most one segment exists and always sits inside
	// the tail window; when nSealed > 0, s.maxSize is already diskSegSize
	// and one header peek excludes a final residue segment from occupying
	// a tail slot.
	fillFrom := 0
	if cacheBytes > 0 && nSealed > 0 {
		survivors := len(paths)
		n := len(paths)
		if pf, perr := s.fs.OpenRead(paths[n-1]); perr == nil {
			var hdr [headerLen]byte
			hn, _ := readAtFull(pf, hdr[:], 0)
			_ = pf.Close()
			pHdr, cls, _ := classifySegmentHeader(hdr[:hn], seqs[n-1])
			if cls == headerResidueOrBad || (cls == headerOK && s.cipher == nil && !pHdr.encrypted && !pHdr.zeroIDs) {
				survivors--
			}
		}
		fillFrom = survivors - int(min(cacheBytes/s.maxSize, int64(survivors))) - 1
	}

	admitLimit := cacheAdmitLimit(cacheBytes)
	payChunkCap := streamSlabChunkCap(cacheBytes)
	var singleSealedBuf []byte
	var scanBufPool sync.Pool
	if nSealed == 1 {
		// Single sealed segment: stream verified records directly into replay
		// state without spawning worker goroutines or buffering intermediate
		// segOps, reusing singleSealedBuf for the final segment below.
		fill0 := cacheBytes > 0 && 0 >= fillFrom
		meta0 := newSegMeta(seqs[0], paths[0])
		valid0, chain0, recCount0, werr := walkSegmentPrefix(ctx, s.fs, paths[0], seqs[0], s.maxSize, 0, true, s.cipher, &singleSealedBuf,
			func(r appendRec, off int64, seed, recSeq uint64) error {
				foldReplayStreamingAppend(s, ix, cellsRS, meta0, seqs[0], fill0, cacheBytes, admitLimit, r, off, seed, recSeq)
				return nil
			},
			func(c floorRec) error {
				foldReplayFloor(s, ix, meta0, c.stream, c.index, c.epoch, c.meta)
				return nil
			},
			func(stream uint64) error {
				foldReplayTombstone(s, ix, cellsRS, meta0, seqs[0], stream)
				return nil
			},
			func(stream uint64) error {
				foldReplaySeal(s, ix, meta0, stream)
				return nil
			},
			func(r installRec) error {
				foldReplayInstall(s, ix, meta0, r.stream, r.index, r.epoch, r.meta)
				return nil
			})
		if werr != nil {
			return nil, false, false, false, werr
		}
		meta0.size = int64(headerLen + valid0)
		s.liveBytes.Add(meta0.size)
		s.sealed = append(s.sealed, meta0)
		lastSealedChain = chain0
		lastSealedRecCount = recCount0
	} else if nSealed > 1 {
		scans := make([]*segScan, nSealed)
		done := make([]chan struct{}, nSealed)
		for i := range done {
			done[i] = make(chan struct{})
		}
		workers := max(runtime.GOMAXPROCS(0), 1)
		if byBytes := int(maxReplayBufferBytes / s.maxSize); byBytes < workers {
			workers = max(byBytes, 1)
		}
		window := make(chan struct{}, workers)
		var wg sync.WaitGroup
		defer wg.Wait()
		cancel := make(chan struct{})
		defer close(cancel)
		bufCap := int(replayChunk)
		if s.maxSize < int64(replayChunk) {
			bufCap = int(s.maxSize + 1)
		}
		scanBufPool.New = func() any {
			b := make([]byte, 0, bufCap)
			return &b
		}
		var segScanPool sync.Pool
		segScanPool.New = func() any { return &segScan{} }
		wg.Add(1)
		go func() { // dispatcher: admission only, while workers write their own slot
			defer wg.Done()
			for i := 0; i < nSealed; i++ {
				select {
				case <-cancel:
					return
				case <-ctx.Done():
					return
				default:
				}
				select {
				case window <- struct{}{}:
				case <-cancel:
					return
				case <-ctx.Done():
					return
				}
				select {
				case <-cancel:
					return
				case <-ctx.Done():
					return
				default:
				}
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					defer close(done[i])
					defer func() {
						if r := recover(); r != nil {
							scans[i] = &segScan{err: refutedf("wal: segment %q replay panic: %v", paths[i], r)}
						}
					}()
					bp := scanBufPool.Get().(*[]byte)
					sc := segScanPool.Get().(*segScan)
					fillSeg := cacheBytes > 0 && i >= fillFrom
					scans[i] = scanSealed(ctx, s.fs, paths[i], seqs[i], s.maxSize, s.cipher, fillSeg, cacheBytes, admitLimit, payChunkCap, bp, sc)
					if cap(*bp) <= maxRetainedScanBuf {
						*bp = (*bp)[:0]
						scanBufPool.Put(bp)
					}
				}(i)
			}
		}()
		for i := 0; i < nSealed; i++ {
			select {
			case <-done[i]:
			case <-ctx.Done():
				return nil, false, false, false, ctx.Err()
			}
			sc := scans[i]
			if sc.err != nil {
				return nil, false, false, false, sc.err
			}
			meta := newSegMeta(seqs[i], paths[i])
			fill := cacheBytes > 0 && i >= fillFrom
			for _, op := range sc.ops {
				applyOp(s, ix, cellsRS, meta, seqs[i], fill, cacheBytes, admitLimit, sc, op)
			}
			meta.size = int64(headerLen + sc.valid)
			s.liveBytes.Add(meta.size)
			s.sealed = append(s.sealed, meta)
			if i == nSealed-1 {
				lastSealedChain = sc.chain
				lastSealedRecCount = sc.recCount
			}
			scans[i] = nil // free the ops before admitting the next worker
			if cap(sc.ops) <= 262144 && cap(sc.entsSlab) <= 65536 {
				sc.ops = sc.ops[:0] // segOp is pointer-free (noscan)
				clear(sc.entsSlab)
				sc.entsSlab = sc.entsSlab[:0]
				clear(sc.slabsSlab)
				sc.slabsSlab = sc.slabsSlab[:0]
				sc.cells = sc.cells[:0]
				clear(sc.metas)
				sc.metas = sc.metas[:0]
				sc.valid = 0
				sc.chain = 0
				sc.recCount = 0
				sc.err = nil
				segScanPool.Put(sc)
			}
			<-window
		}
	}

	// The final segment runs sequentially: scan and classify strictly
	// read-only first; any residue removal or adoption write waits until
	// whole-log validation and SegmentSize matching succeed.
	if n := len(paths); n > 0 {
		if err := ctx.Err(); err != nil {
			return nil, false, false, false, err
		}
		i, p, seq := n-1, paths[n-1], seqs[n-1]
		fillCache := cacheBytes > 0 && i >= fillFrom
		sf, err := s.fs.OpenRead(p)
		if err != nil {
			return nil, false, false, false, err
		}
		specCap := int(replayChunk)
		if hasSurvivor && diskSegSize < int64(replayChunk) {
			specCap = int(diskSegSize + 1)
		}
		var spec []byte
		if nSealed == 1 && cap(singleSealedBuf) >= specCap {
			spec = singleSealedBuf[:specCap]
		} else if nSealed > 1 {
			bp := scanBufPool.Get().(*[]byte)
			if cap(*bp) >= specCap {
				spec = (*bp)[:specCap]
			}
		}
		if spec == nil {
			spec = make([]byte, specCap)
		}
		sn, err := readAtFull(sf, spec, 0)
		if err != nil {
			_ = sf.Close()
			return nil, false, false, false, err
		}
		specEOF := sn < len(spec)
		spec = spec[:sn]
		pHdr, cls, badVer := classifySegmentHeader(spec[:min(sn, headerLen)], seq)
		switch cls {
		case headerUnknownVersion:
			_ = sf.Close()
			return nil, false, false, false, refutedf("wal: segment %q carries unknown format version %d", p, badVer)
		case headerBadSegmentSize:
			_ = sf.Close()
			return nil, false, false, false, refutedf("wal: corrupt segment size %d in final segment %q", pHdr.segRaw, p)
		case headerResidueOrBad:
			_ = sf.Close()
			tornTail = true
			finalResiduePath = p
		case headerOK:
			if hasSurvivor && pHdr.segSize != diskSegSize {
				_ = sf.Close()
				return nil, false, false, false, refutedf("wal: segment %q declares segment size %d, store has %d", p, pHdr.segSize, diskSegSize)
			}
			if int64(sn) > pHdr.segSize {
				_ = sf.Close()
				return nil, false, false, false, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
			}
			if !specEOF && int64(sn) <= pHdr.segSize && pHdr.segSize < math.MaxInt64 {
				var over [1]byte
				on, oerr := readAtFull(sf, over[:], pHdr.segSize)
				if oerr != nil {
					_ = sf.Close()
					return nil, false, false, false, oerr
				}
				if on > 0 {
					_ = sf.Close()
					return nil, false, false, false, refutedf("wal: segment %q exceeds declared segment size %d", p, pHdr.segSize)
				}
			}
			if !cipherEstablished {
				ciph, cerr := establishCipherFromHeader(spec[:headerLen], hasKey, keyVal, p)
				if cerr != nil {
					_ = sf.Close()
					return nil, false, false, false, cerr
				}
				if !pHdr.encrypted && !pHdr.zeroIDs {
					// Unencrypted store with non-zero reserved ID bytes on its
					// final segment: rotation-crash residue / final-header rot.
					_ = sf.Close()
					tornTail = true
					finalResiduePath = p
					break
				}
				s.cipher = ciph
				ix.cipher = ciph
				cipherEstablished = true
			} else {
				if verr := verifyHeaderCipher(spec[:headerLen], s.cipher, p); verr != nil {
					_ = sf.Close()
					return nil, false, false, false, verr
				}
				if !pHdr.encrypted && !pHdr.zeroIDs {
					_ = sf.Close()
					tornTail = true
					finalResiduePath = p
					break
				}
			}
			if !hasSurvivor {
				diskSegSize = pHdr.segSize
				s.maxSize = diskSegSize
				hasSurvivor = true
			}
			meta := newSegMeta(seq, p)
			var chain, recCount uint64
			var valid int
			valid, chain, recCount, tornTail, err = scanFinal(ctx, sf, uint64(seq), pHdr.rootSeed, s.cipher, spec[headerLen:], specEOF,
				func(r appendRec, off int64, seed, recSeq uint64) error {
					foldReplayStreamingAppend(s, ix, cellsRS, meta, seq, fillCache, cacheBytes, admitLimit, r, off, seed, recSeq)
					return nil
				},
				func(c floorRec) error {
					foldReplayFloor(s, ix, meta, c.stream, c.index, c.epoch, c.meta)
					return nil
				},
				func(stream uint64) error {
					foldReplayTombstone(s, ix, cellsRS, meta, seq, stream)
					return nil
				},
				func(stream uint64) error {
					foldReplaySeal(s, ix, meta, stream)
					return nil
				},
				func(r installRec) error {
					foldReplayInstall(s, ix, meta, r.stream, r.index, r.epoch, r.meta)
					return nil
				})
			_ = sf.Close()
			if err != nil {
				return nil, false, false, false, err
			}
			if int64(headerLen)+int64(valid) > pHdr.segSize {
				return nil, false, false, false, refutedf("wal: final segment %q chain stop %d exceeds segment size %d", p, headerLen+valid, pHdr.segSize)
			}
			finalAdopt = &adoptedFinal{
				path:     p,
				seq:      seq,
				meta:     meta,
				valid:    valid,
				chain:    chain,
				recCount: recCount,
			}
		}
	}

	// The contradiction judgment, after the whole replay: every
	// stream's live window must be contiguously provided.
	if err := ix.validate(); err != nil {
		return nil, false, false, false, err
	}

	if hasSurvivor {
		if requestedSegSize > 0 && requestedSegSize != diskSegSize {
			return nil, false, false, false, fmt.Errorf("%w: requested %d, store has %d", ErrSegmentSizeMismatch, requestedSegSize, diskSegSize)
		}
		s.maxSize = diskSegSize
	} else {
		if requestedSegSize > 0 {
			s.maxSize = requestedSegSize
		} else {
			s.maxSize = DefaultSegmentSize
		}
	}

	if readOnly {
		return cellsRS, false, cipherEstablished, tornTail, nil
	}
	if finalAdopt == nil && s.seq >= maxSegSeq {
		if len(s.sealed) == 0 {
			return nil, false, false, false, ErrSequenceExhausted
		}
		// Rotation to maxSegSeq crashed before persisting maxSegSeq.seg's
		// header: once finalResiduePath is unlinked below, the preceding sealed
		// segment becomes the final .seg file on disk and is adopted in place
		// so acknowledged durable records remain recoverable.
		last := s.sealed[len(s.sealed)-1]
		s.sealed = s.sealed[:len(s.sealed)-1]
		s.liveBytes.Add(-last.size)
		finalAdopt = &adoptedFinal{
			path:     last.path,
			seq:      last.seq,
			meta:     last,
			valid:    int(last.size - headerLen),
			chain:    lastSealedChain,
			recCount: lastSealedRecCount,
		}
	}

	// Validation succeeded: apply directory cleanup and adoption mutations.
	for _, sp := range spares {
		_ = s.fs.Remove(sp)
	}

	needDirSync := false
	if finalResiduePath != "" {
		if err := s.fs.Remove(finalResiduePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, false, false, false, err
		}
		needDirSync = true
	}

	if len(pool) > 0 {
		survivingSeqs := make(map[int]struct{}, len(s.sealed)+1)
		for _, sm := range s.sealed {
			survivingSeqs[sm.seq] = struct{}{}
		}
		if finalAdopt != nil {
			survivingSeqs[finalAdopt.seq] = struct{}{}
		}
		keptRev := make([]string, 0, min(len(pool), s.poolDepth))
		for k := len(pool) - 1; k >= 0; k-- {
			pp, pseq := pool[k], poolSeqs[k]
			_, collides := survivingSeqs[pseq]
			if collides || len(keptRev) >= s.poolDepth {
				if rerr := s.fs.Remove(pp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					return nil, false, false, false, rerr
				}
				needDirSync = true
				continue
			}
			sizeOK, exists, perr := probeExactPoolSize(s.fs, pp, s.maxSize)
			if perr != nil {
				return nil, false, false, false, perr
			}
			if !exists {
				continue
			}
			if !sizeOK {
				if rerr := s.fs.Remove(pp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					return nil, false, false, false, rerr
				}
				needDirSync = true
				continue
			}
			keptRev = append(keptRev, pp)
		}
		for l, r := 0, len(keptRev)-1; l < r; l, r = l+1, r-1 {
			keptRev[l], keptRev[r] = keptRev[r], keptRev[l]
		}
		s.pool = keptRev
	}

	if needDirSync {
		if derr := s.syncDir(s.dirf); derr != nil {
			return nil, false, false, false, derr
		}
	}

	if finalAdopt != nil {
		// Adoption: the final segment IS the active segment — appends resume
		// at the chain stop under the replayed chain value. Bytes above the
		// stop were never acked, and the adoption mark below makes them dead.
		wf, werr := s.fs.OpenWrite(finalAdopt.path)
		if werr != nil {
			return nil, false, false, false, werr
		}
		s.setActiveFileLocked(wf)
		s.size = int64(headerLen + finalAdopt.valid)
		s.chain = finalAdopt.chain
		s.recCount = finalAdopt.recCount
		s.active = finalAdopt.meta
		adopted = true

		var nb [8]byte
		if _, rerr := rand.Read(nb[:]); rerr != nil {
			_ = s.f.Close()
			s.setActiveFileLocked(nil)
			return nil, false, false, false, fmt.Errorf("wal: adoption nonce: %w", rerr)
		}
		markCap := controlWireLen(s.cipher != nil)
		markBuf := adoptPayload(make([]byte, recHdrLen, markCap), binary.LittleEndian.Uint64(nb[:]))
		if s.cipher != nil {
			var serr error
			markBuf, serr = s.cipher.sealRecord(markBuf[:recHdrLen], markBuf[recHdrLen:], uint64(finalAdopt.seq), s.recCount)
			if serr != nil {
				_ = s.f.Close()
				s.setActiveFileLocked(nil)
				return nil, false, false, false, serr
			}
		}
		mark, d := sealFrame(markBuf, 0, s.chain)
		if int64(len(mark)) > s.maxSize-s.size {
			if s.seq >= maxSegSeq {
				// Terminal sequence ceiling reached with fewer bytes left than
				// the shortest legal record frame: retain the verified segment
				// active and unmarked for reads, scans, scrub, and close while
				// every future write refuses rotation with ErrSequenceExhausted.
			} else {
				// No room for the mark: seal now, exactly as rotation would —
				// stamp, flush, close — and fall through to fresh provisioning,
				// ensuring the successor's dirent fsync happens strictly after
				// this flush (rotation order).
				werr := s.stampSeal()
				cerr := s.f.Close()
				s.setActiveFileLocked(nil)
				if werr == nil {
					werr = cerr
				}
				if werr != nil {
					return nil, false, false, false, werr
				}
				s.sealed = append(s.sealed, finalAdopt.meta)
				adopted = false
			}
		} else {
			if werr := s.writeBoundary(mark, s.size); werr != nil {
				_ = s.f.Close()
				s.setActiveFileLocked(nil)
				return nil, false, false, false, werr
			}
			s.size += int64(len(mark))
			s.chain = d
			s.recCount++
			s.liveBytes.Add(int64(len(mark)))
		}
		finalAdopt.meta.size = int64(headerLen + finalAdopt.valid)
		s.liveBytes.Add(finalAdopt.meta.size)
	}
	return cellsRS, adopted, cipherEstablished, tornTail, nil
}
