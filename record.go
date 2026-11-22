package wal

import (
	"encoding/binary"
	"fmt"
)

// Record payloads (docs/specs/wal.md §3.4). One Append call becomes one
// record — its cell and entries are indivisible in the file — so a Ready-
// shaped batch costs exactly one write(2); durability is a separate flush
// barrier. Payload:
//
//	u8 kind
//	u64 stream
//	kind=append: u8 hasCell | (u64 w0..w4, u64 revision)? |
//	             u32 count | count x (u64 index, u64 epoch, u8 tag, u32 len, payload)
//	kind=floor:  u64 index, u64 epoch, u32 len, meta
//	kind=tombstone: (no body) — the stream is removed; records before the
//	tombstone are dead (same-stream ordering is caller-serialized; the
//	cross-stream pin-refresh writer is excluded by the refresh mutex)
//	kind=seal: (no body) — the stream refuses appends until removed
//	(REQ-wal-seal)
//	kind=install: u64 index, u64 epoch, u32 len, meta — floor raise
//	past last with attached installation metadata (REQ-wal-install)
//	kind=adopt: u64 nonce (in the stream slot; no body) — the adoption
//	mark (REQ-wal-final-tail): folds nothing, exists to diverge the
//	digest chain at a resumed life's boundary so first-life bytes
//	above the chain stop can never revalidate
//
// The floor record carries the epoch at the floor index because the entry
// holding it may live in a reclaimed segment; reads at the floor answer
// from the record.
//
// The cell carries a per-stream REVISION: replay keeps the highest
// revision rather than the last record in file order, which makes pin-
// refresh re-emission order-independent — a refresh (same revision as the
// state it copied) can never beat a concurrently-appended newer cell
// (allocated revision+1), regardless of how the two records interleave in
// the file.
const (
	kindAppend    = 1
	kindFloor     = 2
	kindTombstone = 3 // stream removed: replay drops all prior records for it
	kindSeal      = 4 // stream sealed: appends refuse until removal (REQ-wal-seal)
	kindInstall   = 5 // snapshot install: floor past last with attached metadata (REQ-wal-install)
	kindAdopt     = 6 // adoption mark: nonce-bearing chain divergence at a resumed life's boundary (REQ-wal-final-tail); no fold

	entHeaderLen            = 21 // u64 index + u64 epoch + u8 tag + u32 len
	cellBlockLen            = 48 // 5×u64 words + u64 revision
	appendPayloadHeaderLen  = 14 // u8 kind + u64 stream + u8 hasCell + u32 count
	floorPayloadHeaderLen   = 29 // u8 kind + u64 stream + u64 index + u64 epoch + u32 metaLen
	controlPayloadLen       = 9  // u8 kind + u64 stream/nonce (tombstone, seal, adopt)
	maxFrameBodyLen         = int64(1<<32 - 1)
	maxFrameWireLen         = int64(recHdrLen) + maxFrameBodyLen
)

// appendWireLen returns the exact framed wire length of an append record
// (12B frame header + optional 40B XAES overhead + append payload) and
// reports whether all u32 length fields and the total frame body fit within
// the wire format's u32 bounds (REQ-wal-record-size).
func appendWireLen(ents []Entry, hasCell, encrypted bool) (int64, bool) {
	if uint64(len(ents)) > uint64(maxFrameBodyLen) {
		return 0, false
	}
	body := int64(appendPayloadHeaderLen)
	if hasCell {
		body += cellBlockLen
	}
	if encrypted {
		body += xaesOverhead
	}
	for _, e := range ents {
		plen := int64(len(e.Payload))
		if plen > maxFrameBodyLen {
			return 0, false
		}
		step := int64(entHeaderLen) + plen
		if body > maxFrameBodyLen-step {
			return 0, false
		}
		body += step
	}
	if body > maxFrameBodyLen {
		return 0, false
	}
	return int64(recHdrLen) + body, true
}

// floorWireLen returns the exact framed wire length of a floor or install
// record (12B frame header + optional 40B XAES overhead + 29B header + meta)
// and reports whether it fits within the wire format's u32 bounds.
func floorWireLen(metaLen int, encrypted bool) (int64, bool) {
	mlen := int64(metaLen)
	if mlen < 0 || mlen > maxFrameBodyLen {
		return 0, false
	}
	body := int64(floorPayloadHeaderLen) + mlen
	if encrypted {
		body += xaesOverhead
	}
	if body > maxFrameBodyLen {
		return 0, false
	}
	return int64(recHdrLen) + body, true
}

func controlWireLen(encrypted bool) int {
	n := recHdrLen + controlPayloadLen
	if encrypted {
		n += xaesOverhead
	}
	return n
}

func appendPayloadHeader(buf []byte, stream uint64, entsCount int, cell *Cell, rev uint64) []byte {
	buf = append(buf, kindAppend)
	buf = binary.LittleEndian.AppendUint64(buf, stream)
	if cell != nil {
		buf = append(buf, 1)
		for _, w := range cell.Words {
			buf = binary.LittleEndian.AppendUint64(buf, w)
		}
		buf = binary.LittleEndian.AppendUint64(buf, rev)
	} else {
		buf = append(buf, 0)
	}
	return binary.LittleEndian.AppendUint32(buf, uint32(entsCount))
}

func appendEntryHeader(buf []byte, e Entry) []byte {
	buf = binary.LittleEndian.AppendUint64(buf, e.Index)
	buf = binary.LittleEndian.AppendUint64(buf, e.Epoch)
	buf = append(buf, e.Tag)
	return binary.LittleEndian.AppendUint32(buf, uint32(len(e.Payload)))
}

func appendPayload(buf []byte, stream uint64, ents []Entry, cell *Cell, rev uint64) []byte {
	buf = appendPayloadHeader(buf, stream, len(ents), cell, rev)
	for _, e := range ents {
		buf = appendEntryHeader(buf, e)
		buf = append(buf, e.Payload...)
	}
	return buf
}

func appendHeaderOnlyLen(entsCount int, hasCell bool) int {
	n := recHdrLen + appendPayloadHeaderLen + entsCount*entHeaderLen
	if hasCell {
		n += cellBlockLen
	}
	return n
}

// buildAppendIovs formats an unencrypted append record's 12B frame header
// placeholder, append header, and per-entry 21B headers into hdrBuf, emitting
// non-empty scatter-gather slices referencing caller entry payloads directly
// without copying payload bytes.
func buildAppendIovs(hdrBuf []byte, iovs [][]byte, stream uint64, ents []Entry, cell *Cell, rev uint64) [][]byte {
	hdrBuf = append(hdrBuf[:0], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	hdrBuf = appendPayloadHeader(hdrBuf, stream, len(ents), cell, rev)
	runStart := 0
	for _, e := range ents {
		hdrBuf = appendEntryHeader(hdrBuf, e)
		if len(e.Payload) > 0 {
			iovs = append(iovs, hdrBuf[runStart:len(hdrBuf)], e.Payload)
			runStart = len(hdrBuf)
		}
	}
	if runStart < len(hdrBuf) {
		iovs = append(iovs, hdrBuf[runStart:len(hdrBuf)])
	}
	return iovs
}

func floorPayload(buf []byte, stream, index, epoch uint64, meta []byte) []byte {
	buf = append(buf, kindFloor)
	buf = binary.LittleEndian.AppendUint64(buf, stream)
	buf = binary.LittleEndian.AppendUint64(buf, index)
	buf = binary.LittleEndian.AppendUint64(buf, epoch)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(meta)))
	buf = append(buf, meta...)
	return buf
}

func installPayload(buf []byte, stream, index, epoch uint64, meta []byte) []byte {
	buf = append(buf, kindInstall)
	buf = binary.LittleEndian.AppendUint64(buf, stream)
	buf = binary.LittleEndian.AppendUint64(buf, index)
	buf = binary.LittleEndian.AppendUint64(buf, epoch)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(meta)))
	buf = append(buf, meta...)
	return buf
}

func adoptPayload(buf []byte, nonce uint64) []byte {
	buf = append(buf, kindAdopt)
	return binary.LittleEndian.AppendUint64(buf, nonce)
}

func tombstonePayload(buf []byte, stream uint64) []byte {
	buf = append(buf, kindTombstone)
	return binary.LittleEndian.AppendUint64(buf, stream)
}

func sealPayload(buf []byte, stream uint64) []byte {
	buf = append(buf, kindSeal)
	return binary.LittleEndian.AppendUint64(buf, stream)
}

// appendRec is a parsed append record. Entry payloads BORROW the parsed
// buffer — they alias it and are valid only until the callback returns.
// Consumers that keep an entry copy at their retention point (the cold
// read path's collection, replay's tail cache fill); skip-scans and
// pure index folds retain nothing, which is what keeps parsing free of
// the copy that would otherwise dominate the cold path.
type appendRec struct {
	stream    uint64
	hasCell   bool
	cell      Cell
	rev       uint64
	ents      []Entry
	skipCache bool // replay fill skipped payload detachment (batch exceeded cache admit limit)
}

// floorRec is a parsed floor record. meta BORROWS the parsed buffer
// (the appendRec rule): consumers that retain it copy at their
// retention point.
type floorRec struct {
	stream, index, epoch uint64
	meta                 []byte
}

// installRec is a parsed install record. meta BORROWS the parsed buffer
// (the appendRec rule): consumers that retain it copy at their
// retention point.
type installRec struct {
	stream, index, epoch uint64
	meta                 []byte
}

// peekAppend reports, without building entries, whether p is an entry-
// carrying append record and the contiguous index span it covers (append
// entries are contiguous ascending). The cold read path peeks every
// chain-verified record it scans past and fully parses only the target.
func peekAppend(p []byte) (stream, first uint64, count int, ok bool) {
	if len(p) < 10 || p[0] != kindAppend {
		return 0, 0, 0, false
	}
	stream = binary.LittleEndian.Uint64(p[1:])
	p = p[9:]
	switch p[0] {
	case 1: // skip the 48-byte cell block (5×u64 words + u64 revision)
		if len(p) < 1+cellBlockLen+4 {
			return 0, 0, 0, false
		}
		p = p[1+cellBlockLen:]
	case 0:
		if len(p) < 1+4 {
			return 0, 0, 0, false
		}
		p = p[1:]
	default:
		return 0, 0, 0, false
	}
	count = int(binary.LittleEndian.Uint32(p))
	if count == 0 || len(p) < 4+8 {
		return 0, 0, 0, false
	}
	first = binary.LittleEndian.Uint64(p[4:])
	if first == 0 || uint64(count) > ^uint64(0)-first {
		return 0, 0, 0, false
	}
	return stream, first, count, true
}

// parsePayloadInto dispatches one verified payload to the callbacks,
// reusing entsScratch when cap(entsScratch) >= entry count. A
// structurally malformed payload inside a verified frame — an unknown
// kind included — is corruption, never a legal end (docs/specs/wal.md
// §5.3, §3.4). Callbacks may be nil (the scrub path), in which case
// full structural validation executes without allocating entry slices.
func parsePayloadInto(p []byte, entsScratch []Entry, onAppend func(appendRec) error, onFloor func(floorRec) error, onTombstone, onSeal func(uint64) error, onInstall func(installRec) error) ([]Entry, error) {
	if len(p) < 9 {
		return entsScratch, fmt.Errorf("wal: payload too short: %d", len(p))
	}
	kind := p[0]
	stream := binary.LittleEndian.Uint64(p[1:])
	p = p[9:]
	switch kind {
	case kindAppend:
		var r appendRec
		r.stream = stream
		if len(p) < 1 {
			return entsScratch, fmt.Errorf("wal: append record truncated")
		}
		switch p[0] {
		case 0:
		case 1:
			r.hasCell = true
		default:
			return entsScratch, fmt.Errorf("wal: invalid append cell flag %d", p[0])
		}
		p = p[1:]
		if r.hasCell {
			if len(p) < cellBlockLen {
				return entsScratch, fmt.Errorf("wal: cell truncated")
			}
			for i := range r.cell.Words {
				r.cell.Words[i] = binary.LittleEndian.Uint64(p[i*8:])
			}
			r.rev = binary.LittleEndian.Uint64(p[40:])
			p = p[cellBlockLen:]
		}
		if len(p) < 4 {
			return entsScratch, fmt.Errorf("wal: entry count truncated")
		}
		n := int(binary.LittleEndian.Uint32(p))
		p = p[4:]
		if n > len(p)/entHeaderLen {
			return entsScratch, fmt.Errorf("wal: entry header truncated")
		}
		if onAppend != nil {
			if cap(entsScratch) >= n {
				r.ents = entsScratch[:0]
			} else {
				r.ents = make([]Entry, 0, n)
			}
		}
		var prevIdx uint64
		for i := 0; i < n; i++ {
			if len(p) < entHeaderLen {
				clear(r.ents)
				return entsScratch, fmt.Errorf("wal: entry header truncated")
			}
			idx := binary.LittleEndian.Uint64(p)
			if i == 0 {
				if idx == 0 || idx == ^uint64(0) {
					return entsScratch, fmt.Errorf("wal: entry index %d out of range", idx)
				}
			} else if idx != prevIdx+1 || idx == ^uint64(0) {
				clear(r.ents)
				return entsScratch, fmt.Errorf("wal: non-contiguous or out-of-range entry index %d after %d", idx, prevIdx)
			}
			prevIdx = idx
			dlen := int(binary.LittleEndian.Uint32(p[17:]))
			if len(p)-entHeaderLen < dlen {
				clear(r.ents)
				return entsScratch, fmt.Errorf("wal: entry payload truncated")
			}
			if onAppend != nil {
				e := Entry{
					Index: idx,
					Epoch: binary.LittleEndian.Uint64(p[8:]),
					Tag:   p[16],
				}
				if dlen > 0 {
					e.Payload = p[entHeaderLen : entHeaderLen+dlen : entHeaderLen+dlen] // borrowed: see appendRec
				}
				r.ents = append(r.ents, e)
			}
			p = p[entHeaderLen+dlen:]
		}
		if len(p) != 0 {
			clear(r.ents)
			return entsScratch, fmt.Errorf("wal: append record carries %d stray bytes", len(p))
		}
		if onAppend == nil {
			return entsScratch, nil
		}
		err := onAppend(r)
		clear(r.ents)
		return r.ents[:0], err
	case kindTombstone:
		if len(p) != 0 {
			return entsScratch, fmt.Errorf("wal: tombstone record carries %d stray bytes", len(p))
		}
		if onTombstone == nil {
			return entsScratch, nil
		}
		return entsScratch, onTombstone(stream)
	case kindSeal:
		if len(p) != 0 {
			return entsScratch, fmt.Errorf("wal: seal record carries %d stray bytes", len(p))
		}
		if onSeal == nil {
			return entsScratch, nil
		}
		return entsScratch, onSeal(stream)
	case kindAdopt:
		// The u64 in the stream slot is the nonce; it did its work in
		// the frame digest and folds nothing.
		if len(p) != 0 {
			return entsScratch, fmt.Errorf("wal: adoption mark carries %d stray bytes", len(p))
		}
		return entsScratch, nil
	case kindFloor:
		if len(p) < 20 {
			return entsScratch, fmt.Errorf("wal: floor record truncated")
		}
		idx := binary.LittleEndian.Uint64(p)
		if idx == 0 || idx == ^uint64(0) {
			return entsScratch, fmt.Errorf("wal: floor record index %d out of range", idx)
		}
		mlen := int(binary.LittleEndian.Uint32(p[16:]))
		if len(p)-20 != mlen {
			return entsScratch, fmt.Errorf("wal: floor metadata length %d, have %d bytes", mlen, len(p)-20)
		}
		if onFloor == nil {
			return entsScratch, nil
		}
		return entsScratch, onFloor(floorRec{
			stream: stream,
			index:  idx,
			epoch:  binary.LittleEndian.Uint64(p[8:]),
			meta:   p[20 : 20+mlen : 20+mlen],
		})
	case kindInstall:
		if len(p) < 20 {
			return entsScratch, fmt.Errorf("wal: install record truncated")
		}
		idx := binary.LittleEndian.Uint64(p)
		if idx == 0 || idx == ^uint64(0) {
			return entsScratch, fmt.Errorf("wal: install record index %d out of range", idx)
		}
		mlen := int(binary.LittleEndian.Uint32(p[16:]))
		if len(p)-20 != mlen {
			return entsScratch, fmt.Errorf("wal: install metadata length %d, have %d bytes", mlen, len(p)-20)
		}
		if onInstall == nil {
			return entsScratch, nil
		}
		return entsScratch, onInstall(installRec{
			stream: stream,
			index:  idx,
			epoch:  binary.LittleEndian.Uint64(p[8:]),
			meta:   p[20 : 20+mlen : 20+mlen],
		})
	default:
		return entsScratch, fmt.Errorf("wal: unknown record kind %d", kind)
	}
}
