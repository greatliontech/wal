// Package wal is a shared, multi-stream, segment-based write-ahead log:
// one store serves many independent record streams from one physical log,
// so appends from all streams interleave in shared segment files and share
// flush barriers — durability is paid per batch, not per stream. The
// contract is docs/specs/wal.md; this package is its implementation and
// carries the mechanism rationale the spec deliberately does not.
//
// Mechanism, in brief: segments are preallocated to a fixed size and
// zero-filled at birth (fdatasync then never journals a size change, and
// flushing written extents is measurably cheaper than unwritten ones);
// reclaimed segments recycle through a bounded pool instead of being
// created fresh; each record carries an XXH3-64 digest seeded by the
// previous record's digest, rooted at the segment's epoch, so a recycled
// file's previous life is unreadable by construction and a torn tail stops
// the chain deterministically — recovery never truncates. Reads serve a
// byte-bounded cache of the hot tail; everything else cold-reads from the
// segments through provider ranges (write-time fold: every append cuts the
// ranges it supersedes, so a cold scan meets exactly one record per
// index). Durability runs in one of two modes: a group-commit wave led by
// an appender, or a dedicated flusher goroutine issuing fdatasyncs
// back-to-back behind an adaptive batching window.
//
// Alternatives rejected: io_uring submission stays out until measured
// curves justify it (the synchronous pwrite+fdatasync pair is not the
// bottleneck at any measured regime; the benchmark suite is the
// re-measure trigger). Backend pluggability stays out by design — the
// store's seam is the filesystem (fs.go), not a storage interface; a
// swappable backend would invite capability the format's guarantees
// cannot follow through.
package wal

import "errors"

// Entry is one indexed element of a stream. Index is the store's ordering
// key; Epoch and Tag are stored and served verbatim — their semantics
// belong to the consumer.
type Entry struct {
	Index   uint64
	Epoch   uint64
	Tag     byte
	Payload []byte
}

// Cell is a stream's state register: five words whose semantics belong to
// the consumer. A cell write is all-or-nothing, and the store orders cell
// writes by an internal per-stream revision (docs/specs/wal.md §4.3).
type Cell struct {
	Words [5]uint64
}

// Class is an append's durability class.
type Class uint8

const (
	// Durable appends return only after the record is flush-covered.
	Durable Class = iota
	// Lazy appends may ride unflushed until the next durable barrier; a
	// crash may lose them (the recovered cell regresses no further than
	// the last durable cell write). Only cell-only appends may be lazy.
	Lazy
)

var (
	// ErrCompacted is returned by reads at or below a stream's floor.
	ErrCompacted = errors.New("wal: requested index is compacted")
	// ErrUnavailable is returned by reads past a stream's last entry, and
	// by Entries on an empty stream.
	ErrUnavailable = errors.New("wal: requested entry is unavailable")
	// ErrSealed is returned by Append on a sealed stream (REQ-wal-seal): the
	// stream durably refuses appends until it is removed.
	ErrSealed = errors.New("wal: stream is sealed")
	// ErrClosed is returned by writes against a store Close has released
	// (REQ-wal-close): a released store refuses loudly, never undefined.
	ErrClosed = errors.New("wal: store is closed")
	// ErrLocked is returned by Open when another opener already holds the
	// directory's exclusive lock (REQ-wal-single-opener).
	ErrLocked = errors.New("wal: store is locked by another opener")
	// ErrInvalidKey is returned by Open and Inspect on an encrypted/unencrypted
	// mode mismatch or a wrong Options.EncryptionKey against the store's header
	// key commitment (REQ-wal-encryption), distinguished from corruption.
	ErrInvalidKey = errors.New("wal: invalid encryption key")
	// ErrRecordTooLarge is returned by Append, AppendAsync, SetFloor, and
	// Install when a record's framed byte length exceeds
	// min(SegmentSize - 64, 12 + math.MaxUint32) (REQ-wal-record-size).
	// The refusal precedes segment rotation and all state mutations and
	// does not poison the store.
	ErrRecordTooLarge = errors.New("wal: record exceeds maximum segment payload size")
)

// StreamSummary is the read-only replayed metadata summary of one live
// (non-tombstoned) stream reported by Inspect (docs/specs/wal.md §5.1,
// REQ-wal-inspect).
type StreamSummary struct {
	Last    uint64
	Floor   uint64
	Sealed  bool
	Cell    Cell
	HasCell bool
}

// Summary is the read-only directory replay summary returned by Inspect
// (docs/specs/wal.md §5.1, REQ-wal-inspect).
type Summary struct {
	// Streams maps every live (non-tombstoned) stream ID holding entries, a
	// floor or installation, a published state cell, or an active/preemptive
	// seal to its recovered metadata summary (empty when no surviving segments
	// or live streams exist).
	Streams map[uint64]StreamSummary
	// TornTail reports whether replay ended at an uncleaned rotation-crash
	// residue segment or a non-zero chain stop in the final segment rather
	// than EOF or the zeroed-tail sentinel. On fresh, never-torn segments
	// TornTail is false after a clean Close and true iff a tail write tore;
	// recycled or previously torn-and-adopted segments retain unzeroed bytes
	// past the chain stop by design (REQ-wal-prealloc, REQ-wal-chain,
	// REQ-wal-final-tail), so TornTail is true whenever such bytes sit at the
	// stop while Streams still holds the exact authoritative recovered state.
	TornTail bool
}

// Stats is the coarse accounting surface (Metrics is the full one).
// BytesWritten counts logical record bytes handed to the log, not device
// write amplification; Flushes counts physical flush syscalls issued;
// LiveBytes is logical record bytes not yet reclaimed.
type Stats struct {
	Flushes      int64
	BytesWritten int64
	LiveBytes    int64
}

// entStoredSize is an entry's persisted footprint — the maxBytes
// accounting unit for Entries reads and the cache charge: the fixed
// per-entry header in the append record plus the payload.
func entStoredSize(e Entry) int64 {
	return entHeaderLen + int64(len(e.Payload))
}
