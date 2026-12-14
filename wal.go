package wal

// Error is the immutable sentinel error type returned by package operations.
type Error string

func (e Error) Error() string { return string(e) }

const (
	// DefaultSegmentSize is the default preallocated segment file size (64 MiB)
	// used by Open when Options.SegmentSize is 0.
	DefaultSegmentSize int64 = 64 << 20
	// MinSegmentSize is the smallest legal Options.SegmentSize (256 bytes),
	// guaranteeing every record header and single-entry or control frame fits
	// inside an empty segment with or without XAES-256-GCM encryption.
	MinSegmentSize int64 = 256
)

// Entry is one indexed element of a stream. Index is the store's ordering
// key, while Epoch and Tag are stored and served verbatim — their semantics
// belong to the consumer.
type Entry struct {
	Index   uint64
	Epoch   uint64
	Tag     byte
	Payload []byte
}

// Cell is a stream's state register: five words whose semantics belong to
// the consumer. A cell write is all-or-nothing, and the store orders cell
// writes by an internal per-stream revision.
type Cell struct {
	Words [5]uint64
}

// Class is an append's durability class.
type Class uint8

const (
	// Durable appends return only after the record is flush-covered.
	Durable Class = iota
	// Lazy appends may ride unflushed until the next durable barrier. A
	// crash may lose them (the recovered cell regresses no further than
	// the last durable cell write). Only cell-only appends may be lazy.
	Lazy
)

const (
	// ErrCompacted is returned by reads and floor-raising writes at or below a
	// stream's floor.
	ErrCompacted Error = "wal: requested index is compacted"
	// ErrUnavailable is returned by reads past a stream's last entry, and
	// by Entries on an empty stream.
	ErrUnavailable Error = "wal: requested entry is unavailable"
	// ErrSealed is returned by Append, AppendAsync, and Install on a sealed
	// stream: the stream durably refuses appends and installations until removed.
	ErrSealed Error = "wal: stream is sealed"
	// ErrClosed is returned by operational reads, writes, and Scrub against a
	// store once Close begins.
	ErrClosed Error = "wal: store is closed"
	// ErrLocked is returned by Open when another opener already holds the
	// directory's exclusive lock.
	ErrLocked Error = "wal: store is locked by another opener"
	// ErrInvalidKey is returned by Open and Inspect on an invalid
	// Options.EncryptionKey length, an encrypted/unencrypted mode mismatch, or
	// a wrong key against the store's header key commitment.
	ErrInvalidKey Error = "wal: invalid encryption key"
	// ErrRecordTooLarge is returned by Append, AppendAsync, SetFloor, and
	// Install when a record's framed byte length exceeds
	// min(SegmentSize - 80, 12 + math.MaxUint32). The refusal precedes segment
	// rotation and all state mutations and does not poison the store.
	ErrRecordTooLarge Error = "wal: record exceeds maximum segment payload size"
	// ErrSegmentSizeMismatch is returned by Open and Inspect when a non-zero
	// Options.SegmentSize disagrees with the store's persisted segment size.
	// The refusal precedes all segment, spare, and pool mutations.
	ErrSegmentSizeMismatch Error = "wal: segment size does not match store"
	// ErrSequenceExhausted is returned without poisoning when provisioning or
	// rotating to a new segment would exceed the 16-digit decimal segment
	// sequence limit.
	ErrSequenceExhausted Error = "wal: segment sequence space exhausted"
	// ErrCorrupt is wrapped by structural corruption refusals across Open,
	// Inspect, cold reads, ScanLive, and Scrub findings.
	ErrCorrupt Error = "wal: corrupt log data"
)

// StreamSummary is the read-only replayed metadata summary of one live
// (non-tombstoned) stream reported by Inspect.
type StreamSummary struct {
	Last    uint64
	Floor   uint64
	Sealed  bool
	Cell    Cell
	HasCell bool
}

// Summary is the read-only directory replay summary returned by Inspect.
type Summary struct {
	// Streams maps every live (non-tombstoned) stream ID holding entries, a
	// floor or installation, a published state cell, or an active/preemptive
	// seal to its recovered metadata summary (empty when no surviving segments
	// or live streams exist).
	Streams map[uint64]StreamSummary
	// TornTail reports whether replay ended at an uncleaned rotation-crash
	// residue segment or a non-zero chain stop in the final segment rather
	// than EOF or the zeroed-tail sentinel. On fresh, never-torn segments
	// TornTail is false after a clean Close and true iff a tail write tore.
	// Recycled or previously torn-and-adopted segments retain unzeroed bytes
	// past the chain stop by design, so TornTail is true whenever such bytes
	// sit at the stop while Streams still holds the exact authoritative
	// recovered state.
	TornTail bool
}

// Stats is the coarse accounting surface (Metrics is the full one).
// BytesWritten counts logical record bytes handed to the log, not device
// write amplification. Flushes counts the same issued file and directory
// flushes as Metrics.Flushes, including failures, on return. LiveBytes is
// logical record bytes not yet reclaimed.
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
