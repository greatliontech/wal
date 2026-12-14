// Package wal implements a shared, multi-stream, segment-based write-ahead log.
//
// One [Store] multiplexes many independent uint64-identified record streams
// onto a single physical chain of preallocated segment files. Appends from
// different streams interleave on disk and share durability barriers
// (fdatasync), segment warming, bounded segment-pool recycling, and a
// hard-budgeted store-wide hot-tail entry cache ([Options.CacheBytes]), paying
// the cost of media flushes once per batch rather than once per stream.
//
// # Data Model
//
// Each stream is created implicitly on its first write and holds two logical
// components:
//
//   - An ordered sequence of [Entry] records indexed by contiguous ascending
//     uint64 indices in [1, math.MaxUint64). Appending at an index at or below
//     the stream's current last index performs an atomic rewind that replaces
//     all entries from that index onward.
//   - An optional five-word [Cell] register updated atomically alongside
//     entries (or alone) and ordered across crash recovery by a monotonically
//     assigned per-stream revision.
//
// Streams support prefix compaction with attached recovery metadata
// ([Store.SetFloor]), atomic snapshot installation past the current tail
// ([Store.Install]), durable write fencing ([Store.Seal]), and full removal
// with safe ID reuse ([Store.Remove]).
//
// # Durability Classes and Sync Modes
//
// [Store.Append] selects a [Class], while [Store.AppendAsync] is always durable:
//
//   - [Durable] returns (or, for [Store.AppendAsync], resolves its completion
//     channel) only after the record is covered by a successful segment data
//     flush (including a clean [Store.Close] draining accepted async appends).
//   - [Lazy] is permitted on cell-only [Store.Append] writes and rides
//     unflushed until the next durable barrier or clean [Store.Close]. Across
//     a crash, the recovered cell never regresses below the last acknowledged
//     [Durable] cell write.
//
// Two flush schedulers are available via [Options]:
//
//   - Wave mode (default, Options.Pipe == false) uses zero background
//     goroutines for synchronous appends (and starts a lightweight wave
//     completion driver on demand when [Store.AppendAsync] is used). One caller
//     leads a flush wave while concurrent callers join the next wave.
//   - Pipelined mode (Options.Pipe == true) runs a dedicated flusher goroutine
//     behind an adaptive, fixed, or eager batching window
//     (Options.SyncWindow), targeting high-fanout concurrent disk workloads.
//
// # Concurrency and Slice Ownership
//
// Write operations across different streams are fully concurrent. Write
// operations on the same stream must be serialized by the caller over each
// operation's serialized region: for [Store.AppendAsync], the serialized
// region ends as soon as AppendAsync returns its flush sequence and completion
// channel, whereas [Store.Append], [Store.SetFloor], [Store.Install],
// [Store.Seal], and [Store.Remove] span the full call. Observed same-stream
// write overlaps panic immediately rather than risking silent state divergence.
//
// All read operations ([Store.First], [Store.Last], [Store.Epoch],
// [Store.Entries], [Store.CellOf], [Store.FloorMeta], [Store.Sealed],
// [Store.Streams], [Store.ScanLive], and [Store.ReclaimBlockers]) are
// linearizable and fully concurrent with writes on the same stream and on
// other streams — including write operations invoked directly from a
// [Store.ScanLive] callback (physical reclamation of pinned segments defers
// automatically until blocking reader pins drain). Entry payloads and floor
// metadata returned by read methods are freshly detached copies owned by the
// caller, and callers may safely reuse or mutate buffers passed into write
// methods as soon as the call returns.
//
// # Encryption, Inspection, and Integrity Scrubbing
//
// Configuring [Options.EncryptionKey] with a 32-byte key encrypts every record
// payload at rest using C2SP XAES-256-GCM with 192-bit CSPRNG-rooted nonces,
// domain-separated per-record associated data, and header HMAC-SHA256 key
// commitments.
//
// [Inspect] replays a store directory strictly read-only without acquiring
// locks, mutating residue files, or issuing flushes. [Store.Scrub] (and
// [Options.ScrubEvery]) re-verifies all sealed segments and the active
// segment's written prefix online, latching the store only when corruption
// affects the active segment or a sealed segment that still durably backs live
// state. Retryable post-commit segment-reclamation rename or unlink failures do
// not fail committed writes or latch the store and are reported via
// [Store.Metrics] ([Metrics.ReclaimFailures], [Metrics.ReclaimErrorActive], and
// [Metrics.LastReclaimError]).
package wal
