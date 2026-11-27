package wal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// FS is the store's filesystem seam: the CLOSED SET of externally-
// effectful operations the store performs — the seam is the operation set,
// not a general filesystem mirror, so a fault-injecting or crash-modeling
// implementation covers exactly the store's effect surface. The zero
// Options use the real filesystem. Read-path calls (OpenRead and the
// returned handles' ReadAt) are issued concurrently — by concurrent
// stream reads and by replay's parallel segment scans — and
// implementations must tolerate that; the write path stays
// store-serialized.
type FS interface {
	MkdirAll(path string) error
	// OpenDir opens a directory handle for dirent durability (Sync),
	// single-opener locking (TryLock), or directory probing (Inspect).
	OpenDir(name string) (File, error)
	// Create opens a new file O_CREATE|O_WRONLY|O_EXCL.
	Create(name string) (File, error)
	// OpenWrite opens an existing file O_WRONLY.
	OpenWrite(name string) (File, error)
	// OpenRead opens an existing file read-only (the cold read path).
	OpenRead(name string) (File, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
	Glob(pattern string) ([]string, error)
}

// File is one open handle on the seam. WriteAt must not retain or defer
// p (io.WriterAt's contract, load-bearing here): the store reuses its
// record encode buffer across writes, so an implementation that queues
// (p, off) pairs — a natural shape for a crash-modeling FS — would see
// later records' bytes under earlier offsets. Copy p if the write must
// be deferred.
type File interface {
	io.WriterAt
	io.ReaderAt
	io.Closer
	// Fallocate preallocates [0, size).
	Fallocate(size int64) error
	// Datasync is fdatasync(2) — data plus retrieval metadata, never the
	// mtime journal: fsync journals the mtime update of every write
	// (milliseconds of jbd2 per flush on ext4) while fdatasync flushes
	// data plus only the metadata needed to read it back — nothing on
	// warmed extents. Timestamps are not retrieval metadata, so
	// durability is unaffected. The segment-flush barrier.
	Datasync() error
	// Sync is fsync(2); directories only in this store (the datasync
	// distinction does not apply to directories).
	Sync() error
	// TryLock takes an advisory exclusive lock on the handle without
	// blocking, failing with an error wrapping ErrLocked if another handle
	// holds one. The store locks its directory handle at open to enforce the
	// single-opener contract (docs/specs/wal.md §3.1); the lock dies with
	// the handle, so a crashed opener never leaves the directory locked.
	TryLock() error
}

// OSFS returns the production seam implementation — the real
// filesystem. Fault-injecting and crash-modeling implementations wrap
// it, overriding exactly the operations they perturb.
func OSFS() FS { return osFS{} }

// osFS is the production seam implementation: a 1:1 passthrough.
type osFS struct{}

func (osFS) MkdirAll(path string) error { return os.MkdirAll(path, 0o755) }
func (osFS) OpenDir(name string) (File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.IsDir() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: name, Err: unix.ENOTDIR}
	}
	return osFile{f}, nil
}
func (osFS) Create(name string) (File, error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{f}, nil
}
func (osFS) OpenWrite(name string) (File, error) {
	f, err := os.OpenFile(name, os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{f}, nil
}
func (osFS) OpenRead(name string) (File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return osFile{f}, nil
}
func (osFS) Rename(oldpath, newpath string) error  { return os.Rename(oldpath, newpath) }
func (osFS) Remove(name string) error              { return os.Remove(name) }
func (osFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

type osFile struct{ *os.File }

func (f osFile) Fallocate(size int64) error { return unix.Fallocate(int(f.Fd()), 0, 0, size) }
func (f osFile) Datasync() error            { return unix.Fdatasync(int(f.Fd())) }
func (f osFile) TryLock() error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return fmt.Errorf("wal: %q: %w", f.Name(), ErrLocked)
	}
	return err
}

// ConfinedFS confines store filesystem operations strictly beneath root:
// paths strictly under root pass through to inner; OpenDir at root and its
// ancestors answers a virtual, always-durable directory handle so the
// upward directory-durability walk reads nothing at or beyond the boundary;
// and any operation at root, above root (other than that upward OpenDir
// walk), or outside root fails with os.ErrPermission (or os.ErrNotExist on
// an empty path) without touching inner. The boundary's own durability and
// every ancestor's are the deployment's contract — a test harness or an
// embedder that owns that contract elsewhere confines them deliberately.
func ConfinedFS(root string, inner FS) FS {
	return confinedFS{root: filepath.Clean(root), inner: inner}
}

type confinedFS struct {
	root  string
	inner FS
}

func (c confinedFS) strictlyUnder(p string) bool {
	rel, err := filepath.Rel(c.root, p)
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

func (c confinedFS) boundaryOrAncestor(p string) bool {
	rel, err := filepath.Rel(p, c.root)
	return err == nil && filepath.IsLocal(rel)
}

func (c confinedFS) OpenDir(name string) (File, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: "", Err: os.ErrNotExist}
	}
	p := filepath.Clean(name)
	if c.strictlyUnder(p) {
		return c.inner.OpenDir(p)
	}
	if c.boundaryOrAncestor(p) {
		return virtualDir{}, nil
	}
	return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
}

func (c confinedFS) MkdirAll(path string) error {
	if path == "" {
		return &os.PathError{Op: "mkdir", Path: "", Err: os.ErrNotExist}
	}
	p := filepath.Clean(path)
	if !c.strictlyUnder(p) {
		return &os.PathError{Op: "mkdir", Path: path, Err: os.ErrPermission}
	}
	return c.inner.MkdirAll(p)
}

func (c confinedFS) Create(name string) (File, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	p := filepath.Clean(name)
	if !c.strictlyUnder(p) {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	return c.inner.Create(p)
}

func (c confinedFS) OpenWrite(name string) (File, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	p := filepath.Clean(name)
	if !c.strictlyUnder(p) {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	return c.inner.OpenWrite(p)
}

func (c confinedFS) OpenRead(name string) (File, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	p := filepath.Clean(name)
	if !c.strictlyUnder(p) {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	return c.inner.OpenRead(p)
}

func (c confinedFS) Rename(o, n string) error {
	if o == "" || n == "" {
		return &os.LinkError{Op: "rename", Old: o, New: n, Err: os.ErrPermission}
	}
	po := filepath.Clean(o)
	pn := filepath.Clean(n)
	if !c.strictlyUnder(po) || !c.strictlyUnder(pn) {
		return &os.LinkError{Op: "rename", Old: o, New: n, Err: os.ErrPermission}
	}
	return c.inner.Rename(po, pn)
}

func (c confinedFS) Remove(name string) error {
	if name == "" {
		return &os.PathError{Op: "remove", Path: name, Err: os.ErrPermission}
	}
	p := filepath.Clean(name)
	if !c.strictlyUnder(p) {
		return &os.PathError{Op: "remove", Path: name, Err: os.ErrPermission}
	}
	return c.inner.Remove(p)
}

func rawDirPrefix(p string) string {
	i := strings.LastIndexByte(p, filepath.Separator)
	if i < 0 {
		return "."
	}
	if i == 0 {
		return string(filepath.Separator)
	}
	return p[:i]
}

func hasDotDotComponent(p string) bool {
	for _, part := range strings.Split(p, string(filepath.Separator)) {
		if part == ".." {
			return true
		}
	}
	return false
}

// globBaseDir returns the concrete directory prefix above any path component
// containing filepath.Glob metacharacters (*, ?, [, \), walking raw slash
// prefixes without calling filepath.Clean prematurely (which would lexically
// collapse wildcard segments against "..").
func globBaseDir(pattern string) string {
	d := rawDirPrefix(pattern)
	for strings.ContainsAny(d, "*?[\\") {
		parent := rawDirPrefix(d)
		if parent == d {
			break
		}
		d = parent
	}
	return d
}

func (c confinedFS) Glob(pattern string) ([]string, error) {
	if pattern == "" {
		return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
	}
	rawDir := rawDirPrefix(pattern)
	if strings.ContainsAny(rawDir, "*?[\\") && hasDotDotComponent(rawDir) {
		return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
	}
	if !c.strictlyUnder(filepath.Clean(globBaseDir(pattern))) {
		return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
	}
	p := filepath.Clean(pattern)
	if !c.strictlyUnder(filepath.Clean(globBaseDir(p))) {
		return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
	}
	return c.inner.Glob(p)
}

// virtualDir is the confined walk's out-of-root answer: sync succeeds
// without a device, nothing else is ever called on a directory handle
// above the store's own parent.
type virtualDir struct{}

func (virtualDir) WriteAt([]byte, int64) (int, error) {
	return 0, errors.New("wal: virtual directory handle")
}
func (virtualDir) ReadAt([]byte, int64) (int, error) {
	return 0, errors.New("wal: virtual directory handle")
}
func (virtualDir) Close() error          { return nil }
func (virtualDir) Fallocate(int64) error { return errors.New("wal: virtual directory handle") }
func (virtualDir) Datasync() error       { return nil }
func (virtualDir) Sync() error           { return nil }
func (virtualDir) TryLock() error        { return errors.New("wal: virtual directory handle") }

// NoSyncFS elides device flushes at the seam: Sync and Datasync
// succeed without touching the device; every other operation — the
// calls, the counters, error injection — passes through live. The
// store makes no durability claim under it; test harnesses and
// deliberately-volatile embedders only.
func NoSyncFS(inner FS) FS { return noSyncFS{inner: inner} }

type noSyncFS struct{ inner FS }

func (n noSyncFS) MkdirAll(path string) error { return n.inner.MkdirAll(path) }
func (n noSyncFS) OpenDir(name string) (File, error) {
	return wrapNoSync(n.inner.OpenDir(name))
}
func (n noSyncFS) Create(name string) (File, error) {
	return wrapNoSync(n.inner.Create(name))
}
func (n noSyncFS) OpenWrite(name string) (File, error) {
	return wrapNoSync(n.inner.OpenWrite(name))
}
func (n noSyncFS) OpenRead(name string) (File, error) {
	return wrapNoSync(n.inner.OpenRead(name))
}
func (n noSyncFS) Rename(o, nn string) error             { return n.inner.Rename(o, nn) }
func (n noSyncFS) Remove(name string) error              { return n.inner.Remove(name) }
func (n noSyncFS) Glob(pattern string) ([]string, error) { return n.inner.Glob(pattern) }

func wrapNoSync(f File, err error) (File, error) {
	if err != nil {
		return f, err
	}
	return noSyncFile{File: f}, nil
}

type noSyncFile struct{ File }

func (noSyncFile) Datasync() error { return nil }
func (noSyncFile) Sync() error     { return nil }

// pwritevMaxIov is the POSIX/Linux UIO_MAXIOV per-syscall iovec ceiling.
const pwritevMaxIov = 1024

// vectoredWriterAt is an optional internal fast path implemented by osFile on
// host Linux builds. Implementations must write all bytes across bufs starting
// at off without retaining any slice or backing array past return.
type vectoredWriterAt interface {
	writevAt(bufs [][]byte, off int64) (int, error)
}

// asVectoredWriterAt unwraps transparent seam decorators (such as noSyncFile)
// and reports whether the underlying File supports scatter-gather writes.
func asVectoredWriterAt(f File) (vectoredWriterAt, bool) {
	for {
		nf, ok := f.(noSyncFile)
		if !ok {
			vf, vok := f.(vectoredWriterAt)
			return vf, vok
		}
		f = nf.File
	}
}

// writevAtStepped drives scatter-gather positional writes across arbitrary
// slice counts and short writes without mutating caller slice headers, capping
// each call at maxIov slices and retrying unix.EINTR.
func writevAtStepped(call func(chunk [][]byte, off int64) (int, error), bufs [][]byte, off int64, maxIov int) (int, error) {
	if maxIov <= 0 {
		maxIov = pwritevMaxIov
	}
	total := 0
	idx := 0
	subOff := 0
	for idx < len(bufs) && len(bufs[idx]) == 0 {
		idx++
	}
	for idx < len(bufs) {
		take := min(len(bufs)-idx, maxIov)
		var chunk [][]byte
		if subOff == 0 {
			chunk = bufs[idx : idx+take]
		} else {
			var splitScratch [8][]byte
			if take <= len(splitScratch) {
				chunk = splitScratch[:take]
			} else {
				chunk = make([][]byte, take)
			}
			chunk[0] = bufs[idx][subOff:]
			copy(chunk[1:], bufs[idx+1:idx+take])
		}
		n, err := call(chunk, off+int64(total))
		if n > 0 {
			total += n
			rem := n
			for rem > 0 && idx < len(bufs) {
				avail := len(bufs[idx]) - subOff
				if avail == 0 {
					idx++
					subOff = 0
					continue
				}
				if rem < avail {
					subOff += rem
					rem = 0
				} else {
					rem -= avail
					idx++
					subOff = 0
				}
			}
			if rem > 0 {
				return total, io.ErrShortWrite
			}
			for idx < len(bufs) && len(bufs[idx]) == 0 {
				idx++
			}
		}
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return total, err
		}
		if n <= 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
