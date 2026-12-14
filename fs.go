package wal

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// FS is the store's filesystem seam: the CLOSED SET of externally-
// effectful operations the store performs — the seam is the operation set,
// not a general filesystem mirror, so a fault-injecting or crash-modeling
// implementation covers exactly the store's effect surface. The zero
// Options use the real filesystem. Read-path calls (OpenRead and the
// returned handles' ReadAt) are issued concurrently — by concurrent
// stream reads and by replay's parallel segment scans — and
// implementations must tolerate that, while the write path stays
// store-serialized. Decorators wrapping another FS (such as ConfinedFS)
// may implement Unwrap() FS (and Unwrap() Dir on wrapped Dir handles) so
// confined root boundaries remain visible through outer wrappers.
type FS interface {
	MkdirAll(path string) error
	// OpenDir opens a directory handle for literal child-name enumeration
	// (ReadNames), single-opener locking (TryLock), or dirent durability (Sync).
	OpenDir(name string) (Dir, error)
	// Create opens a new file O_CREATE|O_WRONLY|O_EXCL.
	Create(name string) (File, error)
	// OpenWrite opens an existing file O_WRONLY.
	OpenWrite(name string) (File, error)
	// OpenRead opens an existing file read-only (the cold read path).
	OpenRead(name string) (File, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
}

// Dir is one open directory handle on the seam.
type Dir interface {
	io.Closer
	// ReadNames returns the direct child entry basenames in the directory
	// (excluding "." and "..") without glob pattern interpretation. Any
	// enumeration error fails the call even if partial names were read.
	// Repeated calls on an open handle return a fresh listing.
	ReadNames() ([]string, error)
	// Sync flushes directory entry mutations to stable storage.
	Sync() error
	// TryLock takes an advisory exclusive lock on the directory without
	// blocking, failing with an error wrapping ErrLocked if another handle
	// holds one. The lock dies with the handle, so a crashed opener never
	// leaves the directory locked.
	TryLock() error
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
	// Datasync flushes file data and retrieval metadata to stable storage.
	Datasync() error
	// Sync flushes file data and metadata to stable storage.
	Sync() error
	// TryLock takes an advisory exclusive lock on the file handle without
	// blocking, failing with an error wrapping ErrLocked if another handle
	// holds one. Directory single-opener locking uses Dir.TryLock.
	TryLock() error
}

// OSFS returns the production seam implementation backed by the host OS
// filesystem. Fault-injecting and crash-modeling implementations wrap it,
// overriding the operations they perturb.
func OSFS() FS { return osFS{} }

// osFS is the production seam implementation.
type osFS struct {
	noFullFsync bool
}

func applyNoFullFsync(fsys FS, noFullFsync bool) FS {
	if fsys == nil {
		return osFS{noFullFsync: noFullFsync}
	}
	if !noFullFsync {
		return fsys
	}
	switch v := fsys.(type) {
	case osFS:
		v.noFullFsync = true
		return v
	case confinedFS:
		v.inner = applyNoFullFsync(v.inner, true)
		return v
	case noSyncFS:
		v.inner = applyNoFullFsync(v.inner, true)
		return v
	default:
		return fsys
	}
}

// ConfinedFS confines store filesystem operations strictly beneath an existing,
// caller-provisioned durable root directory: paths strictly under root pass
// through to inner (using kernel-enforced os.Root symlink confinement when
// inner is OSFS or NoSyncFS(OSFS)), OpenDir at root answers a sync-only
// boundary Dir handle (flushing root itself on Sync while refusing ReadNames
// and TryLock with os.ErrPermission) so the upward directory-durability walk
// makes newly created children inside root durable without crossing above root,
// a missing root fails child operations with fs.ErrNotExist rather than
// bootstrapping root, and any operation at, above, or outside root (other than
// that root sync boundary) fails with os.ErrPermission (or os.ErrNotExist on an
// empty path) without touching inner.
//
// ConfinedFS panics if root is empty or inner is nil.
func ConfinedFS(root string, inner FS) FS {
	if root == "" {
		panic("wal: empty ConfinedFS root")
	}
	if inner == nil {
		panic("wal: nil ConfinedFS inner FS")
	}
	return confinedFS{root: filepath.Clean(root), inner: inner}
}

type confinedFS struct {
	root  string
	inner FS
}

func maybeWrapNoSync(f File, noSync bool, err error) (File, error) {
	if err != nil || !noSync {
		return f, err
	}
	return noSyncFile{File: f}, nil
}

func maybeWrapNoSyncDir(d Dir, noSync bool, err error) (Dir, error) {
	if err != nil || !noSync {
		return d, err
	}
	return noSyncDir{Dir: d}, nil
}

func isRootEscapeErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "path escapes from parent")
}

func normRootErr(op, fullPath string, err error) error {
	if err == nil {
		return nil
	}
	if isRootEscapeErr(err) {
		return &os.PathError{Op: op, Path: fullPath, Err: os.ErrPermission}
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return &os.PathError{Op: op, Path: fullPath, Err: pe.Err}
	}
	return &os.PathError{Op: op, Path: fullPath, Err: err}
}

func normRootLinkErr(op, oldPath, newPath string, err error) error {
	if err == nil {
		return nil
	}
	if isRootEscapeErr(err) {
		return &os.LinkError{Op: op, Old: oldPath, New: newPath, Err: os.ErrPermission}
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return &os.LinkError{Op: op, Old: oldPath, New: newPath, Err: le.Err}
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return &os.LinkError{Op: op, Old: oldPath, New: newPath, Err: pe.Err}
	}
	return &os.LinkError{Op: op, Old: oldPath, New: newPath, Err: err}
}

type fsUnwrapper interface {
	Unwrap() FS
}

type dirUnwrapper interface {
	Unwrap() Dir
}

func sameCleanPath(a, b string) bool {
	rel, err := filepath.Rel(a, b)
	return err == nil && rel == "."
}

func relStrictlyUnderRoot(root, p string) (string, bool) {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", false
	}
	return rel, true
}

func (c confinedFS) relStrictlyUnder(p string) (string, bool) {
	return relStrictlyUnderRoot(c.root, p)
}

func (c confinedFS) strictlyUnder(p string) bool {
	_, ok := c.relStrictlyUnder(p)
	return ok
}

// orderConfinedRoots orders cleaned ConfinedFS root paths from broadest
// (chain[0]) to narrowest (chain[len(chain)-1]), deduplicating equivalent
// paths and returning ok == false if any pair of roots is disjoint.
func orderConfinedRoots(roots []string) (chain []string, ok bool) {
	if len(roots) == 0 {
		return nil, false
	}
	if len(roots) == 1 {
		return roots, true
	}
	chain = make([]string, 0, len(roots))
	for _, r := range roots {
		placed := false
		dup := false
		insertAt := len(chain)
		for i, ex := range chain {
			if sameCleanPath(ex, r) {
				dup = true
				break
			}
			if _, rUnderEx := relStrictlyUnderRoot(ex, r); rUnderEx {
				continue
			}
			if _, exUnderR := relStrictlyUnderRoot(r, ex); exUnderR {
				if !placed {
					insertAt = i
					placed = true
				}
				continue
			}
			return nil, false
		}
		if dup {
			continue
		}
		chain = append(chain, "")
		copy(chain[insertAt+1:], chain[insertAt:])
		chain[insertAt] = r
	}
	return chain, true
}

func confinedBoundaryRoot(fsys FS) (narrowest string, hasBoundary, disjoint bool) {
	var roots []string
	for cur := fsys; cur != nil; {
		switch v := cur.(type) {
		case confinedFS:
			roots = append(roots, v.root)
			cur = v.inner
		case noSyncFS:
			cur = v.inner
		default:
			u, ok := cur.(fsUnwrapper)
			if !ok {
				cur = nil
				break
			}
			cur = u.Unwrap()
		}
	}
	if len(roots) == 0 {
		return "", false, false
	}
	chain, ok := orderConfinedRoots(roots)
	if !ok {
		return "", true, true
	}
	return chain[len(chain)-1], true, false
}

func unwrapConfinedOS(c confinedFS) (chain []string, ofs osFS, noSync, isOS, disjoint bool) {
	roots := []string{c.root}
	cur := c.inner
	for {
		switch v := cur.(type) {
		case noSyncFS:
			noSync = true
			cur = v.inner
		case confinedFS:
			roots = append(roots, v.root)
			cur = v.inner
		case osFS:
			ordered, ok := orderConfinedRoots(roots)
			if !ok {
				return nil, v, noSync, true, true
			}
			return ordered, v, noSync, true, false
		default:
			innerRoot, hasInner, innerDisjoint := confinedBoundaryRoot(cur)
			if innerDisjoint {
				return nil, osFS{}, false, false, true
			}
			if hasInner {
				roots = append(roots, innerRoot)
			}
			ordered, ok := orderConfinedRoots(roots)
			if !ok {
				return nil, osFS{}, false, false, true
			}
			return ordered, osFS{}, false, false, false
		}
	}
}

func openNestedOSRoot(chain []string) (*os.Root, error) {
	cur, err := os.OpenRoot(chain[0])
	if err != nil {
		return nil, err
	}
	for i := 1; i < len(chain); i++ {
		rel, rerr := filepath.Rel(chain[i-1], chain[i])
		if rerr != nil {
			_ = cur.Close()
			return nil, rerr
		}
		next, oerr := cur.OpenRoot(rel)
		_ = cur.Close()
		if oerr != nil {
			return nil, oerr
		}
		cur = next
	}
	return cur, nil
}

func (c confinedFS) checkChildForRoot(op, raw, effRoot string, disjoint bool) (cleanPath, rel string, err error) {
	if raw == "" {
		return "", "", &os.PathError{Op: op, Path: "", Err: os.ErrNotExist}
	}
	if disjoint {
		return "", "", &os.PathError{Op: op, Path: raw, Err: os.ErrPermission}
	}
	cleanPath = filepath.Clean(raw)
	rel, ok := relStrictlyUnderRoot(effRoot, cleanPath)
	if !ok {
		return "", "", &os.PathError{Op: op, Path: raw, Err: os.ErrPermission}
	}
	return cleanPath, rel, nil
}

func (c confinedFS) OpenDir(name string) (Dir, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: "", Err: os.ErrNotExist}
	}
	chain, ofs, noSync, isOS, disjoint := unwrapConfinedOS(c)
	if disjoint {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	effRoot := chain[len(chain)-1]
	p := filepath.Clean(name)
	if rel, ok := relStrictlyUnderRoot(effRoot, p); ok {
		if isOS {
			r, err := openNestedOSRoot(chain)
			if err != nil {
				return nil, normRootErr("open", name, err)
			}
			defer func() { _ = r.Close() }()
			d, err := ofs.openDirInRoot(r, rel, p)
			return maybeWrapNoSyncDir(d, noSync, normRootErr("open", name, err))
		}
		return c.inner.OpenDir(p)
	}
	if sameCleanPath(effRoot, p) {
		if !isOS && !sameCleanPath(c.root, effRoot) {
			return c.inner.OpenDir(p)
		}
		var (
			rd  Dir
			err error
		)
		if isOS {
			if len(chain) <= 1 {
				rd, err = ofs.OpenDir(c.root)
			} else {
				parentRoot, perr := openNestedOSRoot(chain[:len(chain)-1])
				if perr != nil {
					return nil, normRootErr("open", name, perr)
				}
				rel, rerr := filepath.Rel(chain[len(chain)-2], chain[len(chain)-1])
				if rerr != nil {
					_ = parentRoot.Close()
					return nil, normRootErr("open", name, rerr)
				}
				rd, err = ofs.openDirInRoot(parentRoot, rel, effRoot)
				_ = parentRoot.Close()
			}
			if err != nil {
				return nil, normRootErr("open", name, err)
			}
		} else {
			rd, err = c.inner.OpenDir(c.root)
			if err != nil {
				return nil, err
			}
		}
		return maybeWrapNoSyncDir(&confinedRootDir{rd: rd, rawPath: name, isOS: isOS}, isOS && noSync, nil)
	}
	return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
}

func (c confinedFS) MkdirAll(dirPath string) error {
	chain, _, _, isOS, disjoint := unwrapConfinedOS(c)
	var effRoot string
	if !disjoint {
		effRoot = chain[len(chain)-1]
	}
	p, rel, err := c.checkChildForRoot("mkdir", dirPath, effRoot, disjoint)
	if err != nil {
		return err
	}
	if isOS {
		r, err := openNestedOSRoot(chain)
		if err != nil {
			return normRootErr("mkdir", dirPath, err)
		}
		defer func() { _ = r.Close() }()
		return normRootErr("mkdir", dirPath, r.MkdirAll(rel, 0o755))
	}
	// When c.root is the narrowest boundary before a custom inner FS, probe
	// c.root first so a custom wrapper delegating to os.MkdirAll cannot
	// bootstrap a missing c.root above the boundary. When a narrower inner
	// ConfinedFS sits beneath c, delegate directly so that inner ConfinedFS
	// probes its own narrower boundary without rejecting c.root above it.
	if sameCleanPath(c.root, effRoot) {
		rd, err := c.inner.OpenDir(c.root)
		if err != nil {
			return err
		}
		_ = rd.Close()
	}
	return c.inner.MkdirAll(p)
}

func (c confinedFS) Create(name string) (File, error) {
	chain, ofs, noSync, isOS, disjoint := unwrapConfinedOS(c)
	var effRoot string
	if !disjoint {
		effRoot = chain[len(chain)-1]
	}
	p, rel, err := c.checkChildForRoot("open", name, effRoot, disjoint)
	if err != nil {
		return nil, err
	}
	if isOS {
		r, err := openNestedOSRoot(chain)
		if err != nil {
			return nil, normRootErr("open", name, err)
		}
		defer func() { _ = r.Close() }()
		f, err := ofs.createInRoot(r, rel, p)
		return maybeWrapNoSync(f, noSync, normRootErr("open", name, err))
	}
	return c.inner.Create(p)
}

func (c confinedFS) OpenWrite(name string) (File, error) {
	chain, ofs, noSync, isOS, disjoint := unwrapConfinedOS(c)
	var effRoot string
	if !disjoint {
		effRoot = chain[len(chain)-1]
	}
	p, rel, err := c.checkChildForRoot("open", name, effRoot, disjoint)
	if err != nil {
		return nil, err
	}
	if isOS {
		r, err := openNestedOSRoot(chain)
		if err != nil {
			return nil, normRootErr("open", name, err)
		}
		defer func() { _ = r.Close() }()
		f, err := ofs.openWriteInRoot(r, rel, p)
		return maybeWrapNoSync(f, noSync, normRootErr("open", name, err))
	}
	return c.inner.OpenWrite(p)
}

func (c confinedFS) OpenRead(name string) (File, error) {
	chain, ofs, noSync, isOS, disjoint := unwrapConfinedOS(c)
	var effRoot string
	if !disjoint {
		effRoot = chain[len(chain)-1]
	}
	p, rel, err := c.checkChildForRoot("open", name, effRoot, disjoint)
	if err != nil {
		return nil, err
	}
	if isOS {
		r, err := openNestedOSRoot(chain)
		if err != nil {
			return nil, normRootErr("open", name, err)
		}
		defer func() { _ = r.Close() }()
		f, err := ofs.openReadInRoot(r, rel, p)
		return maybeWrapNoSync(f, noSync, normRootErr("open", name, err))
	}
	return c.inner.OpenRead(p)
}

func (c confinedFS) Rename(o, n string) error {
	if o == "" || n == "" {
		return &os.LinkError{Op: "rename", Old: o, New: n, Err: os.ErrNotExist}
	}
	chain, _, _, isOS, disjoint := unwrapConfinedOS(c)
	if disjoint {
		return &os.LinkError{Op: "rename", Old: o, New: n, Err: os.ErrPermission}
	}
	effRoot := chain[len(chain)-1]
	po := filepath.Clean(o)
	pn := filepath.Clean(n)
	relO, okO := relStrictlyUnderRoot(effRoot, po)
	relN, okN := relStrictlyUnderRoot(effRoot, pn)
	if !okO || !okN {
		return &os.LinkError{Op: "rename", Old: o, New: n, Err: os.ErrPermission}
	}
	if isOS {
		r, err := openNestedOSRoot(chain)
		if err != nil {
			return normRootLinkErr("rename", o, n, err)
		}
		defer func() { _ = r.Close() }()
		return normRootLinkErr("rename", o, n, r.Rename(relO, relN))
	}
	return c.inner.Rename(po, pn)
}

func (c confinedFS) Remove(name string) error {
	chain, _, _, isOS, disjoint := unwrapConfinedOS(c)
	var effRoot string
	if !disjoint {
		effRoot = chain[len(chain)-1]
	}
	p, rel, err := c.checkChildForRoot("remove", name, effRoot, disjoint)
	if err != nil {
		return err
	}
	if isOS {
		r, err := openNestedOSRoot(chain)
		if err != nil {
			return normRootErr("remove", name, err)
		}
		defer func() { _ = r.Close() }()
		return normRootErr("remove", name, r.Remove(rel))
	}
	return c.inner.Remove(p)
}

func isSepForOS(b byte, goos string) bool {
	return b == '/' || (goos == "windows" && b == '\\')
}

func hasPathSepForOS(s, goos string) bool {
	for i := 0; i < len(s); i++ {
		if isSepForOS(s[i], goos) {
			return true
		}
	}
	return false
}

func isValidDirEntryNameForOS(name, goos string) bool {
	if name == "" || name == "." || name == ".." || hasPathSepForOS(name, goos) {
		return false
	}
	if goos == "windows" && strings.IndexByte(name, ':') >= 0 {
		return false
	}
	return true
}

// confinedRootDir is the sync-only Dir handle returned when opening a
// ConfinedFS root boundary itself: OpenDir validates and opens the underlying
// root directory eagerly, Sync flushes it so newly created children inside root
// become durable, Close releases the handle once, and ReadNames / TryLock fail
// with os.ErrPermission (or os.ErrClosed after Close).
type confinedRootDir struct {
	mu      sync.Mutex
	rd      Dir
	rawPath string
	isOS    bool
	closed  bool
}

func asConfinedBoundaryDir(d Dir) bool {
	for cur := d; cur != nil; {
		if _, ok := cur.(*confinedRootDir); ok {
			return true
		}
		if nd, ok := cur.(noSyncDir); ok {
			cur = nd.Dir
			continue
		}
		u, ok := cur.(dirUnwrapper)
		if !ok {
			return false
		}
		cur = u.Unwrap()
	}
	return false
}

func (d *confinedRootDir) ReadNames() ([]string, error) {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, &os.PathError{Op: "readdir", Path: d.rawPath, Err: os.ErrClosed}
	}
	return nil, &os.PathError{Op: "readdir", Path: d.rawPath, Err: os.ErrPermission}
}

func (d *confinedRootDir) TryLock() error {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return &os.PathError{Op: "lock", Path: d.rawPath, Err: os.ErrClosed}
	}
	return &os.PathError{Op: "lock", Path: d.rawPath, Err: os.ErrPermission}
}

func (d *confinedRootDir) Sync() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return &os.PathError{Op: "sync", Path: d.rawPath, Err: os.ErrClosed}
	}
	err := d.rd.Sync()
	if d.isOS {
		return normRootErr("sync", d.rawPath, err)
	}
	return err
}

func (d *confinedRootDir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return &os.PathError{Op: "close", Path: d.rawPath, Err: os.ErrClosed}
	}
	d.closed = true
	rd := d.rd
	d.rd = nil
	err := rd.Close()
	if d.isOS {
		return normRootErr("close", d.rawPath, err)
	}
	return err
}

// NoSyncFS elides device flushes at the seam: Sync and Datasync
// succeed without touching the device, while every other operation — the
// calls, the counters, error injection — passes through live. The
// store makes no durability claim under it (for test harnesses and
// deliberately-volatile embedders only).
func NoSyncFS(inner FS) FS { return noSyncFS{inner: inner} }

type noSyncFS struct{ inner FS }

func (n noSyncFS) Unwrap() FS                 { return n.inner }
func (n noSyncFS) MkdirAll(path string) error { return n.inner.MkdirAll(path) }
func (n noSyncFS) OpenDir(name string) (Dir, error) {
	return wrapNoSyncDir(n.inner.OpenDir(name))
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
func (n noSyncFS) Rename(o, nn string) error { return n.inner.Rename(o, nn) }
func (n noSyncFS) Remove(name string) error  { return n.inner.Remove(name) }

func wrapNoSync(f File, err error) (File, error) {
	if err != nil {
		return f, err
	}
	return noSyncFile{File: f}, nil
}

func wrapNoSyncDir(d Dir, err error) (Dir, error) {
	if err != nil {
		return d, err
	}
	return noSyncDir{Dir: d}, nil
}

type noSyncFile struct{ File }

func (noSyncFile) Datasync() error { return nil }
func (noSyncFile) Sync() error     { return nil }

type noSyncDir struct{ Dir }

func (d noSyncDir) Unwrap() Dir { return d.Dir }
func (noSyncDir) Sync() error   { return nil }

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
// each call at maxIov slices and retrying syscall.EINTR.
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
			if errors.Is(err, syscall.EINTR) {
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
