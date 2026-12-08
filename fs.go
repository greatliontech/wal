package wal

import (
	"errors"
	"io"
	iofs "io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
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
	// Datasync flushes file data and retrieval metadata to stable storage.
	Datasync() error
	// Sync flushes directory entry mutations on directory handles.
	Sync() error
	// TryLock takes an advisory exclusive lock on the handle without
	// blocking, failing with an error wrapping ErrLocked if another handle
	// holds one. The store locks its directory handle at open to enforce the
	// single-opener contract — the lock dies with the handle, so a crashed
	// opener never leaves the directory locked.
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

// ConfinedFS confines store filesystem operations strictly beneath root:
// paths strictly under root pass through to inner (using kernel-enforced
// os.Root symlink confinement when inner is OSFS or NoSyncFS(OSFS)),
// OpenDir at root and its ancestors answers a virtual, always-durable
// directory handle so the upward directory-durability walk reads nothing at
// or beyond the boundary, and any operation at root, above root (other than
// that upward OpenDir walk), or outside root fails with os.ErrPermission
// (or os.ErrNotExist on an empty path) without touching inner.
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

func unwrapOSFS(inner FS) (ofs osFS, noSync bool, isOS bool) {
	cur := inner
	for {
		nf, ok := cur.(noSyncFS)
		if !ok {
			of, okOS := cur.(osFS)
			return of, noSync, okOS
		}
		noSync = true
		cur = nf.inner
	}
}

func maybeWrapNoSync(f File, noSync bool, err error) (File, error) {
	if err != nil || !noSync {
		return f, err
	}
	return noSyncFile{File: f}, nil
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

func (c confinedFS) relStrictlyUnder(p string) (string, bool) {
	rel, err := filepath.Rel(c.root, p)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", false
	}
	return rel, true
}

func (c confinedFS) strictlyUnder(p string) bool {
	_, ok := c.relStrictlyUnder(p)
	return ok
}

func (c confinedFS) boundaryOrAncestor(p string) bool {
	rel, err := filepath.Rel(p, c.root)
	return err == nil && filepath.IsLocal(rel)
}

func (c confinedFS) checkChild(op, raw string) (cleanPath, rel string, err error) {
	if raw == "" {
		return "", "", &os.PathError{Op: op, Path: "", Err: os.ErrNotExist}
	}
	cleanPath = filepath.Clean(raw)
	rel, ok := c.relStrictlyUnder(cleanPath)
	if !ok {
		return "", "", &os.PathError{Op: op, Path: raw, Err: os.ErrPermission}
	}
	return cleanPath, rel, nil
}

func (c confinedFS) OpenDir(name string) (File, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: "", Err: os.ErrNotExist}
	}
	p := filepath.Clean(name)
	if rel, ok := c.relStrictlyUnder(p); ok {
		if ofs, noSync, isOS := unwrapOSFS(c.inner); isOS {
			r, err := os.OpenRoot(c.root)
			if err != nil {
				return nil, normRootErr("open", name, err)
			}
			defer func() { _ = r.Close() }()
			f, err := ofs.openDirInRoot(r, rel, p)
			return maybeWrapNoSync(f, noSync, normRootErr("open", name, err))
		}
		return c.inner.OpenDir(p)
	}
	if c.boundaryOrAncestor(p) {
		return virtualDir{}, nil
	}
	return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
}

func (c confinedFS) MkdirAll(dirPath string) error {
	p, rel, err := c.checkChild("mkdir", dirPath)
	if err != nil {
		return err
	}
	if _, _, isOS := unwrapOSFS(c.inner); isOS {
		r, err := os.OpenRoot(c.root)
		if errors.Is(err, os.ErrNotExist) {
			if merr := os.MkdirAll(c.root, 0o755); merr != nil {
				return normRootErr("mkdir", dirPath, merr)
			}
			r, err = os.OpenRoot(c.root)
		}
		if err != nil {
			return normRootErr("mkdir", dirPath, err)
		}
		defer func() { _ = r.Close() }()
		return normRootErr("mkdir", dirPath, r.MkdirAll(rel, 0o755))
	}
	return c.inner.MkdirAll(p)
}

func (c confinedFS) Create(name string) (File, error) {
	p, rel, err := c.checkChild("open", name)
	if err != nil {
		return nil, err
	}
	if ofs, noSync, isOS := unwrapOSFS(c.inner); isOS {
		r, err := os.OpenRoot(c.root)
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
	p, rel, err := c.checkChild("open", name)
	if err != nil {
		return nil, err
	}
	if ofs, noSync, isOS := unwrapOSFS(c.inner); isOS {
		r, err := os.OpenRoot(c.root)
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
	p, rel, err := c.checkChild("open", name)
	if err != nil {
		return nil, err
	}
	if ofs, noSync, isOS := unwrapOSFS(c.inner); isOS {
		r, err := os.OpenRoot(c.root)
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
	po := filepath.Clean(o)
	pn := filepath.Clean(n)
	relO, okO := c.relStrictlyUnder(po)
	relN, okN := c.relStrictlyUnder(pn)
	if !okO || !okN {
		return &os.LinkError{Op: "rename", Old: o, New: n, Err: os.ErrPermission}
	}
	if _, _, isOS := unwrapOSFS(c.inner); isOS {
		r, err := os.OpenRoot(c.root)
		if err != nil {
			return normRootLinkErr("rename", o, n, err)
		}
		defer func() { _ = r.Close() }()
		return normRootLinkErr("rename", o, n, r.Rename(relO, relN))
	}
	return c.inner.Rename(po, pn)
}

func (c confinedFS) Remove(name string) error {
	p, rel, err := c.checkChild("remove", name)
	if err != nil {
		return err
	}
	if _, _, isOS := unwrapOSFS(c.inner); isOS {
		r, err := os.OpenRoot(c.root)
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

func hasGlobMetaForOS(s string, goos string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '*', '?', '[':
			return true
		case '\\':
			if goos != "windows" {
				return true
			}
		}
	}
	return false
}

// parseConfinedGlob validates pattern for OS goos, returning:
//   - cleanBase: cleaned directory prefix strictly above the first wildcard
//     component (or the cleaned pattern itself when pattern has no wildcards),
//   - cleanPat: cleaned pattern safe to pass to inner.Glob / iofs.Glob,
//   - hasWild: whether pattern contains any glob metacharacters,
//   - ok: false when pattern contains ".." at or after a wildcard component.
func parseConfinedGlob(pattern, goos string) (cleanBase, cleanPat string, hasWild, ok bool) {
	vol := filepath.VolumeName(pattern)
	rest := pattern[len(vol):]
	rooted := len(rest) > 0 && isSepForOS(rest[0], goos)

	type span struct{ start, end int }
	var comps []span
	i := 0
	for i < len(rest) {
		for i < len(rest) && isSepForOS(rest[i], goos) {
			i++
		}
		if i >= len(rest) {
			break
		}
		start := i
		for i < len(rest) && !isSepForOS(rest[i], goos) {
			i++
		}
		comps = append(comps, span{start: start, end: i})
	}

	firstWild := -1
	for idx, sp := range comps {
		comp := rest[sp.start:sp.end]
		if firstWild < 0 && hasGlobMetaForOS(comp, goos) {
			firstWild = idx
		} else if firstWild >= 0 && comp == ".." {
			return "", "", true, false
		}
	}

	if firstWild < 0 {
		clean := filepath.Clean(pattern)
		return clean, clean, false, true
	}

	var rawBase string
	if firstWild == 0 {
		if rooted {
			rawBase = vol + string(filepath.Separator)
		} else if vol != "" {
			rawBase = vol + "."
		} else {
			rawBase = "."
		}
	} else {
		rawBase = vol + rest[:comps[firstWild].start]
	}
	cleanBase = filepath.Clean(rawBase)
	wildTail := rest[comps[firstWild].start:]
	cleanPat = filepath.Join(cleanBase, wildTail)
	return cleanBase, cleanPat, true, true
}

func validateSlashGlobSyntax(slashPat string) error {
	for _, part := range strings.Split(slashPat, "/") {
		if _, err := path.Match(part, ""); err != nil {
			return filepath.ErrBadPattern
		}
	}
	return nil
}

func (c confinedFS) Glob(pattern string) ([]string, error) {
	if pattern == "" {
		return nil, &os.PathError{Op: "glob", Path: "", Err: os.ErrNotExist}
	}
	cleanBase, cleanPat, hasWild, ok := parseConfinedGlob(pattern, runtime.GOOS)
	if !ok {
		return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
	}
	baseRel, okBase := c.relStrictlyUnder(cleanBase)
	if !okBase {
		return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
	}
	relPat, okPat := c.relStrictlyUnder(cleanPat)
	if !okPat {
		return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
	}

	if _, _, isOS := unwrapOSFS(c.inner); isOS {
		slashPat := filepath.ToSlash(relPat)
		if err := validateSlashGlobSyntax(slashPat); err != nil {
			return nil, err
		}
		r, err := os.OpenRoot(c.root)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, normRootErr("glob", pattern, err)
		}
		defer func() { _ = r.Close() }()

		if _, serr := r.Stat(baseRel); serr != nil {
			if isRootEscapeErr(serr) {
				return nil, &os.PathError{Op: "glob", Path: pattern, Err: os.ErrPermission}
			}
			return nil, nil
		}
		if !hasWild {
			return []string{cleanPat}, nil
		}
		matches, gerr := iofs.Glob(r.FS(), slashPat)
		if gerr != nil {
			if errors.Is(gerr, path.ErrBadPattern) {
				return nil, filepath.ErrBadPattern
			}
			return nil, normRootErr("glob", pattern, gerr)
		}
		if len(matches) == 0 {
			return nil, nil
		}
		out := make([]string, len(matches))
		for i, m := range matches {
			out[i] = filepath.Join(c.root, filepath.FromSlash(m))
		}
		return out, nil
	}
	return c.inner.Glob(cleanPat)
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
// succeed without touching the device, while every other operation — the
// calls, the counters, error injection — passes through live. The
// store makes no durability claim under it (for test harnesses and
// deliberately-volatile embedders only).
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
