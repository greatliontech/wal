//go:build windows

package wal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

func winLongPath(p string) string {
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\??\`) || strings.HasPrefix(p, `\\.\`) {
		return p
	}
	if filepath.IsAbs(p) && len(p) < 248 {
		return p
	}
	abs, err := filepath.Abs(p)
	if err != nil || len(abs) < 248 {
		return p
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:]
	}
	return `\\?\` + abs
}

func winPathPtr(p string) (*uint16, error) {
	return windows.UTF16PtrFromString(winLongPath(p))
}

func openWinFile(name string, access, createmode, attrs uint32) (*os.File, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: "", Err: os.ErrNotExist}
	}
	p16, err := winPathPtr(name)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	h, err := windows.CreateFile(p16, access, share, nil, createmode, attrs, 0)
	if err != nil {
		if err == windows.ERROR_ACCESS_DENIED {
			if fa, aerr := windows.GetFileAttributes(p16); aerr == nil && fa&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
				err = syscall.EISDIR
			}
		}
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(h), name), nil
}

func (osFS) MkdirAll(p string) error {
	if p == "" {
		return &os.PathError{Op: "mkdir", Path: "", Err: os.ErrNotExist}
	}
	return os.MkdirAll(winLongPath(p), 0o755)
}

func (osFS) OpenDir(name string) (Dir, error) {
	if name == "" {
		return nil, &os.PathError{Op: "open", Path: "", Err: os.ErrNotExist}
	}
	lp := winLongPath(name)
	r, err := os.OpenRoot(lp)
	if err != nil {
		if fi, serr := os.Stat(lp); serr == nil && !fi.IsDir() {
			return nil, &os.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
		}
		return nil, err
	}
	return &osDir{root: r, name: name}, nil
}

func (osFS) Create(name string) (File, error) {
	f, err := openWinFile(
		name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
	)
	if err != nil {
		return nil, err
	}
	return osFile{File: f}, nil
}

func (osFS) OpenWrite(name string) (File, error) {
	f, err := openWinFile(
		name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		return nil, err
	}
	return osFile{File: f}, nil
}

func (osFS) OpenRead(name string) (File, error) {
	f, err := openWinFile(
		name,
		windows.GENERIC_READ,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		return nil, err
	}
	return osFile{File: f}, nil
}

func (osFS) Rename(oldpath, newpath string) error {
	if oldpath == "" || newpath == "" {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: os.ErrNotExist}
	}
	from16, err := winPathPtr(oldpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	to16, err := winPathPtr(newpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	if err := windows.MoveFileEx(from16, to16, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}

func (osFS) Remove(name string) error {
	if name == "" {
		return &os.PathError{Op: "remove", Path: "", Err: os.ErrNotExist}
	}
	return os.Remove(winLongPath(name))
}

func (osFS) openDirInRoot(r *os.Root, rel, fullPath string) (Dir, error) {
	sub, err := r.OpenRoot(rel)
	if err != nil {
		if !isRootEscapeErr(err) {
			if fi, serr := r.Stat(rel); serr == nil && !fi.IsDir() {
				return nil, &os.PathError{Op: "open", Path: fullPath, Err: syscall.ENOTDIR}
			}
		}
		return nil, err
	}
	return &osDir{root: sub, name: fullPath}, nil
}

func (osFS) createInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f}, nil
}

func (osFS) openWriteInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.OpenFile(rel, os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f}, nil
}

func (osFS) openReadInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.Open(rel)
	if err != nil {
		return nil, err
	}
	return osFile{File: f}, nil
}

type osFile struct {
	*os.File
}

func (f osFile) Fallocate(size int64) error {
	return f.Truncate(size)
}

func (f osFile) Datasync() error {
	err := windows.FlushFileBuffers(windows.Handle(f.Fd()))
	runtime.KeepAlive(f.File)
	if err != nil {
		return &os.PathError{Op: "FlushFileBuffers", Path: f.Name(), Err: err}
	}
	return nil
}

func (f osFile) Sync() error {
	return f.Datasync()
}

func winLockOverlapped() *windows.Overlapped {
	return &windows.Overlapped{
		Offset:     0xFFFFFFFF,
		OffsetHigh: 0x7FFFFFFF,
	}
}

func lockWinHandleNonBlocking(f *os.File, reportName string) error {
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0,
		winLockOverlapped(),
	)
	runtime.KeepAlive(f)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return fmt.Errorf("wal: %q: %w", reportName, ErrLocked)
	}
	return err
}

func (f osFile) TryLock() error {
	return lockWinHandleNonBlocking(f.File, f.Name())
}

// osDir wraps a directory os.Root handle on Windows, where directory handles
// reject FlushFileBuffers and LockFileEx directly: ReadNames opens "." inside
// the root to enumerate direct children literally, Sync is a no-op once open
// (segment FlushFileBuffers commits NTFS metadata), and TryLock lazily opens
// and locks LOCK inside the directory (leaving Inspect and ancestor probes
// completely read-only).
type osDir struct {
	mu       sync.Mutex
	root     *os.Root
	name     string
	lockFile *os.File
}

func (d *osDir) ReadNames() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.root == nil {
		return nil, &os.PathError{Op: "readdir", Path: d.name, Err: os.ErrClosed}
	}
	f, err := d.root.Open(".")
	if err != nil {
		return nil, normRootErr("readdir", d.name, err)
	}
	names, rerr := f.Readdirnames(-1)
	cerr := f.Close()
	if rerr != nil {
		return nil, normRootErr("readdir", d.name, rerr)
	}
	if cerr != nil {
		return nil, normRootErr("readdir", d.name, cerr)
	}
	return names, nil
}

func (d *osDir) Sync() error {
	d.mu.Lock()
	closed := d.root == nil
	d.mu.Unlock()
	if closed {
		return &os.PathError{Op: "sync", Path: d.name, Err: os.ErrClosed}
	}
	return nil
}

func (d *osDir) TryLock() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.root == nil {
		return &os.PathError{Op: "lock", Path: d.name, Err: os.ErrClosed}
	}
	if d.lockFile != nil {
		return nil
	}
	lf, err := d.root.OpenFile("LOCK", os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return normRootErr("open", filepath.Join(d.name, "LOCK"), err)
	}
	if err := lockWinHandleNonBlocking(lf, d.name); err != nil {
		_ = lf.Close()
		return err
	}
	d.lockFile = lf
	return nil
}

func (d *osDir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.root == nil {
		return &os.PathError{Op: "close", Path: d.name, Err: os.ErrClosed}
	}
	var firstErr error
	if d.lockFile != nil {
		firstErr = d.lockFile.Close()
		d.lockFile = nil
	}
	if cerr := d.root.Close(); firstErr == nil {
		firstErr = cerr
	}
	d.root = nil
	return firstErr
}
