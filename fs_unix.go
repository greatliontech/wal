//go:build linux || darwin || freebsd

package wal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

func (ofs osFS) MkdirAll(path string) error { return os.MkdirAll(path, 0o755) }

func (ofs osFS) OpenDir(name string) (Dir, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return ofs.wrapCheckedDir(f, name)
}

func (ofs osFS) wrapCheckedDir(f *os.File, name string) (Dir, error) {
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.IsDir() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
	}
	return &osDir{f: osFile{File: f, noFullFsync: ofs.noFullFsync}}, nil
}

func (ofs osFS) Create(name string) (File, error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) OpenWrite(name string) (File, error) {
	f, err := os.OpenFile(name, os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) OpenRead(name string) (File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) Rename(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }
func (ofs osFS) Remove(name string) error             { return os.Remove(name) }

func (ofs osFS) openDirInRoot(r *os.Root, rel, fullPath string) (Dir, error) {
	f, err := r.Open(rel)
	if err != nil {
		return nil, err
	}
	return ofs.wrapCheckedDir(f, fullPath)
}

func (ofs osFS) createInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) openWriteInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.OpenFile(rel, os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) openReadInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.Open(rel)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

type osFile struct {
	*os.File
	noFullFsync bool
}

func (f osFile) TryLock() error {
	fd := int(f.Fd())
	var err error
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(f.File)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return fmt.Errorf("wal: %q: %w", f.Name(), ErrLocked)
	}
	return err
}

type osDir struct {
	mu     sync.Mutex
	f      osFile
	closed bool
}

func (d *osDir) ReadNames() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, &os.PathError{Op: "readdir", Path: d.f.Name(), Err: os.ErrClosed}
	}
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	names, err := d.f.Readdirnames(-1)
	_, _ = d.f.Seek(0, io.SeekStart)
	if err != nil {
		return nil, err
	}
	return names, nil
}

func (d *osDir) Sync() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return &os.PathError{Op: "sync", Path: d.f.Name(), Err: os.ErrClosed}
	}
	return d.f.Sync()
}

func (d *osDir) TryLock() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return &os.PathError{Op: "lock", Path: d.f.Name(), Err: os.ErrClosed}
	}
	return d.f.TryLock()
}

func (d *osDir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return &os.PathError{Op: "close", Path: d.f.Name(), Err: os.ErrClosed}
	}
	d.closed = true
	return d.f.Close()
}
