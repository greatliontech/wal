//go:build linux && !dst

package wal

import (
	"runtime"

	"golang.org/x/sys/unix"
)

func (f osFile) writevAt(bufs [][]byte, off int64) (int, error) {
	fd := int(f.Fd())
	n, err := writevAtStepped(func(chunk [][]byte, coff int64) (int, error) {
		return unix.Pwritev(fd, chunk, coff)
	}, bufs, off, pwritevMaxIov)
	runtime.KeepAlive(f.File)
	return n, err
}
