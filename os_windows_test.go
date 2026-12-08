//go:build windows

package wal

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

func lockExternalStoreDir(t *testing.T, dir string) func() {
	t.Helper()
	lockPath := filepath.Join(dir, "LOCK")
	lf, err := openWinFile(
		lockPath,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		t.Fatalf("open external LOCK %q: %v", lockPath, err)
	}
	if err := windows.LockFileEx(
		windows.Handle(lf.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0,
		winLockOverlapped(),
	); err != nil {
		_ = lf.Close()
		t.Fatalf("external LockFileEx(%q): %v", lockPath, err)
	}
	runtime.KeepAlive(lf)
	return func() { _ = lf.Close() }
}

func benchEvictFileCache(*os.File) error { return nil }

func benchSyncAndEvictFileCache(f *os.File) error {
	err := windows.FlushFileBuffers(windows.Handle(f.Fd()))
	runtime.KeepAlive(f)
	return err
}
