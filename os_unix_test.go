//go:build linux || darwin || freebsd

package wal

import (
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func lockExternalStoreDir(t *testing.T, dir string) func() {
	t.Helper()
	df, err := os.Open(dir)
	if err != nil {
		t.Fatalf("os.Open(%q): %v", dir, err)
	}
	if err := unix.Flock(int(df.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = df.Close()
		t.Fatalf("external Flock(%q): %v", dir, err)
	}
	runtime.KeepAlive(df)
	return func() { _ = df.Close() }
}
