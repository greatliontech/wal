//go:build darwin || freebsd

package wal

import "os"

func benchEvictFileCache(*os.File) error { return nil }

func benchSyncAndEvictFileCache(f *os.File) error {
	return f.Sync()
}
