//go:build darwin

package wal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinSyncAndNoFullFsyncPropagation(t *testing.T) {
	for _, code := range []error{unix.ENOTSUP, unix.EOPNOTSUPP, unix.EINVAL, unix.ENOTTY} {
		if !isDarwinFullFsyncUnsupported(code) {
			t.Fatalf("expected %v to trigger darwinFsync fallback", code)
		}
	}
	for _, fatal := range []error{unix.EIO, unix.ENOSPC, unix.EBADF} {
		if isDarwinFullFsyncUnsupported(fatal) {
			t.Fatalf("expected %v not to trigger darwinFsync fallback", fatal)
		}
	}

	// Distinguish the F_FULLFSYNC branch from the noFullFsync=true fsync(2)
	// branch via the returned PathError.Op on a closed descriptor (EBADF).
	closed, err := os.CreateTemp(t.TempDir(), "darwin-sync-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	var pe *os.PathError
	if serr := darwinSync(closed, false); !errors.As(serr, &pe) || pe.Op != "fcntl(F_FULLFSYNC)" {
		t.Fatalf("darwinSync(closed, false) = %v (pe=%+v), want PathError{Op:\"fcntl(F_FULLFSYNC)\"}", serr, pe)
	}
	pe = nil
	if serr := darwinSync(closed, true); !errors.As(serr, &pe) || pe.Op != "fsync" {
		t.Fatalf("darwinSync(closed, true) = %v (pe=%+v), want PathError{Op:\"fsync\"}", serr, pe)
	}

	root := t.TempDir()
	for _, noFull := range []bool{false, true} {
		dir := filepath.Join(root, "sub")
		if noFull {
			dir = filepath.Join(root, "sub-nofull")
		}
		st, err := Open(context.Background(), dir, Options{
			SegmentSize: 4 << 10,
			NoFullFsync: noFull,
			FS:          ConfinedFS(root, OSFS()),
		})
		if err != nil {
			t.Fatalf("Open(noFullFsync=%v): %v", noFull, err)
		}
		_, ofs, _, isOS, _ := unwrapConfinedOS(st.seg.fs.(confinedFS))
		if !isOS || ofs.noFullFsync != noFull {
			_ = st.Close()
			t.Fatalf("propagated noFullFsync = %v (isOS=%v), want %v", ofs.noFullFsync, isOS, noFull)
		}
		if err := st.Append(1, []Entry{ent(1, 1, []byte("darwin"))}, nil, Durable); err != nil {
			_ = st.Close()
			t.Fatalf("Append(noFullFsync=%v): %v", noFull, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close(noFullFsync=%v): %v", noFull, err)
		}
	}
}
