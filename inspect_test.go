package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	iofs "io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"pgregory.net/rapid"
)

// strictReadOnlyFS wraps an FS and fails the test if any mutating, locking,
// preallocation, or flush operation is invoked. Inspect must operate
// exclusively via a read-only OpenDir (ReadNames + Close only) and OpenRead
// (+ ReadAt/Close on opened segment files).
type strictReadOnlyFS struct {
	inner FS
	t     testing.TB
}

func (s strictReadOnlyFS) Unwrap() FS { return s.inner }

func (s strictReadOnlyFS) forbid(op string) error {
	s.t.Errorf("Inspect invoked forbidden FS operation %s", op)
	return iofs.ErrPermission
}

func (s strictReadOnlyFS) MkdirAll(string) error          { return s.forbid("MkdirAll") }
func (s strictReadOnlyFS) Create(string) (File, error)    { return nil, s.forbid("Create") }
func (s strictReadOnlyFS) OpenWrite(string) (File, error) { return nil, s.forbid("OpenWrite") }
func (s strictReadOnlyFS) Rename(string, string) error    { return s.forbid("Rename") }
func (s strictReadOnlyFS) Remove(string) error            { return s.forbid("Remove") }
func (s strictReadOnlyFS) OpenDir(name string) (Dir, error) {
	d, err := s.inner.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return strictReadOnlyDir{Dir: d, t: s.t}, nil
}
func (s strictReadOnlyFS) OpenRead(name string) (File, error) {
	f, err := s.inner.OpenRead(name)
	if err != nil {
		return nil, err
	}
	return strictReadOnlyFile{File: f, t: s.t}, nil
}

type strictReadOnlyDir struct {
	Dir
	t testing.TB
}

func (d strictReadOnlyDir) Unwrap() Dir { return d.Dir }

func (d strictReadOnlyDir) forbid(op string) error {
	d.t.Errorf("Inspect invoked forbidden Dir operation %s", op)
	return iofs.ErrPermission
}

func (d strictReadOnlyDir) Sync() error    { return d.forbid("Sync") }
func (d strictReadOnlyDir) TryLock() error { return d.forbid("TryLock") }

type strictReadOnlyFile struct {
	File
	t testing.TB
}

func (f strictReadOnlyFile) forbid(op string) error {
	f.t.Errorf("Inspect invoked forbidden File operation %s", op)
	return iofs.ErrPermission
}

func (f strictReadOnlyFile) WriteAt([]byte, int64) (int, error) { return 0, f.forbid("WriteAt") }
func (f strictReadOnlyFile) Fallocate(int64) error              { return f.forbid("Fallocate") }
func (f strictReadOnlyFile) Datasync() error                    { return f.forbid("Datasync") }
func (f strictReadOnlyFile) Sync() error                        { return f.forbid("Sync") }
func (f strictReadOnlyFile) TryLock() error                     { return f.forbid("TryLock") }

// forbidAllFS fails the test if any FS method is called, proving ConfinedFS
// blocks out-of-root/boundary requests without touching inner.
type forbidAllFS struct {
	t testing.TB
}

func (f forbidAllFS) fail(op, path string) error {
	f.t.Errorf("ConfinedFS leaked %s(%q) to inner FS", op, path)
	return iofs.ErrPermission
}

func (f forbidAllFS) MkdirAll(p string) error          { return f.fail("MkdirAll", p) }
func (f forbidAllFS) OpenDir(p string) (Dir, error)    { return nil, f.fail("OpenDir", p) }
func (f forbidAllFS) Create(p string) (File, error)    { return nil, f.fail("Create", p) }
func (f forbidAllFS) OpenWrite(p string) (File, error) { return nil, f.fail("OpenWrite", p) }
func (f forbidAllFS) OpenRead(p string) (File, error)  { return nil, f.fail("OpenRead", p) }
func (f forbidAllFS) Rename(o, n string) error         { return f.fail("Rename", o+"->"+n) }
func (f forbidAllFS) Remove(p string) error            { return f.fail("Remove", p) }

func snapshotDirBytes(t testing.TB, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	snap := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", e.Name(), err)
		}
		snap[e.Name()] = b
	}
	return snap
}

func assertDirBytesUnchanged(t testing.TB, dir string, want map[string][]byte) {
	t.Helper()
	got := snapshotDirBytes(t, dir)
	if len(got) != len(want) {
		t.Fatalf("dir file count changed: got %d want %d", len(got), len(want))
	}
	for name, wb := range want {
		gb, ok := got[name]
		if !ok {
			t.Fatalf("file %q vanished during Inspect", name)
		}
		if !bytes.Equal(gb, wb) {
			t.Fatalf("file %q mutated during Inspect (len %d -> %d)", name, len(wb), len(gb))
		}
	}
}

func summaryFromStore(t testing.TB, st *Store) map[uint64]StreamSummary {
	t.Helper()
	ids, err := st.Streams()
	if err != nil {
		t.Fatalf("st.Streams: %v", err)
	}
	out := make(map[uint64]StreamSummary, len(ids))
	for _, id := range ids {
		last, err := st.Last(id)
		if err != nil {
			t.Fatalf("Last(%d): %v", id, err)
		}
		first, err := st.First(id)
		if err != nil {
			t.Fatalf("First(%d): %v", id, err)
		}
		sealed, err := st.Sealed(id)
		if err != nil {
			t.Fatalf("Sealed(%d): %v", id, err)
		}
		cell, hasCell, err := st.CellOf(id)
		if err != nil {
			t.Fatalf("CellOf(%d): %v", id, err)
		}
		out[id] = StreamSummary{
			Last:    last,
			Floor:   first - 1,
			Sealed:  sealed,
			Cell:    cell,
			HasCell: hasCell,
		}
	}
	return out
}

func chmodReadOnlyTree(t testing.TB, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if err := os.Chmod(p, 0o444); err != nil {
			t.Fatalf("chmod 0444 %q: %v", p, err)
		}
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod 0555 %q: %v", dir, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o755)
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				_ = os.Chmod(filepath.Join(dir, e.Name()), 0o644)
			}
		}
	})
}

func copyDirContents(t testing.TB, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", src, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			t.Fatalf("WriteFile(%q): %v", e.Name(), err)
		}
	}
}

// TestErrLockedAndConcurrentInspect verifies that Open returns errors wrapping
// ErrLocked when another Store or external flock holds the directory lock,
// while Inspect succeeds concurrently without lock contention or mutation.
func TestErrLockedAndConcurrentInspect(t *testing.T) {
	dir := testStoreDir(t)
	opts := testOptions(Options{SegmentSize: 4 << 10})
	st, err := Open(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = st.Close()
		}
	}()

	if err := st.Append(1, []Entry{ent(1, 3, []byte("hello")), ent(2, 3, []byte("world"))}, cellOf(3, 1, 2), Durable); err != nil {
		t.Fatalf("Append: %v", err)
	}

	// Contending Open on the same directory fails deterministically with ErrLocked.
	if st2, err := Open(context.Background(), dir, opts); !errors.Is(err, ErrLocked) {
		if st2 != nil {
			_ = st2.Close()
		}
		t.Fatalf("second Open err = %v, want ErrLocked", err)
	}

	// Inspect succeeds while st holds LOCK_EX and uses zero write/lock syscalls.
	sum, err := Inspect(context.Background(), dir, Options{FS: strictReadOnlyFS{inner: OSFS(), t: t}})
	if err != nil {
		t.Fatalf("Inspect while locked: %v", err)
	}
	want := summaryFromStore(t, st)
	if !reflect.DeepEqual(sum.Streams, want) {
		t.Fatalf("Inspect Streams = %+v, want %+v", sum.Streams, want)
	}
	if sum.TornTail {
		t.Fatalf("Inspect TornTail = true on clean flushed segment, want false")
	}

	// First opener remains healthy after Inspect and refused second Open.
	if err := st.Append(1, []Entry{ent(3, 3, []byte("after"))}, nil, Durable); err != nil {
		t.Fatalf("Append after contention: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	closed = true

	// External advisory exclusive lock on dir also maps to ErrLocked at Open, while Inspect succeeds.
	unlockExternal := lockExternalStoreDir(t, dir)
	defer unlockExternal()
	if st3, err := Open(context.Background(), dir, opts); !errors.Is(err, ErrLocked) {
		if st3 != nil {
			_ = st3.Close()
		}
		t.Fatalf("Open against external lock err = %v, want ErrLocked", err)
	}
	sum2, err := Inspect(context.Background(), dir, Options{})
	if err != nil {
		t.Fatalf("Inspect against external flock: %v", err)
	}
	if got := sum2.Streams[1]; got.Last != 3 || got.Floor != 0 || !got.HasCell || got.Cell != *cellOf(3, 1, 2) {
		t.Fatalf("Inspect stream 1 = %+v", got)
	}
}

// TestInspectMissingEmptyAndValidation covers missing directories, empty
// read-only directories, SegmentSize validation, and initialized zero-entry stores.
func TestInspectMissingEmptyAndValidation(t *testing.T) {
	base := testStoreDir(t)
	missing := filepath.Join(base, "does-not-exist")

	for _, tc := range []struct {
		name string
		dir  string
		opts Options
	}{
		{name: "missing-default-fs", dir: missing, opts: Options{}},
		{name: "missing-strict-ro-fs", dir: missing, opts: Options{FS: strictReadOnlyFS{inner: OSFS(), t: t}}},
		{name: "missing-confined-fs", dir: missing, opts: Options{FS: ConfinedFS(base, OSFS())}},
		{name: "missing-nosync-confined-fs", dir: missing, opts: Options{FS: NoSyncFS(ConfinedFS(base, OSFS()))}},
		{name: "missing-strict-ro-confined-fs", dir: missing, opts: Options{FS: strictReadOnlyFS{inner: NoSyncFS(ConfinedFS(base, OSFS())), t: t}}},
		{name: "empty-path", dir: "", opts: Options{FS: strictReadOnlyFS{inner: OSFS(), t: t}}},
		{name: "empty-path-wrapped-confined", dir: "", opts: Options{FS: strictReadOnlyFS{inner: testFS(), t: t}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Inspect(context.Background(), tc.dir, tc.opts)
			if !errors.Is(err, iofs.ErrNotExist) {
				t.Fatalf("Inspect(%q) err = %v, want fs.ErrNotExist", tc.dir, err)
			}
			if tc.dir != "" {
				if _, statErr := os.Stat(tc.dir); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("Inspect created missing directory %q (stat err = %v)", tc.dir, statErr)
				}
			}
		})
	}

	// ConfinedFS must reject at-root, ancestor, and out-of-root paths without
	// invoking inner (even when wrapped inside NoSyncFS or strictReadOnlyFS).
	forbidInner := forbidAllFS{t: t}
	for _, wrap := range []struct {
		name string
		fs   FS
	}{
		{name: "bare", fs: ConfinedFS("/jail", forbidInner)},
		{name: "nosync", fs: NoSyncFS(ConfinedFS("/jail", forbidInner))},
		{name: "strict-ro-nosync", fs: strictReadOnlyFS{inner: NoSyncFS(ConfinedFS("/jail", forbidInner)), t: t}},
	} {
		for _, badDir := range []string{"/jail", "/", "/etc", "/etc/passwd", "/jail2/wal", "relative/wal"} {
			if _, err := Inspect(context.Background(), badDir, Options{FS: wrap.fs}); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("Inspect(%q) on %s ConfinedFS err = %v, want os.ErrPermission", badDir, wrap.name, err)
			}
		}
	}
	for _, badDir := range []string{"/jail", "/", "/etc", "/etc/passwd", "/jail2/wal", "relative/wal"} {
		if stBad, err := Open(context.Background(), badDir, Options{SegmentSize: 1024, FS: ConfinedFS("/jail", forbidInner)}); !errors.Is(err, os.ErrPermission) {
			if stBad != nil {
				_ = stBad.Close()
			}
			t.Fatalf("Open(%q) on ConfinedFS err = %v, want os.ErrPermission", badDir, err)
		}
	}
	// Relative-root ConfinedFS("..", forbidInner) must reject "../.." (ancestor, not child).
	if _, err := Inspect(context.Background(), "../..", Options{FS: ConfinedFS("..", forbidInner)}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Inspect(\"../..\") on ConfinedFS(\"..\") err = %v, want os.ErrPermission", err)
	}
	// Symlink detour outside jail (lexical Clean collapses sym/.. while kernel namei
	// would otherwise follow sym -> deepOuter) must forward cleaned paths inside jail
	// and never touch deepOuter, and glob-metacharacter child directory names (such as
	// tenant[A]) are treated literally rather than matching sibling tenantA.
	sandboxParent := testStoreDir(t)
	jailRoot := filepath.Join(sandboxParent, "jail")
	tenantA := filepath.Join(jailRoot, "tenantA")
	stTenant, err := Open(context.Background(), tenantA, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("Open tenantA: %v", err)
	}
	if err := stTenant.Append(1, []Entry{ent(1, 1, []byte("secret-a"))}, nil, Durable); err != nil {
		t.Fatalf("Append tenantA: %v", err)
	}
	if err := stTenant.Close(); err != nil {
		t.Fatalf("Close tenantA: %v", err)
	}
	tenantSnap := snapshotDirBytes(t, tenantA)
	literalBracketDir := filepath.Join(jailRoot, "tenant[A]")
	if _, err := Inspect(context.Background(), literalBracketDir, Options{FS: ConfinedFS(jailRoot, OSFS())}); !errors.Is(err, iofs.ErrNotExist) {
		t.Fatalf("Inspect(absent literal jail/tenant[A]) err = %v, want fs.ErrNotExist", err)
	}
	stBracket, err := Open(context.Background(), literalBracketDir, Options{SegmentSize: 4 << 10, FS: NoSyncFS(ConfinedFS(jailRoot, OSFS()))})
	if err != nil {
		t.Fatalf("Open(literal jail/tenant[A]): %v", err)
	}
	if last, lerr := stBracket.Last(1); lerr != nil || last != 0 {
		_ = stBracket.Close()
		t.Fatalf("literal jail/tenant[A] Last(1) = (%d, %v), want (0, nil)", last, lerr)
	}
	if err := stBracket.Close(); err != nil {
		t.Fatalf("Close(literal jail/tenant[A]): %v", err)
	}
	assertDirBytesUnchanged(t, tenantA, tenantSnap)

	t.Run("symlink-detour", func(t *testing.T) {
		deepOuter := filepath.Join(sandboxParent, "outer", "d1", "d2")
		outerTargetParent := filepath.Join(sandboxParent, "outer", "d1", "jail")
		outerExistingWAL := filepath.Join(outerTargetParent, "existing")
		stOuter, err := Open(context.Background(), outerExistingWAL, testOptions(Options{SegmentSize: 4 << 10}))
		if err != nil {
			t.Fatalf("Open outerExistingWAL: %v", err)
		}
		if err := stOuter.Append(1, []Entry{ent(1, 1, []byte("outer-secret"))}, nil, Durable); err != nil {
			t.Fatalf("Append outerExistingWAL: %v", err)
		}
		if err := stOuter.Close(); err != nil {
			t.Fatalf("Close outerExistingWAL: %v", err)
		}
		if err := os.MkdirAll(deepOuter, 0o700); err != nil {
			t.Fatalf("MkdirAll deepOuter: %v", err)
		}
		symPath := filepath.Join(sandboxParent, "sym")
		if err := os.Symlink(deepOuter, symPath); err != nil {
			t.Skipf("symlink unsupported in test environment: %v", err)
		}
		// Uncleaned path: sym/../jail/existing lexically cleans to jailRoot/existing,
		// whereas uncleaned kernel traversal resolves sym -> outer/d1/d2, .. -> outer/d1,
		// landing on outer/d1/jail/existing!
		detourRead := symPath + string(filepath.Separator) + ".." + string(filepath.Separator) + "jail" + string(filepath.Separator) + "existing"
		if _, err := Inspect(context.Background(), detourRead, Options{FS: ConfinedFS(jailRoot, OSFS())}); !errors.Is(err, iofs.ErrNotExist) {
			t.Fatalf("Inspect(symlink detour %q) err = %v, want fs.ErrNotExist (must not read outerExistingWAL)", detourRead, err)
		}
		detourWrite := symPath + string(filepath.Separator) + ".." + string(filepath.Separator) + "jail" + string(filepath.Separator) + "created"
		stDetour, err := Open(context.Background(), detourWrite, Options{SegmentSize: 4 << 10, FS: NoSyncFS(ConfinedFS(jailRoot, OSFS()))})
		if err != nil {
			t.Fatalf("Open(detourWrite): %v", err)
		}
		if err := stDetour.Close(); err != nil {
			t.Fatalf("Close(detourWrite): %v", err)
		}
		if _, err := os.Stat(filepath.Join(outerTargetParent, "created")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open(symlink detour) escaped jail and created %s (err=%v)", filepath.Join(outerTargetParent, "created"), err)
		}
		if _, err := os.Stat(filepath.Join(jailRoot, "created")); err != nil {
			t.Fatalf("expected cleaned path inside jailRoot to exist: %v", err)
		}
	})

	// Regular .seg file path passed to OpenDir / Inspect must fail with ENOTDIR,
	// never silently return an empty Summary{}.
	regStoreDir := testStoreDir(t)
	stReg, err := Open(context.Background(), regStoreDir, testOptions(Options{SegmentSize: 4 << 10}))
	if err != nil {
		t.Fatalf("Open regStoreDir: %v", err)
	}
	if err := stReg.Append(1, []Entry{ent(1, 1, []byte("payload"))}, nil, Durable); err != nil {
		t.Fatalf("Append regStoreDir: %v", err)
	}
	if err := stReg.Close(); err != nil {
		t.Fatalf("Close regStoreDir: %v", err)
	}
	regSegs, err := filepath.Glob(filepath.Join(regStoreDir, "*.seg"))
	if err != nil || len(regSegs) == 0 {
		t.Fatalf("Glob regStoreDir: %v (%v)", regSegs, err)
	}
	segFilePath := regSegs[0]
	if df, derr := OSFS().OpenDir(segFilePath); !errors.Is(derr, syscall.ENOTDIR) {
		if df != nil {
			_ = df.Close()
		}
		t.Fatalf("OSFS().OpenDir(segFilePath) err = %v, want syscall.ENOTDIR", derr)
	}
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{name: "default-osfs", opts: Options{}},
		{name: "strict-ro-osfs", opts: Options{FS: strictReadOnlyFS{inner: OSFS(), t: t}}},
		{name: "confined-under-store-dir", opts: Options{FS: ConfinedFS(regStoreDir, OSFS())}},
		{name: "nosync-confined-under-store-dir", opts: Options{FS: NoSyncFS(ConfinedFS(regStoreDir, OSFS()))}},
		{name: "strict-ro-nosync-confined-under-store-dir", opts: Options{FS: strictReadOnlyFS{inner: NoSyncFS(ConfinedFS(regStoreDir, OSFS())), t: t}}},
	} {
		t.Run("regular-file-"+tc.name, func(t *testing.T) {
			_, err := Inspect(context.Background(), segFilePath, tc.opts)
			if err == nil || !errors.Is(err, syscall.ENOTDIR) {
				t.Fatalf("Inspect(%q) err = %v, want syscall.ENOTDIR", segFilePath, err)
			}
		})
	}

	// Empty and populated crashFS (simulated FS whose OpenRead rejects directory names).
	cfs := newCrashFS()
	crashSumEmpty, err := Inspect(context.Background(), "/wal", Options{FS: cfs})
	if err != nil {
		t.Fatalf("Inspect empty crashFS: %v", err)
	}
	if len(crashSumEmpty.Streams) != 0 || crashSumEmpty.TornTail {
		t.Fatalf("Inspect empty crashFS = %+v, want empty Summary", crashSumEmpty)
	}
	if cfs.opCount() != 0 {
		t.Fatalf("Inspect empty crashFS recorded %d mutating/sync events, want 0", cfs.opCount())
	}
	stCrash, err := Open(context.Background(), "/wal", Options{SegmentSize: 1024, FS: cfs})
	if err != nil {
		t.Fatalf("Open crashFS: %v", err)
	}
	if err := stCrash.Append(1, []Entry{ent(1, 2, []byte("crashfs-ok"))}, cellOf(2, 1, 9), Durable); err != nil {
		t.Fatalf("Append crashFS: %v", err)
	}
	wantCrash := summaryFromStore(t, stCrash)
	if err := stCrash.Close(); err != nil {
		t.Fatalf("Close crashFS: %v", err)
	}
	opsBefore := cfs.opCount()
	crashSumPop, err := Inspect(context.Background(), "/wal", Options{FS: strictReadOnlyFS{inner: cfs, t: t}})
	if err != nil {
		t.Fatalf("Inspect populated crashFS: %v", err)
	}
	if !reflect.DeepEqual(crashSumPop.Streams, wantCrash) || crashSumPop.TornTail {
		t.Fatalf("Inspect populated crashFS = %+v, want Streams=%+v TornTail=false", crashSumPop, wantCrash)
	}
	if cfs.opCount() != opsBefore {
		t.Fatalf("Inspect populated crashFS recorded events (%d -> %d)", opsBefore, cfs.opCount())
	}

	// Sole .seg file is rotation-crash residue (zero surviving segments, yet TornTail=true).
	for _, encKey := range [][]byte{nil, testEncKey(0x44)} {
		for _, versionZero := range []bool{false, true} {
			resDir := testStoreDir(t)
			raw := make([]byte, 4<<10)
			if versionZero {
				binary.LittleEndian.PutUint64(raw[0:8], segMagic)
			}
			if err := os.WriteFile(filepath.Join(resDir, "0000000000000001.seg"), raw, 0o644); err != nil {
				t.Fatal(err)
			}
			openCopy := testStoreDir(t)
			copyDirContents(t, resDir, openCopy)
			before := snapshotDirBytes(t, resDir)
			chmodReadOnlyTree(t, resDir)

			gotRes, err := Inspect(context.Background(), resDir, Options{
				EncryptionKey: encKey,
				FS:            strictReadOnlyFS{inner: OSFS(), t: t},
			})
			if err != nil {
				t.Fatalf("Inspect sole-residue segment (enc=%v, v0=%v): %v", encKey != nil, versionZero, err)
			}
			if len(gotRes.Streams) != 0 || !gotRes.TornTail {
				t.Fatalf("Inspect sole-residue segment = %+v, want empty Streams and TornTail=true", gotRes)
			}
			assertDirBytesUnchanged(t, resDir, before)

			stRes, err := Open(context.Background(), openCopy, testOptions(Options{SegmentSize: 4 << 10, EncryptionKey: encKey}))
			if err != nil {
				t.Fatalf("Open sole-residue copy: %v", err)
			}
			ids, err := stRes.Streams()
			_ = stRes.Close()
			if err != nil || len(ids) != 0 {
				t.Fatalf("Open sole-residue Streams = (%v, %v), want empty", ids, err)
			}
		}
	}

	for _, badSz := range []int64{-1, 1, headerLen} {
		if _, err := Inspect(context.Background(), base, Options{SegmentSize: badSz}); err == nil || !strings.Contains(err.Error(), "SegmentSize") {
			t.Fatalf("Inspect(SegmentSize=%d) err = %v, want SegmentSize validation error", badSz, err)
		}
	}

	// Existing 0555 empty directory with 0 segments returns empty Summary.
	emptyDir := filepath.Join(base, "empty-ro")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	chmodReadOnlyTree(t, emptyDir)
	sum, err := Inspect(context.Background(), emptyDir, Options{FS: strictReadOnlyFS{inner: OSFS(), t: t}})
	if err != nil {
		t.Fatalf("Inspect empty 0555 dir: %v", err)
	}
	if len(sum.Streams) != 0 || sum.TornTail {
		t.Fatalf("Inspect empty dir = %+v, want empty Summary", sum)
	}

	// Initialized store with 0 records on 0444/0555 permissions (encrypted + unencrypted).
	for _, encKey := range [][]byte{nil, testEncKey(0x33)} {
		initDir := testStoreDir(t)
		st, err := Open(context.Background(), initDir, testOptions(Options{SegmentSize: 4 << 10, EncryptionKey: encKey}))
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		before := snapshotDirBytes(t, initDir)
		chmodReadOnlyTree(t, initDir)

		got, err := Inspect(context.Background(), initDir, Options{
			EncryptionKey: encKey,
			FS:            strictReadOnlyFS{inner: OSFS(), t: t},
		})
		if err != nil {
			t.Fatalf("Inspect initialized empty store: %v", err)
		}
		if len(got.Streams) != 0 || got.TornTail {
			t.Fatalf("Inspect initialized empty store = %+v, want empty Summary", got)
		}
		if encKey != nil {
			if _, err := Inspect(context.Background(), initDir, Options{FS: strictReadOnlyFS{inner: OSFS(), t: t}}); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Inspect encrypted empty store without key = %v, want ErrInvalidKey", err)
			}
		}
		assertDirBytesUnchanged(t, initDir, before)
	}
}

// TestInspectStreamLifecycleReadOnlyMatrix exercises all stream operations
// across multiple rotated segments (unencrypted and encrypted), freezes the
// directory to 0555 and files to 0444, and verifies zero-mutation exact parity
// with Store read methods.
func TestInspectStreamLifecycleReadOnlyMatrix(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{name: "unencrypted", key: nil},
		{name: "encrypted", key: testEncKey(0x7a)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			opts := testOptions(Options{
				SegmentSize:   1024,
				Prewarm:       true,
				EncryptionKey: tc.key,
			})
			st, err := Open(context.Background(), dir, opts)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			// Stream 1: multi-segment appends, shrinking rewind, floor raise, cell updates.
			for i := uint64(1); i <= 10; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 48))}, cellOf(1, i, 10), Durable); err != nil {
					t.Fatalf("s1 append %d: %v", i, err)
				}
			}
			// Shrinking rewind [6..7] replacing [6..10].
			if err := st.Append(1, []Entry{ent(6, 2, []byte("rw6")), ent(7, 2, []byte("rw7"))}, cellOf(2, 7, 99), Durable); err != nil {
				t.Fatalf("s1 rewind: %v", err)
			}
			if err := st.SetFloor(1, 4, []byte("floor-meta-1")); err != nil {
				t.Fatalf("s1 setfloor: %v", err)
			}

			// Stream 2: snapshot Install past last, no cell.
			if err := st.Install(2, 25, 4, []byte("snap-25")); err != nil {
				t.Fatalf("s2 install: %v", err)
			}

			// Stream 3: entries + Install below last + active Seal + cell.
			if err := st.Append(3, []Entry{
				ent(1, 1, []byte("a")),
				ent(2, 1, []byte("b")),
				ent(3, 1, []byte("c")),
				ent(4, 1, []byte("d")),
			}, cellOf(3, 4, 1), Durable); err != nil {
				t.Fatalf("s3 append: %v", err)
			}
			if err := st.Install(3, 2, 1, []byte("inst-below-last")); err != nil {
				t.Fatalf("s3 install below last: %v", err)
			}
			if err := st.Seal(3); err != nil {
				t.Fatalf("s3 seal: %v", err)
			}

			// Stream 4: preemptive Seal on never-written stream.
			if err := st.Seal(4); err != nil {
				t.Fatalf("s4 preemptive seal: %v", err)
			}

			// Stream 5: cell-only stream (durable + lazy flushed by Close).
			if err := st.Append(5, nil, cellOf(5, 1, 0), Durable); err != nil {
				t.Fatalf("s5 durable cell: %v", err)
			}
			if err := st.Append(5, nil, cellOf(5, 2, 88), Lazy); err != nil {
				t.Fatalf("s5 lazy cell: %v", err)
			}

			// Stream 6: populated, sealed, then tombstoned via Remove -> absent.
			if err := st.Append(6, []Entry{ent(1, 1, []byte("gone"))}, cellOf(6, 6, 6), Durable); err != nil {
				t.Fatalf("s6 append: %v", err)
			}
			if err := st.Seal(6); err != nil {
				t.Fatalf("s6 seal: %v", err)
			}
			if err := st.Remove(6); err != nil {
				t.Fatalf("s6 remove: %v", err)
			}

			// Stream 7: tombstoned and recreated under the same ID starting at index 10.
			if err := st.Append(7, []Entry{ent(1, 1, []byte("old")), ent(2, 1, []byte("old2"))}, cellOf(7, 1, 2), Durable); err != nil {
				t.Fatalf("s7 life1 append: %v", err)
			}
			if err := st.SetFloor(7, 2, []byte("old-floor")); err != nil {
				t.Fatalf("s7 life1 floor: %v", err)
			}
			if err := st.Remove(7); err != nil {
				t.Fatalf("s7 remove: %v", err)
			}
			if err := st.Install(7, 9, 5, []byte("reborn")); err != nil {
				t.Fatalf("s7 life2 install: %v", err)
			}
			if err := st.Append(7, []Entry{ent(10, 5, []byte("new10"))}, cellOf(7, 5, 10), Durable); err != nil {
				t.Fatalf("s7 life2 append: %v", err)
			}

			wantStreams := summaryFromStore(t, st)
			if err := st.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			// Leave a stale .spare file in dir to prove Inspect neither removes
			// it nor fails on 0555 directory permissions.
			if err := os.WriteFile(filepath.Join(dir, "00000099.spare"), []byte("inert"), 0o644); err != nil {
				t.Fatal(err)
			}

			// Also test clean reopen cycle (adoption mark on fresh segment) on a copy.
			reopenDir := testStoreDir(t)
			copyDirContents(t, dir, reopenDir)
			stReopen, err := Open(context.Background(), reopenDir, opts)
			if err != nil {
				t.Fatalf("reopen copy: %v", err)
			}
			if err := stReopen.Close(); err != nil {
				t.Fatalf("close reopened copy: %v", err)
			}
			reopenSum, err := Inspect(context.Background(), reopenDir, Options{
				EncryptionKey: tc.key,
				FS:            strictReadOnlyFS{inner: OSFS(), t: t},
			})
			if err != nil {
				t.Fatalf("Inspect reopened copy: %v", err)
			}
			if !reflect.DeepEqual(reopenSum.Streams, wantStreams) {
				t.Fatalf("reopened Inspect Streams = %+v, want %+v", reopenSum.Streams, wantStreams)
			}

			before := snapshotDirBytes(t, dir)
			chmodReadOnlyTree(t, dir)

			// Verify caller's EncryptionKey buffer is never zeroed or mutated.
			var callerKey []byte
			if tc.key != nil {
				callerKey = bytes.Clone(tc.key)
			}

			// Inspect with default OSFS and SegmentSize=0 on 0444/0555 tree.
			gotDefault, err := Inspect(context.Background(), dir, Options{EncryptionKey: callerKey})
			if err != nil {
				t.Fatalf("Inspect default OSFS on 0444/0555: %v", err)
			}
			if !bytes.Equal(callerKey, tc.key) {
				t.Fatal("Inspect mutated caller's Options.EncryptionKey slice")
			}
			if !reflect.DeepEqual(gotDefault.Streams, wantStreams) {
				t.Fatalf("Inspect default Streams = %+v, want %+v", gotDefault.Streams, wantStreams)
			}

			// Inspect with strictReadOnlyFS and explicit SegmentSize.
			gotStrict, err := Inspect(context.Background(), dir, Options{
				SegmentSize:   1024,
				EncryptionKey: callerKey,
				FS:            strictReadOnlyFS{inner: OSFS(), t: t},
			})
			if err != nil {
				t.Fatalf("Inspect strictReadOnlyFS: %v", err)
			}
			if !reflect.DeepEqual(gotStrict, gotDefault) {
				t.Fatalf("Inspect strict (%+v) != default (%+v)", gotStrict, gotDefault)
			}
			if _, has6 := gotStrict.Streams[6]; has6 {
				t.Fatalf("tombstoned stream 6 leaked into Summary.Streams: %+v", gotStrict.Streams[6])
			}
			assertDirBytesUnchanged(t, dir, before)
		})
	}
}

// TestInspectEncryptionAndCorruptionParity verifies that Inspect returns
// ErrInvalidKey on key/mode mismatches and refuses every corruption class
// identically to Open without mutating on-disk files.
func TestInspectEncryptionAndCorruptionParity(t *testing.T) {
	keyA := testEncKey(0x11)
	keyB := testEncKey(0x22)

	// 1. Key / mode mismatch matrix -> ErrInvalidKey.
	encDir := testStoreDir(t)
	stEnc, err := Open(context.Background(), encDir, testOptions(Options{SegmentSize: 1024, EncryptionKey: keyA}))
	if err != nil {
		t.Fatal(err)
	}
	if err := stEnc.Append(1, []Entry{ent(1, 1, []byte("secret")), ent(2, 1, bytes.Repeat([]byte("z"), 400))}, cellOf(1, 1, 2), Durable); err != nil {
		t.Fatal(err)
	}
	if err := stEnc.Append(1, []Entry{ent(3, 1, bytes.Repeat([]byte("q"), 400))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := stEnc.Close(); err != nil {
		t.Fatal(err)
	}

	plainDir := testStoreDir(t)
	stPlain, err := Open(context.Background(), plainDir, testOptions(Options{SegmentSize: 1024}))
	if err != nil {
		t.Fatal(err)
	}
	if err := stPlain.Append(1, []Entry{ent(1, 1, []byte("plain"))}, nil, Durable); err != nil {
		t.Fatal(err)
	}
	if err := stPlain.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		dir  string
		key  []byte
	}{
		{name: "encrypted-without-key", dir: encDir, key: nil},
		{name: "encrypted-wrong-key", dir: encDir, key: keyB},
		{name: "unencrypted-with-key", dir: plainDir, key: keyA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := snapshotDirBytes(t, tc.dir)
			_, err := Inspect(context.Background(), tc.dir, Options{
				EncryptionKey: tc.key,
				FS:            strictReadOnlyFS{inner: OSFS(), t: t},
			})
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Inspect err = %v, want ErrInvalidKey", err)
			}
			assertDirBytesUnchanged(t, tc.dir, snap)
		})
	}

	// 2. Corruption matrix: Inspect and Open both refuse with non-key errors.
	corruptCases := []struct {
		name    string
		key     []byte
		prepare func(t *testing.T, dir string)
	}{
		{
			name: "unknown-format-version-final",
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				p := segs[len(segs)-1]
				raw, _ := os.ReadFile(p)
				binary.LittleEndian.PutUint16(raw[8:10], 99)
				_ = os.WriteFile(p, raw, 0o644)
			},
		},
		{
			name: "unknown-format-version-sealed",
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				raw, _ := os.ReadFile(segs[0])
				binary.LittleEndian.PutUint16(raw[8:10], 1)
				_ = os.WriteFile(segs[0], raw, 0o644)
			},
		},
		{
			name: "sealed-segment-missing-seal-point",
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				raw, _ := os.ReadFile(segs[0])
				binary.LittleEndian.PutUint64(raw[sealOff:], 0)
				_ = os.WriteFile(segs[0], raw, 0o644)
			},
		},
		{
			name: "sealed-segment-short-of-seal-point",
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				raw, _ := os.ReadFile(segs[0])
				raw[headerLen+16] ^= 0xff
				_ = os.WriteFile(segs[0], raw, 0o644)
			},
		},
		{
			name: "forged-unknown-record-kind-in-final",
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				p := segs[len(segs)-1]
				seq, _ := parseCanonicalSeqFile(p, ".seg")
				raw := make([]byte, 1024)
				var hdr [headerLen]byte
				encodeSegmentHeader(&hdr, false, nil, 0x4242, 1024, uint64(seq))
				copy(raw, hdr[:])
				frame := append(make([]byte, recHdrLen), 77, 1, 0, 0, 0, 0, 0, 0, 0)
				frame, _ = sealFrame(frame, 0, initialChainSeed(0x4242, uint64(seq)))
				copy(raw[headerLen:], frame)
				_ = os.WriteFile(p, raw, 0o644)
			},
		},
		{
			name: "encrypted-second-segment-walid-mismatch",
			key:  keyA,
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				p := segs[len(segs)-1]
				raw, _ := os.ReadFile(p)
				raw[walIDOff] ^= 0x01
				_ = os.WriteFile(p, raw, 0o644)
			},
		},
		{
			name: "encrypted-tampered-ciphertext-with-rehashed-frame",
			key:  keyA,
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				p := segs[len(segs)-1]
				seq, _ := parseCanonicalSeqFile(p, ".seg")
				raw, _ := os.ReadFile(p)
				raw[headerLen+recHdrLen+4] ^= 0x80
				rehashSegmentChain(raw, uint64(seq))
				_ = os.WriteFile(p, raw, 0o644)
			},
		},
		{
			name: "whole-segment-loss-provider-gap",
			prepare: func(t *testing.T, dir string) {
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				_ = os.Remove(segs[0])
			},
		},
		{
			name: "non-canonical-seg-filename",
			prepare: func(t *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, "bad.seg"), make([]byte, 128), 0o644)
			},
		},
		{
			name: "non-canonical-pool-filename",
			prepare: func(t *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, "bad.pool"), make([]byte, 128), 0o644)
			},
		},
	}

	for _, tc := range corruptCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512, EncryptionKey: tc.key}))
			if err != nil {
				t.Fatal(err)
			}
			for i := uint64(1); i <= 6; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 120))}, cellOf(1, i, 0), Durable); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			tc.prepare(t, dir)
			snap := snapshotDirBytes(t, dir)

			_, ierr := Inspect(context.Background(), dir, Options{
				EncryptionKey: tc.key,
				FS:            strictReadOnlyFS{inner: OSFS(), t: t},
			})
			if ierr == nil {
				t.Fatal("Inspect succeeded on corrupt directory, want refusal error")
			}
			if errors.Is(ierr, ErrInvalidKey) {
				t.Fatalf("Inspect misclassified corruption as ErrInvalidKey: %v", ierr)
			}
			assertDirBytesUnchanged(t, dir, snap)

			stOpen, oerr := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512, EncryptionKey: tc.key}))
			if oerr == nil {
				_ = stOpen.Close()
				t.Fatalf("Open succeeded while Inspect failed (%v)", ierr)
			}
		})
	}
}

// TestInspectTornTailMatrix verifies that Inspect folds the intact prefix on
// every legal tail-tear and rotation-residue shape, reports TornTail=true on
// torn/residue tails and TornTail=false on clean sentinel/EOF stops, and leaves
// on-disk bytes untouched.
func TestInspectTornTailMatrix(t *testing.T) {
	for _, encKey := range [][]byte{nil, testEncKey(0x55)} {
		modeName := "plain"
		if encKey != nil {
			modeName = "encrypted"
		}
		t.Run(modeName, func(t *testing.T) {
			makeTwoRecordStore := func(t *testing.T) (dir, segPath string, rec1End, rec2End int64) {
				t.Helper()
				dir = testStoreDir(t)
				st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 4 << 10, EncryptionKey: encKey}))
				if err != nil {
					t.Fatal(err)
				}
				if err := st.Append(1, []Entry{ent(1, 2, []byte("first-entry"))}, cellOf(2, 1, 1), Durable); err != nil {
					t.Fatal(err)
				}
				// Snapshot valid end after record 1.
				segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
				sort.Strings(segs)
				segPath = segs[len(segs)-1]
				sum1, err := Inspect(context.Background(), dir, Options{EncryptionKey: encKey, FS: strictReadOnlyFS{inner: OSFS(), t: t}})
				if err != nil || sum1.TornTail {
					t.Fatalf("Inspect after rec1 = (%+v, %v)", sum1, err)
				}
				raw1, _ := os.ReadFile(segPath)
				// Measure rec1End from frame header at headerLen.
				plen1 := int64(binary.LittleEndian.Uint32(raw1[headerLen:]))
				rec1End = headerLen + recHdrLen + plen1

				if err := st.Append(1, []Entry{ent(2, 2, bytes.Repeat([]byte("second"), 10))}, cellOf(2, 1, 2), Durable); err != nil {
					t.Fatal(err)
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				raw2, _ := os.ReadFile(segPath)
				plen2 := int64(binary.LittleEndian.Uint32(raw2[rec1End:]))
				rec2End = rec1End + recHdrLen + plen2
				return dir, segPath, rec1End, rec2End
			}

			cases := []struct {
				name       string
				mutate     func(t *testing.T, dir, segPath string, rec1End, rec2End int64)
				wantLast   uint64
				wantCellW2 uint64
				wantTorn   bool
			}{
				{
					name:       "clean-zero-sentinel",
					mutate:     func(*testing.T, string, string, int64, int64) {},
					wantLast:   2,
					wantCellW2: 2,
					wantTorn:   false,
				},
				{
					name: "clean-exact-eof-at-record-end",
					mutate: func(t *testing.T, _, segPath string, _, rec2End int64) {
						if err := os.Truncate(segPath, rec2End); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   2,
					wantCellW2: 2,
					wantTorn:   false,
				},
				{
					name: "clean-short-zero-slack-before-eof",
					mutate: func(t *testing.T, _, segPath string, _, rec2End int64) {
						if err := os.Truncate(segPath, rec2End+6); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   2,
					wantCellW2: 2,
					wantTorn:   false,
				},
				{
					name: "truncated-mid-frame-header",
					mutate: func(t *testing.T, _, segPath string, rec1End, _ int64) {
						if err := os.Truncate(segPath, rec1End+5); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   1,
					wantCellW2: 1,
					wantTorn:   true,
				},
				{
					name: "truncated-mid-payload",
					mutate: func(t *testing.T, _, segPath string, rec1End, rec2End int64) {
						if err := os.Truncate(segPath, (rec1End+rec2End)/2); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   1,
					wantCellW2: 1,
					wantTorn:   true,
				},
				{
					name: "bitflip-in-tail-record-payload",
					mutate: func(t *testing.T, _, segPath string, rec1End, rec2End int64) {
						raw, err := os.ReadFile(segPath)
						if err != nil {
							t.Fatal(err)
						}
						raw[rec2End-3] ^= 0x40
						if err := os.WriteFile(segPath, raw, 0o644); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   1,
					wantCellW2: 1,
					wantTorn:   true,
				},
				{
					name: "torn-sentinel-nonzero-digest-with-zero-plen",
					mutate: func(t *testing.T, _, segPath string, _, rec2End int64) {
						raw, err := os.ReadFile(segPath)
						if err != nil {
							t.Fatal(err)
						}
						binary.LittleEndian.PutUint64(raw[rec2End+4:rec2End+12], 0xdeadbeefcafebabe)
						if err := os.WriteFile(segPath, raw, 0o644); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   2,
					wantCellW2: 2,
					wantTorn:   true,
				},
				{
					name: "oversized-plen-at-stop",
					mutate: func(t *testing.T, _, segPath string, rec1End, _ int64) {
						raw, err := os.ReadFile(segPath)
						if err != nil {
							t.Fatal(err)
						}
						binary.LittleEndian.PutUint32(raw[rec1End:rec1End+4], uint32(replayChunk+1024))
						if err := os.WriteFile(segPath, raw, 0o644); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   1,
					wantCellW2: 1,
					wantTorn:   true,
				},
				{
					name: "rotation-crash-residue-final-segment",
					mutate: func(t *testing.T, dir, segPath string, _, rec2End int64) {
						// Seal segment 1 at rec2End and add an uninitialized segment 2 residue file.
						raw, err := os.ReadFile(segPath)
						if err != nil {
							t.Fatal(err)
						}
						binary.LittleEndian.PutUint64(raw[sealOff:], uint64(rec2End))
						if err := os.WriteFile(segPath, raw, 0o644); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(filepath.Join(dir, "0000000000000002.seg"), make([]byte, 4<<10), 0o644); err != nil {
							t.Fatal(err)
						}
					},
					wantLast:   2,
					wantCellW2: 2,
					wantTorn:   true,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					dir, segPath, rec1End, rec2End := makeTwoRecordStore(t)
					tc.mutate(t, dir, segPath, rec1End, rec2End)
					openCopy := testStoreDir(t)
					copyDirContents(t, dir, openCopy)

					before := snapshotDirBytes(t, dir)
					chmodReadOnlyTree(t, dir)

					sum, err := Inspect(context.Background(), dir, Options{
						EncryptionKey: encKey,
						FS:            strictReadOnlyFS{inner: OSFS(), t: t},
					})
					if err != nil {
						t.Fatalf("Inspect: %v", err)
					}
					if sum.TornTail != tc.wantTorn {
						t.Fatalf("TornTail = %v, want %v", sum.TornTail, tc.wantTorn)
					}
					got := sum.Streams[1]
					if got.Last != tc.wantLast || !got.HasCell || got.Cell.Words[2] != tc.wantCellW2 {
						t.Fatalf("stream 1 = %+v, want Last=%d Cell.Words[2]=%d", got, tc.wantLast, tc.wantCellW2)
					}
					assertDirBytesUnchanged(t, dir, before)

					// Verify Open on the writable copy recovers the exact same stream state.
					stOpen, err := Open(context.Background(), openCopy, testOptions(Options{SegmentSize: 4 << 10, EncryptionKey: encKey}))
					if err != nil {
						t.Fatalf("Open copy: %v", err)
					}
					wantOpen := summaryFromStore(t, stOpen)
					_ = stOpen.Close()
					if !reflect.DeepEqual(sum.Streams, wantOpen) {
						t.Fatalf("Inspect Streams (%+v) != Open Streams (%+v)", sum.Streams, wantOpen)
					}
				})
			}
		})
	}
}

// TestInspectMatchesOpenProperty drives randomized multi-stream histories
// (appends, rewinds, cells, floors, installs, seals, tombstones, rotations, and
// optional tail tears) across plain and encrypted stores, checking that Inspect
// on strictReadOnlyFS never mutates disk bytes and matches Open identically.
func TestInspectMatchesOpenProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		dir := testStoreDir(t)
		var encKey []byte
		if rapid.Bool().Draw(rt, "encrypted") {
			encKey = testEncKey(0x9c)
		}
		segSize := int64(rapid.SampledFrom([]int{512, 1024, 4096}).Draw(rt, "segSize"))
		opts := testOptions(Options{
			SegmentSize:   segSize,
			EncryptionKey: encKey,
		})
		st, err := Open(context.Background(), dir, opts)
		if err != nil {
			rt.Fatalf("Open: %v", err)
		}
		nOps := rapid.IntRange(1, 30).Draw(rt, "nOps")
		for step := 0; step < nOps; step++ {
			stream := uint64(rapid.IntRange(1, 4).Draw(rt, "stream"))
			sealed, _ := st.Sealed(stream)
			first, _ := st.First(stream)
			last, _ := st.Last(stream)
			floor := first - 1
			switch rapid.IntRange(0, 5).Draw(rt, "op") {
			case 0, 1: // append or rewind
				if sealed {
					continue
				}
				start := last + 1
				if last > floor && rapid.Bool().Draw(rt, "rewind") {
					start = rapid.Uint64Range(floor+1, last).Draw(rt, "rwStart")
				}
				cnt := rapid.IntRange(1, 3).Draw(rt, "cnt")
				ents := make([]Entry, cnt)
				ep := uint64(step + 1)
				for j := range ents {
					plen := rapid.IntRange(0, 32).Draw(rt, "plen")
					ents[j] = ent(start+uint64(j), ep, bytes.Repeat([]byte{byte(step + 1)}, plen))
				}
				var cell *Cell
				if rapid.Bool().Draw(rt, "withCell") {
					cell = cellOf(ep, stream, ents[cnt-1].Index)
				}
				if err := st.Append(stream, ents, cell, Durable); err != nil {
					rt.Fatalf("Append: %v", err)
				}
			case 2: // cell-only append
				if sealed {
					continue
				}
				cls := Durable
				if rapid.Bool().Draw(rt, "lazy") {
					cls = Lazy
				}
				if err := st.Append(stream, nil, cellOf(uint64(step+1), stream, 77), cls); err != nil {
					rt.Fatalf("Append cell: %v", err)
				}
			case 3: // SetFloor
				if last <= floor {
					continue
				}
				target := rapid.Uint64Range(floor+1, last).Draw(rt, "floor")
				if err := st.SetFloor(stream, target, []byte{byte(step)}); err != nil {
					rt.Fatalf("SetFloor: %v", err)
				}
			case 4: // Install
				if sealed {
					continue
				}
				target := floor + uint64(rapid.IntRange(1, 5).Draw(rt, "instDelta"))
				if err := st.Install(stream, target, uint64(step+1), []byte("im")); err != nil {
					rt.Fatalf("Install: %v", err)
				}
			case 5: // Seal or Remove
				if rapid.Bool().Draw(rt, "remove") {
					if err := st.Remove(stream); err != nil {
						rt.Fatalf("Remove: %v", err)
					}
				} else {
					if err := st.Seal(stream); err != nil {
						rt.Fatalf("Seal: %v", err)
					}
				}
			}
		}
		if err := st.Close(); err != nil {
			rt.Fatalf("Close: %v", err)
		}

		if rapid.Bool().Draw(rt, "tearTail") {
			segs, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
			sort.Strings(segs)
			victim := segs[len(segs)-1]
			raw, err := os.ReadFile(victim)
			if err != nil {
				rt.Fatal(err)
			}
			if len(raw) > headerLen+16 {
				pos := rapid.IntRange(headerLen, len(raw)-1).Draw(rt, "tearPos")
				raw[pos] ^= 0x01
				if err := os.WriteFile(victim, raw, 0o644); err != nil {
					rt.Fatal(err)
				}
			}
		}

		openCopy := testStoreDir(t)
		copyDirContents(t, dir, openCopy)
		before := snapshotDirBytes(t, dir)

		sum, ierr := Inspect(context.Background(), dir, Options{
			EncryptionKey: encKey,
			FS:            strictReadOnlyFS{inner: OSFS(), t: t},
		})
		assertDirBytesUnchanged(t, dir, before)

		st2, oerr := Open(context.Background(), openCopy, opts)
		if (ierr == nil) != (oerr == nil) {
			if st2 != nil {
				_ = st2.Close()
			}
			rt.Fatalf("Inspect err (%v) != Open err (%v)", ierr, oerr)
		}
		if oerr != nil {
			return
		}
		want := summaryFromStore(t, st2)
		_ = st2.Close()
		if !reflect.DeepEqual(sum.Streams, want) {
			rt.Fatalf("Inspect Streams = %+v, want %+v", sum.Streams, want)
		}
	})
}

type liveHandleFS struct {
	FS
	t             testing.TB
	liveOpenFiles atomic.Int64
	activeReads   atomic.Int64

	seg0Path      string
	peerPaths     map[string]bool
	seg0OpenReads atomic.Int64
	peersEntered  atomic.Int64
	wantPeers     int64
	peersReady    chan struct{}
	peersReadyOne sync.Once
	seg0Closed    chan struct{}
	seg0ClosedOne sync.Once
}

func newLiveHandleFS(t testing.TB, inner FS, seg0Path string, peerPaths map[string]bool) *liveHandleFS {
	wantPeers := min(int64(max(runtime.GOMAXPROCS(0)-1, 0)), int64(len(peerPaths)))
	h := &liveHandleFS{
		FS:         inner,
		t:          t,
		seg0Path:   seg0Path,
		peerPaths:  peerPaths,
		wantPeers:  wantPeers,
		peersReady: make(chan struct{}),
		seg0Closed: make(chan struct{}),
	}
	if wantPeers == 0 {
		close(h.peersReady)
	}
	return h
}

func (h *liveHandleFS) wrapHandle(f File, err error, name string, isSeg0Worker, isPeer bool) (File, error) {
	if err != nil {
		return nil, err
	}
	h.liveOpenFiles.Add(1)
	return &liveHandleFile{
		File:         f,
		parent:       h,
		path:         name,
		isSeg0Worker: isSeg0Worker,
		isPeer:       isPeer,
	}, nil
}

func (h *liveHandleFS) Unwrap() FS { return h.FS }

func (h *liveHandleFS) OpenDir(name string) (Dir, error) {
	d, err := h.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	h.liveOpenFiles.Add(1)
	return &liveHandleDir{Dir: d, parent: h, path: name}, nil
}

type liveHandleDir struct {
	Dir
	parent *liveHandleFS
	path   string
	closed atomic.Bool
}

func (d *liveHandleDir) Unwrap() Dir { return d.Dir }

func (d *liveHandleDir) Close() error {
	if d.closed.Swap(true) {
		d.parent.t.Errorf("double Close on dir %q", d.path)
		return nil
	}
	err := d.Dir.Close()
	d.parent.liveOpenFiles.Add(-1)
	return err
}

func (h *liveHandleFS) Create(name string) (File, error) {
	f, err := h.FS.Create(name)
	return h.wrapHandle(f, err, name, false, false)
}

func (h *liveHandleFS) OpenWrite(name string) (File, error) {
	f, err := h.FS.OpenWrite(name)
	return h.wrapHandle(f, err, name, false, false)
}

func (h *liveHandleFS) OpenRead(name string) (File, error) {
	f, err := h.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	isSeg0Worker := name == h.seg0Path && h.seg0OpenReads.Add(1) == 2
	return h.wrapHandle(f, nil, name, isSeg0Worker, h.peerPaths[name])
}

type liveHandleFile struct {
	File
	parent       *liveHandleFS
	path         string
	isSeg0Worker bool
	isPeer       bool
	peerCounted  bool
	closed       atomic.Bool
}

func (f *liveHandleFile) ReadAt(p []byte, off int64) (int, error) {
	f.parent.activeReads.Add(1)
	defer f.parent.activeReads.Add(-1)
	if f.isSeg0Worker {
		<-f.parent.peersReady
		return f.File.ReadAt(p, off)
	}
	if f.isPeer {
		if !f.peerCounted {
			f.peerCounted = true
			if f.parent.peersEntered.Add(1) >= f.parent.wantPeers {
				f.parent.peersReadyOne.Do(func() { close(f.parent.peersReady) })
			}
		}
		<-f.parent.seg0Closed
		for range 8 {
			runtime.Gosched()
		}
	}
	return f.File.ReadAt(p, off)
}

func (f *liveHandleFile) Close() error {
	if f.closed.Swap(true) {
		f.parent.t.Errorf("double Close on %q", f.path)
		return nil
	}
	err := f.File.Close()
	f.parent.liveOpenFiles.Add(-1)
	if f.isSeg0Worker {
		f.parent.seg0ClosedOne.Do(func() { close(f.parent.seg0Closed) })
	}
	return err
}

// TestReplayParallelSealedEarlyErrorDrainsWorkersAndFiles verifies that when
// segment 0 fails mid-scan while parallel scanSealed workers hold open File
// handles on later sealed segments, both Inspect and Open cancel the
// dispatcher, drain all worker goroutines, and close every File handle before
// returning the error.
func TestReplayParallelSealedEarlyErrorDrainsWorkersAndFiles(t *testing.T) {
	for _, encKey := range [][]byte{nil, testEncKey(0x66)} {
		mode := "plain"
		if encKey != nil {
			mode = "encrypted"
		}
		t.Run(mode, func(t *testing.T) {
			dir := testStoreDir(t)
			st, err := Open(context.Background(), dir, testOptions(Options{SegmentSize: 512, EncryptionKey: encKey}))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			for i := uint64(1); i <= 18; i++ {
				if err := st.Append(1, []Entry{ent(i, 1, bytes.Repeat([]byte{byte(i)}, 140))}, cellOf(1, i, 0), Durable); err != nil {
					t.Fatalf("Append %d: %v", i, err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			segs, err := filepath.Glob(filepath.Join(dir, "*.seg"))
			if err != nil {
				t.Fatal(err)
			}
			sort.Strings(segs)
			if nSealed := len(segs) - 1; nSealed < 4 {
				t.Fatalf("sealed segment count = %d, want >= 4", nSealed)
			}

			// Corrupt sealed segment 0's record body while keeping its 80-byte
			// header intact so replay launches the parallel scanSealed pool.
			raw0, err := os.ReadFile(segs[0])
			if err != nil {
				t.Fatal(err)
			}
			raw0[headerLen+16] ^= 0xff
			if err := os.WriteFile(segs[0], raw0, 0o644); err != nil {
				t.Fatal(err)
			}

			peerSet := map[string]bool{
				segs[1]: true,
				segs[2]: true,
				segs[3]: true,
			}

			hInspect := newLiveHandleFS(t, OSFS(), segs[0], peerSet)
			_, ierr := Inspect(context.Background(), dir, Options{
				EncryptionKey: encKey,
				FS:            hInspect,
			})
			if ierr == nil {
				t.Fatal("Inspect succeeded on corrupt sealed segment 0, want error")
			}
			if live := hInspect.liveOpenFiles.Load(); live != 0 {
				t.Fatalf("Inspect leaked %d open File handle(s) upon error return", live)
			}
			if active := hInspect.activeReads.Load(); active != 0 {
				t.Fatalf("Inspect returned with %d active worker ReadAt call(s)", active)
			}

			hOpen := newLiveHandleFS(t, testFS(), segs[0], peerSet)
			stBad, oerr := Open(context.Background(), dir, Options{
				SegmentSize:   512,
				EncryptionKey: encKey,
				FS:            hOpen,
			})
			if oerr == nil {
				_ = stBad.Close()
				t.Fatal("Open succeeded on corrupt sealed segment 0, want error")
			}
			if live := hOpen.liveOpenFiles.Load(); live != 0 {
				t.Fatalf("Open leaked %d open File handle(s) upon error return", live)
			}
			if active := hOpen.activeReads.Load(); active != 0 {
				t.Fatalf("Open returned with %d active worker ReadAt call(s)", active)
			}
		})
	}
}

// TestConfinedFSHardening verifies empty-root/nil-inner panics, unified
// os.ErrNotExist on empty paths across all 7 FS methods, caller-provisioned
// root enforcement (fs.ErrNotExist when root is absent), and kernel-enforced
// os.Root symlink-escape blocking across all 7 FS methods under both
// ConfinedFS(root, OSFS()) and ConfinedFS(root, NoSyncFS(OSFS())).
func TestConfinedFSHardening(t *testing.T) {
	assertPanicsWith := func(name, substr string, fn func()) {
		t.Helper()
		defer func() {
			r := recover()
			if r == nil {
				t.Fatalf("%s did not panic", name)
			}
			if !strings.Contains(fmt.Sprint(r), substr) {
				t.Fatalf("%s panic = %v, want substring %q", name, r, substr)
			}
		}()
		fn()
	}
	assertPanicsWith("empty-root", "wal: empty ConfinedFS root", func() {
		_ = ConfinedFS("", OSFS())
	})
	assertPanicsWith("nil-inner", "wal: nil ConfinedFS inner FS", func() {
		_ = ConfinedFS(t.TempDir(), nil)
	})

	// Empty path "" must return os.ErrNotExist across all 7 FS methods without calling inner.
	forbid := forbidAllFS{t: t}
	cfsLex := ConfinedFS("/jail", forbid)
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"OpenDir", func() error { _, err := cfsLex.OpenDir(""); return err }},
		{"MkdirAll", func() error { return cfsLex.MkdirAll("") }},
		{"Create", func() error { _, err := cfsLex.Create(""); return err }},
		{"OpenWrite", func() error { _, err := cfsLex.OpenWrite(""); return err }},
		{"OpenRead", func() error { _, err := cfsLex.OpenRead(""); return err }},
		{"RenameOld", func() error { return cfsLex.Rename("", "/jail/a") }},
		{"RenameNew", func() error { return cfsLex.Rename("/jail/a", "") }},
		{"Remove", func() error { return cfsLex.Remove("") }},
	} {
		if err := tc.call(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty-path %s err = %v, want os.ErrNotExist", tc.name, err)
		}
	}

	// Cross-OS segFilePath & applyNoFullFsync unit matrix.
	if got := segFilePathForOS("C:.", 1, "windows", '\\'); got != "C:0000000000000001.seg" {
		t.Fatalf("segFilePathForOS(\"C:.\", 1, windows) = %q, want %q", got, "C:0000000000000001.seg")
	}
	if got := segFilePathForOS("C:.", 1, "linux", '/'); got != "C:./0000000000000001.seg" {
		t.Fatalf("segFilePathForOS(\"C:.\", 1, linux) = %q, want %q", got, "C:./0000000000000001.seg")
	}
	for _, fsIn := range []FS{
		nil,
		OSFS(),
		ConfinedFS("/jail", OSFS()),
		NoSyncFS(ConfinedFS("/jail", OSFS())),
		ConfinedFS("/jail", NoSyncFS(OSFS())),
	} {
		applied := applyNoFullFsync(fsIn, true)
		var inner FS = applied
		if c, ok := inner.(confinedFS); ok {
			inner = c.inner
		}
		if n, ok := inner.(noSyncFS); ok {
			inner = n.inner
		}
		if c, ok := inner.(confinedFS); ok {
			inner = c.inner
		}
		ofs, ok := inner.(osFS)
		if !ok || !ofs.noFullFsync {
			t.Fatalf("applyNoFullFsync(%T, true) did not set osFS.noFullFsync", fsIn)
		}
	}

	// Caller-provisioned root: MkdirAll under an uncreated root must fail with
	// fs.ErrNotExist without bootstrapping c.root, and PathError.Path must be
	// normalized when c.root is a regular file.
	uncreatedRoot := filepath.Join(t.TempDir(), "uncreated-jail")
	uncreatedChild := filepath.Join(uncreatedRoot, "tenant", "nested")
	if err := ConfinedFS(uncreatedRoot, OSFS()).MkdirAll(uncreatedChild); !errors.Is(err, iofs.ErrNotExist) {
		t.Fatalf("MkdirAll on uncreated root = %v, want fs.ErrNotExist", err)
	}
	if _, err := os.Stat(uncreatedRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ConfinedFS bootstrapped missing root %q (stat err = %v)", uncreatedRoot, err)
	}
	fileAsRoot := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileAsRoot, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	badMkdirTarget := filepath.Join(fileAsRoot, "child")
	var pe *os.PathError
	if merr := ConfinedFS(fileAsRoot, OSFS()).MkdirAll(badMkdirTarget); merr == nil || !errors.As(merr, &pe) || pe.Path != badMkdirTarget {
		t.Fatalf("MkdirAll under file root = %v (pe=%+v), want PathError{Path:%q}", merr, pe, badMkdirTarget)
	}

	// Symlink escape inside root on real OSFS & NoSyncFS(OSFS).
	outer := t.TempDir()
	outerFile := filepath.Join(outer, "secret.txt")
	if err := os.WriteFile(outerFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	outerDir := filepath.Join(outer, "sub")
	if err := os.MkdirAll(outerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outerDir, "0000000000000001.seg"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	jail := filepath.Join(t.TempDir(), "jail")
	realChild := filepath.Join(jail, "tenant")
	if err := os.MkdirAll(realChild, 0o755); err != nil {
		t.Fatal(err)
	}
	childFile := filepath.Join(realChild, "0000000000000001.seg")
	if err := os.WriteFile(childFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify NoSyncFS wrapping preservation under ConfinedFS(jail, NoSyncFS(OSFS()))
	// before any symlink skip so maybeWrapNoSync / maybeWrapNoSyncDir are tested on every OS.
	rawProbe, rawErr := OSFS().OpenWrite(childFile)
	if rawErr != nil {
		t.Fatalf("OSFS().OpenWrite: %v", rawErr)
	}
	_, osHasVectored := asVectoredWriterAt(rawProbe)
	_ = rawProbe.Close()

	cfsNoSyncInner := ConfinedFS(jail, NoSyncFS(OSFS()))
	if d, derr := cfsNoSyncInner.OpenDir(realChild); derr != nil {
		t.Fatalf("cfsNoSyncInner.OpenDir: %v", derr)
	} else {
		_, isNoSyncDir := d.(noSyncDir)
		_ = d.Close()
		if !isNoSyncDir {
			t.Fatalf("cfsNoSyncInner.OpenDir returned %T, want noSyncDir wrapper", d)
		}
	}
	for _, openFn := range []struct {
		name string
		open func() (File, error)
	}{
		{"OpenRead", func() (File, error) { return cfsNoSyncInner.OpenRead(childFile) }},
		{"OpenWrite", func() (File, error) { return cfsNoSyncInner.OpenWrite(childFile) }},
		{"Create", func() (File, error) { return cfsNoSyncInner.Create(filepath.Join(realChild, "nosync-probe.tmp")) }},
	} {
		f, oerr := openFn.open()
		if oerr != nil {
			t.Fatalf("cfsNoSyncInner.%s: %v", openFn.name, oerr)
		}
		_, isNoSync := f.(noSyncFile)
		if osHasVectored && openFn.name != "OpenRead" {
			if _, vok := asVectoredWriterAt(f); !vok {
				_ = f.Close()
				t.Fatalf("cfsNoSyncInner.%s lost vectoredWriterAt", openFn.name)
			}
		}
		_ = f.Close()
		if !isNoSync {
			t.Fatalf("cfsNoSyncInner.%s returned %T, want noSyncFile wrapper", openFn.name, f)
		}
	}
	_ = cfsNoSyncInner.Remove(filepath.Join(realChild, "nosync-probe.tmp"))

	symDir := filepath.Join(jail, "escape-dir")
	symFile := filepath.Join(realChild, "escape-file.seg")
	nestedSymDir := filepath.Join(realChild, "escape-sub")
	if err := os.Symlink(outerDir, symDir); err != nil {
		t.Skipf("symlink unsupported in test environment: %v", err)
	}
	if err := os.Symlink(outerFile, symFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outerDir, nestedSymDir); err != nil {
		t.Fatal(err)
	}

	for _, wrap := range []struct {
		name string
		fs   FS
	}{
		{"osfs", ConfinedFS(jail, OSFS())},
		{"nosync-inside", ConfinedFS(jail, NoSyncFS(OSFS()))},
		{"nosync-outside", NoSyncFS(ConfinedFS(jail, OSFS()))},
	} {
		t.Run(wrap.name, func(t *testing.T) {
			// Direct child ReadNames returns only direct basenames without traversing nestedSymDir.
			dfChild, derr := wrap.fs.OpenDir(realChild)
			if derr != nil {
				t.Fatalf("OpenDir(realChild): %v", derr)
			}
			names, lerr := dfChild.ReadNames()
			_ = dfChild.Close()
			if lerr != nil {
				t.Fatalf("ReadNames(realChild): %v", lerr)
			}
			for _, nm := range names {
				if strings.ContainsAny(nm, `/\`) {
					t.Fatalf("ReadNames returned non-basename %q", nm)
				}
			}

			// Symlink escapes inside jail must fail with os.ErrPermission across all operations.
			if df, derr := wrap.fs.OpenDir(symDir); !errors.Is(derr, os.ErrPermission) {
				if df != nil {
					_ = df.Close()
				}
				t.Fatalf("OpenDir(symDir) = %v, want os.ErrPermission", derr)
			}
			if df, derr := wrap.fs.OpenDir(nestedSymDir); !errors.Is(derr, os.ErrPermission) {
				if df != nil {
					_ = df.Close()
				}
				t.Fatalf("OpenDir(nestedSymDir) = %v, want os.ErrPermission", derr)
			}
			if merr := wrap.fs.MkdirAll(filepath.Join(symDir, "nested")); !errors.Is(merr, os.ErrPermission) {
				t.Fatalf("MkdirAll(symDir/nested) = %v, want os.ErrPermission", merr)
			}
			if cf, cerr := wrap.fs.Create(filepath.Join(symDir, "new.seg")); !errors.Is(cerr, os.ErrPermission) {
				if cf != nil {
					_ = cf.Close()
				}
				t.Fatalf("Create(symDir/new.seg) = %v, want os.ErrPermission", cerr)
			}
			if wf, werr := wrap.fs.OpenWrite(symFile); !errors.Is(werr, os.ErrPermission) {
				if wf != nil {
					_ = wf.Close()
				}
				t.Fatalf("OpenWrite(symFile) = %v, want os.ErrPermission", werr)
			}
			if rf, rerr := wrap.fs.OpenRead(symFile); !errors.Is(rerr, os.ErrPermission) {
				if rf != nil {
					_ = rf.Close()
				}
				t.Fatalf("OpenRead(symFile) = %v, want os.ErrPermission", rerr)
			}
			if rerr := wrap.fs.Rename(filepath.Join(symDir, "0000000000000001.seg"), filepath.Join(realChild, "stolen.seg")); !errors.Is(rerr, os.ErrPermission) {
				t.Fatalf("Rename(symDir/file -> realChild) = %v, want os.ErrPermission", rerr)
			}
			if rerr := wrap.fs.Rename(childFile, filepath.Join(symDir, "exfil.seg")); !errors.Is(rerr, os.ErrPermission) {
				t.Fatalf("Rename(childFile -> symDir) = %v, want os.ErrPermission", rerr)
			}
			if derr := wrap.fs.Remove(filepath.Join(symDir, "0000000000000001.seg")); !errors.Is(derr, os.ErrPermission) {
				t.Fatalf("Remove(symDir/file) = %v, want os.ErrPermission", derr)
			}
		})
	}
}

type partialReadNamesFS struct {
	FS
	partial   []string
	err       error
	sideCalls atomic.Int64
}

func (p *partialReadNamesFS) Unwrap() FS { return p.FS }

func (p *partialReadNamesFS) OpenDir(name string) (Dir, error) {
	d, err := p.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &partialReadNamesDir{Dir: d, parent: p}, nil
}

func (p *partialReadNamesFS) OpenRead(name string) (File, error) {
	p.sideCalls.Add(1)
	return p.FS.OpenRead(name)
}

func (p *partialReadNamesFS) OpenWrite(name string) (File, error) {
	p.sideCalls.Add(1)
	return p.FS.OpenWrite(name)
}

func (p *partialReadNamesFS) Create(name string) (File, error) {
	p.sideCalls.Add(1)
	return p.FS.Create(name)
}

func (p *partialReadNamesFS) Rename(o, n string) error {
	p.sideCalls.Add(1)
	return p.FS.Rename(o, n)
}

func (p *partialReadNamesFS) Remove(name string) error {
	p.sideCalls.Add(1)
	return p.FS.Remove(name)
}

type partialReadNamesDir struct {
	Dir
	parent *partialReadNamesFS
}

func (d *partialReadNamesDir) Unwrap() Dir { return d.Dir }

func (d *partialReadNamesDir) ReadNames() ([]string, error) {
	return append([]string(nil), d.parent.partial...), d.parent.err
}

// TestLiteralDirectoryDiscoveryAndReadNamesErrorRefusal verifies literal child
// enumeration without glob expansion (e.g. group[1] never reads sibling group1
// and never overlooks an incompatible v1 file in group[1]), repeated ReadNames
// idempotence on one open Dir handle, and zero-mutation refusal when ReadNames
// fails mid-listing with partial names or returns non-basename entries.
func TestLiteralDirectoryDiscoveryAndReadNamesErrorRefusal(t *testing.T) {
	ctx := context.Background()
	jailRoot := testStoreDir(t)

	for _, tc := range []struct {
		name string
		fs   FS
	}{
		{"osfs", NoSyncFS(OSFS())},
		{"confined", NoSyncFS(ConfinedFS(jailRoot, OSFS()))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := filepath.Join(jailRoot, tc.name)
			if err := os.MkdirAll(sub, 0o755); err != nil {
				t.Fatal(err)
			}
			group1 := filepath.Join(sub, "group1")
			groupBracket := filepath.Join(sub, "group[1]")

			st1, err := Open(ctx, group1, Options{SegmentSize: 1024, FS: tc.fs})
			if err != nil {
				t.Fatalf("Open(group1): %v", err)
			}
			if err := st1.Append(1, []Entry{ent(1, 1, []byte("from-group1"))}, nil, Durable); err != nil {
				t.Fatalf("Append(group1): %v", err)
			}
			if err := st1.Close(); err != nil {
				t.Fatalf("Close(group1): %v", err)
			}
			group1Snap := snapshotDirBytes(t, group1)

			// 1. Absent group[1] returns fs.ErrNotExist on Inspect instead of reading group1.
			if _, err := Inspect(ctx, groupBracket, Options{FS: tc.fs}); !errors.Is(err, iofs.ErrNotExist) {
				t.Fatalf("Inspect(absent group[1]) = %v, want fs.ErrNotExist", err)
			}

			// 2. Empty existing group[1] returns empty Summary{} instead of group1's stream.
			if err := os.MkdirAll(groupBracket, 0o755); err != nil {
				t.Fatal(err)
			}
			sumEmpty, err := Inspect(ctx, groupBracket, Options{FS: tc.fs})
			if err != nil || len(sumEmpty.Streams) != 0 || sumEmpty.TornTail {
				t.Fatalf("Inspect(empty group[1]) = (%+v, %v), want empty Summary", sumEmpty, err)
			}

			// 3. Incompatible 64-byte Format v1 segment inside group[1] refuses on both
			// Inspect and Open with ErrCorrupt (never overlooked in favor of group1's v2).
			var v1Hdr [64]byte
			binary.LittleEndian.PutUint64(v1Hdr[:8], segMagic)
			v1Hdr[8] = 1 // version 1
			v1Hdr[56] = 1
			v1Path := filepath.Join(groupBracket, "0000000000000001.seg")
			if err := os.WriteFile(v1Path, v1Hdr[:], 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Inspect(ctx, groupBracket, Options{FS: tc.fs}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Inspect(group[1] with v1 file) = %v, want ErrCorrupt", err)
			}
			if stBad, err := Open(ctx, groupBracket, Options{SegmentSize: 1024, FS: tc.fs}); !errors.Is(err, ErrCorrupt) {
				if stBad != nil {
					_ = stBad.Close()
				}
				t.Fatalf("Open(group[1] with v1 file) = %v, want ErrCorrupt", err)
			}
			if rawV1, err := os.ReadFile(v1Path); err != nil || len(rawV1) != 64 {
				t.Fatalf("v1 file inside group[1] mutated or deleted: len=%d err=%v", len(rawV1), err)
			}
			if err := os.Remove(v1Path); err != nil {
				t.Fatal(err)
			}

			// 4. Clean Open on group[1] provisions an independent store without touching group1,
			// and repeated ReadNames() calls on one open Dir handle return fresh complete listings.
			stB, err := Open(ctx, groupBracket, Options{SegmentSize: 1024, FS: tc.fs})
			if err != nil {
				t.Fatalf("Open(clean group[1]): %v", err)
			}
			if err := stB.Append(7, []Entry{ent(1, 1, []byte("from-bracket"))}, nil, Durable); err != nil {
				t.Fatalf("Append(group[1]): %v", err)
			}
			if err := stB.Close(); err != nil {
				t.Fatalf("Close(group[1]): %v", err)
			}
			assertDirBytesUnchanged(t, group1, group1Snap)

			dh, err := tc.fs.OpenDir(groupBracket)
			if err != nil {
				t.Fatalf("OpenDir(group[1]): %v", err)
			}
			n1, err1 := dh.ReadNames()
			n2, err2 := dh.ReadNames()
			sort.Strings(n1)
			sort.Strings(n2)
			if err1 != nil || err2 != nil || len(n1) == 0 || !slices.Equal(n1, n2) {
				_ = dh.Close()
				t.Fatalf("repeated ReadNames() = (%v, %v) vs (%v, %v)", n1, err1, n2, err2)
			}
			extraPath := filepath.Join(groupBracket, "00000042.spare")
			if err := os.WriteFile(extraPath, []byte("spare"), 0o644); err != nil {
				_ = dh.Close()
				t.Fatal(err)
			}
			n3, err3 := dh.ReadNames()
			_ = dh.Close()
			if err3 != nil || !slices.Contains(n3, "00000042.spare") {
				t.Fatalf("third ReadNames() after new file = (%v, %v), want 00000042.spare", n3, err3)
			}

			// 5. Mid-listing ReadNames error with partial names fails Inspect and Open
			// before issuing any OpenRead, OpenWrite, Create, Rename, or Remove.
			pfs := &partialReadNamesFS{
				FS:      tc.fs,
				partial: []string{"0000000000000001.seg", "00000042.spare"},
				err:     errInjected,
			}
			if _, err := Inspect(ctx, groupBracket, Options{FS: pfs}); !errors.Is(err, errInjected) {
				t.Fatalf("Inspect on partial ReadNames error = %v, want errInjected", err)
			}
			if stFail, err := Open(ctx, groupBracket, Options{SegmentSize: 1024, FS: pfs}); !errors.Is(err, errInjected) {
				if stFail != nil {
					_ = stFail.Close()
				}
				t.Fatalf("Open on partial ReadNames error = %v, want errInjected", err)
			}
			if got := pfs.sideCalls.Load(); got != 0 {
				t.Fatalf("partial ReadNames error still issued %d file operations", got)
			}
			if _, err := os.Stat(extraPath); err != nil {
				t.Fatalf("stale spare removed despite ReadNames error: %v", err)
			}

			// 6. Malformed ReadNames entry containing path separator or Windows colon fails before touching files.
			for _, badEntry := range []string{"", ".", "..", "sub/0000000000000001.seg"} {
				badFS := &partialReadNamesFS{
					FS:      tc.fs,
					partial: []string{badEntry},
					err:     nil,
				}
				if _, err := Inspect(ctx, groupBracket, Options{FS: badFS}); err == nil || errors.Is(err, ErrCorrupt) {
					t.Fatalf("Inspect on non-basename %q = %v, want non-ErrCorrupt error", badEntry, err)
				}
				if badFS.sideCalls.Load() != 0 {
					t.Fatalf("non-basename %q issued file calls", badEntry)
				}
			}
		})
	}

	// Cross-OS direct basename validation (including Windows drive-relative and ADS colons).
	for _, badWin := range []string{"", ".", "..", "a/b.seg", `a\b.seg`, "C:0000000000000001.seg", "foo:00000001.spare"} {
		if isValidDirEntryNameForOS(badWin, "windows") {
			t.Fatalf("isValidDirEntryNameForOS(%q, windows) = true, want false", badWin)
		}
	}
	if !isValidDirEntryNameForOS("0000000000000001.seg", "windows") || !isValidDirEntryNameForOS("colon:ok.txt", "linux") {
		t.Fatal("isValidDirEntryNameForOS rejected valid entry name")
	}

	// Concurrent OSFS Dir ReadNames/Sync/TryLock/Close race-safety and post-Close os.ErrClosed.
	dirRacePath := testStoreDir(t)
	if err := os.WriteFile(filepath.Join(dirRacePath, "0000000000000001.seg"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 16; round++ {
		dh, err := OSFS().OpenDir(dirRacePath)
		if err != nil {
			t.Fatalf("OpenDir race round %d: %v", round, err)
		}
		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			_, _ = dh.ReadNames()
		}()
		go func() {
			defer wg.Done()
			_ = dh.Sync()
		}()
		go func() {
			defer wg.Done()
			_ = dh.TryLock()
		}()
		go func() {
			defer wg.Done()
			_ = dh.Close()
		}()
		wg.Wait()
		if _, err := dh.ReadNames(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("post-Close ReadNames() = %v, want os.ErrClosed", err)
		}
		if err := dh.Sync(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("post-Close Sync() = %v, want os.ErrClosed", err)
		}
		if err := dh.TryLock(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("post-Close TryLock() = %v, want os.ErrClosed", err)
		}
		if err := dh.Close(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("second Close() = %v, want os.ErrClosed", err)
		}
	}

	// Unconfined OSFS <symlink>/.. path normalization: Open and Inspect must lock,
	// enumerate, and read/write the single cleaned target directory rather than
	// locking/enumerating the symlink target's parent while writing segments to
	// the lexically cleaned path.
	symBase := testStoreDir(t)
	realStore := filepath.Join(symBase, "jail", "store")
	decoyStore := filepath.Join(symBase, "other", "jail", "store")
	symSub := filepath.Join(symBase, "other", "sub")
	if err := os.MkdirAll(decoyStore, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(symSub, 0o755); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(symBase, "sym")
	if err := os.Symlink(symSub, symLink); err == nil {
		stDecoy, err := Open(ctx, decoyStore, Options{SegmentSize: 1024, FS: NoSyncFS(OSFS())})
		if err != nil {
			t.Fatalf("Open(decoyStore): %v", err)
		}
		if err := stDecoy.Append(9, []Entry{ent(1, 1, []byte("decoy"))}, nil, Durable); err != nil {
			_ = stDecoy.Close()
			t.Fatal(err)
		}
		if err := stDecoy.Close(); err != nil {
			t.Fatal(err)
		}

		stReal, err := Open(ctx, realStore, Options{SegmentSize: 1024, FS: NoSyncFS(OSFS())})
		if err != nil {
			t.Fatalf("Open(realStore): %v", err)
		}
		if err := stReal.Append(1, []Entry{ent(1, 1, []byte("real"))}, nil, Durable); err != nil {
			_ = stReal.Close()
			t.Fatal(err)
		}
		detour := symLink + string(filepath.Separator) + ".." + string(filepath.Separator) + "jail" + string(filepath.Separator) + "store"
		if stSecond, err := Open(ctx, detour, Options{SegmentSize: 1024, FS: NoSyncFS(OSFS())}); !errors.Is(err, ErrLocked) {
			if stSecond != nil {
				_ = stSecond.Close()
			}
			_ = stReal.Close()
			t.Fatalf("Open(unconfined symlink detour) = %v, want ErrLocked against live realStore", err)
		}
		if err := stReal.Close(); err != nil {
			t.Fatal(err)
		}
		sumDetour, err := Inspect(ctx, detour, Options{FS: NoSyncFS(OSFS())})
		if err != nil || len(sumDetour.Streams) != 1 || sumDetour.Streams[1].Last != 1 {
			t.Fatalf("Inspect(unconfined symlink detour) = (%+v, %v), want stream 1 Last=1 from realStore", sumDetour, err)
		}
	}
}

// TestLiteralDirectoryMetacharacterProperty verifies that store directories
// whose names contain glob/regex metacharacters remain strictly isolated from
// decoy sibling stores across Open, Append, Close, and Inspect under both OSFS
// and ConfinedFS.
func TestLiteralDirectoryMetacharacterProperty(t *testing.T) {
	base := testStoreDir(t)
	tokens := []string{"[1]", "[a-z]", "[!a]", "{1,2}", "(x)", "+a", "$9", "^top"}
	if runtime.GOOS != "windows" {
		tokens = append(tokens, "?", "*", `\a`)
	}
	var seq atomic.Uint64
	rapid.Check(t, func(rt *rapid.T) {
		id := seq.Add(1)
		jail := filepath.Join(base, fmt.Sprintf("case-%d", id))
		if err := os.MkdirAll(jail, 0o755); err != nil {
			rt.Fatal(err)
		}
		tok := rapid.SampledFrom(tokens).Draw(rt, "token")
		useConfined := rapid.Bool().Draw(rt, "confined")
		var fsys FS = NoSyncFS(OSFS())
		if useConfined {
			fsys = NoSyncFS(ConfinedFS(jail, OSFS()))
		}

		decoyDir := filepath.Join(jail, "tenant1a")
		metaDir := filepath.Join(jail, "tenant"+tok+"a")
		if metaDir == decoyDir {
			return
		}

		stDecoy, err := Open(context.Background(), decoyDir, Options{SegmentSize: 1024, FS: fsys})
		if err != nil {
			rt.Fatalf("Open decoy %q: %v", decoyDir, err)
		}
		if err := stDecoy.Append(1, []Entry{ent(1, 1, []byte("decoy"))}, nil, Durable); err != nil {
			_ = stDecoy.Close()
			rt.Fatal(err)
		}
		if err := stDecoy.Close(); err != nil {
			rt.Fatal(err)
		}

		if _, err := Inspect(context.Background(), metaDir, Options{FS: fsys}); !errors.Is(err, iofs.ErrNotExist) {
			rt.Fatalf("Inspect absent %q = %v, want fs.ErrNotExist", metaDir, err)
		}
		stMeta, err := Open(context.Background(), metaDir, Options{SegmentSize: 1024, FS: fsys})
		if err != nil {
			rt.Fatalf("Open meta %q: %v", metaDir, err)
		}
		if last1, err := stMeta.Last(1); err != nil || last1 != 0 {
			_ = stMeta.Close()
			rt.Fatalf("meta store inherited decoy stream 1: last=%d err=%v", last1, err)
		}
		if err := stMeta.Append(2, []Entry{ent(1, 1, []byte("meta"))}, nil, Durable); err != nil {
			_ = stMeta.Close()
			rt.Fatal(err)
		}
		if err := stMeta.Close(); err != nil {
			rt.Fatal(err)
		}
		sum, err := Inspect(context.Background(), metaDir, Options{FS: fsys})
		if err != nil || len(sum.Streams) != 1 || sum.Streams[2].Last != 1 {
			rt.Fatalf("Inspect(%q) = (%+v, %v), want stream 2 Last=1", metaDir, sum, err)
		}
	})
}

// TestConfinedFSRootOwnershipAndAncestorSyncChain verifies caller-provisioned
// ConfinedFS root enforcement (fs.ErrNotExist on missing root across Open and
// Inspect without auto-bootstrapping), root sync-only boundary semantics, and
// strict upward directory-sync propagation across direct and nested children
// up through root (never crossing above root and never allowing level > 0
// best-effort open/close exits to bypass required confined syncs).
func TestConfinedFSRootOwnershipAndAncestorSyncChain(t *testing.T) {
	ctx := context.Background()

	// 1. Missing ConfinedFS root matches fs.ErrNotExist across Open, Inspect, and MkdirAll.
	for _, tc := range []struct {
		name string
		mkFS func(missing string) FS
	}{
		{"osfs", func(m string) FS { return ConfinedFS(m, OSFS()) }},
		{"nosync-outer", func(m string) FS { return NoSyncFS(ConfinedFS(m, OSFS())) }},
		{"nosync-inner", func(m string) FS { return ConfinedFS(m, NoSyncFS(OSFS())) }},
		{"custom-faultfs", func(m string) FS { return ConfinedFS(m, newFaultFS()) }},
	} {
		t.Run("missing-root-"+tc.name, func(t *testing.T) {
			missingRoot := filepath.Join(t.TempDir(), "absent-root")
			child := filepath.Join(missingRoot, "nested", "wal")
			fsys := tc.mkFS(missingRoot)

			if _, err := Inspect(ctx, child, Options{FS: fsys}); !errors.Is(err, iofs.ErrNotExist) {
				t.Fatalf("Inspect under missing root = %v, want fs.ErrNotExist", err)
			}
			if st, err := Open(ctx, child, Options{SegmentSize: 1024, FS: fsys}); !errors.Is(err, iofs.ErrNotExist) {
				if st != nil {
					_ = st.Close()
				}
				t.Fatalf("Open under missing root = %v, want fs.ErrNotExist", err)
			}
			if _, err := os.Stat(missingRoot); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing root %q was created on disk (err=%v)", missingRoot, err)
			}
		})
	}

	// 2. Root boundary handle allows only Sync/Close; refuses ReadNames/TryLock;
	// ancestors above root refuse OpenDir with os.ErrPermission without touching inner.
	existingRoot := testStoreDir(t)
	cfsRoot := ConfinedFS(existingRoot, OSFS())
	rd, err := cfsRoot.OpenDir(existingRoot)
	if err != nil {
		t.Fatalf("OpenDir(existingRoot): %v", err)
	}
	if names, err := rd.ReadNames(); !errors.Is(err, os.ErrPermission) || len(names) != 0 {
		t.Fatalf("root ReadNames() = (%v, %v), want os.ErrPermission", names, err)
	}
	if err := rd.TryLock(); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("root TryLock() = %v, want os.ErrPermission", err)
	}
	if entries, err := os.ReadDir(existingRoot); err != nil || len(entries) != 0 {
		t.Fatalf("root TryLock created entries in root: %v (%v)", entries, err)
	}
	if err := rd.Sync(); err != nil {
		t.Fatalf("root Sync(): %v", err)
	}
	if err := rd.Close(); err != nil {
		t.Fatalf("root Close(): %v", err)
	}
	if _, err := rd.ReadNames(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("post-Close root ReadNames() = %v, want os.ErrClosed", err)
	}
	if err := rd.TryLock(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("post-Close root TryLock() = %v, want os.ErrClosed", err)
	}
	if err := rd.Sync(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("post-Close root Sync() = %v, want os.ErrClosed", err)
	}
	if err := rd.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("second root Close() = %v, want os.ErrClosed", err)
	}
	// Direct OpenDir(root) on missing or regular-file root fails eagerly even under NoSyncFS.
	absentRoot := filepath.Join(t.TempDir(), "absent-boundary")
	for _, mfs := range []FS{ConfinedFS(absentRoot, OSFS()), ConfinedFS(absentRoot, NoSyncFS(OSFS())), NoSyncFS(ConfinedFS(absentRoot, OSFS()))} {
		if bd, err := mfs.OpenDir(absentRoot); !errors.Is(err, iofs.ErrNotExist) {
			if bd != nil {
				_ = bd.Close()
			}
			t.Fatalf("OpenDir(absentRoot) = %v, want fs.ErrNotExist", err)
		}
	}
	regFileRoot := filepath.Join(t.TempDir(), "file-boundary")
	if err := os.WriteFile(regFileRoot, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if bd, err := ConfinedFS(regFileRoot, OSFS()).OpenDir(regFileRoot); !errors.Is(err, syscall.ENOTDIR) {
		if bd != nil {
			_ = bd.Close()
		}
		t.Fatalf("OpenDir(regFileRoot) = %v, want syscall.ENOTDIR", err)
	}
	forbid := forbidAllFS{t: t}
	if dAbove, err := ConfinedFS(existingRoot, forbid).OpenDir(filepath.Dir(existingRoot)); !errors.Is(err, os.ErrPermission) {
		if dAbove != nil {
			_ = dAbove.Close()
		}
		t.Fatalf("OpenDir(above root) = %v, want os.ErrPermission", err)
	}

	// 3. Exact synced ancestor chain for direct (root/wal) and nested (root/a/b/wal) children,
	// stopping strictly at root and never touching ancestors above root.
	for _, tc := range []struct {
		name      string
		rel       string
		wantSyncs func(root string) []string
	}{
		{
			name: "direct-child",
			rel:  "wal",
			wantSyncs: func(root string) []string {
				return []string{root}
			},
		},
		{
			name: "nested-child",
			rel:  filepath.Join("a", "b", "wal"),
			wantSyncs: func(root string) []string {
				return []string{
					filepath.Join(root, "a", "b"),
					filepath.Join(root, "a"),
					root,
				}
			},
		},
	} {
		t.Run("chain-"+tc.name, func(t *testing.T) {
			root := testStoreDir(t)
			storeDir := filepath.Join(root, tc.rel)
			ffs := newFaultFS()
			var syncedDirs []string
			ffs.arm("opendir", func(name string) error {
				clean := filepath.Clean(name)
				rel, rerr := filepath.Rel(root, clean)
				if rerr != nil || !filepath.IsLocal(rel) {
					t.Errorf("ConfinedFS leaked OpenDir(%q) above root %q", name, root)
				}
				return nil
			})
			ffs.arm("sync", func(name string) error {
				clean := filepath.Clean(name)
				if clean != filepath.Clean(storeDir) {
					syncedDirs = append(syncedDirs, clean)
				}
				return nil
			})
			st, err := Open(ctx, storeDir, Options{
				SegmentSize: 1024,
				FS:          ConfinedFS(root, ffs),
			})
			if err != nil {
				t.Fatalf("Open(%q): %v", storeDir, err)
			}
			_ = st.Close()
			want := tc.wantSyncs(filepath.Clean(root))
			if !slices.Equal(syncedDirs, want) {
				t.Fatalf("ancestor syncs = %v, want exact %v", syncedDirs, want)
			}
		})
	}

	// 4. Strict confined refusal at EVERY confined ancestor level (including level > 0
	// open and close faults that would be best-effort under unconfined policy).
	for _, opKind := range []string{"opendir", "sync", "close"} {
		for _, targetFn := range []struct {
			label string
			pick  func(root string) string
		}{
			{"level0-ab", func(root string) string { return filepath.Join(root, "a", "b") }},
			{"level1-a", func(root string) string { return filepath.Join(root, "a") }},
			{"level2-root", func(root string) string { return filepath.Clean(root) }},
		} {
			t.Run("strict-"+opKind+"-"+targetFn.label, func(t *testing.T) {
				root := testStoreDir(t)
				target := targetFn.pick(root)
				storeDir := filepath.Join(root, "a", "b", "wal")
				ffs := newFaultFS()
				var rootOpenCalls atomic.Int64
				ffs.arm(opKind, func(name string) error {
					if filepath.Clean(name) != target {
						return nil
					}
					// MkdirAll verifies root exists before the ancestor walk; fail
					// the ancestor walk's root open on call 2 when targeting root opendir.
					if opKind == "opendir" && target == filepath.Clean(root) {
						if rootOpenCalls.Add(1) == 1 {
							return nil
						}
					}
					return errInjected
				})
				st, err := Open(ctx, storeDir, Options{
					SegmentSize: 1024,
					FS:          ConfinedFS(root, ffs),
				})
				if !errors.Is(err, errInjected) {
					if st != nil {
						_ = st.Close()
					}
					t.Fatalf("Open under ConfinedFS with %s fault at %s = %v, want errInjected", opKind, targetFn.label, err)
				}
			})
		}
	}

	// 5. Decorator wrapping ConfinedFS (&faultFS{FS: ConfinedFS(root, OSFS())})
	// preserves strict confined ancestor refusal and stops at root without
	// walking above root.
	outerRoot := testStoreDir(t)
	outerWrap := &faultFS{
		FS:    ConfinedFS(outerRoot, OSFS()),
		hooks: map[string]func(string) error{},
	}
	var outerOpened []string
	outerWrap.arm("opendir", func(name string) error {
		clean := filepath.Clean(name)
		outerOpened = append(outerOpened, clean)
		rel, rerr := filepath.Rel(outerRoot, clean)
		if rerr != nil || !filepath.IsLocal(rel) {
			t.Errorf("outer decorator saw OpenDir(%q) above root %q", name, outerRoot)
		}
		if clean == filepath.Join(outerRoot, "a") {
			return errInjected
		}
		return nil
	})
	if stWrap, err := Open(ctx, filepath.Join(outerRoot, "a", "b", "wal"), Options{
		SegmentSize: 1024,
		FS:          outerWrap,
	}); !errors.Is(err, errInjected) {
		if stWrap != nil {
			_ = stWrap.Close()
		}
		t.Fatalf("outer decorator level-1 fault err = %v, want errInjected", err)
	}
	outerWrap.arm("opendir", func(name string) error {
		clean := filepath.Clean(name)
		rel, rerr := filepath.Rel(outerRoot, clean)
		if rerr != nil || !filepath.IsLocal(rel) {
			t.Errorf("outer decorator saw OpenDir(%q) above root %q", name, outerRoot)
		}
		return nil
	})
	stWrapOK, err := Open(ctx, filepath.Join(outerRoot, "a", "b", "wal"), Options{
		SegmentSize: 1024,
		FS:          NoSyncFS(outerWrap),
	})
	if err != nil {
		t.Fatalf("Open through outer decorator: %v", err)
	}
	_ = stWrapOK.Close()

	// 6. Nested ConfinedFS (broad->narrow, narrow->broad, OSFS and custom FS,
	// disjoint rejection, and symlinked innerRoot escape refusal).
	nestOuter := testStoreDir(t)
	nestInner := filepath.Join(nestOuter, "tenant1")
	if err := os.MkdirAll(nestInner, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, ntc := range []struct {
		name string
		fs   FS
	}{
		{"osfs-broad-narrow", ConfinedFS(nestOuter, ConfinedFS(nestInner, OSFS()))},
		{"osfs-narrow-broad", ConfinedFS(nestInner, ConfinedFS(nestOuter, OSFS()))},
		{"custom-broad-narrow", ConfinedFS(nestOuter, ConfinedFS(nestInner, newFaultFS()))},
		{"custom-narrow-broad", ConfinedFS(nestInner, ConfinedFS(nestOuter, newFaultFS()))},
	} {
		t.Run("nested-"+ntc.name, func(t *testing.T) {
			// Outer-only child (outside nestInner) must be rejected with os.ErrPermission.
			outsideInner := filepath.Join(nestOuter, "other", "wal")
			if stBad, err := Open(ctx, outsideInner, Options{SegmentSize: 1024, FS: NoSyncFS(ntc.fs)}); !errors.Is(err, os.ErrPermission) {
				if stBad != nil {
					_ = stBad.Close()
				}
				t.Fatalf("Open outside inner root = %v, want os.ErrPermission", err)
			}
			if dOuter, err := ntc.fs.OpenDir(nestOuter); !errors.Is(err, os.ErrPermission) {
				if dOuter != nil {
					_ = dOuter.Close()
				}
				t.Fatalf("OpenDir(outerRoot) = %v, want os.ErrPermission", err)
			}
			// Child strictly under nestInner succeeds end-to-end with real Sync().
			wdir := filepath.Join(nestInner, ntc.name, "wal")
			stOK, err := Open(ctx, wdir, Options{SegmentSize: 1024, FS: ntc.fs})
			if err != nil {
				t.Fatalf("Open(%q): %v", wdir, err)
			}
			if err := stOK.Append(1, []Entry{ent(1, 1, []byte("nested-ok"))}, nil, Durable); err != nil {
				_ = stOK.Close()
				t.Fatal(err)
			}
			if err := stOK.Close(); err != nil {
				t.Fatal(err)
			}
			sum, err := Inspect(ctx, wdir, Options{FS: ntc.fs})
			if err != nil || sum.Streams[1].Last != 1 {
				t.Fatalf("Inspect(%q) = (%+v, %v), want stream 1 Last=1", wdir, sum, err)
			}
		})
	}

	// Disjoint nested ConfinedFS rejects all non-empty operations with os.ErrPermission.
	disjointA := testStoreDir(t)
	disjointB := testStoreDir(t)
	disjointFS := ConfinedFS(disjointA, ConfinedFS(disjointB, forbid))
	for _, op := range []struct {
		name string
		call func() error
	}{
		{"OpenDir-A", func() error { _, err := disjointFS.OpenDir(filepath.Join(disjointA, "x")); return err }},
		{"OpenDir-B", func() error { _, err := disjointFS.OpenDir(filepath.Join(disjointB, "x")); return err }},
		{"MkdirAll", func() error { return disjointFS.MkdirAll(filepath.Join(disjointA, "x")) }},
		{"Create", func() error { _, err := disjointFS.Create(filepath.Join(disjointA, "x")); return err }},
		{"OpenWrite", func() error { _, err := disjointFS.OpenWrite(filepath.Join(disjointA, "x")); return err }},
		{"OpenRead", func() error { _, err := disjointFS.OpenRead(filepath.Join(disjointA, "x")); return err }},
		{"Rename", func() error {
			return disjointFS.Rename(filepath.Join(disjointA, "x"), filepath.Join(disjointA, "y"))
		}},
		{"Remove", func() error { return disjointFS.Remove(filepath.Join(disjointA, "x")) }},
	} {
		if err := op.call(); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("disjoint %s = %v, want os.ErrPermission", op.name, err)
		}
	}

	// Symlinked innerRoot inside outerRoot pointing outside outerRoot must be
	// blocked by outerRoot's kernel os.Root confinement across OpenRead, Inspect,
	// Open, and boundary Sync.
	outsideTarget := testStoreDir(t)
	if err := os.WriteFile(filepath.Join(outsideTarget, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	symInner := filepath.Join(nestOuter, "sym-tenant")
	if err := os.Symlink(outsideTarget, symInner); err == nil {
		nestedSymFS := ConfinedFS(nestOuter, ConfinedFS(symInner, OSFS()))
		if rf, err := nestedSymFS.OpenRead(filepath.Join(symInner, "secret.txt")); !errors.Is(err, os.ErrPermission) {
			if rf != nil {
				_ = rf.Close()
			}
			t.Fatalf("nested symlink innerRoot OpenRead = %v, want os.ErrPermission", err)
		}
		if _, err := Inspect(ctx, filepath.Join(symInner, "wal"), Options{FS: nestedSymFS}); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("nested symlink innerRoot Inspect = %v, want os.ErrPermission", err)
		}
		if stSym, err := Open(ctx, filepath.Join(symInner, "wal"), Options{SegmentSize: 1024, FS: nestedSymFS}); !errors.Is(err, os.ErrPermission) {
			if stSym != nil {
				_ = stSym.Close()
			}
			t.Fatalf("nested symlink innerRoot Open = %v, want os.ErrPermission", err)
		}
		for _, symFS := range []FS{
			nestedSymFS,
			ConfinedFS(nestOuter, ConfinedFS(symInner, NoSyncFS(OSFS()))),
			NoSyncFS(nestedSymFS),
		} {
			if bd, err := symFS.OpenDir(symInner); !errors.Is(err, os.ErrPermission) {
				if bd != nil {
					_ = bd.Close()
				}
				t.Fatalf("nested symlink innerRoot OpenDir = %v, want os.ErrPermission", err)
			}
		}
	}

	// Strict root opendir and close faults must also refuse Open under NoSyncFS and UnsafeNoFsync.
	for _, opKind := range []string{"opendir", "close"} {
		for _, noSyncMode := range []string{"nosyncfs", "unsafenofsync"} {
			t.Run("strict-root-nofsync-"+opKind+"-"+noSyncMode, func(t *testing.T) {
				root := testStoreDir(t)
				ffs := newFaultFS()
				var openCalls atomic.Int64
				ffs.arm(opKind, func(name string) error {
					if filepath.Clean(name) != filepath.Clean(root) {
						return nil
					}
					if openCalls.Add(1) == 1 {
						return nil // let MkdirAll's root probe succeed
					}
					return errInjected
				})
				opts := Options{SegmentSize: 1024, FS: ConfinedFS(root, ffs)}
				if noSyncMode == "nosyncfs" {
					opts.FS = NoSyncFS(opts.FS)
				} else {
					opts.UnsafeNoFsync = true
				}
				if st, err := Open(ctx, filepath.Join(root, "a", "wal"), opts); !errors.Is(err, errInjected) {
					if st != nil {
						_ = st.Close()
					}
					t.Fatalf("Open(%s, %s) = %v, want errInjected", opKind, noSyncMode, err)
				}
			})
		}
	}
}
