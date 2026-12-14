package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zeebo/xxh3"
)

// entryEqual treats nil and empty payloads as equal (the codec does not
// distinguish them: a zero-length payload round-trips as nil).
func entryEqual(a, b Entry) bool {
	if a.Index != b.Index || a.Epoch != b.Epoch || a.Tag != b.Tag {
		return false
	}
	if len(a.Payload) == 0 && len(b.Payload) == 0 {
		return true
	}
	return reflect.DeepEqual(a.Payload, b.Payload)
}

func ent(i, epoch uint64, payload []byte) Entry {
	return Entry{Index: i, Epoch: epoch, Payload: payload}
}

func cellOf(w0, w1, w2 uint64) *Cell {
	return &Cell{Words: [5]uint64{w0, w1, w2}}
}

// faultFS wraps the real seam with per-operation error hooks — the fault-
// injection half of the FS seam. Each test walks one previously uninjectable
// error path to its documented outcome: the store poisons and every
// subsequent operation fails (docs/specs/wal.md §8, REQ-wal-poison-latch).
type faultFS struct {
	FS
	mu    sync.Mutex
	hooks map[string]func(name string) error
}

func newFaultFS() *faultFS {
	return &faultFS{FS: osFS{}, hooks: map[string]func(string) error{}}
}

func (f *faultFS) Unwrap() FS { return f.FS }

func (f *faultFS) arm(op string, hook func(name string) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hooks[op] = hook
}

func (f *faultFS) fire(op, name string) error {
	f.mu.Lock()
	h := f.hooks[op]
	f.mu.Unlock()
	if h == nil {
		return nil
	}
	return h(name)
}

func (f *faultFS) Create(name string) (File, error) {
	if err := f.fire("create", name); err != nil {
		return nil, err
	}
	wf, err := f.FS.Create(name)
	if err != nil {
		return nil, err
	}
	return &faultFile{File: wf, name: name, fs: f}, nil
}

func (f *faultFS) OpenWrite(name string) (File, error) {
	if err := f.fire("openwrite", name); err != nil {
		return nil, err
	}
	wf, err := f.FS.OpenWrite(name)
	if err != nil {
		return nil, err
	}
	return &faultFile{File: wf, name: name, fs: f}, nil
}

func (f *faultFS) OpenRead(name string) (File, error) {
	if err := f.fire("openread", name); err != nil {
		return nil, err
	}
	wf, err := f.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	return &faultFile{File: wf, name: name, fs: f}, nil
}

func (f *faultFS) OpenDir(name string) (Dir, error) {
	if err := f.fire("opendir", name); err != nil {
		return nil, err
	}
	wd, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &faultDir{Dir: wd, name: name, fs: f}, nil
}

func (f *faultFS) Rename(oldpath, newpath string) error {
	if err := f.fire("rename", newpath); err != nil {
		return err
	}
	return f.FS.Rename(oldpath, newpath)
}

func (f *faultFS) Remove(name string) error {
	if err := f.fire("remove", name); err != nil {
		return err
	}
	return f.FS.Remove(name)
}

type faultFile struct {
	File
	name string
	fs   *faultFS
}

func (f *faultFile) ReadAt(p []byte, off int64) (int, error) {
	if err := f.fs.fire("readat", f.name); err != nil {
		return 0, err
	}
	return f.File.ReadAt(p, off)
}

func (f *faultFile) WriteAt(p []byte, off int64) (int, error) {
	if err := f.fs.fire("writeat", f.name); err != nil {
		return 0, err
	}
	return f.File.WriteAt(p, off)
}

func (f *faultFile) Close() error {
	if err := f.fs.fire("close", f.name); err != nil {
		_ = f.File.Close()
		return err
	}
	return f.File.Close()
}

func (f *faultFile) Datasync() error {
	if err := f.fs.fire("datasync", f.name); err != nil {
		return err
	}
	return f.File.Datasync()
}

func (f *faultFile) Sync() error {
	if err := f.fs.fire("sync", f.name); err != nil {
		return err
	}
	return f.File.Sync()
}

func (f *faultFile) Fallocate(size int64) error {
	if err := f.fs.fire("fallocate", f.name); err != nil {
		return err
	}
	return f.File.Fallocate(size)
}

type faultDir struct {
	Dir
	name string
	fs   *faultFS
}

func (d *faultDir) Unwrap() Dir { return d.Dir }

func (d *faultDir) ReadNames() ([]string, error) {
	if err := d.fs.fire("readnames", d.name); err != nil {
		return nil, err
	}
	return d.Dir.ReadNames()
}

func (d *faultDir) Sync() error {
	if err := d.fs.fire("sync", d.name); err != nil {
		return err
	}
	return d.Dir.Sync()
}

func (d *faultDir) TryLock() error {
	if err := d.fs.fire("trylock", d.name); err != nil {
		return err
	}
	return d.Dir.TryLock()
}

func (d *faultDir) Close() error {
	if err := d.fs.fire("close", d.name); err != nil {
		_ = d.Dir.Close()
		return err
	}
	return d.Dir.Close()
}

const errInjected Error = "injected fault"

// assertPoisoned: the poison contract after any append-path fault — every
// operation fails, reads included, and the cause is the injected error.
func assertPoisoned(t *testing.T, st *Store) {
	t.Helper()
	m := st.Metrics()
	if !m.Poisoned || !errors.Is(m.PoisonCause, errInjected) {
		t.Fatalf("store not poisoned by the injected fault: %+v", m)
	}
	if err := st.Append(9, []Entry{ent(1, 1, []byte{1})}, nil, Durable); err == nil {
		t.Fatal("poisoned store accepted an append")
	}
	// The discriminating probe: a Lazy append never reaches sync, so only
	// the write-side poison gate can fail it — without that gate it would
	// ack and mutate live state past the latch.
	if err := st.Append(9, nil, cellOf(9, 9, 9), Lazy); err == nil {
		t.Fatal("poisoned store acked a lazy append")
	}
	if _, err := st.Last(1); err == nil {
		t.Fatal("poisoned store served a read")
	}
	if _, err := st.Entries(1, 1, 2, math.MaxInt64); err == nil {
		t.Fatal("poisoned store served entries")
	}
	if err := st.Remove(1); err == nil {
		t.Fatal("poisoned store acked a removal")
	}
	// Seal's no-op fast path must not ack either: a retried Seal after a
	// failed flush would otherwise vouch for a possibly-phantom fence.
	if err := st.Seal(1); err == nil {
		t.Fatal("poisoned store acked a seal")
	}
	if err := st.Seal(9); err == nil {
		t.Fatal("poisoned store acked a fresh seal")
	}
	// Close is not exempt: a poisoned Close must return the latched
	// cause, never flush-and-ack (§2's clean-Close lazy promise would
	// otherwise ride a flush §8 says cannot be trusted).
	if err := st.Close(); !errors.Is(err, errInjected) {
		t.Fatalf("poisoned Close returned %v, want the latched cause", err)
	}
}

func openFault(t *testing.T, ffs *faultFS, o Options) *Store {
	t.Helper()
	o.FS = ffs
	st, err := Open(context.Background(), testStoreDir(t), o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// removeAllRetry: property-iteration cleanup.
func removeAllRetry(dir string) error {
	return os.RemoveAll(dir)
}

func cloneEntries(in []Entry) []Entry {
	if len(in) == 0 {
		return nil
	}
	out := make([]Entry, len(in))
	for i, e := range in {
		e.Payload = bytes.Clone(e.Payload)
		out[i] = e
	}
	return out
}

type hookReadFS struct {
	FS
	mu     sync.Mutex
	onRead func(name string, off int64)
}

func (h *hookReadFS) Unwrap() FS { return h.FS }

func (h *hookReadFS) setOnRead(fn func(name string, off int64)) {
	h.mu.Lock()
	h.onRead = fn
	h.mu.Unlock()
}

func (h *hookReadFS) OpenRead(name string) (File, error) {
	f, err := h.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	return &hookReadFile{File: f, name: name, parent: h}, nil
}

type hookReadFile struct {
	File
	name   string
	parent *hookReadFS
}

func (f *hookReadFile) ReadAt(p []byte, off int64) (int, error) {
	f.parent.mu.Lock()
	fn := f.parent.onRead
	f.parent.mu.Unlock()
	if fn != nil {
		fn(f.name, off)
	}
	return f.File.ReadAt(p, off)
}

type steppedVectoredFS struct {
	FS
	writevCalls   atomic.Int64
	writeAtCalls  atomic.Int64
	maxIov        int
	shortStep     int
	failOnWritev  atomic.Int64
	dropVecOnOpen atomic.Bool
}

func (s *steppedVectoredFS) Unwrap() FS { return s.FS }

type steppedVectoredFile struct {
	File
	parent *steppedVectoredFS
}

func (f *steppedVectoredFile) WriteAt(p []byte, off int64) (int, error) {
	f.parent.writeAtCalls.Add(1)
	return f.File.WriteAt(p, off)
}

func (f *steppedVectoredFile) writevAt(bufs [][]byte, off int64) (int, error) {
	callIdx := f.parent.writevCalls.Add(1)
	if failAt := f.parent.failOnWritev.Load(); failAt > 0 && callIdx >= failAt {
		return 0, errors.New("injected writevAt fault")
	}
	return writevAtStepped(func(chunk [][]byte, coff int64) (int, error) {
		var flat []byte
		for _, c := range chunk {
			flat = append(flat, c...)
		}
		if f.parent.shortStep > 0 && len(flat) > f.parent.shortStep {
			flat = flat[:f.parent.shortStep]
		}
		return f.File.WriteAt(flat, coff)
	}, bufs, off, f.parent.maxIov)
}

type plainWrapperFile struct {
	File
	parent *steppedVectoredFS
}

func (f *plainWrapperFile) WriteAt(p []byte, off int64) (int, error) {
	f.parent.writeAtCalls.Add(1)
	return f.File.WriteAt(p, off)
}

func (s *steppedVectoredFS) wrap(f File, err error) (File, error) {
	if err != nil {
		return nil, err
	}
	if s.dropVecOnOpen.Load() {
		return &plainWrapperFile{File: f, parent: s}, nil
	}
	return &steppedVectoredFile{File: f, parent: s}, nil
}

func (s *steppedVectoredFS) Create(name string) (File, error) {
	return s.wrap(s.FS.Create(name))
}

func (s *steppedVectoredFS) OpenWrite(name string) (File, error) {
	return s.wrap(s.FS.OpenWrite(name))
}

// testStoreDir returns a fresh store directory in the harness's own
// tempdir span — the observation tools recognize it; writes never
// land inside the oracle package directory (the observation bracket).
func testStoreDir(t testing.TB) string {
	t.Helper()
	return t.TempDir()
}

// testFS is the suites' default seam: the directory-durability walk
// answers virtually at the tempdir root and above (nothing outside
// the store's own tree is read — the walk to "/" was the one unstable
// observation input), and device flushes are elided with every call
// path, counter, and error-injection hook live. The real seam keeps
// its own smoke coverage in TestRealSeamSmoke.
func testFS() FS { return NoSyncFS(ConfinedFS(os.TempDir(), OSFS())) }

// testOptions injects the suites' default seam when the site names
// none; every other knob passes through unchanged.
func testOptions(o Options) Options {
	if o.FS == nil {
		o.FS = testFS()
	}
	return o
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testEncKey(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

func rehashSegmentChain(raw []byte, seq uint64) {
	seed := initialChainSeed(binary.LittleEndian.Uint64(raw[chainSeedOff:]), seq)
	off := headerLen
	sealPt := int(binary.LittleEndian.Uint64(raw[sealOff:]))
	limit := len(raw)
	if sealPt > 0 && sealPt <= len(raw) {
		limit = sealPt
	}
	for off+recHdrLen <= limit {
		plen := int(binary.LittleEndian.Uint32(raw[off:]))
		if plen == 0 || off+recHdrLen+plen > limit {
			break
		}
		body := raw[off+recHdrLen : off+recHdrLen+plen]
		d := xxh3.HashSeed(body, seed)
		binary.LittleEndian.PutUint64(raw[off+4:], d)
		seed = d
		off += recHdrLen + plen
	}
}

// countingReadFS counts OpenRead, Close, and ReadAt bytes across cold-read
// and replay paths while passing all other FS operations through unchanged.
type countingReadFS struct {
	FS
	openReads  *atomic.Int64
	closeReads *atomic.Int64
	readBytes  *atomic.Int64
}

func (c *countingReadFS) Unwrap() FS { return c.FS }

func (c *countingReadFS) OpenRead(name string) (File, error) {
	f, err := c.FS.OpenRead(name)
	if err != nil {
		return nil, err
	}
	if c.openReads != nil {
		c.openReads.Add(1)
	}
	return countingReadFile{File: f, closes: c.closeReads, readBytes: c.readBytes}, nil
}

type countingReadFile struct {
	File
	closes    *atomic.Int64
	readBytes *atomic.Int64
}

func (c countingReadFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.File.ReadAt(p, off)
	if c.readBytes != nil {
		c.readBytes.Add(int64(n))
	}
	return n, err
}

func (c countingReadFile) Close() error {
	if c.closes != nil {
		c.closes.Add(1)
	}
	return c.File.Close()
}
