package wal

import (
	"os"
	"testing"
)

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
