package wal

// Test-only exports: the pin-refresh re-emission path is driven
// directly by the external-shaped contract tests (the refresh fires
// only when reclamation is blocked, which a small test cannot stage).
func (w *Store) ReemitInstallForTest(stream uint64) error {
	w.refreshMu.Lock()
	defer w.refreshMu.Unlock()
	return w.reemitInstall(stream)
}
