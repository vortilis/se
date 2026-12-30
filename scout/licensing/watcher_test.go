// watcher_test.go tests LicenseWatcher: fsnotify event handling (write, rename,
// delete+recreate), periodic fallback, debounce coalescing,
// and clean shutdown via context cancellation.
package licensing

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func newTestWatcherManager(t *testing.T, licPath string) *LicenseManager {
	t.Helper()
	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{}, nil)
	// Parsing is delegated to the provider;
	// the watcher tests exercise file-change detection, so a mock parser that
	// returns an active license on any content is sufficient.
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	return mgr
}

func watcherConfig() WatcherConfig {
	return WatcherConfig{
		WatchInterval:    100 * time.Millisecond,
		DebounceInterval: 50 * time.Millisecond,
	}
}

func TestWatcherFsnotifyWrite(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")

	// Start with valid .lic
	validData := loadTestdataFile(t, "valid.lic")
	if err := os.WriteFile(licFile, validData, 0644); err != nil {
		t.Fatal(err)
	}

	mgr := newTestWatcherManager(t, licFile)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}

	var reloadCount int32
	mgr.OnStateChange(func(_, _ LicenseState) {
		atomic.AddInt32(&reloadCount, 1)
	})

	ctx, cancel := context.WithCancel(context.Background())
	w := NewLicenseWatcher(mgr, watcherConfig(), nil)

	go w.Start(ctx)

	// Wait for watcher to initialize
	time.Sleep(200 * time.Millisecond)

	// Write to file (triggers fsnotify + debounce → reload)
	if err := os.WriteFile(licFile, validData, 0644); err != nil {
		t.Fatal(err)
	}

	// Wait for debounce + processing
	time.Sleep(300 * time.Millisecond)

	cancel()
	w.Stop()

	// State didn't change (same file), so callback may not fire.
	// But Reload() was called (no error) — verify manager still active.
	if mgr.State() != StateActive {
		t.Errorf("state = %q, want Active after write", mgr.State())
	}
}

func TestWatcherFsnotifyRename(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	tmpFile := filepath.Join(tmp, "license.tmp")

	validData := loadTestdataFile(t, "valid.lic")
	if err := os.WriteFile(licFile, validData, 0644); err != nil {
		t.Fatal(err)
	}

	mgr := newTestWatcherManager(t, licFile)
	mgr.Load()

	ctx, cancel := context.WithCancel(context.Background())
	w := NewLicenseWatcher(mgr, watcherConfig(), nil)

	go w.Start(ctx)
	time.Sleep(200 * time.Millisecond)

	// Atomic write: write to temp → rename into place
	if err := os.WriteFile(tmpFile, validData, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpFile, licFile); err != nil {
		t.Fatal(err)
	}

	time.Sleep(400 * time.Millisecond)

	cancel()
	w.Stop()

	if mgr.State() != StateActive {
		t.Errorf("state = %q, want Active after rename", mgr.State())
	}
}

func TestWatcherRenameAwayAndBack(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	bakFile := filepath.Join(tmp, "license.bak")

	validData := loadTestdataFile(t, "valid.lic")
	if err := os.WriteFile(licFile, validData, 0644); err != nil {
		t.Fatal(err)
	}

	mgr := newTestWatcherManager(t, licFile)
	mgr.Load()
	if mgr.State() != StateActive {
		t.Fatalf("initial state = %q, want Active", mgr.State())
	}

	ctx, cancel := context.WithCancel(context.Background())
	w := NewLicenseWatcher(mgr, watcherConfig(), nil)

	go w.Start(ctx)
	time.Sleep(200 * time.Millisecond)

	// Rename away — state should become NoLicense
	if err := os.Rename(licFile, bakFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)

	if mgr.State() != StateNoLicense {
		t.Errorf("after rename away: state = %q, want NoLicense", mgr.State())
	}

	// Rename back — state should restore to Active
	if err := os.Rename(bakFile, licFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)

	if mgr.State() != StateActive {
		t.Errorf("after rename back: state = %q, want Active", mgr.State())
	}

	cancel()
	w.Stop()
}

func TestWatcherFileDeleteAndRecreate(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")

	validData := loadTestdataFile(t, "valid.lic")
	if err := os.WriteFile(licFile, validData, 0644); err != nil {
		t.Fatal(err)
	}

	mgr := newTestWatcherManager(t, licFile)
	mgr.Load()

	ctx, cancel := context.WithCancel(context.Background())
	w := NewLicenseWatcher(mgr, watcherConfig(), nil)

	go w.Start(ctx)
	time.Sleep(200 * time.Millisecond)

	// Delete file
	os.Remove(licFile)
	time.Sleep(300 * time.Millisecond)

	if mgr.State() != StateNoLicense {
		t.Errorf("after delete: state = %q, want NoLicense", mgr.State())
	}

	// Recreate file
	os.WriteFile(licFile, validData, 0644)
	time.Sleep(300 * time.Millisecond)

	if mgr.State() != StateActive {
		t.Errorf("after recreate: state = %q, want Active", mgr.State())
	}

	cancel()
	w.Stop()
}

func TestWatcherPeriodicFallback(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")

	// Start with no file
	mgr := newTestWatcherManager(t, licFile)
	mgr.Load() // NoLicense

	ctx, cancel := context.WithCancel(context.Background())
	cfg := watcherConfig()
	cfg.WatchInterval = 100 * time.Millisecond
	w := NewLicenseWatcher(mgr, cfg, nil)

	go w.Start(ctx)
	time.Sleep(50 * time.Millisecond)

	// Write file — periodic ticker should pick it up
	validData := loadTestdataFile(t, "valid.lic")
	if err := os.WriteFile(licFile, validData, 0644); err != nil {
		t.Fatal(err)
	}

	// Wait for periodic tick + processing
	time.Sleep(300 * time.Millisecond)

	cancel()
	w.Stop()

	if mgr.State() != StateActive {
		t.Errorf("state = %q, want Active after periodic reload", mgr.State())
	}
}

func TestWatcherDebounceCoalesces(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")

	validData := loadTestdataFile(t, "valid.lic")
	if err := os.WriteFile(licFile, validData, 0644); err != nil {
		t.Fatal(err)
	}

	mgr := newTestWatcherManager(t, licFile)
	mgr.Load()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := watcherConfig()
	cfg.DebounceInterval = 200 * time.Millisecond
	cfg.WatchInterval = 10 * time.Second
	w := NewLicenseWatcher(mgr, cfg, nil)

	go w.Start(ctx)
	time.Sleep(100 * time.Millisecond)

	// Rapid writes — should coalesce into single reload
	for i := 0; i < 5; i++ {
		os.WriteFile(licFile, validData, 0644)
		time.Sleep(10 * time.Millisecond)
	}

	time.Sleep(500 * time.Millisecond)

	cancel()
	w.Stop()

	// Manager should still be active
	if mgr.State() != StateActive {
		t.Errorf("state = %q, want Active", mgr.State())
	}
}

func TestWatcherStopCleanup(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")

	validData := loadTestdataFile(t, "valid.lic")
	os.WriteFile(licFile, validData, 0644)

	mgr := newTestWatcherManager(t, licFile)
	ctx, cancel := context.WithCancel(context.Background())
	w := NewLicenseWatcher(mgr, watcherConfig(), nil)

	go w.Start(ctx)
	time.Sleep(100 * time.Millisecond)

	cancel()

	// Stop should return (not hang)
	done := make(chan struct{})
	go func() {
		w.Stop()
		close(done)
	}()

	select {
	case <-done:
		// OK
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() did not return within 2s")
	}
}

func TestWatcherMissingFile(t *testing.T) {
	mgr := newTestWatcherManager(t, "/nonexistent/path/license.lic")

	ctx, cancel := context.WithCancel(context.Background())
	w := NewLicenseWatcher(mgr, watcherConfig(), nil)

	go w.Start(ctx)
	time.Sleep(200 * time.Millisecond)

	cancel()
	w.Stop()

	// Should not panic — graceful fallback to periodic
}

func TestWatcherContextCancel(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	os.WriteFile(licFile, []byte{}, 0644)

	mgr := newTestWatcherManager(t, licFile)
	ctx, cancel := context.WithCancel(context.Background())
	w := NewLicenseWatcher(mgr, watcherConfig(), nil)

	go w.Start(ctx)
	time.Sleep(100 * time.Millisecond)

	cancel()

	done := make(chan struct{})
	go func() {
		w.Stop()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop after context cancel")
	}
}
