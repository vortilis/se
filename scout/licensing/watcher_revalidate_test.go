// watcher_revalidate_test.go covers two properties of LicenseWatcher: the
// tick is a change DETECTOR rather than a periodic reload, and a certificate this process
// did not fetch gets checked against the platform instead of merely parsed.
//
// Both are asserted through observable effects — how often the parser is reached, how
// often the revalidate hook fires — rather than through internal state, because the point
// is what the machine DOES: whether it reads a file nobody touched, and whether it asks
// about a certificate nobody vouched for.
package licensing

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// countingParser is mockProvider with a call COUNT rather than a flag: these tests are
// about how many times the file was read, so "was it read at all" is not enough.
type countingParser struct {
	parses atomic.Int32
	result *LicenseData
	err    error
}

func (p *countingParser) Parse(_ []byte) (*LicenseData, error) {
	p.parses.Add(1)
	return p.result, p.err
}

// revalidateWatcher wires a watcher with a counting revalidate hook and returns both.
func revalidateWatcher(t *testing.T, mgr *LicenseManager, cfg WatcherConfig) (*LicenseWatcher, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	w := NewLicenseWatcher(mgr, cfg, nil)
	w.SetRevalidateHook(func(_ context.Context) { calls.Add(1) })
	return w, &calls
}

// A tick over an untouched file must do nothing at all.
func TestWatcher_TickWithUnchangedFileDoesNotReload(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	if err := os.WriteFile(licFile, loadTestdataFile(t, "valid.lic"), 0600); err != nil {
		t.Fatal(err)
	}

	parser := &countingParser{result: activeLicense()}
	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(parser)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	parser.parses.Store(0) // the initial Load is not what this measures

	cfg := WatcherConfig{WatchInterval: 30 * time.Millisecond, DebounceInterval: 10 * time.Millisecond}
	w, revalidations := revalidateWatcher(t, mgr, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = w.Start(ctx) }()
	time.Sleep(300 * time.Millisecond) // ~10 ticks
	cancel()
	w.Stop()

	if got := parser.parses.Load(); got != 0 {
		t.Errorf("the file was re-parsed %d times while nothing touched it, want 0", got)
	}
	if got := revalidations.Load(); got != 0 {
		t.Errorf("%d platform round-trips over an untouched file, want 0", got)
	}
}

// A hub that runs free watches a license file that has never existed. A missing file is an
// ANSWER (no license), not a failure: treating it as one would hand every such hub a reload
// on every tick, forever.
func TestWatcher_TickWithAbsentFileDoesNothing(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "never-existed.polar")

	parser := &countingParser{result: activeLicense()}
	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(parser)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	if mgr.State() != StateNoLicense {
		t.Fatalf("precondition: State() = %q, want %q", mgr.State(), StateNoLicense)
	}

	cfg := WatcherConfig{WatchInterval: 30 * time.Millisecond, DebounceInterval: 10 * time.Millisecond}
	w, revalidations := revalidateWatcher(t, mgr, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = w.Start(ctx) }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	w.Stop()

	if got := revalidations.Load(); got != 0 {
		t.Errorf("%d platform round-trips over a file that does not exist, want 0", got)
	}
}

// The ticker cannot be deleted in favor of fsnotify — fsnotify goes deaf silently on
// network filesystems, on exhausted watch descriptors, and in rename storms. Turning it
// into a detector must not turn it into a no-op.
func TestWatcher_TickDetectsChangeMissedByFsnotify(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	if err := os.WriteFile(licFile, loadTestdataFile(t, "valid.lic"), 0600); err != nil {
		t.Fatal(err)
	}

	parser := &countingParser{result: activeLicense()}
	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(parser)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	parser.parses.Store(0)

	// periodicOnly is the path taken when fsnotify could not be set up — the same code the
	// tick runs, without an fsnotify event racing it to the answer.
	cfg := WatcherConfig{WatchInterval: 30 * time.Millisecond, DebounceInterval: 10 * time.Millisecond}
	w := NewLicenseWatcher(mgr, cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go w.worker(ctx)
	go w.periodicOnly(ctx)

	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(licFile, append(loadTestdataFile(t, "valid.lic"), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()

	if got := parser.parses.Load(); got == 0 {
		t.Error("the tick missed a change fsnotify never reported — the fallback is now a no-op")
	}
}

// Our OWN certificate must not look foreign.
//
// A successful validation writes the file, and that write produces an event. Without the
// confirmed-anchor check the sequence is: validate → write → event → "unknown certificate"
// → validate, forever. Breaking the loop by timing would be fragile; it is broken by
// CONTENT — the manager knows which certificate it fetched.
func TestWatcher_ConfirmedCertificateDoesNotTriggerRevalidation(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	if err := os.WriteFile(licFile, loadTestdataFile(t, "valid.lic"), 0600); err != nil {
		t.Fatal(err)
	}

	data := activeLicense()
	data.LicenseKey = "key-abc"
	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: data})
	mgr.NoteConfirmed(data) // what a successful validation does, before it writes

	cfg := WatcherConfig{WatchInterval: time.Hour, DebounceInterval: 10 * time.Millisecond}
	w, revalidations := revalidateWatcher(t, mgr, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	go w.worker(ctx)
	w.signalChange()
	time.Sleep(150 * time.Millisecond)
	cancel()

	if got := revalidations.Load(); got != 0 {
		t.Errorf("%d revalidations of a certificate this process fetched itself, want 0", got)
	}
}

// The other half: a certificate that arrived by some other route gets checked.
//
// Parsing it is not checking it. A valid signature proves the certificate was genuine
// ONCE — an old certificate of this very machine is genuine, and so is one restored from a
// backup taken before the seat was revoked. Both would reset nothing and grant everything.
func TestWatcher_ForeignCertificateTriggersRevalidation(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	if err := os.WriteFile(licFile, loadTestdataFile(t, "valid.lic"), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	// No NoteConfirmed: nothing in this process ever fetched this certificate.

	cfg := WatcherConfig{WatchInterval: time.Hour, DebounceInterval: 10 * time.Millisecond}
	w, revalidations := revalidateWatcher(t, mgr, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	go w.worker(ctx)
	w.signalChange()
	time.Sleep(150 * time.Millisecond)
	cancel()

	if got := revalidations.Load(); got != 1 {
		t.Errorf("revalidations = %d for a certificate nobody vouched for, want 1", got)
	}
}

// Stop must not return while a revalidation is still in flight.
//
// Before the revalidate hook, the worker only ever did a local read and Stop's early return
// was invisible. Now it can be inside a round-trip to the licensing platform that is still
// going to write the license file, and shutdown proceeding past that is how a half-written
// certificate outlives the process that was writing it.
func TestWatcher_StopWaitsForAnInFlightRevalidation(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	if err := os.WriteFile(licFile, loadTestdataFile(t, "valid.lic"), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := newTestWatcherManager(t, licFile)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})

	cfg := WatcherConfig{WatchInterval: time.Hour, DebounceInterval: 10 * time.Millisecond}
	w := NewLicenseWatcher(mgr, cfg, nil)
	w.SetRevalidateHook(func(_ context.Context) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = w.Start(ctx) }()
	w.signalChange()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the revalidation hook never ran")
	}

	cancel()
	stopped := make(chan struct{})
	go func() { w.Stop(); close(stopped) }()

	select {
	case <-stopped:
		t.Fatal("Stop returned while a revalidation was still running")
	case <-time.After(150 * time.Millisecond):
	}

	close(release)
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return once the revalidation finished")
	}
}

// Another certificate read while a verdict STANDS is checked too.
//
// Under a standing refusal applyState returns without touching m.current, so the manager
// goes on holding the old, confirmed certificate. Asking "is m.current confirmed?" would
// answer yes and stay silent. The question has to be about what the STORE holds, which is
// why the manager records what it PARSED, not what it adopted.
func TestWatcher_SwapUnderStandingVerdictTriggersRevalidation(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.lic")
	if err := os.WriteFile(licFile, loadTestdataFile(t, "valid.lic"), 0600); err != nil {
		t.Fatal(err)
	}

	confirmed := activeLicense()
	confirmed.LicenseKey = "key-abc"

	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.NoteConfirmed(confirmed)
	mgr.ForceStateWithMessage(confirmed, StateInvalid, refusalMsg)

	// The file now yields a DIFFERENT certificate — same key, newer issue time, which is
	// what a replayed-forward or restored file looks like.
	swapped := activeLicense()
	swapped.LicenseKey = "key-abc"
	swapped.IssuedAt = confirmed.IssuedAt.Add(time.Minute)
	mgr.SetProvider(&mockProvider{result: swapped})

	cfg := WatcherConfig{WatchInterval: time.Hour, DebounceInterval: 10 * time.Millisecond}
	w, revalidations := revalidateWatcher(t, mgr, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	go w.worker(ctx)
	w.signalChange()
	time.Sleep(150 * time.Millisecond)
	cancel()

	if !mgr.PlatformRefused() {
		t.Fatal("precondition: the verdict did not survive the reload")
	}
	if got := revalidations.Load(); got != 1 {
		t.Errorf("revalidations = %d after a file swap under a standing verdict, want 1 — "+
			"the refusal guard left m.current on the old certificate", got)
	}
}
