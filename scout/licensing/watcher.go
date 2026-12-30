// watcher.go monitors the .lic file for changes using fsnotify + periodic ticker.
// Watches the parent DIRECTORY (not the file), so atomic writes (temp → rename) and a file
// deleted and created again are seen. Filters events by target filename: an update of a
// mounted Secret, which moves the "..data" link instead, is noticed by the tick.
// Debounce via time.AfterFunc + buffered channel.
//
// Two things the watcher deliberately is NOT:
//
//   - It is not a periodic refresh. The tick compares a digest and does nothing when the
//     file has not moved.
//   - It is not a validator. When the certificate on disk turns out not to be one the
//     platform confirmed to us, it ASKS (revalidate hook) rather than judging: a signature
//     that verifies proves the certificate was genuine once, not that it is current.
package licensing

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// absentDigest stands for "there is no license file".
//
// A missing file is an ANSWER (no license), not a failure — loadWithRetry treats
// os.ErrNotExist as terminal for the same reason. It is also the NORMAL state of a hub that
// runs free: the watcher runs over a file that has never existed. Signaling on it would
// hand every such hub a reload on every tick, forever.
var absentDigest [32]byte

// WatcherConfig holds configuration for LicenseWatcher.
type WatcherConfig struct {
	WatchInterval    time.Duration // periodic re-read interval (fallback)
	DebounceInterval time.Duration // debounce for fsnotify events
}

// LicenseWatcher monitors the .lic file and triggers manager.Reload() on changes.
type LicenseWatcher struct {
	manager  *LicenseManager
	config   WatcherConfig
	logger   *logpkg.Logger
	changeCh chan struct{}
	done     chan struct{}
	// workerDone closes when the reload goroutine has exited.
	//
	// Waited on separately from done because the two goroutines end for different reasons:
	// done tracks the event loop, while the worker can be mid-Reload — or, since the
	// revalidate hook landed, mid-round-trip to the licensing platform. Cancellation
	// bounds that (the hook is handed the watcher's context), but Stop returning while a
	// validation is still writing storage is not what the name promises.
	workerDone chan struct{}

	// revalidate is called after a reload that produced a certificate the platform never
	// confirmed to us. nil disables the behavior, which is the correct wiring wherever the
	// file is not the store — under leader election it is a projection of a shared K8s
	// Secret, every replica sees the leader's write, and none of them fetched it.
	//
	// A hook rather than a validator reference: the validator is constructed after the
	// watcher (it needs the Secret store), and a func keeps the watcher free of the
	// validator type for one method.
	revalidate func(context.Context)

	// lastDigest is the digest the previous TICK saw. Owned exclusively by the goroutine
	// running Start / periodicOnly.
	//
	// The fsnotify branch deliberately does NOT touch it: that branch runs inside a
	// time.AfterFunc callback on its own goroutine, and writing here would be a plain data
	// race. The cost is one redundant Reload per tick period after an fsnotify-driven
	// change — the tick then sees a digest differing from what IT last recorded. One extra
	// read per hour beats a mutex between two goroutines that otherwise share nothing.
	lastDigest [32]byte
}

// SetRevalidateHook wires the callback invoked when the certificate on disk is one the
// platform never confirmed to this process. Call before Start.
func (w *LicenseWatcher) SetRevalidateHook(fn func(context.Context)) {
	w.revalidate = fn
}

// NewLicenseWatcher creates a new file watcher for the license file.
func NewLicenseWatcher(manager *LicenseManager, cfg WatcherConfig, log *logpkg.Logger) *LicenseWatcher {
	return &LicenseWatcher{
		manager:    manager,
		config:     cfg,
		logger:     log,
		changeCh:   make(chan struct{}, 1),
		done:       make(chan struct{}),
		workerDone: make(chan struct{}),
	}
}

// Start begins watching the license file. Blocks until ctx is cancelled or Stop is called.
func (w *LicenseWatcher) Start(ctx context.Context) error {
	defer close(w.done)

	// Start worker goroutine
	go w.worker(ctx)

	filePath := w.manager.FilePath()
	dir := filepath.Dir(filePath)
	base := filepath.Base(filePath)

	// Try to set up fsnotify on parent directory
	fsWatcher, err := fsnotify.NewWatcher()
	if err != nil {
		w.logWarn("failed to create fsnotify watcher, using periodic only: %v", err)
		w.periodicOnly(ctx)
		return nil
	}
	defer func() {
		if closeErr := fsWatcher.Close(); closeErr != nil {
			w.logWarn("failed to close fsnotify watcher: %v", closeErr)
		}
	}()

	if err := fsWatcher.Add(dir); err != nil {
		w.logWarn("failed to watch directory %s, using periodic only: %v", dir, err)
		w.periodicOnly(ctx)
		return nil
	}

	w.logInfo("watching directory %s for %s (debounce=%s, interval=%s)", dir, base, w.config.DebounceInterval, w.config.WatchInterval)
	return w.watchEvents(ctx, fsWatcher, base)
}

func (w *LicenseWatcher) watchEvents(ctx context.Context, fsWatcher *fsnotify.Watcher, base string) error {
	var debounceTimer *time.Timer
	var debounceMu sync.Mutex
	ticker := time.NewTicker(w.config.WatchInterval)
	defer ticker.Stop()
	w.primeDigest()

	for {
		select {
		case <-ctx.Done():
			return nil

		case event, ok := <-fsWatcher.Events:
			if !ok {
				return nil
			}

			// Filter: only events for our target file
			if filepath.Base(event.Name) != base {
				continue
			}

			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove) != 0 {
				debounceMu.Lock()
				if debounceTimer != nil {
					debounceTimer.Stop()
				}
				debounceTimer = time.AfterFunc(w.config.DebounceInterval, func() {
					w.signalChange()
				})
				debounceMu.Unlock()
			}

		case err, ok := <-fsWatcher.Errors:
			if !ok {
				return nil
			}
			w.logWarn("fsnotify error: %v", err)

		case <-ticker.C:
			w.tickCheck()
		}
	}
}

// Stop waits for the watcher to finish. The caller cancels the context; this only blocks
// until both goroutines have actually left.
//
// Both, not just the event loop: the worker may be inside a reload or a platform
// round-trip, and returning early would let shutdown proceed while a validation is still
// writing the license file.
func (w *LicenseWatcher) Stop() {
	<-w.done
	<-w.workerDone
}

// periodicOnly runs when fsnotify is unavailable.
func (w *LicenseWatcher) periodicOnly(ctx context.Context) {
	ticker := time.NewTicker(w.config.WatchInterval)
	defer ticker.Stop()
	w.primeDigest()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.tickCheck()
		}
	}
}

// worker processes reload signals.
func (w *LicenseWatcher) worker(ctx context.Context) {
	defer close(w.workerDone)
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.changeCh:
			if err := w.manager.Reload(); err != nil {
				w.logWarn("reload failed: %v", err)
			}
			// A certificate we did not fetch ourselves has never been checked against the
			// platform, and reading it does not check it: a valid signature proves the
			// certificate was genuine ONCE. An old certificate of this very machine is
			// genuine — it would reset nothing while granting everything — and so is one
			// restored from a backup taken before a seat was revoked.
			//
			// Asking is bounded by the validator's rate floor, so a file changing in a loop
			// cannot turn into a stream of requests.
			if w.revalidate != nil && !w.manager.IsConfirmedCertificate() {
				w.logInfo("license file holds a certificate this process did not fetch, revalidating")
				w.revalidate(ctx)
			}
			// Drain pending signal (prevents duplicate processing)
			select {
			case <-w.changeCh:
			default:
			}
		}
	}
}

// primeDigest records the file as it stands at startup, so the first tick does not read a
// difference merely because nobody had looked before.
func (w *LicenseWatcher) primeDigest() {
	if digest, err := w.fileDigest(); err == nil {
		w.lastDigest = digest
	}
}

// tickCheck runs the periodic fallback. Unlike the fsnotify path it has to decide for
// itself whether anything happened: it fires on a schedule, not on an event.
//
// The ticker cannot simply be deleted in favor of fsnotify — fsnotify goes deaf silently
// (network filesystems, exhausted watch descriptors, events dropped in a rename storm) —
// but it also must not keep re-reading a file nobody touched.
func (w *LicenseWatcher) tickCheck() {
	digest, err := w.fileDigest()
	if err != nil {
		// An I/O failure is a state the manager must judge, not one the watcher may
		// swallow: reads fail closed, and a license file that cannot be read is a verdict.
		w.signalChange()
		return
	}
	if digest == w.lastDigest {
		return
	}
	w.lastDigest = digest
	w.signalChange()
}

// fileDigest hashes the license file as it sits on disk.
//
// Over the RAW bytes, before decryption — the watcher has no key and needs none. That
// makes it a CONSERVATIVE detector: encryptWithSalt draws a fresh random GCM nonce per
// write, so re-saving identical content produces different ciphertext and reads as a
// change. False positives cost one Reload; false negatives are impossible, which is the
// direction that matters.
func (w *LicenseWatcher) fileDigest() ([32]byte, error) {
	raw, err := os.ReadFile(w.manager.FilePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return absentDigest, nil
		}
		return absentDigest, err
	}
	return sha256.Sum256(raw), nil
}

// signalChange sends a non-blocking signal to the worker.
func (w *LicenseWatcher) signalChange() {
	select {
	case w.changeCh <- struct{}{}:
	default:
	}
}

func (w *LicenseWatcher) logInfo(format string, args ...any) {
	if w.logger != nil {
		w.logger.TypedInfof(logpkg.LogTypeLicensing, format, args...)
	}
}

func (w *LicenseWatcher) logWarn(format string, args ...any) {
	if w.logger != nil {
		w.logger.TypedWarnf(logpkg.LogTypeLicensing, format, args...)
	}
}
