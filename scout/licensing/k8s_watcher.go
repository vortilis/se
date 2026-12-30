// k8s_watcher.go provides SecretWatcher -- watches K8s Secret "scout-license" for instant
// license propagation across replicas. Uses client-go Watch API with exponential backoff
// on errors; before each watch it reads the Secret, since a deletion that fell between two
// watches comes as no event. On Added/Modified events, extracts license PEM from Secret data and calls
// manager.ReloadFromBytes(). On Deleted, resets deterministically via
// manager.ReloadFromBytes(nil, nil) → StateNoLicense (no file re-read).
// Complements LicenseWatcher (fsnotify+ticker) as the fast path (1-3s vs 5min).
package licensing

import (
	"context"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// SecretWatcher watches K8s Secret for license changes and triggers reload.
type SecretWatcher struct {
	clientset kubernetes.Interface
	namespace string
	manager   *LicenseManager
	config    WatcherConfig
	logger    *logpkg.Logger

	changeCh chan struct{}
	done     chan struct{}

	// pemBytes/saltBytes hold the latest data from watch event, read by worker after signal.
	// Protected by pemMu (event loop writes, worker reads).
	pemMu     sync.Mutex
	pemBytes  []byte
	saltBytes []byte
	deleted   bool // true when last event was Deleted
}

// NewSecretWatcher creates a new K8s Secret watcher for license propagation.
func NewSecretWatcher(clientset kubernetes.Interface, namespace string, manager *LicenseManager, cfg WatcherConfig, log *logpkg.Logger) *SecretWatcher {
	return &SecretWatcher{
		clientset: clientset,
		namespace: namespace,
		manager:   manager,
		config:    cfg,
		logger:    log,
		changeCh:  make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
}

// Start begins watching the K8s Secret. Runs until ctx is cancelled.
func (sw *SecretWatcher) Start(ctx context.Context) {
	defer close(sw.done)

	var worker sync.WaitGroup
	defer worker.Wait() // Stop waits for a reload that is running, too
	worker.Go(func() { sw.worker(ctx) })

	backoff := time.Second // initial backoff
	for {
		if ctx.Err() != nil {
			sw.logInfo("SecretWatcher: stopped")
			return
		}

		watcher, err := sw.watch(ctx)
		if err != nil {
			if ctx.Err() != nil {
				sw.logInfo("SecretWatcher: stopped")
				return
			}
			sw.logWarn("SecretWatcher: watch error: %v, reconnecting in %s", err, backoff)
			select {
			case <-ctx.Done():
				sw.logInfo("SecretWatcher: stopped")
				return
			case <-time.After(backoff):
			}
			backoff = sw.nextBackoff(backoff)
			continue
		}

		sw.logInfo("SecretWatcher: watch established on secret %s/%s", sw.namespace, secretName)
		backoff = time.Second // reset on successful connection

		sw.consumeEvents(ctx, watcher)
		watcher.Stop()
	}
}

// watch takes the Secret as it is now and opens a watch from that revision on. Without a
// Secret the watch has no revision and starts with one created meanwhile.
func (sw *SecretWatcher) watch(ctx context.Context) (watch.Interface, error) {
	secrets := sw.clientset.CoreV1().Secrets(sw.namespace)
	options := metav1.ListOptions{FieldSelector: "metadata.name=" + secretName}
	secret, err := secrets.Get(ctx, secretName, metav1.GetOptions{})
	switch {
	case err == nil:
		options.ResourceVersion = secret.ResourceVersion
		sw.storeEventData(secret.Data[secretKeyLicense], secret.Data[secretKeySalt], false)
		sw.signalChange()
	case !apierrors.IsNotFound(err):
		return nil, err
	case sw.manager.State() != StateNoLicense:
		sw.storeEventData(nil, nil, true)
		sw.signalChange()
	}
	return secrets.Watch(ctx, options)
}

// Stop waits for the watcher goroutine to finish (context must be cancelled first).
func (sw *SecretWatcher) Stop() {
	<-sw.done
}

// consumeEvents processes watch events until channel closes or ctx is cancelled.
// No timer outlives it: an event still waiting is signaled at once.
func (sw *SecretWatcher) consumeEvents(ctx context.Context, w watch.Interface) {
	consumeSecretWatchEvents(ctx, w, secretWatchEventCallbacks{
		watcherName: "SecretWatcher",
		secretName:  secretName,
		store:       sw.storeEventData,
		debounce:    sw.resetDebounce,
		flush:       sw.signalChange,
		logInfo:     sw.logInfo,
	})
}

func (sw *SecretWatcher) storeEventData(pemData, saltData []byte, deleted bool) {
	sw.pemMu.Lock()
	sw.pemBytes = pemData
	sw.saltBytes = saltData
	sw.deleted = deleted
	sw.pemMu.Unlock()
}

// resetDebounce stops any pending debounce timer and starts a new one.
// Extracted to avoid duplicating the debounce pattern for each event type.
func (sw *SecretWatcher) resetDebounce(mu *sync.Mutex, timer **time.Timer) {
	mu.Lock()
	if *timer != nil {
		(*timer).Stop()
	}
	*timer = time.AfterFunc(sw.config.DebounceInterval, func() {
		sw.signalChange()
	})
	mu.Unlock()
}

// worker processes reload signals from the change channel.
func (sw *SecretWatcher) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-sw.changeCh:
			sw.pemMu.Lock()
			pemData := sw.pemBytes
			saltData := sw.saltBytes
			isDeleted := sw.deleted
			sw.pemMu.Unlock()

			if isDeleted {
				sw.logInfo("SecretWatcher: secret deleted, license cleared")
				// Deterministic reset: the Secret is gone, so drop straight to
				// StateNoLicense. Re-reading the license file here
				// could resurrect stale state: a still-mounted or
				// foreign file that fails to parse keeps the previous state.
				_ = sw.manager.ReloadFromBytes(nil, nil) // len==0 → StateNoLicense, never errors
			} else {
				sw.logInfo("SecretWatcher: reloading license from watch event (dataSize=%d, saltSize=%d)", len(pemData), len(saltData))
				if err := sw.manager.ReloadFromBytes(pemData, saltData); err != nil {
					sw.logWarn("SecretWatcher: reload from watch event failed: %v", err)
				} else {
					sw.logInfo("SecretWatcher: license reloaded from watch event, state=%s", sw.manager.State())
				}
			}
			// A signal that came meanwhile stays: it may be about newer data.
		}
	}
}

// signalChange sends a non-blocking signal to the worker.
func (sw *SecretWatcher) signalChange() {
	select {
	case sw.changeCh <- struct{}{}:
	default:
	}
}

// nextBackoff doubles the backoff duration, capped at WatchInterval.
func (sw *SecretWatcher) nextBackoff(current time.Duration) time.Duration {
	next := current * 2
	if next > sw.config.WatchInterval {
		return sw.config.WatchInterval
	}
	return next
}

func (sw *SecretWatcher) logInfo(format string, args ...any) {
	if sw.logger != nil {
		sw.logger.TypedInfof(logpkg.LogTypeLicensing, format, args...)
	}
}

func (sw *SecretWatcher) logWarn(format string, args ...any) {
	if sw.logger != nil {
		sw.logger.TypedWarnf(logpkg.LogTypeLicensing, format, args...)
	}
}
