// k8s_watcher_events.go is the K8s Secret watch-event handling and debounce
// dispatch of the license watcher (k8s_watcher.go).
package licensing

import (
	"context"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/watch"
)

type secretWatchEventCallbacks struct {
	watcherName string
	secretName  string
	store       func(pemData, saltData []byte, deleted bool)
	debounce    func(*sync.Mutex, **time.Timer)
	flush       func() // what debounce would have done
	logInfo     func(string, ...any)
}

func consumeSecretWatchEvents(
	ctx context.Context,
	watcher watch.Interface,
	callbacks secretWatchEventCallbacks,
) {
	var debounceTimer *time.Timer
	var debounceMu sync.Mutex
	defer func() {
		// An event still waiting when the watch ends is not lost.
		debounceMu.Lock()
		if debounceTimer != nil && debounceTimer.Stop() {
			callbacks.flush()
		}
		debounceMu.Unlock()
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-watcher.ResultChan():
			if !ok {
				return
			}
			switch event.Type {
			case watch.Added, watch.Modified:
				secret, ok := event.Object.(*corev1.Secret)
				if !ok {
					continue
				}
				callbacks.logInfo("%s: received %s event for secret %s", callbacks.watcherName, event.Type, secret.Name)
				callbacks.store(secret.Data[secretKeyLicense], secret.Data[secretKeySalt], false)
				callbacks.debounce(&debounceMu, &debounceTimer)
			case watch.Deleted:
				callbacks.logInfo("%s: received %s event for secret %s", callbacks.watcherName, event.Type, callbacks.secretName)
				callbacks.store(nil, nil, true)
				callbacks.debounce(&debounceMu, &debounceTimer)
			}
		}
	}
}
