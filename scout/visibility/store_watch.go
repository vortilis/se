// store_watch.go is the Store's read loop:
//
//  1. Open a Watch from now (no resourceVersion), then Get the Secret by name
//     and apply it; then apply the watch's events. A change after the watch
//     opened arrives as an event, the Get covers the state before it, and an
//     event no newer than what is applied is dropped. The watch never starts
//     from the Secret's own resourceVersion: an unchanged Secret's version
//     falls behind etcd compaction, and every watch from it would answer 410
//     at once. Every Watch carries fieldSelector metadata.name=SecretName: a
//     Role scoped with resourceNames answers Forbidden to an unfiltered watch.
//  2. NotFound → loaded empty snapshot.
//  3. Every reconnect opens a new watch and Gets again, so a 410 Gone (a watch
//     that fell behind) is answered with a new watch and a new Get. A watch
//     that cannot be opened still gets the Get, so the snapshot stays fresh.
//  4. Forbidden and any other error leave the snapshot as it was (not loaded,
//     or the last good one) and log loudly; retries back off from
//     WatchRetryMin doubling to WatchRetryMax.
//  5. Deleted → loaded empty snapshot (every cluster on its built-in default).
//
// Run owns no goroutine besides its own and returns when ctx is cancelled.
package visibility

import (
	"context"
	"errors"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/watch"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// watchEnd is why one watch stopped.
type watchEnd uint8

const (
	watchCancelled watchEnd = iota // ctx done
	watchClosed                    // server closed the stream (routine timeout)
	watchExpired                   // 410 Gone: resourceVersion too old
	watchFailed                    // error event or failure to open
)

// errWatchClosed marks a watch that ended without an error event.
var errWatchClosed = errors.New("watch closed")

// nameSelector restricts every Watch to the policy Secret (the read is
// Get + Watch with fieldSelector metadata.name; there is no List).
func nameSelector() string {
	return fields.OneTermEqualSelector("metadata.name", SecretName).String()
}

// Run reads the policy Secret and keeps the snapshot current until ctx is
// cancelled. It must be called at most once at a time; a concurrent second
// call returns immediately.
func (s *Store) Run(ctx context.Context) {
	if !s.running.CompareAndSwap(false, true) {
		s.logWarn(logpkg.LogTypeKubernetes, "cluster visibility: Run already active, ignoring second call")
		return
	}
	defer s.running.Store(false)

	backoff := s.opts.WatchRetryMin
	for ctx.Err() == nil {
		watcher, watchErr := s.openWatch(ctx)
		if err := s.load(ctx); err != nil {
			if watcher != nil {
				watcher.Stop()
			}
			if ctx.Err() != nil {
				return
			}
			s.logReadFailure("get", err, backoff)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = s.nextBackoff(backoff)
			continue
		}

		started := time.Now()
		end, err := s.follow(ctx, watcher, watchErr)
		switch end {
		case watchCancelled:
			return
		case watchFailed:
			s.logReadFailure("watch", err, backoff)
		case watchExpired:
			s.logInfo(logpkg.LogTypeKubernetes, "cluster visibility: watch expired (%v), re-reading the Secret", err)
		case watchClosed:
		}
		// A watch that lived long enough was healthy: reconnect at once with a
		// new watch and Get. One that died young (or failed) backs off, so a server
		// that keeps closing or refusing the stream cannot spin the loop.
		if end != watchFailed && time.Since(started) >= s.opts.WatchRetryMin {
			backoff = s.opts.WatchRetryMin
			continue
		}
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff = s.nextBackoff(backoff)
	}
}

// load is step 1/2: Get and apply.
func (s *Store) load(ctx context.Context) error {
	for {
		before := s.Snapshot()
		secret, err := s.secrets.Get(ctx, SecretName, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			if s.applyNotFound(before) {
				return nil
			}
		case err != nil:
			return err
		default:
			s.applyObserved(secret)
			return nil
		}
	}
}

// openWatch opens the policy Secret's watch from now (step 1).
func (s *Store) openWatch(ctx context.Context) (watch.Interface, error) {
	return s.secrets.Watch(ctx, metav1.ListOptions{FieldSelector: nameSelector()})
}

// follow consumes the watch opened before the Get, or tells why it could not
// be opened.
func (s *Store) follow(ctx context.Context, watcher watch.Interface, openErr error) (watchEnd, error) {
	switch {
	case openErr == nil:
		return s.consume(ctx, watcher)
	case ctx.Err() != nil:
		return watchCancelled, ctx.Err()
	case isExpired(openErr):
		return watchExpired, openErr
	}
	return watchFailed, openErr
}

// consume applies watcher's events until it ends, then stops it.
func (s *Store) consume(ctx context.Context, watcher watch.Interface) (watchEnd, error) {
	defer watcher.Stop()
	for {
		select {
		case <-ctx.Done():
			return watchCancelled, ctx.Err()
		case event, ok := <-watcher.ResultChan():
			if !ok {
				return watchClosed, errWatchClosed
			}
			if end, stop, err := s.handleEvent(event); stop {
				return end, err
			}
		}
	}
}

// handleEvent applies one watch event; stop reports that the watch must end.
func (s *Store) handleEvent(event watch.Event) (watchEnd, bool, error) {
	switch event.Type {
	case watch.Added, watch.Modified:
		if secret, ok := policySecret(event.Object); ok {
			s.applyObserved(secret)
		}
	case watch.Deleted:
		if secret, ok := policySecret(event.Object); ok {
			s.applyDeleted(secret.ResourceVersion)
		}
	case watch.Error:
		err := apierrors.FromObject(event.Object)
		if isExpired(err) {
			return watchExpired, true, err
		}
		return watchFailed, true, err
	case watch.Bookmark:
	}
	return watchCancelled, false, nil
}

// policySecret narrows a watch object to the policy Secret. The field
// selector already filters by name; the check keeps a misbehaving server (or
// a test fake that ignores selectors) from applying a foreign Secret.
func policySecret(object any) (*corev1.Secret, bool) {
	secret, ok := object.(*corev1.Secret)
	if !ok || secret.Name != SecretName {
		return nil, false
	}
	return secret, true
}

// isExpired recognizes 410 Gone / Expired.
func isExpired(err error) bool {
	if apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
		return true
	}
	var status apierrors.APIStatus
	return errors.As(err, &status) && status.Status().Code == http.StatusGone
}

// nextBackoff doubles current, capped at WatchRetryMax.
func (s *Store) nextBackoff(current time.Duration) time.Duration {
	if next := current * 2; next < s.opts.WatchRetryMax {
		return next
	}
	return s.opts.WatchRetryMax
}

// sleepCtx waits d or until ctx is done; false means ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// logReadFailure is the loud log of a read failure. Forbidden gets the RBAC
// hint: the chart must grant get/watch on the Secret before the image that
// reads it rolls out, otherwise non-admins get Unavailable.
func (s *Store) logReadFailure(op string, err error, retry time.Duration) {
	log := s.opts.Logger
	if log == nil {
		return
	}
	loaded := s.Snapshot().Loaded()
	if apierrors.IsForbidden(err) {
		log.TypedErrorf(logpkg.LogTypeKubernetes,
			"cluster visibility: %s Secret %s/%s forbidden (%v); check the Role for get/watch on it. Policy loaded=%t (unloaded: non-admins get Unavailable). Retrying in %s",
			op, s.namespace, SecretName, err, loaded, retry)
		return
	}
	log.TypedErrorf(logpkg.LogTypeKubernetes,
		"cluster visibility: %s Secret %s/%s failed (%v). Policy loaded=%t, keeping the current snapshot. Retrying in %s",
		op, s.namespace, SecretName, err, loaded, retry)
}

func (s *Store) logInfo(logType, format string, args ...any) {
	if s.opts.Logger != nil {
		s.opts.Logger.TypedInfof(logType, format, args...)
	}
}

func (s *Store) logWarn(logType, format string, args ...any) {
	if s.opts.Logger != nil {
		s.opts.Logger.TypedWarnf(logType, format, args...)
	}
}
