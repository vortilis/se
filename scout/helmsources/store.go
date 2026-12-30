// store.go is the per-pod holder of the list: every replica reads the Secret
// through the Kubernetes API — not a mount, so an admin's change reaches every
// replica within a watch event — and serves the chart sources from memory.
//
// The read loop is the cluster visibility policy's: open a Watch from now
// (fieldSelector metadata.name, which a Role scoped with resourceNames
// requires), Get the Secret, then apply the watch's events; every reconnect
// opens a new watch and Gets again, so a 410 is answered with fresh state. A
// missing Secret is an empty list. A failed read keeps the last state and
// retries with a doubling backoff. A document that does not parse is
// published as unreadable: the hub adds none of its sources until an admin
// fixes or deletes the Secret, and the Admins area says why.
package helmsources

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"

	"vortilis.com/vorpilot/internal/core/helm/sources"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Options are the Store's tunables; the hub passes the cluster visibility
// policy's (SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN / _MAX, ..._WRITE_TIMEOUT):
// the same Secret reads and writes, the same budgets.
type Options struct {
	WatchRetryMin time.Duration
	WatchRetryMax time.Duration
	// WriteTimeout bounds one change, its conflict retries included.
	WriteTimeout time.Duration
	// AllowInternal: the list's allowInternal marks apply (Config); without it
	// every source is served without one.
	AllowInternal bool
	Logger        *logpkg.Logger
}

// Validate requires positive durations and WatchRetryMax >= WatchRetryMin.
func (o Options) Validate() error {
	if o.WatchRetryMin <= 0 || o.WatchRetryMax < o.WatchRetryMin || o.WriteTimeout <= 0 {
		return fmt.Errorf("chart sources store: bad options (retry %s..%s, write timeout %s)", o.WatchRetryMin, o.WatchRetryMax, o.WriteTimeout)
	}
	return nil
}

// state is one published read of the Secret; never changed once published.
type state struct {
	loaded   bool
	revision string // the Secret's resourceVersion; "" when it does not exist
	entries  []Entry
	sources  []sources.Source // entries as the chart sources take them
	err      error            // the document is unreadable
	// artifactHub: the Admins area's switch (ArtifactHubKey), whatever the
	// document's state.
	artifactHub bool
}

// Store holds the current list of one namespace.
type Store struct {
	secrets   corev1client.SecretInterface
	namespace string
	opts      Options

	mu      sync.Mutex // orders publications; never held across an API call
	current atomic.Pointer[state]
	running atomic.Bool
}

// NewStore builds a Store for SecretName in namespace; it starts nothing.
func NewStore(clientset kubernetes.Interface, namespace string, opts Options) (*Store, error) {
	if clientset == nil || namespace == "" {
		return nil, errors.New("chart sources store: a clientset and a namespace are required")
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	store := &Store{secrets: clientset.CoreV1().Secrets(namespace), namespace: namespace, opts: opts}
	store.current.Store(&state{})
	return store, nil
}

// Sources is the list as the chart sources use it, credentials included;
// none before the first read and while the document is unreadable. The slice
// is shared: callers must not change it.
func (s *Store) Sources() []sources.Source {
	return s.current.Load().sources
}

// Listing is what the Admins area shows of the list.
type Listing struct {
	Loaded bool
	// Err: the stored document is unreadable.
	Err     error
	Entries []Entry
}

// List is the current list (entries carry their passwords: the caller says
// whether one is stored, never what it is).
func (s *Store) List() Listing {
	current := s.current.Load()
	return Listing{Loaded: current.loaded, Err: current.err, Entries: current.entries}
}

// AllowsInternal reports whether the list's allowInternal marks apply.
func (s *Store) AllowsInternal() bool { return s.opts.AllowInternal }

// ArtifactHub reports whether the Admins area switched Artifact Hub on (off
// before the first read). The core's HelmService calls it at every request.
func (s *Store) ArtifactHub() bool { return s.current.Load().artifactHub }

// publish applies a read or written Secret (nil: it does not exist) unless
// the current state is newer.
func (s *Store) publish(secret *corev1.Secret, deletedRV string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current.Load()
	next := &state{loaded: true}
	switch {
	case secret != nil:
		if current.loaded && current.revision != "" && !newerRV(secret.ResourceVersion, current.revision) {
			return
		}
		next.revision = secret.ResourceVersion
		next.entries, next.err = decode(secret.Data[DataKey])
		next.artifactHub = string(secret.Data[ArtifactHubKey]) == "true"
	case deletedRV != "" && current.loaded && current.revision != "" && !newerRV(deletedRV, current.revision):
		return // an older incarnation's deletion, overtaken by a write
	}
	for _, entry := range next.entries {
		source := entry.Source()
		source.AllowInternal = source.AllowInternal && s.opts.AllowInternal
		next.sources = append(next.sources, source)
	}
	s.current.Store(next)
	s.logPublished(next)
}

// newerRV: uint64 revisions compare numerically, others by difference.
func newerRV(next, current string) bool {
	n, nErr := strconv.ParseUint(next, 10, 64)
	c, cErr := strconv.ParseUint(current, 10, 64)
	if nErr != nil || cErr != nil {
		return next != current
	}
	return n > c
}

// Run reads the Secret and keeps the list current until ctx is cancelled. A
// concurrent second call returns at once.
func (s *Store) Run(ctx context.Context) {
	if !s.running.CompareAndSwap(false, true) {
		return
	}
	defer s.running.Store(false)
	selector := metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.name", SecretName).String()}
	backoff := s.opts.WatchRetryMin
	for ctx.Err() == nil {
		watcher, watchErr := s.secrets.Watch(ctx, selector)
		err := s.load(ctx)
		if err == nil && watchErr == nil {
			started := time.Now()
			err = s.consume(ctx, watcher)
			if ctx.Err() != nil {
				return
			}
			if err == nil && time.Since(started) >= s.opts.WatchRetryMin {
				backoff = s.opts.WatchRetryMin // a healthy watch the server closed: reconnect at once
				continue
			}
		} else if watcher != nil {
			watcher.Stop()
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = watchErr
		}
		if err != nil {
			s.logReadFailure(err, backoff)
		}
		if !sleep(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, s.opts.WatchRetryMax)
	}
}

// load Gets the Secret and publishes it.
func (s *Store) load(ctx context.Context) error {
	secret, err := s.secrets.Get(ctx, SecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		s.publish(nil, "")
		return nil
	}
	if err != nil {
		return err
	}
	s.publish(secret, "")
	return nil
}

// consume applies watcher's events until it ends; nil means the server
// closed it, an error that it failed or expired.
func (s *Store) consume(ctx context.Context, watcher watch.Interface) error {
	defer watcher.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-watcher.ResultChan():
			if !ok {
				return nil
			}
			secret, isSecret := event.Object.(*corev1.Secret)
			switch event.Type {
			case watch.Added, watch.Modified:
				if isSecret && secret.Name == SecretName {
					s.publish(secret, "")
				}
			case watch.Deleted:
				if isSecret && secret.Name == SecretName {
					s.publish(nil, secret.ResourceVersion)
				}
			case watch.Error:
				return apierrors.FromObject(event.Object)
			}
		}
	}
}

// sleep waits d or until ctx is done; false means ctx is done.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Store) logReadFailure(err error, retry time.Duration) {
	if s.opts.Logger == nil {
		return
	}
	hint := ""
	if apierrors.IsForbidden(err) {
		hint = "; check the Role for get/watch on it"
	}
	s.opts.Logger.TypedErrorf(logpkg.LogTypeKubernetes,
		"chart sources: reading Secret %s/%s failed (%v)%s; keeping the current list, retrying in %s",
		s.namespace, SecretName, err, hint, retry)
}

func (s *Store) logPublished(next *state) {
	if s.opts.Logger == nil {
		return
	}
	if next.err != nil {
		s.opts.Logger.TypedErrorf(logpkg.LogTypeConfig,
			"chart sources: Secret %s/%s revision %s is unreadable (%v); the hub adds none of its sources until it is fixed or deleted",
			s.namespace, SecretName, next.revision, next.err)
		return
	}
	s.opts.Logger.TypedInfof(logpkg.LogTypeConfig, "chart sources: revision %q loaded (%d sources, Artifact Hub %s)",
		next.revision, len(next.entries), map[bool]string{true: "on", false: "off"}[next.artifactHub])
}
