// store.go is the per-pod holder of the current policy Snapshot:
// one Store per Scout / scout-pf pod reads the Secret through the Kubernetes
// API (store_watch.go) and the admin API writes through it (store_write.go).
//
// Every snapshot change, whether it comes from the watch or from a local
// write, goes through one path under one mutex: decide whether the state is
// newer, publish it atomically, then signal subscribers. Publishing before
// signaling means a subscriber that reacts to a signal always reads a
// snapshot at least as new as the one that caused it. Signals are latest-wins:
// one buffered slot per subscriber, a non-blocking send, so a slow consumer
// never blocks the watch and only ever sees the newest state. No goroutine is
// started per subscriber.
package visibility

import (
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Options are the Store's tunables. The durations come from config
// (SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN / _MAX, ..._WRITE_TIMEOUT); the
// package has no built-in defaults.
type Options struct {
	// WatchRetryMin is the first backoff after a failed read or watch.
	WatchRetryMin time.Duration
	// WatchRetryMax caps the doubling backoff.
	WatchRetryMax time.Duration
	// WriteTimeout bounds one Set and the whole retry loop of DeleteIf and of
	// a write of the access section.
	WriteTimeout time.Duration
	// Logger is optional.
	Logger *logpkg.Logger
}

// Validate requires positive durations and WatchRetryMax >= WatchRetryMin.
func (o Options) Validate() error {
	if o.WatchRetryMin <= 0 {
		return fmt.Errorf("visibility store: watch retry min must be positive, got %s", o.WatchRetryMin)
	}
	if o.WatchRetryMax < o.WatchRetryMin {
		return fmt.Errorf("visibility store: watch retry max %s is below min %s", o.WatchRetryMax, o.WatchRetryMin)
	}
	if o.WriteTimeout <= 0 {
		return fmt.Errorf("visibility store: write timeout must be positive, got %s", o.WriteTimeout)
	}
	return nil
}

// Store holds the current Snapshot of the policy Secret of one namespace.
type Store struct {
	secrets   corev1client.SecretInterface
	namespace string
	opts      Options

	// current is never nil; readers Load it without locks.
	current atomic.Pointer[Snapshot]

	// mu orders publications (compare → store → signal) and guards the
	// subscriber set. It is never held across an API call.
	mu          sync.Mutex
	subscribers map[uint64]chan struct{}
	nextSubID   uint64

	// deletedAt is the newest resourceVersion known to be gone: of the
	// Secret's deletion, or the last one read before a Get found none. A
	// state no newer is that deleted Secret (guarded by mu).
	deletedAt string

	// firstRead is closed by the first loaded publication (guarded by mu).
	firstRead chan struct{}

	running atomic.Bool
}

// NewStore builds a Store for the Secret SecretName in namespace. It starts
// nothing: the owner runs Run in its lifecycle.
func NewStore(clientset kubernetes.Interface, namespace string, opts Options) (*Store, error) {
	if clientset == nil {
		return nil, errors.New("visibility store: nil clientset")
	}
	if namespace == "" {
		return nil, errors.New("visibility store: empty namespace")
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	store := &Store{
		secrets:     clientset.CoreV1().Secrets(namespace),
		namespace:   namespace,
		opts:        opts,
		subscribers: map[uint64]chan struct{}{},
		firstRead:   make(chan struct{}),
	}
	store.current.Store(notLoadedSnapshot)
	return store, nil
}

// FirstRead is closed once the policy has been read: the API answered, whether
// the Secret exists, is absent or is unreadable.
func (s *Store) FirstRead() <-chan struct{} { return s.firstRead }

// Snapshot returns the current snapshot (never nil; not loaded until the
// first successful read).
func (s *Store) Snapshot() *Snapshot { return s.current.Load() }

// Subscribe registers a change signal. Subscribe first, then read Snapshot()
// for the initial state: a signal means "a newer snapshot was published",
// several publications may collapse into one signal, and Snapshot() is then
// the latest. The returned cancel is idempotent; the channel is never closed
// (the consumer stops on its own context).
func (s *Store) Subscribe() (<-chan struct{}, func()) {
	signal := make(chan struct{}, 1)
	s.mu.Lock()
	id := s.nextSubID
	s.nextSubID++
	s.subscribers[id] = signal
	s.mu.Unlock()
	var once sync.Once
	return signal, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subscribers, id)
			s.mu.Unlock()
		})
	}
}

// applyObserved applies a Secret read by Get or delivered by the watch. A
// state whose resourceVersion is not newer than the current one was already
// published (typically by the local write that produced it) and is dropped,
// so it is not signaled twice.
func (s *Store) applyObserved(secret *corev1.Secret) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current.Load()
	if s.deletedLocked(secret) || (current.Loaded() && !observedNewer(secret.ResourceVersion, current.revision)) {
		return
	}
	s.publishLocked(snapshotFromSecret(secret))
}

// applyDeleted applies a Deleted event carrying the deletion resourceVersion.
// A deletion older than the current state (an earlier incarnation, overtaken
// by a local Create) is dropped.
func (s *Store) applyDeleted(deletedRV string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current.Load()
	if current.Loaded() && olderRV(deletedRV, current.revision) {
		return
	}
	s.absentLocked(current, deletedRV)
}

// applyNotFound applies a Get that found no Secret; before is the snapshot
// current when the Get was sent. False: another state was published meanwhile
// — a local write may have created the Secret after the server looked — so the
// answer says nothing about it, and the caller asks again.
func (s *Store) applyNotFound(before *Snapshot) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current.Load()
	if current != before {
		return false
	}
	s.absentLocked(current, "")
	return true
}

// absentLocked publishes "there is no Secret" over current and remembers up to
// which revision it is gone. Caller holds s.mu.
func (s *Store) absentLocked(current *Snapshot, deletedRV string) {
	for _, gone := range []string{deletedRV, current.revision} {
		if s.deletedAt == "" || greaterRV(gone, s.deletedAt) {
			s.deletedAt = gone
		}
	}
	if current.Loaded() && current.revision == "" && current.unreadable == nil && len(current.entries) == 0 {
		return
	}
	s.publishLocked(emptySnapshot())
}

// deletedLocked reports whether secret is a state of the Secret that is known
// to be deleted: read by a write or returned to it before the watch brought
// the deletion. Caller holds s.mu.
func (s *Store) deletedLocked(secret *corev1.Secret) bool {
	return s.deletedAt != "" && (secret.ResourceVersion == s.deletedAt || olderRV(secret.ResourceVersion, s.deletedAt))
}

// applyWritten applies the object returned by a successful local write. It
// is published only when it is certainly newer: the current state is not
// loaded or has no Secret (absence is below any revision), or both revisions
// parse as uint64 and the written one is greater. Otherwise the watch event
// of the write brings it.
func (s *Store) applyWritten(secret *corev1.Secret) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current.Load()
	if s.deletedLocked(secret) || (current.Loaded() && current.revision != "" && !greaterRV(secret.ResourceVersion, current.revision)) {
		return
	}
	s.publishLocked(snapshotFromSecret(secret))
}

// publishLocked stores next and then signals every subscriber. What next could
// not read of the access section it takes from the current snapshot: losing
// the blocks would let everyone back in. next is not shared yet. Caller holds
// s.mu.
func (s *Store) publishLocked(next *Snapshot) {
	current := s.current.Load()
	next.access = next.access.keep(current.access)
	s.current.Store(next)
	if !current.Loaded() {
		close(s.firstRead)
	}
	s.logPublished(next)
	for _, signal := range s.subscribers {
		select {
		case signal <- struct{}{}:
		default: // a signal is already pending; it will read the latest snapshot
		}
	}
}

// observedNewer: absence (current "") is below any revision; uint64 revisions
// compare numerically; otherwise any different revision counts as newer.
func observedNewer(next, current string) bool {
	if current == "" {
		return true
	}
	n, nErr := strconv.ParseUint(next, 10, 64)
	c, cErr := strconv.ParseUint(current, 10, 64)
	if nErr != nil || cErr != nil {
		return next != current
	}
	return n > c
}

// greaterRV reports next > current when both parse as uint64.
func greaterRV(next, current string) bool {
	n, nErr := strconv.ParseUint(next, 10, 64)
	c, cErr := strconv.ParseUint(current, 10, 64)
	return nErr == nil && cErr == nil && n > c
}

// olderRV reports next < current when both parse as uint64.
func olderRV(next, current string) bool {
	n, nErr := strconv.ParseUint(next, 10, 64)
	c, cErr := strconv.ParseUint(current, 10, 64)
	return nErr == nil && cErr == nil && n < c
}

// logPublished is the loud log of fail-closed states: an unreadable document
// closes every cluster to non-admins, an invalid entry closes its cluster, an
// invalid default the clusters without an entry.
func (s *Store) logPublished(snapshot *Snapshot) {
	log := s.opts.Logger
	if log == nil {
		return
	}
	if err := snapshot.access.err; err != nil {
		log.TypedErrorf(logpkg.LogTypeAuth,
			"cluster visibility: who is blocked cannot be read from Secret %s/%s revision %s (%v); the %d blocked user(s) read before stay blocked in this process, and nobody can be blocked or unblocked until it is fixed",
			s.namespace, SecretName, snapshot.Revision(), err, len(snapshot.access.blocked))
	}
	if err := snapshot.Unreadable(); err != nil {
		log.TypedErrorf(logpkg.LogTypeAuth,
			"cluster visibility: Secret %s/%s revision %s is unreadable (%v); every cluster is admin-only until it is fixed or deleted",
			s.namespace, SecretName, snapshot.Revision(), err)
		return
	}
	if invalid := snapshot.invalidIDs(); len(invalid) > 0 {
		log.TypedErrorf(logpkg.LogTypeAuth,
			"cluster visibility: Secret %s/%s revision %s has invalid entries for %v; those clusters are admin-only",
			s.namespace, SecretName, snapshot.Revision(), invalid)
	}
	mode := Mode("built-in")
	def, err := snapshot.Default()
	switch {
	case err != nil:
		log.TypedErrorf(logpkg.LogTypeAuth,
			"cluster visibility: Secret %s/%s revision %s has an unreadable default (%v); clusters without a rule of their own are admin-only",
			s.namespace, SecretName, snapshot.Revision(), err)
		mode = "unreadable"
	case def != nil:
		mode = def.Mode
	}
	log.TypedInfof(logpkg.LogTypeAuth, "cluster visibility: policy revision %q loaded (%d entries, default %s)",
		snapshot.Revision(), len(snapshot.entries), mode)
}
