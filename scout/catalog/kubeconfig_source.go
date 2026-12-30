// kubeconfig_source.go is the DIRECT source: an adapter over
// kubernetes.ClusterManager.
//
// PASS-THROUGH. ClusterManager's WatchClusters events reach the catalog with
// their meaning intact: ADDED/MODIFIED become Upsert with ClusterManager's
// ChangeType, REMOVED becomes Remove, VALIDATION_PROGRESS becomes Progress, and
// noise suppression is OFF for this source, so the repeated MODIFIED of a
// still-UNHEALTHY cluster is published every time. HEARTBEAT is not a
// ClusterManager event (the service generates it) and is ignored.
//
// LOSSLESS. The adapter subscribes through RegisterOverflowWatcher, so
// NotifyWatchers stays non-blocking for ClusterManager, and a drop is SIGNALED
// instead of silent. On the signal the adapter forwards what was buffered
// before the drop, re-reads ListClusters and Replace()s its whole set; the core
// diffs, so every change the dropped events described is still published — as
// MODIFIED/ADDED/REMOVED — and nothing that did not change is. A dropped
// progress event is lossy by contract; the next one supersedes it.
//
// LIST FIELDS. validation_in_progress, last_validation and the current context
// behind is_active are read through from ClusterManager (ListMetadata).
package catalog

import (
	"context"
	"errors"
	"fmt"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// ClusterManagerSource is the slice of *kubernetes.ClusterManager the adapter
// needs; a narrow interface so tests can drive it without a kubeconfig.
type ClusterManagerSource interface {
	ListClusters() []*kubernetes.Cluster
	GetCurrentCluster() string
	GetValidationState() (inProgress bool, lastValidation time.Time)
	RegisterOverflowWatcher(ch chan<- *pbv1.ClusterUpdate, overflow chan<- struct{}) func()
}

var _ ClusterManagerSource = (*kubernetes.ClusterManager)(nil)

// KubeconfigSource adapts a ClusterManager into a catalog Source.
type KubeconfigSource struct {
	manager    ClusterManagerSource
	bufferSize int
	log        *logpkg.Logger
}

var (
	_ Source       = (*KubeconfigSource)(nil)
	_ ListMetadata = (*KubeconfigSource)(nil)
)

// NewKubeconfigSource builds the adapter. bufferSize bounds the internal
// ClusterManager subscription (from configuration); overflowing it costs a
// resync, never an event.
func NewKubeconfigSource(manager ClusterManagerSource, bufferSize int, log *logpkg.Logger) (*KubeconfigSource, error) {
	switch {
	case manager == nil:
		return nil, errors.New("catalog: kubeconfig source needs a ClusterManager")
	case bufferSize <= 0:
		return nil, fmt.Errorf("catalog: kubeconfig source buffer size must be positive, got %d", bufferSize)
	case log == nil:
		return nil, errors.New("catalog: kubeconfig source needs a logger")
	}
	return &KubeconfigSource{manager: manager, bufferSize: bufferSize, log: log}, nil
}

// Descriptor: DIRECT, no noise suppression (pass-through semantics).
func (s *KubeconfigSource) Descriptor() SourceDescriptor {
	return SourceDescriptor{Name: "kubeconfig", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}
}

// ValidationState reads ClusterManager's validation state (ListMetadata).
func (s *KubeconfigSource) ValidationState() (bool, time.Time) {
	return s.manager.GetValidationState()
}

// ActiveKey is the current kubeconfig context (ListMetadata).
func (s *KubeconfigSource) ActiveKey() string { return s.manager.GetCurrentCluster() }

// Run subscribes first and snapshots second, so nothing between the two is
// missed (an event already reflected in the snapshot is re-applied, which the
// diff makes harmless). Blocks until ctx is cancelled.
func (s *KubeconfigSource) Run(ctx context.Context, sink Sink) error {
	updates := make(chan *pbv1.ClusterUpdate, s.bufferSize)
	overflow := make(chan struct{}, 1)
	unregister := s.manager.RegisterOverflowWatcher(updates, overflow)
	defer unregister()

	s.resync(sink)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-overflow:
			s.recoverFromOverflow(sink, updates)
		case update := <-updates:
			s.forward(sink, update)
		}
	}
}

// resync replaces the source's whole set from ListClusters.
func (s *KubeconfigSource) resync(sink Sink) {
	clusters := s.manager.ListClusters()
	entries := make([]Entry, 0, len(clusters))
	for _, cluster := range clusters {
		entry, err := DirectEntry(kubernetes.DirectClusterProto(cluster))
		if err != nil {
			s.logRejected(err)
			continue
		}
		entries = append(entries, entry)
	}
	if err := sink.Replace(entries); err != nil {
		s.logRejected(err)
	}
}

// recoverFromOverflow first forwards what was buffered BEFORE the drop (those
// events are intact and keep their pass-through meaning), then resyncs, which
// publishes the public effect of everything that was dropped. Only the
// currently buffered count is forwarded, so a producer that keeps sending
// cannot pin this loop. A dropped event without any public difference (e.g. a
// credential-only CONFIGURATION) has nothing to recover: subscribers' state is
// already identical to ClusterManager's.
func (s *KubeconfigSource) recoverFromOverflow(sink Sink, updates <-chan *pbv1.ClusterUpdate) {
	buffered := len(updates)
	for i := 0; i < buffered; i++ {
		s.forward(sink, <-updates)
	}
	s.resync(sink)
	s.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
		"forwarded_before_resync": buffered, "buffer_size": s.bufferSize,
	}).Warn("Cluster catalog kubeconfig source overflowed; resynchronized from ListClusters")
}

func (s *KubeconfigSource) forward(sink Sink, update *pbv1.ClusterUpdate) {
	switch update.GetAction() {
	case pbv1.ClusterUpdate_ADDED, pbv1.ClusterUpdate_MODIFIED:
		entry, err := DirectEntry(update.GetCluster())
		if err == nil {
			err = sink.Upsert(entry, update.GetChangeType())
		}
		if err != nil {
			s.logRejected(err)
		}
	case pbv1.ClusterUpdate_REMOVED:
		sink.Remove(update.GetCluster().GetId())
	case pbv1.ClusterUpdate_VALIDATION_PROGRESS:
		sink.Progress(update.GetProgress())
	default:
		// HEARTBEAT and future actions carry no catalog state.
	}
}

func (s *KubeconfigSource) logRejected(err error) {
	s.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"error": err.Error()}).
		Error("Cluster catalog kubeconfig source rejected an update")
}
