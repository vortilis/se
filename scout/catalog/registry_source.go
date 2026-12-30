// registry_source.go is the AGENT source: a consumer of the gateway registry
// WatchRegistrations stream.
//
// STREAM LIFECYCLE. Every stream is opened with an EMPTY cursor, so it always
// begins with a full snapshot. The source never resumes from a remembered
// revision: a full snapshot is what lets Replace compute removals, so a CR
// deleted while the stream was down yields REMOVED after the reconnect. Inside
// a stream the gateway turns an expired revision into a resync=true snapshot;
// that one is published through Replace as well — EVERY complete snapshot
// replaces the source's set, whatever its resync flag.
//
// CHANGES. After a snapshot, ADDED/MODIFIED become Upsert (the core derives
// ADDED for a new key, MODIFIED/METADATA for a phase or display-name change, and
// suppresses a MODIFIED without public difference — the descriptor switches
// suppression on), DELETED becomes Remove. Revoke is a MODIFIED with
// phase=REVOKED and recovery a MODIFIED with phase=PENDING; both stay Upserts,
// never removals. Disconnect is not a registry event at all. Only
// provider=AGENT registrations enter the catalog: others are skipped with a
// log, and a registration that stops being AGENT is removed.
//
// FAILURES. A stream ends on any Recv error — Internal (expired continue),
// DataLoss (corrupt CR), ResourceExhausted, Unavailable, a clean io.EOF close —
// or on a protocol violation (chunk gap, mixed resource_version, a change
// before or inside a snapshot, an unknown change type). The source then waits
// a backoff delay (exponential, capped, jittered; reset by every published
// snapshot) and opens a new stream from the empty cursor. It never publishes a
// partial snapshot and never Replace()s an empty set because the gateway is
// unreachable: once ready, the last durable view is kept until the next
// complete snapshot. Run returns only when ctx ends.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// RegistrySourceOptions parameterize the registry source. All values come
// from configuration; the source hardcodes none.
type RegistrySourceOptions struct {
	// BackoffMin is the (un-jittered) delay before the first reopen after a
	// failure, and again after every published snapshot.
	BackoffMin time.Duration
	// BackoffMax caps the doubling delay; it is a hard ceiling.
	BackoffMax time.Duration
	// BackoffJitter in [0, 1) randomly shortens each delay by up to that
	// fraction, so replicas reconnecting together spread out.
	BackoffJitter float64
	// Logger is required.
	Logger *logpkg.Logger
}

// Validate checks the options.
func (o RegistrySourceOptions) Validate() error {
	switch {
	case o.BackoffMin <= 0:
		return fmt.Errorf("catalog: registry source BackoffMin must be positive, got %s", o.BackoffMin)
	case o.BackoffMax < o.BackoffMin:
		return fmt.Errorf("catalog: registry source BackoffMax (%s) must not be below BackoffMin (%s)", o.BackoffMax, o.BackoffMin)
	case o.BackoffJitter < 0 || o.BackoffJitter >= 1:
		return fmt.Errorf("catalog: registry source BackoffJitter must be in [0, 1), got %v", o.BackoffJitter)
	case o.Logger == nil:
		return errors.New("catalog: registry source Logger is required")
	}
	return nil
}

// RegistrySource adapts the gateway registry into a catalog Source.
type RegistrySource struct {
	registrations registry.RegistrationSource
	opts          RegistrySourceOptions
	log           *logpkg.Logger

	// Test seams, set once at construction (or by a test before Run).
	wait   func(ctx context.Context, delay time.Duration) error
	random func() float64
}

var _ Source = (*RegistrySource)(nil)

// NewRegistrySource builds the source over the registry client seam.
func NewRegistrySource(registrations registry.RegistrationSource, opts RegistrySourceOptions) (*RegistrySource, error) {
	if registrations == nil {
		return nil, errors.New("catalog: registry source needs a registration source")
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	return &RegistrySource{
		registrations: registrations,
		opts:          opts,
		log:           opts.Logger,
		wait:          waitDelay,
		random:        rand.Float64,
	}, nil
}

// Descriptor: AGENT with noise suppression (many CR updates — access, identity,
// lifecycle revisions — have no public difference).
func (s *RegistrySource) Descriptor() SourceDescriptor {
	return SourceDescriptor{
		Name:                      "registry",
		Provider:                  pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE,
		SuppressUnchangedModified: true,
	}
}

// Run consumes streams until ctx is cancelled, then returns ctx.Err(). Every
// stream is released before the next one is opened and before Run returns.
func (s *RegistrySource) Run(ctx context.Context, sink Sink) error {
	backoff := newReconnectBackoff(s.opts.BackoffMin, s.opts.BackoffMax, s.opts.BackoffJitter, s.random)
	for {
		err := s.consumeStream(ctx, sink, backoff)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		delay := backoff.next()
		s.logStreamEnd(err, delay)
		if s.wait(ctx, delay) != nil {
			return ctx.Err()
		}
	}
}

// consumeStream runs one stream from the empty cursor until it fails. The
// stream ctx is cancelled on every exit, so an abandoned stream (protocol
// violation) releases its gRPC resources immediately.
func (s *RegistrySource) consumeStream(ctx context.Context, sink Sink, backoff *reconnectBackoff) error {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := s.registrations.WatchRegistrations(streamCtx, "")
	if err != nil {
		return err
	}
	if stream == nil {
		return errors.New("registry returned no watch stream")
	}
	var assembler snapshotAssembler
	for {
		response, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := s.handle(sink, &assembler, backoff, response); err != nil {
			return err
		}
	}
}

func (s *RegistrySource) handle(sink Sink, assembler *snapshotAssembler, backoff *reconnectBackoff,
	response *controlv1.WatchRegistrationsResponse,
) error {
	switch event := response.GetEventType().(type) {
	case *controlv1.WatchRegistrationsResponse_Snapshot:
		snapshot, err := assembler.add(response.GetResourceVersion(), event.Snapshot)
		if err != nil || snapshot == nil {
			return err
		}
		if err := sink.Replace(s.snapshotEntries(snapshot)); err != nil {
			return fmt.Errorf("publish registry snapshot: %w", err)
		}
		backoff.reset()
		s.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
			"registrations": len(snapshot.registrations), "chunks": snapshot.chunks, "resync": snapshot.resync,
		}).Info("Cluster catalog registry snapshot published")
		return nil
	case *controlv1.WatchRegistrationsResponse_Change:
		switch {
		case assembler.collecting():
			return fmt.Errorf("%w: change inside a snapshot", errRegistryProtocol)
		case !assembler.hasSnapshot():
			return fmt.Errorf("%w: change before the first snapshot", errRegistryProtocol)
		}
		return s.applyChange(sink, event.Change)
	default:
		return fmt.Errorf("%w: message without snapshot or change", errRegistryProtocol)
	}
}

// snapshotEntries keeps the AGENT registrations of a complete snapshot. A key
// repeated inside one snapshot keeps its last occurrence (a single Kubernetes
// list cannot contain it; the guard keeps one gateway bug from rejecting the
// whole snapshot).
func (s *RegistrySource) snapshotEntries(snapshot *assembledSnapshot) []Entry {
	entries := make([]Entry, 0, len(snapshot.registrations))
	index := make(map[string]int, len(snapshot.registrations))
	var notAgent, duplicates int
	for _, registration := range snapshot.registrations {
		entry, err := AgentEntryFromRegistration(registration)
		switch {
		case errors.Is(err, ErrNotAgentRegistration):
			notAgent++
			continue
		case err != nil:
			s.logSkipped(err)
			continue
		}
		if at, seen := index[entry.Key()]; seen {
			duplicates++
			entries[at] = entry
			continue
		}
		index[entry.Key()] = len(entries)
		entries = append(entries, entry)
	}
	if notAgent > 0 || duplicates > 0 {
		s.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
			"not_agent": notAgent, "duplicate_keys": duplicates, "resource_version": snapshot.resourceVersion,
		}).Info("Cluster catalog registry snapshot skipped registrations that are not catalog members")
	}
	return entries
}

// applyChange maps one registry change onto the sink. Remove on this sink only
// touches AGENT members, so a non-AGENT key can never remove a direct cluster.
func (s *RegistrySource) applyChange(sink Sink, change *controlv1.RegistrationChange) error {
	registration := change.GetRegistration()
	key := registration.GetClusterId()
	if key == "" {
		return fmt.Errorf("%w: %s change without cluster id", errRegistryProtocol, change.GetType())
	}
	switch change.GetType() {
	case controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_DELETED:
		sink.Remove(key)
		return nil
	case controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_ADDED,
		controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_MODIFIED:
	default:
		return fmt.Errorf("%w: unknown change type %s", errRegistryProtocol, change.GetType())
	}
	entry, err := AgentEntryFromRegistration(registration)
	switch {
	case errors.Is(err, ErrNotAgentRegistration):
		// Removes the member if it was AGENT before; a no-op otherwise.
		sink.Remove(key)
		s.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
			"cluster_id": key, "provider": registration.GetProvider().String(), "change": change.GetType().String(),
		}).Info("Cluster catalog registry change ignored: registration is not provider=AGENT")
		return nil
	case err != nil:
		s.logSkipped(err)
		return nil
	}
	if err := sink.Upsert(entry, pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED); err != nil {
		s.logSkipped(err)
	}
	return nil
}

func (s *RegistrySource) logSkipped(err error) {
	s.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"error": err.Error()}).
		Warn("Cluster catalog registry source skipped an invalid registration")
}

// logStreamEnd records why a stream ended and when it reopens. The expected
// transport outcomes (Unavailable, Internal, DataLoss, ResourceExhausted, a
// clean close) and protocol violations are warnings; any other status
// (PermissionDenied, Unimplemented, …) points at a misconfiguration and is an
// error — retried all the same, because returning would end the epoch.
func (s *RegistrySource) logStreamEnd(err error, delay time.Duration) {
	fields := map[string]any{"retry_in": delay.String()}
	if err == nil {
		err = io.EOF
	}
	fields["error"] = err.Error()
	entry := s.log.TypedWithFields(logpkg.LogTypeKubernetes, fields)
	if expectedStreamEnd(err) {
		entry.Warn("Cluster catalog registry stream ended; reopening from a full snapshot")
		return
	}
	entry.Error("Cluster catalog registry stream failed; reopening from a full snapshot")
}

func expectedStreamEnd(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, errRegistryProtocol) {
		return true
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.Internal, codes.DataLoss, codes.ResourceExhausted,
		codes.Canceled, codes.DeadlineExceeded:
		return true
	default:
		return false
	}
}

// waitDelay blocks for delay or until ctx ends.
func waitDelay(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
