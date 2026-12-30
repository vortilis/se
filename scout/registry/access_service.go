// access_service.go exposes access credentials only on the private mTLS
// registry service, separately from durable registration list/watch payloads.
package registry

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/watch"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type accessCredentialWatchCheckpoint struct {
	resourceVersion string
	registrationUID string
}

func (s *Service) GetAccessCredential(ctx context.Context, request *controlv1.GetAccessCredentialRequest) (*controlv1.GetAccessCredentialResponse, error) {
	if s.access == nil {
		return nil, status.Error(codes.Unimplemented, "access credentials are disabled")
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	credential, err := s.access.GetAccessCredential(ctx, request.GetClusterId())
	if err != nil {
		return nil, registryStatusError(err)
	}
	response := &controlv1.GetAccessCredentialResponse{Credential: accessCredentialToProto(credential)}
	if proto.Size(response) > s.maxMessage {
		return nil, status.Error(codes.ResourceExhausted, "access credential exceeds the configured message limit")
	}
	return response, nil
}

func (s *Service) WatchAccessCredential(request *controlv1.WatchAccessCredentialRequest, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer) error {
	if s.access == nil {
		return status.Error(codes.Unimplemented, "access credentials are disabled")
	}
	if request == nil || request.GetClusterId() == "" {
		return status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	if (request.GetAfterResourceVersion() == "") != (request.GetAfterRegistrationUid() == "") {
		return status.Error(codes.InvalidArgument, "after_resource_version and after_registration_uid must be supplied together")
	}
	ctx := stream.Context()
	checkpoint, terminal, err := s.startAccessCredentialWatch(ctx, request, stream)
	if err != nil || terminal {
		return err
	}
	expiredInARow := 0
	for {
		started := time.Now()
		next, expired, terminal, err := s.watchAccessCredentialOnce(ctx, request.GetClusterId(), checkpoint, stream)
		checkpoint = next
		if err != nil {
			return registryStatusError(err)
		}
		if terminal || ctx.Err() != nil {
			return nil
		}
		if expired {
			// A revision too old to watch from (410) is re-read after a
			// delay that doubles for each watch in a row that expired soon
			// after it opened: a revision that keeps expiring must not turn
			// this stream — one per agent and gateway replica — into a hot
			// loop of lists and watches.
			if time.Since(started) >= accessWatchSettledAfter {
				expiredInARow = 0
			}
			expiredInARow++
			if err := waitForRetry(ctx, expiredWatchRetryDelay(s.retryDelay, expiredInARow)); err != nil {
				return nil
			}
			checkpoint, terminal, err = s.sendAccessCredentialSnapshot(ctx, request.GetClusterId(), stream, true, checkpoint)
			if err != nil || terminal {
				return err
			}
			continue
		}
		if err := waitForRetry(ctx, s.retryDelay); err != nil {
			return nil
		}
	}
}

const (
	// A watch that lived this long before expiring counts as settled: the next
	// expiry starts the delay over from the base retry delay.
	accessWatchSettledAfter = time.Minute
	// The ceiling of the expired-watch delay.
	accessWatchMaxExpiredDelay = 30 * time.Second
)

// expiredWatchRetryDelay is base doubled for each expired watch in a row after
// the first (inARow ≥ 1), capped at accessWatchMaxExpiredDelay.
func expiredWatchRetryDelay(base time.Duration, inARow int) time.Duration {
	delay := base
	for i := 1; i < inARow && delay < accessWatchMaxExpiredDelay; i++ {
		delay *= 2
	}
	return min(delay, accessWatchMaxExpiredDelay)
}

func (s *Service) startAccessCredentialWatch(ctx context.Context, request *controlv1.WatchAccessCredentialRequest, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer) (accessCredentialWatchCheckpoint, bool, error) {
	if request.GetAfterResourceVersion() == "" {
		return s.sendAccessCredentialSnapshot(ctx, request.GetClusterId(), stream, false, accessCredentialWatchCheckpoint{})
	}
	return s.resumeAccessCredentialWatch(ctx, request, stream)
}

func (s *Service) resumeAccessCredentialWatch(ctx context.Context, request *controlv1.WatchAccessCredentialRequest, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer) (accessCredentialWatchCheckpoint, bool, error) {
	expected := accessCredentialWatchCheckpoint{
		resourceVersion: request.GetAfterResourceVersion(),
		registrationUID: request.GetAfterRegistrationUid(),
	}
	// A new transport has no proof that it observed every event after the old
	// cursor. Revalidate the registration incarnation and always send the
	// current exact-name snapshot before opening watches. This restores an
	// unchanged usable credential after a transient disconnect while preserving
	// terminal UID replacement and fail-closed tombstone semantics.
	return s.sendAccessCredentialSnapshot(ctx, request.GetClusterId(), stream, true, expected)
}

func (s *Service) sendAccessCredentialSnapshot(ctx context.Context, clusterID string, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer, resync bool, expected accessCredentialWatchCheckpoint) (accessCredentialWatchCheckpoint, bool, error) {
	snapshot, err := s.access.SnapshotAccessCredential(ctx, clusterID)
	if err != nil {
		if resync && apierrors.IsNotFound(err) {
			return expected, true, s.sendTerminalAccessCredentialDeletionEvent(stream, clusterID, expected, true)
		}
		if resync && expected.registrationUID != "" && errors.Is(err, ErrAccessRegistrationReplaced) {
			return expected, true, s.sendTerminalAccessCredentialDeletionEvent(stream, clusterID, expected, true)
		}
		return expected, false, registryStatusError(err)
	}
	if expected.registrationUID != "" && snapshot.RegistrationUID != expected.registrationUID {
		return expected, true, s.sendTerminalAccessCredentialDeletionEvent(stream, clusterID, expected, true)
	}
	checkpoint := accessCredentialWatchCheckpoint{resourceVersion: snapshot.ResourceVersion, registrationUID: snapshot.RegistrationUID}
	if !snapshot.Present {
		if !resync {
			return checkpoint, false, nil
		}
		response := accessCredentialWatchResponse(snapshot.Credential, true, checkpoint.registrationUID)
		response.ResourceVersion = snapshot.ResourceVersion
		if err := stream.Send(response); err != nil {
			return expected, false, err
		}
		return checkpoint, false, nil
	}
	response := accessCredentialWatchResponse(snapshot.Credential, resync, checkpoint.registrationUID)
	response.ResourceVersion = snapshot.ResourceVersion
	if proto.Size(response) > s.maxMessage {
		return expected, false, status.Error(codes.ResourceExhausted, "access credential exceeds the configured message limit")
	}
	if err := stream.Send(response); err != nil {
		return expected, false, err
	}
	return checkpoint, false, nil
}

func (s *Service) watchAccessCredentialOnce(ctx context.Context, clusterID string, checkpoint accessCredentialWatchCheckpoint, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer) (accessCredentialWatchCheckpoint, bool, bool, error) {
	watcher, registrationWatcher, err := s.openAccessCredentialWatchers(ctx, clusterID, checkpoint)
	if err != nil {
		return s.handleAccessCredentialWatchStartError(stream, clusterID, checkpoint, err)
	}
	defer watcher.Stop()
	defer registrationWatcher.Stop()
	return s.consumeAccessCredentialWatches(ctx, clusterID, checkpoint, stream, watcher, registrationWatcher)
}

func (s *Service) openAccessCredentialWatchers(ctx context.Context, clusterID string, checkpoint accessCredentialWatchCheckpoint) (watch.Interface, watch.Interface, error) {
	credentialWatcher, err := s.access.WatchAccessCredential(ctx, clusterID, checkpoint.resourceVersion)
	if err != nil {
		return nil, nil, err
	}
	registrationWatcher, err := s.access.WatchAccessCredentialRegistration(ctx, clusterID, checkpoint.registrationUID)
	if err != nil {
		credentialWatcher.Stop()
		return nil, nil, err
	}
	return credentialWatcher, registrationWatcher, nil
}

func (s *Service) handleAccessCredentialWatchStartError(stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer, clusterID string, checkpoint accessCredentialWatchCheckpoint, err error) (accessCredentialWatchCheckpoint, bool, bool, error) {
	if apierrors.IsNotFound(err) {
		return checkpoint, false, true, s.sendTerminalAccessCredentialDeletionEvent(stream, clusterID, checkpoint, true)
	}
	return checkpoint, isExpiredRevision(err), false, errUnlessExpired(err)
}

func (s *Service) consumeAccessCredentialWatches(ctx context.Context, clusterID string, checkpoint accessCredentialWatchCheckpoint, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer, watcher, registrationWatcher watch.Interface) (accessCredentialWatchCheckpoint, bool, bool, error) {
	for {
		select {
		case <-ctx.Done():
			return checkpoint, false, false, nil
		case event, ok := <-watcher.ResultChan():
			next, expired, terminal, done, eventErr := s.processAccessCredentialWatchResult(ctx, clusterID, checkpoint, event, ok, stream)
			checkpoint = next
			if done {
				return checkpoint, expired, terminal, eventErr
			}
		case event, ok := <-registrationWatcher.ResultChan():
			next, expired, terminal, done, eventErr := s.processAccessRegistrationWatchResult(clusterID, checkpoint, event, ok, stream)
			checkpoint = next
			if done {
				return checkpoint, expired, terminal, eventErr
			}
		}
	}
}

func (s *Service) processAccessCredentialWatchResult(ctx context.Context, clusterID string, checkpoint accessCredentialWatchCheckpoint, event watch.Event, ok bool, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer) (accessCredentialWatchCheckpoint, bool, bool, bool, error) {
	if !ok {
		return checkpoint, false, false, true, nil
	}
	next, terminal, err := s.handleAccessCredentialWatchEvent(ctx, clusterID, checkpoint, event, stream)
	if err != nil {
		return next, isExpiredRevision(err), false, true, errUnlessExpired(err)
	}
	return next, false, terminal, terminal, nil
}

func (s *Service) processAccessRegistrationWatchResult(clusterID string, checkpoint accessCredentialWatchCheckpoint, event watch.Event, ok bool, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer) (accessCredentialWatchCheckpoint, bool, bool, bool, error) {
	if !ok {
		return checkpoint, false, false, true, nil
	}
	terminal, err := handleAccessRegistrationWatchEvent(clusterID, checkpoint.registrationUID, event)
	if err != nil {
		return checkpoint, isExpiredRevision(err), false, true, errUnlessExpired(err)
	}
	if !terminal {
		return checkpoint, false, false, false, nil
	}
	err = s.sendTerminalAccessCredentialDeletionEvent(stream, clusterID, checkpoint, false)
	return checkpoint, false, true, true, err
}

func handleAccessRegistrationWatchEvent(clusterID, expectedUID string, event watch.Event) (bool, error) {
	if event.Type == watch.Error {
		return false, apierrors.FromObject(event.Object)
	}
	if event.Type == watch.Bookmark {
		return false, nil
	}
	if event.Type != watch.Added && event.Type != watch.Modified && event.Type != watch.Deleted {
		return false, fmt.Errorf("unsupported access registration watch event %q", event.Type)
	}
	accessor, err := meta.Accessor(event.Object)
	if err != nil {
		return false, fmt.Errorf("read access registration watch metadata: %w", err)
	}
	if accessor.GetName() != clusterID {
		return false, nil
	}
	if expectedUID == "" || string(accessor.GetUID()) != expectedUID {
		return true, nil
	}
	return event.Type == watch.Deleted, nil
}

func (s *Service) sendTerminalAccessCredentialDeletionEvent(stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer, clusterID string, checkpoint accessCredentialWatchCheckpoint, resync bool) error {
	response := &controlv1.WatchAccessCredentialResponse{
		ResourceVersion: checkpoint.resourceVersion,
		Type:            controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED,
		ClusterId:       clusterID,
		Resync:          resync,
		RegistrationUid: checkpoint.registrationUID,
	}
	return stream.Send(response)
}

func (s *Service) handleAccessCredentialWatchEvent(ctx context.Context, clusterID string, checkpoint accessCredentialWatchCheckpoint, event watch.Event, stream controlv1.RemoteClusterRegistryService_WatchAccessCredentialServer) (accessCredentialWatchCheckpoint, bool, error) {
	if event.Type == watch.Error {
		return checkpoint, false, apierrors.FromObject(event.Object)
	}
	accessor, err := meta.Accessor(event.Object)
	if err != nil {
		return checkpoint, false, fmt.Errorf("read access credential watch metadata: %w", err)
	}
	if accessor.GetResourceVersion() != "" {
		checkpoint.resourceVersion = accessor.GetResourceVersion()
	}
	if event.Type == watch.Bookmark {
		return checkpoint, false, nil
	}
	if event.Type != watch.Added && event.Type != watch.Modified && event.Type != watch.Deleted {
		return checkpoint, false, fmt.Errorf("unsupported access credential watch event %q", event.Type)
	}
	if event.Type == watch.Deleted {
		return s.sendAccessCredentialSnapshot(ctx, clusterID, stream, true, checkpoint)
	}
	credential, err := s.access.DecodeAccessCredential(ctx, event.Object, event.Type, checkpoint.registrationUID)
	if errors.Is(err, ErrAccessRegistrationReplaced) {
		return checkpoint, true, s.sendTerminalAccessCredentialDeletionEvent(stream, clusterID, checkpoint, true)
	}
	if errors.Is(err, ErrAccessCredentialStale) || errors.Is(err, ErrAgentCAKeyChanged) {
		return checkpoint, false, nil
	}
	if err != nil {
		return checkpoint, false, err
	}
	if credential.ClusterID != clusterID {
		return checkpoint, false, nil
	}
	response := accessCredentialWatchResponse(credential, false, checkpoint.registrationUID)
	if proto.Size(response) > s.maxMessage {
		return checkpoint, false, status.Error(codes.ResourceExhausted, "access credential exceeds the configured message limit")
	}
	return checkpoint, false, stream.Send(response)
}

func accessCredentialWatchResponse(credential AccessCredential, resync bool, registrationUID string) *controlv1.WatchAccessCredentialResponse {
	changeType := controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED
	if credential.State == AccessCredentialStateTombstone {
		changeType = controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE
	}
	return &controlv1.WatchAccessCredentialResponse{
		ResourceVersion: credential.ResourceVersion, Type: changeType,
		Credential: accessCredentialToProto(credential), ClusterId: credential.ClusterID,
		AccessRevision: credential.AccessRevision, IdentityRevision: credential.IdentityRevision,
		LifecycleGeneration: credential.LifecycleGeneration, Resync: resync, RegistrationUid: registrationUID,
	}
}

func accessCredentialToProto(credential AccessCredential) *controlv1.AgentAccessCredential {
	state := controlv1.AccessCredentialState_ACCESS_CREDENTIAL_STATE_TOMBSTONE
	if credential.State == AccessCredentialStateCurrent {
		state = controlv1.AccessCredentialState_ACCESS_CREDENTIAL_STATE_CURRENT
	}
	result := &controlv1.AgentAccessCredential{
		SchemaVersion: credential.SchemaVersion, ClusterId: credential.ClusterID,
		ResourceVersion: credential.ResourceVersion, State: state,
		AccessRevision: credential.AccessRevision, IdentityRevision: credential.IdentityRevision,
		LifecycleGeneration: credential.LifecycleGeneration, RouteHost: credential.RouteHost,
	}
	if credential.State == AccessCredentialStateCurrent {
		result.ApiHost = credential.APIHost
		result.ApiPort = credential.APIPort
		result.TlsServerName = credential.TLSServerName
		result.CaBundlePem = append([]byte(nil), credential.CABundlePEM...)
		result.BearerToken = credential.BearerToken
		result.ExpiresAt = timestamppb.New(credential.ExpiresAt)
		result.Audience = credential.Audience
	}
	return result
}
