// service.go exposes the durable registry over an internal unary and
// server-streaming gRPC surface with Kubernetes revision/resync semantics.
package registry

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/watch"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Service implements the private RemoteClusterRegistryService contract.
type Service struct {
	controlv1.UnimplementedRemoteClusterRegistryServiceServer
	store                     Store
	live                      *LiveRegistry
	retryDelay                time.Duration
	pageSize                  int64
	maxMessage                int
	logger                    *logpkg.Logger
	enrollment                EnrollmentStore
	lifecycle                 AgentLifecycleStore
	agentSessions             *AgentSessionCoordinator
	access                    AccessCredentialStore
	tokenDefaultTTL           time.Duration
	tokenMaxTTL               time.Duration
	tokenDefaultInstallations int
	tokenMaxInstallations     int
	// Admin surface (service_admin_reads.go, service_admin_remove.go).
	tokenInventory EnrollmentTokenInventory
	install        *AgentInstallSettings
	remover        RegistrationRemover
	// This replica's ID and its agent tunnel (service_live_tunnels.go).
	replicaID string
	tunnel    TunnelReplicaReporter
	// Certificate expiry and the renewal-after-expiry grace for
	// the admin view of one registration (GetRegistration).
	certificates        AgentCertificateReader
	expiredRenewalGrace time.Duration
	// Clears stale "agent upgrade required" marks
	// (service_live_tunnels.go).
	upgradeMarks AgentUpgradeMarks
	// The hub's rename of an agent cluster
	// (service_display_name.go).
	displayNames DisplayNames
}

// WithAgentCertificateReader adds the agent certificate expiry, and the time
// until which an expired agent still renews on its own, to GetRegistration.
// grace zero means the renewal after expiry is off.
func WithAgentCertificateReader(reader AgentCertificateReader, grace time.Duration) ServiceOption {
	return func(service *Service) error {
		if reader == nil || grace < 0 {
			return fmt.Errorf("agent certificate reader and a non-negative grace are required")
		}
		service.certificates = reader
		service.expiredRenewalGrace = grace
		return nil
	}
}

// WithAccessCredentialStore enables the private credential read/watch surface.
func WithAccessCredentialStore(store AccessCredentialStore) ServiceOption {
	return func(service *Service) error {
		if store == nil {
			return fmt.Errorf("access credential store is required")
		}
		service.access = store
		return nil
	}
}

// WithAgentSessions closes replica-local agent control streams immediately
// after the durable revoke mutation commits.
func WithAgentSessions(sessions *AgentSessionCoordinator) ServiceOption {
	return func(service *Service) error {
		if sessions == nil {
			return fmt.Errorf("agent session coordinator is required")
		}
		service.agentSessions = sessions
		return nil
	}
}

// WithAgentLifecycleStore enables internal mTLS registration revocation.
func WithAgentLifecycleStore(store AgentLifecycleStore) ServiceOption {
	return func(service *Service) error {
		if store == nil {
			return fmt.Errorf("agent lifecycle store is required")
		}
		service.lifecycle = store
		return nil
	}
}

// ServiceOption adds optional capabilities (enrollment, access credentials) without widening the
// durable membership Store contract used by existing consumers and tests.
type ServiceOption func(*Service) error

// WithEnrollmentStore enables internal mTLS token administration.
func WithEnrollmentStore(store EnrollmentStore, cfg agentconfig.AgentEnrollmentConfig) ServiceOption {
	return func(service *Service) error {
		if store == nil {
			return fmt.Errorf("enrollment store is required")
		}
		service.enrollment = store
		service.tokenDefaultTTL = cfg.TokenDefaultTTL
		service.tokenMaxTTL = cfg.TokenMaxTTL
		service.tokenDefaultInstallations = cfg.TokenDefaultInstallations
		service.tokenMaxInstallations = cfg.TokenMaxInstallations
		return nil
	}
}

// NewService constructs a registry service with bounded page, message, and
// watch-reconnect settings.
func NewService(store Store, live *LiveRegistry, retryDelay time.Duration, pageSize, maxMessage int, logger *logpkg.Logger, options ...ServiceOption) (*Service, error) {
	if store == nil || live == nil || logger == nil {
		return nil, fmt.Errorf("registry store, live registry, and logger are required")
	}
	if retryDelay <= 0 || pageSize <= 0 || maxMessage <= 0 {
		return nil, fmt.Errorf("registry retry, page, and message bounds must be positive")
	}
	service := &Service{store: store, live: live, retryDelay: retryDelay, pageSize: int64(pageSize), maxMessage: maxMessage, logger: logger}
	for _, option := range options {
		if option != nil {
			if err := option(service); err != nil {
				return nil, err
			}
		}
	}
	return service, nil
}

// CreateEnrollmentToken creates a reusable bounded token through the private
// mTLS surface. The raw value is returned once and never logged.
func (s *Service) CreateEnrollmentToken(ctx context.Context, request *controlv1.CreateEnrollmentTokenRequest) (*controlv1.CreateEnrollmentTokenResponse, error) {
	if s.enrollment == nil {
		return nil, status.Error(codes.Unimplemented, "agent enrollment is disabled")
	}
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	ttl, installations, err := s.tokenSettings(request.GetTtlSeconds(), request.GetMaxInstallations())
	if err != nil {
		return nil, err
	}
	token, err := s.enrollment.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindStandard, TTL: ttl, MaxInstallations: installations, CreatedBy: boundedCreator(request.GetCreatedBy()),
	})
	if err != nil {
		return nil, registryStatusError(err)
	}
	return enrollmentTokenToProto(token), nil
}

// CreateAgentRecoveryToken creates a single-installation token bound to one
// existing cluster ID and its current fingerprint.
func (s *Service) CreateAgentRecoveryToken(ctx context.Context, request *controlv1.CreateAgentRecoveryTokenRequest) (*controlv1.CreateAgentRecoveryTokenResponse, error) {
	if s.enrollment == nil {
		return nil, status.Error(codes.Unimplemented, "agent enrollment is disabled")
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	ttl, _, err := s.tokenSettings(request.GetTtlSeconds(), 1)
	if err != nil {
		return nil, err
	}
	token, err := s.enrollment.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: ttl, MaxInstallations: 1,
		RecoveryClusterID: request.GetClusterId(), CreatedBy: boundedCreator(request.GetCreatedBy()),
	})
	if err != nil {
		return nil, registryStatusError(err)
	}
	return enrollmentRecoveryTokenToProto(token), nil
}

// RevokeEnrollmentToken idempotently prevents later bootstrap authorization.
func (s *Service) RevokeEnrollmentToken(ctx context.Context, request *controlv1.RevokeEnrollmentTokenRequest) (*controlv1.RevokeEnrollmentTokenResponse, error) {
	if s.enrollment == nil {
		return nil, status.Error(codes.Unimplemented, "agent enrollment is disabled")
	}
	if request == nil || request.GetTokenId() == "" {
		return nil, status.Error(codes.InvalidArgument, "token_id is required")
	}
	if err := s.enrollment.RevokeEnrollmentToken(ctx, request.GetTokenId()); err != nil {
		return nil, registryStatusError(err)
	}
	return &controlv1.RevokeEnrollmentTokenResponse{}, nil
}

// RevokeAgentAccess advances the durable trust epoch and rejects all existing
// agent credentials for the registration.
func (s *Service) RevokeAgentAccess(ctx context.Context, request *controlv1.RevokeAgentAccessRequest) (*controlv1.RevokeAgentAccessResponse, error) {
	if s.lifecycle == nil {
		return nil, status.Error(codes.Unimplemented, "agent lifecycle management is disabled")
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	registration, err := s.lifecycle.RevokeAgentAccess(ctx, request.GetClusterId())
	if err != nil {
		return nil, registryStatusError(err)
	}
	if s.agentSessions != nil {
		s.agentSessions.ApplyRegistration(registration)
	}
	return &controlv1.RevokeAgentAccessResponse{
		ClusterId:           registration.ClusterID,
		Phase:               phaseToProto(registration.Phase),
		IdentityRevision:    registration.IdentityRevision,
		LifecycleGeneration: registration.LifecycleGeneration,
	}, nil
}

func (s *Service) tokenSettings(ttlSeconds int64, requestedInstallations uint32) (time.Duration, int, error) {
	ttl := s.tokenDefaultTTL
	if ttlSeconds < 0 || (ttlSeconds > 0 && ttlSeconds > int64(s.tokenMaxTTL/time.Second)) {
		return 0, 0, status.Error(codes.InvalidArgument, "ttl_seconds exceeds the configured maximum")
	}
	if ttlSeconds > 0 {
		ttl = time.Duration(ttlSeconds) * time.Second
	}
	installations := s.tokenDefaultInstallations
	if requestedInstallations > 0 {
		if uint64(requestedInstallations) > uint64(s.tokenMaxInstallations) {
			return 0, 0, status.Error(codes.InvalidArgument, "max_installations exceeds the configured maximum")
		}
		installations = int(requestedInstallations)
	}
	return ttl, installations, nil
}

func enrollmentTokenToProto(token EnrollmentToken) *controlv1.CreateEnrollmentTokenResponse {
	return &controlv1.CreateEnrollmentTokenResponse{
		TokenId: token.ID, Token: token.Value, ExpiresAt: timestamppb.New(token.ExpiresAt),
		MaxInstallations: uint32(token.MaxInstallations), Recovery: token.Kind == EnrollmentTokenKindRecovery,
		RecoveryClusterId: token.RecoveryClusterID,
	}
}

func enrollmentRecoveryTokenToProto(token EnrollmentToken) *controlv1.CreateAgentRecoveryTokenResponse {
	return &controlv1.CreateAgentRecoveryTokenResponse{
		TokenId: token.ID, Token: token.Value, ExpiresAt: timestamppb.New(token.ExpiresAt),
		MaxInstallations: uint32(token.MaxInstallations), Recovery: true,
		RecoveryClusterId: token.RecoveryClusterID,
	}
}

// boundedCreator keeps an audit creator within maxEnrollmentTokenCreatorLength
// bytes without splitting a rune. Invalid UTF-8 is replaced: proto3 refuses to
// marshal it, which would fail a whole inventory page.
func boundedCreator(value string) string {
	value = strings.ToValidUTF8(strings.TrimSpace(value), "�")
	if len(value) <= maxEnrollmentTokenCreatorLength {
		return value
	}
	cut := maxEnrollmentTokenCreatorLength
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

// ResolveRegistration atomically creates or returns one stable registration.
func (s *Service) ResolveRegistration(ctx context.Context, request *controlv1.ResolveRegistrationRequest) (*controlv1.ResolveRegistrationResponse, error) {
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	registration, created, err := s.store.Resolve(ctx, ResolveRequest{
		InstallationID:     request.GetInstallationId(),
		ClusterFingerprint: request.GetClusterFingerprint(),
		DisplayName:        request.GetDisplayName(),
	})
	if err != nil {
		return nil, registryStatusError(err)
	}
	response := &controlv1.ResolveRegistrationResponse{
		Registration: registrationToProto(registration),
		Created:      created,
	}
	if proto.Size(response) > s.maxMessage {
		return nil, status.Error(codes.ResourceExhausted, "registry registration exceeds the configured message limit")
	}
	return response, nil
}

// GetRegistration reads one durable record without credential payloads.
func (s *Service) GetRegistration(ctx context.Context, request *controlv1.GetRegistrationRequest) (*controlv1.GetRegistrationResponse, error) {
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	registration, err := s.store.Get(ctx, request.GetClusterId())
	if err != nil {
		return nil, registryStatusError(err)
	}
	response := &controlv1.GetRegistrationResponse{Registration: registrationToProto(registration)}
	if s.certificates != nil {
		// The certificate expiry is an addition to the admin view: a failed
		// read of the credential Secret leaves it out instead of hiding the
		// route host and creation time the view showed before it existed.
		expiresAt, err := s.certificates.AgentCertificateExpiry(ctx, registration)
		if err != nil {
			s.logger.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
				"cluster_id": registration.ClusterID, "error": err.Error(),
			}).Warn("Agent certificate expiry unavailable for the registration admin view")
		}
		if err == nil && !expiresAt.IsZero() {
			response.AgentCertificateExpiresAt = timestamppb.New(expiresAt)
			if s.expiredRenewalGrace > 0 {
				response.AgentCertificateRenewableUntil = timestamppb.New(expiresAt.Add(s.expiredRenewalGrace))
			}
		}
	}
	if proto.Size(response) > s.maxMessage {
		return nil, status.Error(codes.ResourceExhausted, "registry registration exceeds the configured message limit")
	}
	return response, nil
}

// ListRegistrations returns one bounded page from an atomic Kubernetes list.
func (s *Service) ListRegistrations(ctx context.Context, request *controlv1.ListRegistrationsRequest) (*controlv1.ListRegistrationsResponse, error) {
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	pageSize := int64(request.GetPageSize())
	if pageSize == 0 {
		pageSize = s.pageSize
	}
	if pageSize < 1 || pageSize > s.pageSize {
		return nil, status.Errorf(codes.InvalidArgument, "page_size must be between 1 and %d", s.pageSize)
	}
	snapshot, err := s.store.List(ctx, ListOptions{PageSize: pageSize, ContinueToken: request.GetContinueToken()})
	if err != nil {
		return nil, registryStatusError(err)
	}
	response := snapshotToProto(snapshot)
	if proto.Size(response) > s.maxMessage {
		if len(response.GetRegistrations()) == 1 {
			return nil, status.Error(codes.ResourceExhausted, "single registry registration exceeds the configured message limit")
		}
		return nil, status.Error(codes.ResourceExhausted, "registry page exceeds the configured message limit; retry with a smaller page_size")
	}
	return response, nil
}

// WatchRegistrations streams changes after an opaque revision. An empty cursor
// receives an initial snapshot. Expired revisions trigger an in-stream relist
// snapshot marked resync=true before watching resumes from the new revision.
func (s *Service) WatchRegistrations(request *controlv1.WatchRegistrationsRequest, stream controlv1.RemoteClusterRegistryService_WatchRegistrationsServer) error {
	if request == nil {
		return status.Error(codes.InvalidArgument, "request is required")
	}
	ctx := stream.Context()
	resourceVersion := request.GetAfterResourceVersion()
	var err error
	if resourceVersion == "" {
		resourceVersion, err = s.sendSnapshot(ctx, stream, false)
		if err != nil {
			return err
		}
	}

	for {
		var expired bool
		resourceVersion, expired, err = s.watchOnce(ctx, resourceVersion, stream)
		if err != nil {
			return registryStatusError(err)
		}
		if expired {
			// The snapshot's list revision cannot expire at once, but the
			// delay keeps this the same shape as the access watch, which
			// could: no expired watch is re-read at once.
			if err := waitForRetry(ctx, s.retryDelay); err != nil {
				return nil
			}
			resourceVersion, err = s.sendSnapshot(ctx, stream, true)
			if err != nil {
				return err
			}
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		if err := waitForRetry(ctx, s.retryDelay); err != nil {
			return nil
		}
	}
}

func (s *Service) watchOnce(
	ctx context.Context,
	resourceVersion string,
	stream controlv1.RemoteClusterRegistryService_WatchRegistrationsServer,
) (string, bool, error) {
	watcher, err := s.store.Watch(ctx, resourceVersion)
	if err != nil {
		return resourceVersion, isExpiredRevision(err), errUnlessExpired(err)
	}
	defer watcher.Stop()
	resourceVersion, err = s.consumeWatch(ctx, watcher, resourceVersion, stream)
	return resourceVersion, isExpiredRevision(err), errUnlessExpired(err)
}

func errUnlessExpired(err error) error {
	if isExpiredRevision(err) {
		return nil
	}
	return err
}

func (s *Service) sendSnapshot(ctx context.Context, stream controlv1.RemoteClusterRegistryService_WatchRegistrationsServer, resync bool) (string, error) {
	var resourceVersion, continueToken string
	var chunkIndex uint32
	for {
		snapshot, err := s.store.List(ctx, ListOptions{PageSize: s.pageSize, ContinueToken: continueToken})
		if err != nil {
			return "", registryStatusError(err)
		}
		if resourceVersion == "" {
			resourceVersion = snapshot.ResourceVersion
		} else if snapshot.ResourceVersion != resourceVersion {
			return "", registryStatusError(fmt.Errorf("%w: paged snapshot resource version changed", ErrRegistryInvariant))
		}
		registrations := make([]*controlv1.RemoteClusterRegistration, 0, len(snapshot.Registrations))
		for _, registration := range snapshot.Registrations {
			registrations = append(registrations, registrationToProto(registration))
		}
		complete := snapshot.ContinueToken == ""
		responses, err := snapshotResponses(registrations, resourceVersion, resync, complete, chunkIndex, s.maxMessage)
		if err != nil {
			return "", err
		}
		for _, response := range responses {
			if err := stream.Send(response); err != nil {
				return "", err
			}
			chunkIndex++
		}
		if complete {
			return resourceVersion, nil
		}
		continueToken = snapshot.ContinueToken
	}
}

// snapshotResponses splits one Kubernetes list page by its actual protobuf
// size. The final marker belongs to the last chunk of the complete multi-page
// snapshot, so consumers never publish a partial relist.
func snapshotResponses(registrations []*controlv1.RemoteClusterRegistration, resourceVersion string, resync, complete bool, firstChunkIndex uint32, maxMessage int) ([]*controlv1.WatchRegistrationsResponse, error) {
	responses := make([]*controlv1.WatchRegistrationsResponse, 0, len(registrations))
	current := make([]*controlv1.RemoteClusterRegistration, 0, len(registrations))
	chunkIndex := firstChunkIndex

	flush := func(final bool) error {
		response := snapshotResponse(current, resourceVersion, resync, chunkIndex, final)
		if proto.Size(response) > maxMessage {
			return status.Error(codes.ResourceExhausted, "single registry snapshot entry exceeds the configured message limit")
		}
		responses = append(responses, response)
		current = nil
		if chunkIndex == math.MaxUint32 && !final {
			return status.Error(codes.ResourceExhausted, "registry snapshot requires too many chunks")
		}
		chunkIndex++
		return nil
	}

	for _, registration := range registrations {
		candidate := append(current, registration)
		// Size every candidate with complete=true. The real non-final chunk is
		// never larger, and the final flag cannot push it over the boundary.
		if proto.Size(snapshotResponse(candidate, resourceVersion, resync, chunkIndex, true)) <= maxMessage {
			current = candidate
			continue
		}
		if len(current) == 0 {
			return nil, status.Error(codes.ResourceExhausted, "single registry snapshot entry exceeds the configured message limit")
		}
		if err := flush(false); err != nil {
			return nil, err
		}
		current = append(current, registration)
		if proto.Size(snapshotResponse(current, resourceVersion, resync, chunkIndex, true)) > maxMessage {
			return nil, status.Error(codes.ResourceExhausted, "single registry snapshot entry exceeds the configured message limit")
		}
	}

	if len(current) > 0 {
		if err := flush(complete); err != nil {
			return nil, err
		}
	} else if complete {
		if err := flush(true); err != nil {
			return nil, err
		}
	}
	return responses, nil
}

func snapshotResponse(registrations []*controlv1.RemoteClusterRegistration, resourceVersion string, resync bool, chunkIndex uint32, complete bool) *controlv1.WatchRegistrationsResponse {
	return &controlv1.WatchRegistrationsResponse{
		ResourceVersion: resourceVersion,
		EventType: &controlv1.WatchRegistrationsResponse_Snapshot{
			Snapshot: &controlv1.RegistrationSnapshot{
				Registrations: registrations,
				Resync:        resync,
				ChunkIndex:    chunkIndex,
				Complete:      complete,
			},
		},
	}
}

func (s *Service) consumeWatch(ctx context.Context, watcher watch.Interface, resourceVersion string, stream controlv1.RemoteClusterRegistryService_WatchRegistrationsServer) (string, error) {
	for {
		select {
		case <-ctx.Done():
			return resourceVersion, nil
		case event, ok := <-watcher.ResultChan():
			if !ok {
				return resourceVersion, nil
			}
			latest, response, err := s.registryWatchEvent(event, resourceVersion)
			if err != nil {
				return resourceVersion, err
			}
			resourceVersion = latest
			if response == nil {
				continue
			}
			if err := stream.Send(response); err != nil {
				return resourceVersion, err
			}
		}
	}
}

func (s *Service) registryWatchEvent(
	event watch.Event,
	resourceVersion string,
) (string, *controlv1.WatchRegistrationsResponse, error) {
	if event.Type == watch.Error {
		return resourceVersion, nil, apierrors.FromObject(event.Object)
	}
	accessor, err := meta.Accessor(event.Object)
	if err != nil {
		return resourceVersion, nil, fmt.Errorf("read registry watch metadata: %w", err)
	}
	if accessor.GetResourceVersion() != "" {
		resourceVersion = accessor.GetResourceVersion()
	}
	if event.Type == watch.Bookmark {
		return resourceVersion, nil, nil
	}
	changeType, ok := watchChangeType(event.Type)
	if !ok {
		return resourceVersion, nil, fmt.Errorf("unsupported registry watch event %q", event.Type)
	}
	registration, err := s.store.Decode(event.Object)
	if err != nil {
		return resourceVersion, nil, err
	}
	response := &controlv1.WatchRegistrationsResponse{
		ResourceVersion: resourceVersion,
		EventType: &controlv1.WatchRegistrationsResponse_Change{
			Change: &controlv1.RegistrationChange{Type: changeType, Registration: registrationToProto(registration)},
		},
	}
	if proto.Size(response) > s.maxMessage {
		return resourceVersion, nil, status.Error(codes.ResourceExhausted, "registry change exceeds the configured message limit")
	}
	return resourceVersion, response, nil
}

func snapshotToProto(snapshot Snapshot) *controlv1.ListRegistrationsResponse {
	registrations := make([]*controlv1.RemoteClusterRegistration, 0, len(snapshot.Registrations))
	for _, registration := range snapshot.Registrations {
		registrations = append(registrations, registrationToProto(registration))
	}
	return &controlv1.ListRegistrationsResponse{
		Registrations:   registrations,
		ResourceVersion: snapshot.ResourceVersion,
		ContinueToken:   snapshot.ContinueToken,
	}
}

func registrationToProto(registration Registration) *controlv1.RemoteClusterRegistration {
	attributes := make(map[string]string, len(registration.Metadata.Attributes))
	for key, value := range registration.Metadata.Attributes {
		attributes[key] = value
	}
	result := &controlv1.RemoteClusterRegistration{
		SchemaVersion:   registration.SchemaVersion,
		ClusterId:       registration.ClusterID,
		ResourceVersion: registration.ResourceVersion,
		Generation:      registration.Generation,
		Provider:        providerToProto(registration.Provider),
		DisplayName:     registration.DisplayName,
		RouteHost:       registration.RouteHost,
		Identity: &controlv1.AgentInstallationIdentity{
			InstallationIdHash: registration.Identity.InstallationIDHash,
			ClusterFingerprint: registration.Identity.ClusterFingerprint,
		},
		Visibility: &controlv1.ClusterVisibilityPolicy{
			SchemaVersion: registration.Visibility.SchemaVersion,
			Mode:          visibilityToProto(registration.Visibility.Mode),
			Groups:        append([]string(nil), registration.Visibility.Groups...),
		},
		Metadata: &controlv1.ClusterMetadata{
			SchemaVersion: registration.Metadata.SchemaVersion,
			Attributes:    attributes,
		},
		CredentialSecretName:      registration.CredentialSecretName,
		IdentityRevision:          registration.IdentityRevision,
		AgentCredentialSecretName: registration.AgentCredentialSecretName,
		Phase:                     phaseToProto(registration.Phase),
		LifecycleGeneration:       registration.LifecycleGeneration,
		AgentUpgradeRequired:      registration.AgentUpgradeRequired,
		AgentDisplayName:          registration.AgentDisplayName,
		DisplayNameOverridden:     registration.DisplayNameOverridden,
	}
	if !registration.CreatedAt.IsZero() {
		result.CreatedAt = timestamppb.New(registration.CreatedAt)
	}
	if !registration.UpdatedAt.IsZero() {
		result.UpdatedAt = timestamppb.New(registration.UpdatedAt)
	}
	return result
}

func watchChangeType(eventType watch.EventType) (controlv1.RegistrationChangeType, bool) {
	switch eventType {
	case watch.Added:
		return controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_ADDED, true
	case watch.Modified:
		return controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_MODIFIED, true
	case watch.Deleted:
		return controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_DELETED, true
	default:
		return controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_UNSPECIFIED, false
	}
}

func providerToProto(provider string) controlv1.RemoteClusterProvider {
	switch provider {
	case "agent":
		return controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT
	case "direct":
		return controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_DIRECT
	default:
		return controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_UNSPECIFIED
	}
}

func phaseToProto(phase RegistrationPhase) controlv1.RemoteClusterRegistrationPhase {
	switch phase {
	case RegistrationPhasePending:
		return controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_PENDING
	case RegistrationPhaseActive:
		return controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ACTIVE
	case RegistrationPhaseRevoked:
		return controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_REVOKED
	case RegistrationPhaseError:
		return controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ERROR
	default:
		return controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_UNSPECIFIED
	}
}

func visibilityToProto(mode VisibilityMode) controlv1.ClusterVisibilityMode {
	switch mode {
	case VisibilityModeAllAuthenticated:
		return controlv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED
	case VisibilityModeGroups:
		return controlv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_GROUPS
	case VisibilityModeAdminOnly:
		return controlv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ADMIN_ONLY
	default:
		return controlv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_UNSPECIFIED
	}
}

func isExpiredRevision(err error) bool {
	return apierrors.IsResourceExpired(err) || apierrors.IsGone(err)
}

func registryStatusError(err error) error {
	if mapped := accessCredentialRegistryStatusError(err); mapped != nil {
		return mapped
	}
	if mapped := enrollmentRegistryStatusError(err); mapped != nil {
		return mapped
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInvalidRegistrationInput):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, ErrIdentityConflict):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrRegistryInvariant):
		return status.Error(codes.DataLoss, err.Error())
	case errors.Is(err, ErrStaleAgentIdentity):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, ErrStaleAgentLifecycle), errors.Is(err, ErrRegistrationChanged):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, ErrRegistrationNotRevoked):
		return status.Error(codes.FailedPrecondition, err.Error())
	case apierrors.IsNotFound(err):
		return status.Error(codes.NotFound, err.Error())
	case apierrors.IsAlreadyExists(err), apierrors.IsConflict(err):
		return status.Error(codes.Aborted, err.Error())
	case apierrors.IsForbidden(err):
		return status.Error(codes.PermissionDenied, err.Error())
	case apierrors.IsUnauthorized(err):
		return status.Error(codes.Unauthenticated, err.Error())
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err), apierrors.IsServiceUnavailable(err):
		return status.Error(codes.Unavailable, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

func enrollmentRegistryStatusError(err error) error {
	switch {
	case errors.Is(err, ErrInvalidEnrollmentToken):
		return status.Error(codes.Unauthenticated, "enrollment token is invalid")
	case errors.Is(err, ErrEnrollmentTokenExhausted):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, ErrRecoveryFingerprint), errors.Is(err, ErrInstallationRemoved):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return nil
	}
}

func accessCredentialRegistryStatusError(err error) error {
	switch {
	case errors.Is(err, ErrClusterNotRegistered):
		// The same code as before, with the cause Scout's access cache keeps:
		// it answers such a key as a missing cluster, which is what a hidden
		// cluster reads as — the two must not differ by error text.
		return tunnelwire.Error(codes.NotFound, tunnelwire.ReasonClusterNotRegistered, "cluster is not registered")
	case errors.Is(err, ErrAccessCredentialExpired):
		// The same code as any stale read, with the cause Scout's access cache
		// keeps: an expired credential is UNHEALTHY until the agent publishes
		// a new one, not a transient outage.
		return tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonAccessCredentialExpired, "access credential is expired")
	case errors.Is(err, ErrAccessCredentialStale), errors.Is(err, ErrAgentCAKeyChanged), errors.Is(err, ErrAccessCredentialRevoked), errors.Is(err, ErrAccessRegistrationReplaced):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return nil
	}
}

func waitForRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
