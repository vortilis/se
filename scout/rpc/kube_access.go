// kube_access.go implements scout.v1.KubeAccessService on the hub
// leader: the user methods (issue, kubeconfig clusters, own tokens, revoke,
// renew) and the checks they share. Admin methods are in
// kube_access_admin.go, the GetSession hook and the leader's GC in
// kube_access_session.go.
//
// Order of the checks: kubectl access off or no backend → FailedPrecondition
// (a hub with the feature off answers the same to everyone; Desktop and
// Server CE do not register the service at all); no verified user →
// Unauthenticated; admin methods: not an admin → PermissionDenied; issue and
// renew: an ID token older than SCOUT_KUBE_ACCESS_ID_TOKEN_MAX_AGE →
// FailedPrecondition (sign in again); the kubectl section not loaded or invalid → Unavailable; a UserGroups
// object that turns kubectl off for the caller, or is invalid →
// FailedPrecondition; issue and renew: no seat → ResourceExhausted, a blocked
// user → PermissionDenied.
//
// The groups a token is issued, a lease renewed or kubeconfig clusters are
// listed with are the request's: the OIDC guard already put the caller's
// UserGroups object's there while it exists.
// kubectlAllowed adds what only kubectl asks of the object: whether it turns
// kubectl off.
package rpc

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// KubeAccessWriter is the hub-side writer (*kubeaccess.Writer).
type KubeAccessWriter interface {
	Issue(ctx context.Context, identity kubeaccess.Identity, label string, settings visibility.KubectlSettings) (string, kubeaccess.Token, error)
	IssueWithSecretHash(ctx context.Context, identity kubeaccess.Identity, id, secretHash, label string, settings visibility.KubectlSettings) (kubeaccess.Token, error)
	Renew(ctx context.Context, identity kubeaccess.Identity, settings visibility.KubectlSettings) (bool, error)
	RecordActivity(ctx context.Context, user string) error
	ResetLease(ctx context.Context, user string) error
	Extend(ctx context.Context, user string, settings visibility.KubectlSettings) (time.Time, error)
	Revoke(ctx context.Context, id, owner string) error
	RevokeUser(ctx context.Context, user string) (int, error)
	Collect(ctx context.Context, settings visibility.KubectlSettings) (int, int, error)
}

// KubeAccessReader is the hub's cache (*kubeaccess.Store).
type KubeAccessReader interface {
	Grant(ctx context.Context, user string) (*kubeaccess.Grant, error)
	TokensOf(user string) []kubeaccess.Token
	AllTokens() []kubeaccess.Token
}

// UserGroupsReader is the hub's UserGroups cache (*usergroups.Source; nil
// with UserGroups off).
type UserGroupsReader interface {
	Of(user string) (*usergroups.UserGroups, error)
}

// KubectlPolicyStore is the visibility store's kubectl surface.
type KubectlPolicyStore interface {
	Snapshot() *visibility.Snapshot
	SetKubectl(ctx context.Context, settings visibility.KubectlSettings, expectedRevision string) (string, error)
}

// KubeAccessCatalog is the catalog surface the service lists members from.
type KubeAccessCatalog interface {
	List(ctx context.Context, viewer catalog.Viewer) (*pbv1.ListClustersResponse, error)
	AdminMembers() ([]catalog.AdminMember, bool, error)
}

// KubectlSeats gives a seat for access a user asks for (oidc.SeatRule). undo,
// never nil, takes it back when nothing was issued.
type KubectlSeats interface {
	AdmitKubectl(user string) (undo func(), err error)
}

// KubeAccessBackend is everything the service needs; installed by the wiring
// only where kubectl access runs.
type KubeAccessBackend struct {
	Writer      KubeAccessWriter
	Reader      KubeAccessReader
	Policy      KubectlPolicyStore
	Catalog     KubeAccessCatalog
	Visibility  catalog.Visibility
	Credentials kubeaccess.CredentialClassifier
	// Rules are the hub's rules over the policy's leases; the writer follows the
	// same (kubeaccess.LeaseRules).
	Rules kubeaccess.LeaseRules
	// Seats is the hub's ledger of seats; nil gives everyone one (tests).
	Seats KubectlSeats
	// UserGroups is nil with UserGroups off.
	UserGroups UserGroupsReader
	// CABundle is the PEM bundle of a privately signed hub edge (Helm value).
	CABundle string
}

// KubeAccessService serves scout.v1.KubeAccessService.
type KubeAccessService struct {
	sescoutv1.UnimplementedKubeAccessServiceServer

	backend *KubeAccessBackend
	oidcCfg *oidcconfig.Config
	cfg     kubeaccessconfig.Config
	log     *logpkg.Logger
	now     func() time.Time
	hook    *sessionHook
}

// NewKubeAccessService builds the service; a nil backend makes every method
// FailedPrecondition.
func NewKubeAccessService(backend *KubeAccessBackend, oidcCfg *oidcconfig.Config, cfg kubeaccessconfig.Config, log *logpkg.Logger) *KubeAccessService {
	s := &KubeAccessService{backend: backend, oidcCfg: oidcCfg, cfg: cfg, log: log, now: time.Now}
	if backend != nil {
		s.hook = newSessionHook(s)
	}
	return s
}

var errKubeAccessOff = status.Error(codes.FailedPrecondition, "kubectl access is not enabled on this deployment")

// caller is the verified identity of a request.
type caller struct {
	user   string
	groups []string
}

func (s *KubeAccessService) callerOf(ctx context.Context) (caller, error) {
	if s.backend == nil || !s.cfg.Enabled {
		return caller{}, errKubeAccessOff
	}
	user := identity.UserFromContext(ctx)
	if user == "" {
		return caller{}, status.Error(codes.Unauthenticated, "a signed-in user is required")
	}
	return caller{user: user, groups: append([]string{}, identity.GroupsFromContext(ctx)...)}, nil
}

// requireFresh refuses an ID token older than the configured age: the
// groups a token or a lease is built from must be current.
func (s *KubeAccessService) requireFresh(ctx context.Context) error {
	issuedAt := identity.IssuedAtFromContext(ctx)
	if issuedAt.IsZero() || s.now().Sub(issuedAt) > s.cfg.IDTokenMaxAge {
		return status.Error(codes.FailedPrecondition, "your sign-in is too old for kubectl access; sign in to VorPilot again")
	}
	return nil
}

// settings is the policy a lease is written under now: the stored one with the
// lease the hub's rules allow.
func (s *KubeAccessService) settings() (visibility.KubectlSettings, error) {
	settings, err := s.backend.Policy.Snapshot().Kubectl()
	if err != nil {
		return visibility.KubectlSettings{}, status.Error(codes.Unavailable, "the kubectl access policy is not available yet")
	}
	return s.backend.Rules.Settings(settings), nil
}

// admitSeat gives c a seat before a token is issued or a lease renewed for them:
// kubectl holds one like the UI.
func (s *KubeAccessService) admitSeat(c caller) (undo func(), err error) {
	if s.backend.Seats == nil {
		return func() {}, nil
	}
	undo, err = s.backend.Seats.AdmitKubectl(c.user)
	if err != nil {
		return undo, writerStatus(err)
	}
	return undo, nil
}

func (s *KubeAccessService) identityOf(c caller) kubeaccess.Identity {
	return kubeaccess.Identity{User: c.user, Groups: c.groups, GroupsHash: groupshash.Hash(c.groups)}
}

// errKubectlDisabled answers a caller whose UserGroups object turned
// kubectl off.
var errKubectlDisabled = status.Error(codes.FailedPrecondition, "kubectl access is turned off for you by an administrator")

// kubectlAllowed refuses a caller whose UserGroups object turns kubectl off.
// The guard already put the object's groups in the request and refused an
// invalid object or a cache that may not hold it yet; the same answers here
// keep kubectl closed should a request ever arrive without the guard.
func (s *KubeAccessService) kubectlAllowed(c caller) error {
	if s.backend.UserGroups == nil {
		return nil
	}
	ug, err := s.backend.UserGroups.Of(c.user)
	switch {
	case errors.Is(err, usergroups.ErrInvalid):
		return status.Error(codes.FailedPrecondition, "kubectl access is not available: the groups an administrator set for you are invalid; ask an administrator")
	case err != nil:
		return status.Error(codes.Unavailable, "kubectl access is not ready yet; try again in a moment")
	case ug != nil && ug.KubectlDisabled:
		return errKubectlDisabled
	}
	return nil
}

// IssueKubeToken issues a token for the caller.
func (s *KubeAccessService) IssueKubeToken(ctx context.Context, req *sescoutv1.IssueKubeTokenRequest) (*sescoutv1.IssueKubeTokenResponse, error) {
	c, err := s.callerOf(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.requireFresh(ctx); err != nil {
		return nil, err
	}
	settings, err := s.settings()
	if err != nil {
		return nil, err
	}
	if err := s.kubectlAllowed(c); err != nil {
		return nil, err
	}
	undo, err := s.admitSeat(c)
	if err != nil {
		return nil, err
	}
	raw, token, err := s.backend.Writer.Issue(ctx, s.identityOf(c), req.GetLabel(), settings)
	if err != nil {
		undo()
	}
	switch {
	case errors.Is(err, kubeaccess.ErrTokenLimit), seatRefused(err):
		return nil, writerStatus(err)
	case errors.Is(err, kubeaccess.ErrInvalidLabel):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case err != nil:
		s.log.TypedErrorf(logpkg.LogTypeAuth, "kubectl access: issuing a token for %s failed: %v", c.user, err)
		return nil, status.Error(codes.Internal, "issuing the kubectl token failed")
	}
	return &sescoutv1.IssueKubeTokenResponse{Token: raw, Info: tokenToProto(token, false)}, nil
}

// ApproveKubeToken issues the token of a one-command setup request: the browser
// brings its id and the hash of its secret, never the secret.
func (s *KubeAccessService) ApproveKubeToken(ctx context.Context, req *sescoutv1.ApproveKubeTokenRequest) (*sescoutv1.ApproveKubeTokenResponse, error) {
	c, err := s.callerOf(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.requireFresh(ctx); err != nil {
		return nil, err
	}
	settings, err := s.settings()
	if err != nil {
		return nil, err
	}
	if err := s.kubectlAllowed(c); err != nil {
		return nil, err
	}
	undo, err := s.admitSeat(c)
	if err != nil {
		return nil, err
	}
	token, err := s.backend.Writer.IssueWithSecretHash(ctx, s.identityOf(c), req.GetId(), req.GetSecretHash(), req.GetLabel(), settings)
	if err != nil {
		undo()
	}
	switch {
	case errors.Is(err, kubeaccess.ErrTokenExists):
		return nil, status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, kubeaccess.ErrTokenTaken):
		return nil, status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, kubeaccess.ErrTokenLimit), seatRefused(err):
		return nil, writerStatus(err)
	case errors.Is(err, kubeaccess.ErrInvalidLabel), errors.Is(err, kubeaccess.ErrInvalidTokenRequest):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case err != nil:
		s.log.TypedErrorf(logpkg.LogTypeAuth, "kubectl access: approving a setup token for %s failed: %v", c.user, err)
		return nil, status.Error(codes.Internal, "approving the kubectl token failed")
	}
	return &sescoutv1.ApproveKubeTokenResponse{Info: tokenToProto(token, false)}, nil
}

// ListKubeconfigClusters lists the clusters the caller may reach with
// kubectl, whatever their health, and the visible ones kubectl cannot serve.
func (s *KubeAccessService) ListKubeconfigClusters(ctx context.Context, _ *sescoutv1.ListKubeconfigClustersRequest) (*sescoutv1.ListKubeconfigClustersResponse, error) {
	c, err := s.callerOf(ctx)
	if err != nil {
		return nil, err
	}
	snapshot := s.backend.Policy.Snapshot()
	settings, err := snapshot.Kubectl()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the kubectl access policy is not available yet")
	}
	if err := s.kubectlAllowed(c); err != nil {
		return nil, err
	}
	members, err := s.backend.Catalog.List(ctx, s.backend.Visibility(ctx))
	if err != nil {
		return nil, catalogStatus(err)
	}
	viewer := visibility.Identity{Admin: s.oidcCfg.IsAdmin(ctx), Groups: c.groups}
	response := &sescoutv1.ListKubeconfigClustersResponse{CaBundle: s.backend.CABundle, ContextPrefix: settings.ContextPrefix}
	clusters, unsupported := kubeaccess.SelectKubeconfigClusters(members.GetClusters(), viewer, snapshot, s.backend.Credentials)
	for _, cluster := range clusters {
		response.Clusters = append(response.Clusters, &sescoutv1.KubeconfigCluster{
			ClusterId: cluster.ID, Cid: cluster.CID, DisplayName: cluster.DisplayName, Provider: cluster.Provider,
		})
	}
	for _, cluster := range unsupported {
		response.Unsupported = append(response.Unsupported, &sescoutv1.UnsupportedKubeconfigCluster{
			ClusterId: cluster.ID, DisplayName: cluster.DisplayName, Reason: cluster.Reason,
		})
	}
	return response, nil
}

// ListMyKubeTokens lists the caller's tokens and lease.
func (s *KubeAccessService) ListMyKubeTokens(ctx context.Context, _ *sescoutv1.ListMyKubeTokensRequest) (*sescoutv1.ListMyKubeTokensResponse, error) {
	c, err := s.callerOf(ctx)
	if err != nil {
		return nil, err
	}
	response := &sescoutv1.ListMyKubeTokensResponse{}
	for _, token := range s.backend.Reader.TokensOf(c.user) {
		response.Tokens = append(response.Tokens, tokenToProto(token, false))
	}
	sortTokens(response.Tokens)
	if settings, err := s.backend.Policy.Snapshot().Kubectl(); err == nil {
		if grant, err := s.backend.Reader.Grant(ctx, c.user); err == nil {
			if end, ok := kubeaccess.LeaseEnd(grant, settings); ok && end.After(s.now()) {
				response.LeaseExpiresAt = timestamppb.New(end)
			}
		}
	}
	return response, nil
}

// RevokeMyKubeToken revokes one of the caller's tokens.
func (s *KubeAccessService) RevokeMyKubeToken(ctx context.Context, req *sescoutv1.RevokeMyKubeTokenRequest) (*sescoutv1.RevokeMyKubeTokenResponse, error) {
	c, err := s.callerOf(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.backend.Writer.Revoke(ctx, req.GetId(), c.user); err != nil {
		return nil, writerStatus(err)
	}
	return &sescoutv1.RevokeMyKubeTokenResponse{}, nil
}

// RenewKubeLease renews the caller's lease and gives them a seat. A caller
// without tokens has no lease and gets no seat: the answer then carries no lease
// end.
func (s *KubeAccessService) RenewKubeLease(ctx context.Context, _ *sescoutv1.RenewKubeLeaseRequest) (*sescoutv1.RenewKubeLeaseResponse, error) {
	c, err := s.callerOf(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.requireFresh(ctx); err != nil {
		return nil, err
	}
	settings, err := s.settings()
	if err != nil {
		return nil, err
	}
	if err := s.kubectlAllowed(c); err != nil {
		return nil, err
	}
	undo, err := s.admitSeat(c)
	if err != nil {
		return nil, err
	}
	renewed, err := s.backend.Writer.Renew(ctx, s.identityOf(c), settings)
	if err != nil || !renewed {
		undo()
	}
	if err != nil {
		return nil, writerStatus(err)
	}
	if !renewed {
		return &sescoutv1.RenewKubeLeaseResponse{}, nil
	}
	return &sescoutv1.RenewKubeLeaseResponse{LeaseExpiresAt: timestamppb.New(s.now().Add(settings.Lease()))}, nil
}

// unsupported reports a direct cluster kubectl cannot serve.
func (s *KubeAccessService) unsupported(key visibility.Key) (bool, string) {
	return kubeaccess.UnsupportedFor(s.backend.Credentials, key)
}

// kubeMemberKey is the visibility key of a catalog member.
func kubeMemberKey(id string, provider pbv1.ClusterProvider) visibility.Key {
	return kubeaccess.MemberKey(id, provider)
}

// seatRefused reports a refusal of the hub's ledger of seats, not of the store.
func seatRefused(err error) bool {
	var seat *oidc.SeatError
	return errors.As(err, &seat) || errors.Is(err, oidc.ErrUserBlocked)
}

func writerStatus(err error) error {
	switch {
	case errors.Is(err, oidc.ErrUserBlocked):
		return status.Error(codes.PermissionDenied, err.Error())
	case seatRefused(err):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, kubeaccess.ErrTokenNotFound), errors.Is(err, kubeaccess.ErrNoLeaseToExtend):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, kubeaccess.ErrTokenLimit):
		return status.Error(codes.ResourceExhausted, err.Error())
	default:
		return status.Error(codes.Internal, "the kubectl access store failed")
	}
}

func catalogStatus(err error) error {
	if errors.Is(err, visibility.ErrVisibilityNotLoaded) {
		return status.Error(codes.Unavailable, "the visibility policy is not loaded yet")
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Error(codes.Unavailable, "the cluster catalog is not ready")
}

func tokenToProto(token kubeaccess.Token, withUser bool) *sescoutv1.KubeToken {
	out := &sescoutv1.KubeToken{
		Id:                token.ID,
		Label:             token.Label,
		CreatedAt:         timestamppb.New(token.CreatedAt),
		LastUsedIp:        token.LastUsedIP,
		LastUsedUserAgent: token.LastUsedUserAgent,
	}
	if withUser {
		out.User = token.User
	}
	if !token.ExpiresAt.IsZero() {
		out.ExpiresAt = timestamppb.New(token.ExpiresAt)
	}
	if !token.LastUsedAt.IsZero() {
		out.LastUsedAt = timestamppb.New(token.LastUsedAt)
	}
	return out
}
