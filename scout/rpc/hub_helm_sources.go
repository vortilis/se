// hub_helm_sources.go implements scout.v1.HubHelmSourcesService, the Admins
// area's chart sources: the sources the chart's values set, read-only, and
// the hub's own list (helmsources), which admins edit and the Helm releases
// pages read after the values' sources.
//
// Every method is for admins of the guard and answers PermissionDenied to
// anyone else and on a hub without a guard. Any replica answers: the list is
// a Secret each replica follows, and a change is written from a fresh read; a
// change answers with the list as that replica holds it (the next read may
// reach a replica whose watch has not caught up yet). allowInternal is
// accepted only where the hub's values permit it. A source of the list named
// like a values source is marked shadowed: the values' one is used. A source
// is tried before it is saved (the check the hub gives: a guard allowing that
// source alone); one that cannot be read is saved only with skip_check.
// Passwords only go in; answers and logs carry whether one is stored. The
// Artifact Hub switch is kept beside the list; while the hub's values switch
// it on, it cannot be changed here.
package rpc

import (
	"context"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/core/helm/sources"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/helmsources"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// HubHelmSources is the slice of *helmsources.Store the service uses.
type HubHelmSources interface {
	List() helmsources.Listing
	AllowsInternal() bool
	Save(ctx context.Context, change helmsources.Change) error
	Remove(ctx context.Context, name string) error
	ArtifactHub() bool
	SetArtifactHub(ctx context.Context, on bool) error
}

// SourceChecker tries a source before it is saved (sources.Check through a
// guard allowing that source alone).
type SourceChecker func(ctx context.Context, source sources.Source) (sources.CheckResult, error)

// HubHelmSourcesService serves scout.v1.HubHelmSourcesService.
type HubHelmSourcesService struct {
	sescoutv1.UnimplementedHubHelmSourcesServiceServer

	cfg        *oidcconfig.Config // the guard's settings; nil = everyone refused
	store      HubHelmSources     // nil: the hub keeps no list (no cluster to keep it in)
	configured []sources.Source   // the chart's values
	check      SourceChecker
	log        *logpkg.Logger
	// hubByValues: the chart's values switch Artifact Hub on
	// (SCOUT_HELM_ARTIFACT_HUB); the Admins area's switch is then locked.
	hubByValues bool
}

// NewHubHelmSourcesService returns the service over the guard's settings cfg
// (nil without a guard), the hub's list store (nil where there is none: every
// change is refused), the values' sources configured and the check sources
// pass before they are saved.
func NewHubHelmSourcesService(cfg *oidcconfig.Config, store HubHelmSources, configured []sources.Source, check SourceChecker, log *logpkg.Logger) *HubHelmSourcesService {
	return &HubHelmSourcesService{cfg: cfg, store: store, configured: configured, check: check, log: log}
}

// WithArtifactHubByValues records that the chart's values switch Artifact Hub
// on. Set once, before serving.
func (s *HubHelmSourcesService) WithArtifactHubByValues(on bool) *HubHelmSourcesService {
	s.hubByValues = on
	return s
}

// admin refuses a caller who is not an admin of the guard.
func (s *HubHelmSourcesService) admin(ctx context.Context) error {
	if s.cfg == nil || !s.cfg.IsAdmin(ctx) {
		return errHubAdminRequired
	}
	return nil
}

// ListHubHelmSources implements sescoutv1.HubHelmSourcesServiceServer.
func (s *HubHelmSourcesService) ListHubHelmSources(ctx context.Context, _ *sescoutv1.ListHubHelmSourcesRequest) (*sescoutv1.ListHubHelmSourcesResponse, error) {
	if err := s.admin(ctx); err != nil {
		return nil, err
	}
	return s.listing(), nil
}

// listing is the values' sources and the hub's list as this replica holds it.
func (s *HubHelmSourcesService) listing() *sescoutv1.ListHubHelmSourcesResponse {
	resp := &sescoutv1.ListHubHelmSourcesResponse{ArtifactHubByValues: s.hubByValues}
	configured := make(map[string]bool, len(s.configured))
	for _, source := range s.configured {
		configured[source.Name] = true
		resp.Configured = append(resp.Configured, &sescoutv1.HubHelmSource{
			Name: source.Name, Kind: string(source.Kind), Url: source.Redacted(),
			AllowInternal: source.AllowInternal, CredentialsSecret: source.CredentialsSecret,
		})
	}
	if s.store == nil {
		return resp
	}
	resp.AllowInternalPermitted = s.store.AllowsInternal()
	resp.ArtifactHub = s.store.ArtifactHub()
	listing := s.store.List()
	resp.Loading = !listing.Loaded
	if listing.Err != nil {
		resp.Unreadable = listing.Err.Error()
	}
	for _, entry := range listing.Entries {
		resp.Added = append(resp.Added, &sescoutv1.HubHelmSource{
			Name: entry.Name, Kind: string(entry.Kind), Url: entry.URL, AllowInternal: entry.AllowInternal,
			Username: entry.Username, HasPassword: entry.Password != "", Shadowed: configured[entry.Name],
		})
	}
	return resp
}

// SaveHubHelmSource implements sescoutv1.HubHelmSourcesServiceServer. A name
// the values have is refused: names address sources, and the values' source
// would win. The source is tried first unless skip_check; one that cannot be
// read is not saved and the answer says why.
func (s *HubHelmSourcesService) SaveHubHelmSource(ctx context.Context, req *sescoutv1.SaveHubHelmSourceRequest) (*sescoutv1.SaveHubHelmSourceResponse, error) {
	change, err := s.plan(ctx, req)
	if err != nil {
		return nil, err
	}
	if !req.GetSkipCheck() {
		if checked := s.tryChange(ctx, change); checked.GetError() != "" {
			return &sescoutv1.SaveHubHelmSourceResponse{Sources: s.listing(), CheckError: checked.GetError()}, nil
		}
	}
	if err := s.store.Save(ctx, change); err != nil {
		return nil, storeStatus(err)
	}
	s.audit(ctx, "saved", change.Entry.Name, map[string]any{
		"previous_name": req.GetPreviousName(), "url": change.Entry.Source().Redacted(),
		"allow_internal": req.GetAllowInternal(), "password_changed": req.GetSetPassword(),
		"check_skipped": req.GetSkipCheck(),
	})
	return &sescoutv1.SaveHubHelmSourceResponse{Sources: s.listing()}, nil
}

// CheckHubHelmSource implements sescoutv1.HubHelmSourcesServiceServer.
func (s *HubHelmSourcesService) CheckHubHelmSource(ctx context.Context, req *sescoutv1.SaveHubHelmSourceRequest) (*sescoutv1.CheckHubHelmSourceResponse, error) {
	change, err := s.plan(ctx, req)
	if err != nil {
		return nil, err
	}
	checked := s.tryChange(ctx, change)
	// A check sends a request where the admin says, internal addresses
	// included where the values allow them: it is recorded like a save.
	s.audit(ctx, "checked", change.Entry.Name, map[string]any{
		"url": change.Entry.Source().Redacted(), "allow_internal": req.GetAllowInternal(), "result": checked.GetError(),
	})
	return checked, nil
}

// plan refuses what the hub never saves and returns the change req asks for.
func (s *HubHelmSourcesService) plan(ctx context.Context, req *sescoutv1.SaveHubHelmSourceRequest) (helmsources.Change, error) {
	if err := s.admin(ctx); err != nil {
		return helmsources.Change{}, err
	}
	if s.store == nil {
		return helmsources.Change{}, status.Error(codes.FailedPrecondition, "this hub keeps no chart sources list of its own")
	}
	if req.GetAllowInternal() && !s.store.AllowsInternal() {
		return helmsources.Change{}, status.Error(codes.InvalidArgument,
			"the hub's values do not let the Admins area allow internal addresses (scout.helmSourcesAdmin.allowInternal)")
	}
	name := strings.TrimSpace(req.GetName())
	for _, source := range s.configured {
		if source.Name == name {
			return helmsources.Change{}, status.Errorf(codes.InvalidArgument, "the chart's values already have a source named %q", name)
		}
	}
	change := helmsources.Change{
		PreviousName: req.GetPreviousName(),
		Entry: helmsources.Entry{
			Name: name, Kind: sources.Kind(req.GetKind()), URL: strings.TrimSpace(req.GetUrl()), AllowInternal: req.GetAllowInternal(),
			Username: strings.TrimSpace(req.GetUsername()), Password: req.GetPassword(),
		},
		SetPassword: req.GetSetPassword(),
	}
	if err := change.Entry.Validate(); err != nil {
		return helmsources.Change{}, storeStatus(err)
	}
	// A stored password stays with its address: a move the save would refuse
	// is refused now, before any request is tried.
	if !change.SetPassword {
		if previous := s.previous(change); previous != nil && previous.Password != "" && !previous.Source().KeepsPasswordFor(change.Entry.Source()) {
			return helmsources.Change{}, storeStatus(helmsources.ErrPasswordStays(name))
		}
	}
	return change, nil
}

// previous is the stored entry change replaces, nil when it adds one.
func (s *HubHelmSourcesService) previous(change helmsources.Change) *helmsources.Entry {
	if change.PreviousName == "" {
		return nil
	}
	for _, existing := range s.store.List().Entries {
		if existing.Name == change.PreviousName {
			return &existing
		}
	}
	return nil
}

// tryChange tries the source change would save, with the password it would
// keep: the new one, else the stored one (plan has refused a move).
func (s *HubHelmSourcesService) tryChange(ctx context.Context, change helmsources.Change) *sescoutv1.CheckHubHelmSourceResponse {
	source := change.Entry.Source()
	if !change.SetPassword {
		source.Password = ""
		if previous := s.previous(change); previous != nil {
			source.Password = previous.Password
		}
	}
	if s.check == nil {
		return &sescoutv1.CheckHubHelmSourceResponse{Charts: -1}
	}
	result, err := s.check(ctx, source)
	if err != nil {
		return &sescoutv1.CheckHubHelmSourceResponse{Error: sources.Describe(source, err)}
	}
	return &sescoutv1.CheckHubHelmSourceResponse{Charts: int32(result.Charts)}
}

// RemoveHubHelmSource implements sescoutv1.HubHelmSourcesServiceServer.
func (s *HubHelmSourcesService) RemoveHubHelmSource(ctx context.Context, req *sescoutv1.RemoveHubHelmSourceRequest) (*sescoutv1.RemoveHubHelmSourceResponse, error) {
	if err := s.admin(ctx); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, status.Error(codes.FailedPrecondition, "this hub keeps no chart sources list of its own")
	}
	if err := s.store.Remove(ctx, req.GetName()); err != nil {
		return nil, storeStatus(err)
	}
	s.audit(ctx, "removed", req.GetName(), nil)
	return &sescoutv1.RemoveHubHelmSourceResponse{Sources: s.listing()}, nil
}

// SetHubArtifactHub implements sescoutv1.HubHelmSourcesServiceServer.
func (s *HubHelmSourcesService) SetHubArtifactHub(ctx context.Context, req *sescoutv1.SetHubArtifactHubRequest) (*sescoutv1.SetHubArtifactHubResponse, error) {
	if err := s.admin(ctx); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, status.Error(codes.FailedPrecondition, "this hub keeps no chart sources list of its own")
	}
	if s.hubByValues {
		return nil, status.Error(codes.FailedPrecondition, "the hub's values switch Artifact Hub on (scout.artifactHub.enabled)")
	}
	if err := s.store.SetArtifactHub(ctx, req.GetEnabled()); err != nil {
		return nil, storeStatus(err)
	}
	s.auditArtifactHub(ctx, req.GetEnabled())
	return &sescoutv1.SetHubArtifactHubResponse{Sources: s.listing()}, nil
}

// auditArtifactHub records who switched Artifact Hub, and to what.
func (s *HubHelmSourcesService) auditArtifactHub(ctx context.Context, on bool) {
	if s.log == nil {
		return
	}
	s.log.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"artifact_hub": on, "admin": identity.UserFromContext(ctx)}).
		Info("Artifact Hub switched")
}

// storeStatus maps the store's errors to codes.
func storeStatus(err error) error {
	switch {
	case errors.Is(err, helmsources.ErrInvalid):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, helmsources.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, helmsources.ErrUnreadable):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	}
	return status.Errorf(codes.Unavailable, "chart sources: %v", err)
}

// audit records an admin's change and who made it (never a password).
func (s *HubHelmSourcesService) audit(ctx context.Context, action, name string, fields map[string]any) {
	if s.log == nil {
		return
	}
	all := map[string]any{"source": name, "admin": identity.UserFromContext(ctx)}
	for k, v := range fields {
		all[k] = v
	}
	s.log.TypedWithFields(logpkg.LogTypeGRPC, all).Infof("Chart source %s", action)
}
