// license.go implements LicenseService -- license lifecycle management.
// Activate, Deactivate and RequestFreeKey (license_free_key.go) go to the licensing platform
// through OnlineLicenseProvider; ImportLicense (license_import.go) installs an air-gapped file.
// All of them are for administrators only. GetStatus provides polling-based license state for
// the UI. Stateless service: no background goroutines. VorPilot Server only: the free
// core does not serve LicenseService at all.
package licenseservice

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var _ sescoutv1.LicenseServiceServer = (*LicenseService)(nil)

// LicenseService implements gRPC LicenseService.
type LicenseService struct {
	sescoutv1.UnimplementedLicenseServiceServer

	manager    *licensing.LicenseManager
	provider   licensing.OnlineLicenseProvider // nil when the provider is disabled (no online ops)
	storage    *licensing.FileStorage          // nil when the provider is disabled
	fpProvider fingerprint.FingerprintProvider // nil = no identity (outside a cluster)
	k8sStorage *licensing.K8sSecretStorage     // nil when not in K8s
	logger     *logpkg.Logger

	// oidcCfg says who is an administrator (SetAdminConfig); without it nobody is.
	oidcCfg *oidcconfig.Config
}

// NewLicenseService creates a new LicenseService.
// provider and storage may be nil (provider disabled: the online methods return Unimplemented).
// fpProvider may be nil (outside a cluster): identity-bound calls then fail.
// k8sStorage may be nil (not in K8s -- no Secret operations).
func NewLicenseService(
	manager *licensing.LicenseManager,
	provider licensing.OnlineLicenseProvider,
	storage *licensing.FileStorage,
	fpProvider fingerprint.FingerprintProvider,
	k8sStorage *licensing.K8sSecretStorage,
	logger *logpkg.Logger,
) *LicenseService {
	return &LicenseService{
		manager:    manager,
		provider:   provider,
		storage:    storage,
		fpProvider: fpProvider,
		k8sStorage: k8sStorage,
		logger:     logger,
	}
}

// SetAdminConfig gives the service the OIDC config it judges administrators by. Called once
// during wiring, before the server starts; without it (a standalone without OIDC) every method
// that changes the license refuses every call.
func (s *LicenseService) SetAdminConfig(oidcCfg *oidcconfig.Config) {
	s.oidcCfg = oidcCfg
}

// requireAdmin refuses a caller who is not an administrator. The UI hides the license from
// them, but a license decides how many people may work, so the server is what checks.
func (s *LicenseService) requireAdmin(ctx context.Context, action string) error {
	if !s.oidcCfg.IsAdmin(ctx) {
		return status.Errorf(codes.PermissionDenied, "only an administrator can %s", action)
	}
	return nil
}

// requireIdentity returns this hub's identity vector, or a gRPC error suitable for returning
// straight to the caller.
//
// Every licensing operation needs one: the platform refuses a request without it.
//
// FailedPrecondition, not Internal: nothing malfunctioned inside the hub, the environment
// simply cannot be identified. The message is user-facing.
// It also returns the PREVIOUS-scheme vector, which is nil in every build that is
// not a bridge (fingerprint/scheme.go).
func (s *LicenseService) requireIdentity(ctx context.Context) (fingerprint.Vector, *fingerprint.Vector, error) {
	v, err := s.getVector(ctx)
	if err == nil && !v.IsIdentity() {
		err = fingerprint.ErrNoIdentity
	}
	if err != nil {
		s.logError("hub identity unavailable: " + err.Error())
		return fingerprint.Vector{}, nil, status.Error(codes.FailedPrecondition,
			"the cluster's hardware ID could not be read; make sure VorPilot can read the kube-system namespace")
	}
	return v, s.getVectorPrev(ctx), nil
}

// getVector returns the hub's identity vector from the configured provider.
// Without one (outside a cluster) there is no identity.
func (s *LicenseService) getVector(ctx context.Context) (fingerprint.Vector, error) {
	if s.fpProvider == nil {
		return fingerprint.Vector{}, fingerprint.ErrNoIdentity
	}
	return s.fpProvider.GetVector(ctx)
}

// getVectorPrev returns the previous-scheme vector, or nil.
//
// A failure here is swallowed on purpose: the current vector — the one that decides
// everything — has already been obtained by the time this runs.
func (s *LicenseService) getVectorPrev(ctx context.Context) *fingerprint.Vector {
	prev, err := s.fpProvider.GetVectorPrev(ctx)
	if err != nil {
		s.logWarn("previous-scheme vector unavailable, sending current only: %v", err)
		return nil
	}
	return prev
}

// Activate binds a license key to this hub at the licensing platform.
func (s *LicenseService) Activate(ctx context.Context, req *sescoutv1.ActivateRequest) (*sescoutv1.ActivateResponse, error) {
	if err := s.requireAdmin(ctx, "activate a license"); err != nil {
		return nil, err
	}
	if s.provider == nil || s.storage == nil {
		return nil, status.Error(codes.Unimplemented, "online licensing not configured")
	}

	key := strings.TrimSpace(req.GetLicenseKey())
	if key == "" {
		return nil, status.Error(codes.InvalidArgument, "license_key is required")
	}

	fp, fpPrev, fpErr := s.requireIdentity(ctx)
	if fpErr != nil {
		return nil, fpErr
	}

	result, err := s.provider.Activate(ctx, key, fp, fpPrev)
	if err != nil {
		s.logWarn("activate failed: %v", err)
		return &sescoutv1.ActivateResponse{Success: false, ErrorMessage: platformMessage(err)}, nil
	}

	// Deliberately NO rollback Deactivate when the answer does not verify, unlike the failure
	// path below: it may not have come from the platform, and neither would the rollback get
	// there.
	if refusal := s.acceptCertificate(result); refusal != "" {
		return &sescoutv1.ActivateResponse{Success: false, ErrorMessage: refusal}, nil
	}
	if err := s.installCertificate(ctx, result.PEM); err != nil {
		// The detail (temp paths, API errors) stays in the log; the client gets a sentence.
		s.logWarn("store activated license: %v", err)
		// Free the key again, unless the hub works on it: it was entered a second time, and what
		// it holds is as good as what could not be stored.
		if held := s.manager.Data(); held == nil || held.LicenseKey != key {
			if err := s.provider.Deactivate(ctx, key, fp, fpPrev); err != nil {
				s.logWarn("rollback deactivate API: %v", err)
			}
		}
		return nil, status.Error(codes.Internal, "failed to save the license")
	}

	return &sescoutv1.ActivateResponse{
		Success: true,
		Status:  s.buildStatus(),
	}, nil
}

const notForServer = "this license is not for VorPilot Server"

// acceptCertificate checks the certificate of a 200 and records it as confirmed; the returned
// text says what is wrong with it, "" when it is good.
//
// A 200 is a CLAIM that the platform accepted this hub. Installing the certificate acts on
// that claim — it becomes the hub's license and any standing verdict is dropped — so it has to
// be established as genuine FIRST, as in LicenseValidator.performValidation.
func (s *LicenseService) acceptCertificate(result licensing.PlatformResult) (refusal string) {
	verified, err := s.manager.VerifyCertificate(result.PEM)
	if err != nil {
		s.logWarn("the platform returned a certificate that does not verify: %v", err)
		return "the licensing service returned a certificate that could not be verified"
	}
	if !result.Answers(verified) {
		s.logWarn("certificate rejected: %s", result.FreshnessFailure(verified))
		return "the licensing service returned a stale response; please try again"
	}
	// The manager would take it for no license at all, after it has replaced the one held.
	if !licensing.IsPlanCompatibleWithMode(verified.Plan, s.manager.Mode()) {
		return notForServer
	}
	s.manager.NoteConfirmed(verified)
	return ""
}

// installCertificate stores a certificate the hub has accepted and puts it in force here at
// once: the other replicas take it from the Secret. Shared by Activate, RequestFreeKey and
// ImportLicense.
func (s *LicenseService) installCertificate(ctx context.Context, pemBytes []byte) error {
	unlock := s.manager.LockInstall()
	defer unlock()
	return s.installLocked(ctx, pemBytes)
}

// installLocked is installCertificate under the manager's LockInstall.
func (s *LicenseService) installLocked(ctx context.Context, pemBytes []byte) error {
	if s.k8sStorage == nil {
		if err := s.storage.Save(pemBytes); err != nil {
			return fmt.Errorf("save the license file: %w", err)
		}
		s.manager.ClearStatusMessage()
		if err := s.manager.SetFilePath(s.storage.FilePath()); err != nil {
			s.logWarn("reload after install: %v", err)
		}
		return nil
	}
	if err := s.storeLicenseInSecret(ctx, pemBytes); err != nil {
		return err
	}
	s.manager.ClearStatusMessage()
	if err := s.manager.ReloadFromBytes(pemBytes, nil); err != nil {
		s.logWarn("reload after install: %v", err)
	}
	return nil
}

// storeLicenseInSecret writes a certificate into the scout-license Secret the way the
// file store would have written it to disk — encrypted with a fresh salt when encryption
// is on — so the Secret watcher reloads it like any other. Stages through a temp dir because
// FileStorage owns the encryption format; nothing is left behind on disk.
func (s *LicenseService) storeLicenseInSecret(ctx context.Context, pemBytes []byte) error {
	tmpDir, err := os.MkdirTemp("", "scout-license-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer func() {
		if removeErr := os.RemoveAll(tmpDir); removeErr != nil {
			s.logWarn("cleanup temp license directory: %v", removeErr)
		}
	}()
	// The salt goes into the Secret beside the license, wherever the file store
	// keeps its own: the other replicas have nothing else to read it with.
	encryption := s.storage.EncryptionConfig()
	encryption.SaltFilePath = ""
	tmpStorage := licensing.NewFileStorage(filepath.Join(tmpDir, "license.polar"), encryption, s.logger)
	if err := tmpStorage.Save(pemBytes); err != nil {
		return fmt.Errorf("save to temp: %w", err)
	}
	licenseData, err := os.ReadFile(filepath.Join(tmpDir, "license.polar"))
	if err != nil {
		return fmt.Errorf("read temp license: %w", err)
	}
	var saltData []byte
	if encryption.Enabled {
		if saltData, err = os.ReadFile(filepath.Join(tmpDir, "storage.key")); err != nil {
			return fmt.Errorf("read the salt of the license: %w", err)
		}
	}
	if err := s.k8sStorage.Save(ctx, licenseData, saltData); err != nil {
		return fmt.Errorf("save Secret: %w", err)
	}
	return nil
}

// Deactivate frees the key's hub at the platform and removes the license here; an air-gapped
// license is removed here alone. The hub goes on working, on the free seats.
func (s *LicenseService) Deactivate(ctx context.Context, _ *sescoutv1.DeactivateRequest) (*sescoutv1.DeactivateResponse, error) {
	if err := s.requireAdmin(ctx, "remove the license"); err != nil {
		return nil, err
	}
	if s.provider == nil {
		return nil, status.Error(codes.Unimplemented, "online licensing not configured")
	}

	data := s.manager.Data()
	if data == nil {
		// Nothing to free at the platform. A license that could not even be read still goes,
		// or its explanation would stay on the page for good.
		if s.manager.State() != licensing.StateNoLicense {
			return s.removeLocally(ctx, nil)
		}
		return &sescoutv1.DeactivateResponse{Success: true}, nil
	}
	if data.TTL == 0 {
		// An air-gapped license: the platform is not asked about it, here either.
		return s.removeLocally(ctx, data)
	}

	fp, fpPrev, fpErr := s.requireIdentity(ctx)
	if fpErr != nil {
		return nil, fpErr
	}
	if err := s.provider.Deactivate(ctx, data.LicenseKey, fp, fpPrev); err != nil {
		var perm *licensing.PermanentError
		known := errors.As(err, &perm) && perm.IsVerdict()
		// The platform holds nothing for this key: there is nothing to free, so the license
		// must not become impossible to remove. Outside a cluster the local file goes anyway.
		if !known && s.k8sStorage != nil {
			s.logWarn("deactivate API failed (keeping Secret active): %v", err)
			return nil, status.Error(codes.Unavailable, "The license was not removed. "+platformMessage(err))
		}
		s.logWarn("deactivate API failed (removing locally anyway): %v", err)
	}
	return s.removeLocally(ctx, data)
}

// removeLocally deletes the stored license and leaves the hub without one. removed is the
// license the administrator removed, nil for one that could not be read; another that was
// installed meanwhile stays.
func (s *LicenseService) removeLocally(ctx context.Context, removed *licensing.LicenseData) (*sescoutv1.DeactivateResponse, error) {
	unlock := s.manager.LockInstall()
	defer unlock()
	held := s.manager.Data()
	if held != nil && (removed == nil || held.LicenseKey != removed.LicenseKey) {
		return &sescoutv1.DeactivateResponse{Success: true}, nil
	}
	if s.k8sStorage != nil {
		// Left in the Secret it would be back with the next restart, and the other replicas
		// would go on with it.
		if err := s.k8sStorage.Delete(ctx); err != nil {
			s.logWarn("delete K8s Secret: %v", err)
			return nil, status.Error(codes.Internal, "the license could not be deleted from the cluster; try again")
		}
	}
	if s.storage != nil {
		if err := s.storage.Delete(); err != nil {
			s.logWarn("delete the license file: %v", err)
		}
	}
	s.manager.ForceState(nil, licensing.StateNoLicense)
	return &sescoutv1.DeactivateResponse{Success: true}, nil
}

// GetStatus returns current license state (polling-based). Whose license it is, its order and
// its key are for administrators only.
func (s *LicenseService) GetStatus(ctx context.Context, _ *sescoutv1.GetStatusRequest) (*sescoutv1.GetStatusResponse, error) {
	st := s.buildStatus()
	if !s.oidcCfg.IsAdmin(ctx) {
		st.CustomerEmail, st.OrderId, st.LicenseKey, st.Hwid = "", "", "", ""
	}
	return &sescoutv1.GetStatusResponse{Status: st}, nil
}

// truncateFP returns the first 12 chars of a fingerprint for PII-safe logging.
// Mirrors licensing/manager.go:truncate(fp, 12) — same convention.
func truncateFP(fp string) string {
	const n = 12
	if len(fp) <= n {
		return fp
	}
	return fp[:n]
}

// buildStatus constructs LicenseStatus. Without a license in force the state is "free", and
// everything else still describes the license the hub holds, if any: a refused key that showed
// as nothing at all would leave the administrator without the platform's explanation at the one
// moment they need it.
func (s *LicenseService) buildStatus() *sescoutv1.LicenseStatus {
	if s.manager == nil {
		return &sescoutv1.LicenseStatus{
			State: string(licensing.StateNoLicense),
			Plan:  string(licensing.PlanNone),
		}
	}

	state := s.manager.State()
	data := s.manager.Data()
	provider := s.manager.Provider()

	st := &sescoutv1.LicenseStatus{
		State:    string(state),
		Plan:     string(s.manager.Plan()),
		Provider: string(provider),
		Mode:     string(s.manager.Mode()),
		// Set outside the data != nil block below: a license that cannot be read is exactly
		// when the user needs the explanation, and there is no certificate then.
		StatusMessage: s.manager.StatusMessage(),
	}
	if !state.InForce() {
		st.State = string(licensing.StateFree)
	}

	populateLicenseStatus(st, data, provider)

	if state == licensing.StateExpired {
		st.GraceDaysRemaining = int32(s.manager.GraceDaysRemaining())
	}
	return st
}

func populateLicenseStatus(
	status *sescoutv1.LicenseStatus,
	data *licensing.LicenseData,
	provider licensing.Provider,
) {
	if data == nil {
		return
	}
	if !data.Expiry.IsZero() {
		status.Expiry = data.Expiry.Format(time.RFC3339)
		status.DaysUntilExpiry = daysUntilExpiry(data.Expiry)
	}
	// The certificate's own issue time IS the last confirmation — the platform re-signs it
	// on every successful validation.
	if !data.IssuedAt.IsZero() {
		status.LastValidated = data.IssuedAt.Format(time.RFC3339)
	}
	status.Hwid = data.HWID
	status.OrderId = data.OrderID
	status.LicenseKey = maskLicenseKey(data.LicenseKey)
	status.CustomerEmail = data.Customer.Email
	status.IsAirgapped = data.TTL == 0
}

func daysUntilExpiry(expiry time.Time) int32 {
	days := time.Until(expiry).Hours() / 24
	if days < 0 {
		return 0
	}
	if days > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(days)
}

// maskLicenseKey masks the license key: shows first 10 + last 3 chars.
func maskLicenseKey(key string) string {
	if len(key) <= 13 {
		return strings.Repeat("*", len(key))
	}
	return key[:10] + "***" + key[len(key)-3:]
}

func (s *LicenseService) logInfo(format string, args ...any) {
	if s.logger != nil {
		s.logger.TypedInfof(logpkg.LogTypeLicensing, format, args...)
	}
}

func (s *LicenseService) logWarn(format string, args ...any) {
	if s.logger != nil {
		s.logger.TypedWarnf(logpkg.LogTypeLicensing, format, args...)
	}
}

func (s *LicenseService) logError(msg string) {
	if s.logger != nil {
		s.logger.TypedError(logpkg.LogTypeLicensing, msg)
	}
}
