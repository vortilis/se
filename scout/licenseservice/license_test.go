// license_test.go tests the LicenseService gRPC handler: who may change the license, activate,
// deactivate, get status, edge cases (nil provider, no license, masked key), and buildStatus.
package licenseservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/identity"
)

// --- test doubles ---

// mockLicenseProvider is the licensing platform and the parser of its certificates.
type mockLicenseProvider struct {
	// pem and nonce are what Activate and FreeKey answer with: the certificate, and the nonce
	// of the request it is said to answer.
	pem           []byte
	nonce         string
	activateErr   error
	freeKeyErr    error
	deactivateErr error
	// parseResult, when set, makes Parse succeed: activation verifies the certificate before
	// acting on it, so a test about anything else needs one that verifies.
	parseResult *licensing.LicenseData

	// validate answers Validate; without it the platform says the license is over.
	validate func() (licensing.PlatformResult, error)
	// onFreeKey runs while the platform answers FreeKey.
	onFreeKey    func()
	freeKeyTerms []string // the terms versions FreeKey was asked with
	deactivated  []string // the keys Deactivate was asked to free
}

func (m *mockLicenseProvider) Parse(_ []byte) (*licensing.LicenseData, error) {
	if m.parseResult != nil {
		return m.parseResult, nil
	}
	return nil, errors.New("signature does not verify")
}

func (m *mockLicenseProvider) Activate(context.Context, string, fingerprint.Vector, *fingerprint.Vector) (licensing.PlatformResult, error) {
	if m.activateErr != nil {
		return licensing.PlatformResult{}, m.activateErr
	}
	return licensing.PlatformResult{PEM: m.pem, Nonce: m.nonce}, nil
}

func (m *mockLicenseProvider) FreeKey(_ context.Context, _ fingerprint.Vector, termsVersion string) (licensing.PlatformResult, error) {
	m.freeKeyTerms = append(m.freeKeyTerms, termsVersion)
	if m.onFreeKey != nil {
		m.onFreeKey()
	}
	if m.freeKeyErr != nil {
		return licensing.PlatformResult{}, m.freeKeyErr
	}
	return licensing.PlatformResult{PEM: m.pem, Nonce: m.nonce}, nil
}

func (m *mockLicenseProvider) Validate(context.Context, string, fingerprint.Vector, *fingerprint.Vector) (licensing.PlatformResult, error) {
	if m.validate != nil {
		return m.validate()
	}
	return licensing.PlatformResult{}, &licensing.PermanentError{StatusCode: 404, Code: "invalid_key", Message: "License is not active"}
}

func (m *mockLicenseProvider) Deactivate(_ context.Context, key string, _ fingerprint.Vector, _ *fingerprint.Vector) error {
	m.deactivated = append(m.deactivated, key)
	return m.deactivateErr
}

// fixedFP is a deterministic fingerprint provider for tests.
//
// The vector carries the hub's signal, so the double reads as a valid identity. The hash is
// the fp string verbatim: nothing here verifies it.
type fixedFP struct{ fp string }

func (f *fixedFP) Get(_ context.Context) (string, error) { return f.fp, nil }

func (f *fixedFP) GetVector(_ context.Context) (fingerprint.Vector, error) {
	return fingerprint.Vector{
		Version: fingerprint.FPVersion,
		Signals: map[string]string{fingerprint.SigClusterUID: f.fp},
	}, nil
}

// GetVectorPrev reports "not a bridge build" — the normal case, and the one every
// test here means.
func (f *fixedFP) GetVectorPrev(_ context.Context) (*fingerprint.Vector, error) {
	return nil, nil
}

// testFP is the fingerprint double every LicenseService test should be built with.
//
// Passing nil here is NOT a harmless default. A nil provider means no identity
// (ErrNoIdentity — there is no machine fallback), so every
// identity-bound call fails.
func testFP() *fixedFP { return &fixedFP{fp: "fp-test"} }

var certificate = []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")

func adminCtx() context.Context {
	return identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
}

func userCtx() context.Context {
	return identity.ContextWithIdentity(context.Background(), "u@example.com", []string{"devops"})
}

func newTestLicenseManager(t *testing.T, state licensing.LicenseState, data *licensing.LicenseData) *licensing.LicenseManager {
	t.Helper()
	dir := t.TempDir()
	licPath := filepath.Join(dir, "license.lic")
	// Write dummy file
	_ = os.WriteFile(licPath, []byte("dummy"), 0600)

	mgr := licensing.NewLicenseManager(licPath, licensing.ModeStandalone, licensing.EncryptionConfig{}, nil)
	mgr.SetFingerprintProvider(testFP())
	// A license with no issue time has never been confirmed by the platform, which the
	// offline-grace ceiling treats as exceeded — so ForceState below would silently land on
	// StateInvalid instead of the state the caller asked for. Tests that care about the
	// anchor set it themselves; everyone else means "a healthy license".
	if data != nil && data.IssuedAt.IsZero() {
		data.IssuedAt = time.Now().Add(-time.Hour)
	}
	// Inject state directly for testing
	mgr.ForceState(data, state)
	return mgr
}

// onlineLicense is a server-std license of a year, confirmed just now.
func onlineLicense() *licensing.LicenseData {
	return &licensing.LicenseData{
		Provider:   licensing.ProviderPlatform,
		Plan:       licensing.PlanServerStd,
		LicenseKey: "valid_key_abc123xyz",
		Expiry:     time.Now().Add(365 * 24 * time.Hour),
		IssuedAt:   time.Now(),
		TTL:        86400, // online: an air-gapped (TTL 0) Server license would go to the HWID check
	}
}

// newService wires a service the way production does: the provider that answers for the
// platform is also the parser of the manager, and "admins" administer the hub.
func newService(t *testing.T, mgr *licensing.LicenseManager, provider *mockLicenseProvider, k8s *licensing.K8sSecretStorage) (*LicenseService, *licensing.FileStorage) {
	t.Helper()
	storage := licensing.NewFileStorage(filepath.Join(t.TempDir(), "license.polar"), licensing.EncryptionConfig{}, nil)
	svc := NewLicenseService(mgr, nil, storage, testFP(), k8s, nil)
	if provider != nil {
		mgr.SetProvider(provider)
		svc.provider = provider
	}
	svc.SetAdminConfig(oidcconfig.ForAdminGroups("admins"))
	return svc, storage
}

func getStatus(t *testing.T, svc *LicenseService) *sescoutv1.LicenseStatus {
	t.Helper()
	return getStatusAs(t, svc, adminCtx())
}

func getStatusAs(t *testing.T, svc *LicenseService, ctx context.Context) *sescoutv1.LicenseStatus {
	t.Helper()
	resp, err := svc.GetStatus(ctx, &sescoutv1.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	return resp.GetStatus()
}

// --- who may change the license ---

// The license decides how many people may work, so the server checks who changes it, whatever
// the UI shows. Nothing reaches the platform for a caller who may not.
func TestLicenseChanges_AreForAdministratorsOnly(t *testing.T) {
	calls := map[string]func(*LicenseService, context.Context) error{
		"Activate": func(s *LicenseService, ctx context.Context) error {
			_, err := s.Activate(ctx, &sescoutv1.ActivateRequest{LicenseKey: "key"})
			return err
		},
		"Deactivate": func(s *LicenseService, ctx context.Context) error {
			_, err := s.Deactivate(ctx, &sescoutv1.DeactivateRequest{})
			return err
		},
		"RequestFreeKey": func(s *LicenseService, ctx context.Context) error {
			_, err := s.RequestFreeKey(ctx, &sescoutv1.RequestFreeKeyRequest{TermsVersion: "3.0"})
			return err
		},
		"ImportLicense": func(s *LicenseService, ctx context.Context) error {
			_, err := s.ImportLicense(ctx, &sescoutv1.ImportLicenseRequest{LicenseFile: certificate})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			provider := &mockLicenseProvider{pem: certificate, parseResult: onlineLicense()}
			mgr := newTestLicenseManager(t, licensing.StateExpired, onlineLicense())
			k8s := licensing.NewK8sSecretStorage(fake.NewSimpleClientset(), "vorp", nil)
			svc, _ := newService(t, mgr, provider, k8s)
			for who, ctx := range map[string]context.Context{"a user": userCtx(), "nobody": context.Background()} {
				if err := call(svc, ctx); status.Code(err) != codes.PermissionDenied {
					t.Errorf("%s: %v, want PermissionDenied", who, err)
				}
			}
			svc.SetAdminConfig(nil)
			if err := call(svc, adminCtx()); status.Code(err) != codes.PermissionDenied {
				t.Errorf("without an OIDC guard: %v, want PermissionDenied", err)
			}
			if len(provider.freeKeyTerms)+len(provider.deactivated) != 0 || mgr.State() != licensing.StateExpired {
				t.Errorf("a refused call was carried out: %+v, state %q", provider, mgr.State())
			}
		})
	}
}

// --- Activate tests ---

func TestActivate_InstallsTheCertificateAtOnce(t *testing.T) {
	for _, inCluster := range []bool{false, true} {
		t.Run(fmt.Sprintf("in a cluster: %v", inCluster), func(t *testing.T) {
			provider := &mockLicenseProvider{pem: certificate, parseResult: onlineLicense()}
			mgr := newTestLicenseManager(t, licensing.StateNoLicense, nil)
			var k8s *licensing.K8sSecretStorage
			client := fake.NewSimpleClientset()
			if inCluster {
				k8s = licensing.NewK8sSecretStorage(client, "vorp", nil)
			}
			svc, storage := newService(t, mgr, provider, k8s)

			resp, err := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: " key "})
			if err != nil {
				t.Fatalf("Activate: %v", err)
			}
			if !resp.Success || resp.GetStatus().GetState() != string(licensing.StateActive) {
				t.Fatalf("response = %+v, want success with an active license", resp)
			}
			if inCluster {
				if got := storedLicense(t, client); got != string(certificate) {
					t.Errorf("the Secret holds %q", got)
				}
			} else if _, err := os.Stat(storage.FilePath()); err != nil {
				t.Errorf("the license file was not written: %v", err)
			}
		})
	}
}

// A successful activation asserts that whatever the platform last refused no longer
// holds — it just accepted this hub for this key — so the message of the refusal goes.
//
// Note this is NOT done by clearing on every state change (see the manager's
// TestStatusMessage_UntouchedByOrdinaryStateUpdates): a plain transition knows nothing
// about WHY. Activation does.
func TestActivate_ClearsPreviousRefusal(t *testing.T) {
	provider := &mockLicenseProvider{pem: certificate, parseResult: onlineLicense()}
	mgr := newTestLicenseManager(t, licensing.StateNoLicense, nil)
	svc, _ := newService(t, mgr, provider, nil)
	mgr.ForceStateWithMessage(onlineLicense(), licensing.StateInvalid, "This license is in use on another hub.")

	resp, err := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: "test-key"})
	if err != nil || !resp.Success {
		t.Fatalf("Activate: %v, %+v", err, resp)
	}
	if got := mgr.StatusMessage(); got != "" || mgr.State() != licensing.StateActive {
		t.Errorf("the refusal outlived the activation that disproved it: state %q, message %q", mgr.State(), got)
	}
}

// The other half of the pair above: a 200 may clear a verdict only when it can be SHOWN that
// the platform issued the certificate, and issued it for this request. The free key goes
// through the same check.
func TestUnprovenCertificate_ChangesNothing(t *testing.T) {
	stale := onlineLicense()
	// TTL != 0 is load-bearing: a zero TTL is air-gapped, which is exempt from the
	// freshness rule by construction.
	stale.Nonce = "nonce-of-a-call-long-closed"

	for name, parsed := range map[string]*licensing.LicenseData{"does not verify": nil, "answers another request": stale} {
		t.Run(name, func(t *testing.T) {
			provider := &mockLicenseProvider{pem: certificate, nonce: "nonce-of-this-call", parseResult: parsed}
			mgr := newTestLicenseManager(t, licensing.StateNoLicense, nil)
			svc, storage := newService(t, mgr, provider, nil)
			const refusal = "This license is in use on another hub."
			mgr.ForceStateWithMessage(onlineLicense(), licensing.StateInvalid, refusal)

			resp, err := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: "test-key"})
			if err != nil || resp.Success || resp.ErrorMessage == "" {
				t.Errorf("Activate = %+v, %v; want a refusal", resp, err)
			}
			if _, err := svc.RequestFreeKey(adminCtx(), &sescoutv1.RequestFreeKeyRequest{TermsVersion: "3.0"}); status.Code(err) != codes.Unavailable {
				t.Errorf("RequestFreeKey: %v, want Unavailable", err)
			}
			if got := mgr.StatusMessage(); got != refusal {
				t.Errorf("StatusMessage() = %q — an unproven 200 lifted a standing refusal", got)
			}
			if _, statErr := os.Stat(storage.FilePath()); !os.IsNotExist(statErr) {
				t.Errorf("an unproven certificate was written to disk (stat err = %v)", statErr)
			}
		})
	}
}

func TestActivate_NoKey(t *testing.T) {
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), &mockLicenseProvider{}, nil)
	for _, key := range []string{"", "   "} {
		if _, err := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: key}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("key %q: %v, want InvalidArgument", key, err)
		}
	}
}

func TestOnlineMethods_NoProvider(t *testing.T) {
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), nil, nil)
	_, activate := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: "key"})
	_, deactivate := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{})
	_, freeKey := svc.RequestFreeKey(adminCtx(), &sescoutv1.RequestFreeKeyRequest{TermsVersion: "3.0"})
	for name, err := range map[string]error{"Activate": activate, "Deactivate": deactivate, "RequestFreeKey": freeKey} {
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("%s: %v, want Unimplemented", name, err)
		}
	}
}

// The page shows the text as it is: the platform's own refusal, or what to check without an answer.
func TestActivate_APIError(t *testing.T) {
	for want, failure := range map[string]error{
		"License key not found":                       &licensing.PermanentError{StatusCode: 404, Code: "invalid_key", Message: "License key not found"},
		"The hub cannot reach the licensing service.": sendFailed(errors.New("i/o timeout")),
	} {
		svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), &mockLicenseProvider{activateErr: failure}, nil)
		resp, err := svc.Activate(adminCtx(), &sescoutv1.ActivateRequest{LicenseKey: "key"})
		if err != nil {
			t.Fatalf("should return response, not gRPC error: %v", err)
		}
		if resp.Success || !strings.HasPrefix(resp.ErrorMessage, want) {
			t.Errorf("response = %+v, want %q", resp, want)
		}
	}
}

// --- Deactivate tests ---

func TestDeactivate_LeavesTheHubFree(t *testing.T) {
	provider := &mockLicenseProvider{}
	mgr := newTestLicenseManager(t, licensing.StateActive, onlineLicense())
	svc, storage := newService(t, mgr, provider, nil)
	_ = storage.Save([]byte("data"))

	resp, err := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{})
	if err != nil || !resp.Success {
		t.Fatalf("Deactivate: %v, %+v", err, resp)
	}
	if len(provider.deactivated) != 1 || provider.deactivated[0] != "valid_key_abc123xyz" {
		t.Errorf("freed keys = %v", provider.deactivated)
	}
	if _, err := os.Stat(storage.FilePath()); !os.IsNotExist(err) {
		t.Errorf("the license file is still there (stat err = %v)", err)
	}
	if st := getStatus(t, svc); st.State != string(licensing.StateFree) || st.LicenseKey != "" {
		t.Errorf("status = %+v, want free without a license", st)
	}
}

func TestDeactivate_NoLicense(t *testing.T) {
	provider := &mockLicenseProvider{}
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), provider, nil)

	resp, err := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{})
	if err != nil || !resp.Success || len(provider.deactivated) != 0 {
		t.Fatalf("Deactivate: %v, %+v, asked the platform %v", err, resp, provider.deactivated)
	}
}

// What a failed call to the platform leaves behind. In a cluster the license stays while the
// platform may still count this hub: removing it here would lose the key and keep the seat
// taken. A key the platform does not know holds nothing, and must not become impossible to
// remove.
func TestDeactivate_PlatformFailure(t *testing.T) {
	unknownKey := &licensing.PermanentError{StatusCode: 404, Code: "invalid_key", Message: "License key not found"}
	for _, tc := range []struct {
		name      string
		inCluster bool
		err       error
		removed   bool
	}{
		{"no network, in a cluster", true, errors.New("network timeout"), false},
		{"a key the platform does not know, in a cluster", true, unknownKey, true},
		{"no network, a license file", false, errors.New("network timeout"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var k8s *licensing.K8sSecretStorage
			client := fake.NewSimpleClientset()
			if tc.inCluster {
				k8s = licensing.NewK8sSecretStorage(client, "vorp", nil)
				if err := k8s.Save(context.Background(), certificate, nil); err != nil {
					t.Fatal(err)
				}
			}
			mgr := newTestLicenseManager(t, licensing.StateActive, onlineLicense())
			svc, _ := newService(t, mgr, &mockLicenseProvider{deactivateErr: tc.err}, k8s)

			_, err := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{})
			if (err == nil) != tc.removed {
				t.Fatalf("Deactivate: %v, want removed = %v", err, tc.removed)
			}
			if (mgr.State() == licensing.StateNoLicense) != tc.removed {
				t.Errorf("state = %q, want removed = %v", mgr.State(), tc.removed)
			}
			if tc.inCluster && (storedLicense(t, client) == "") != tc.removed {
				t.Errorf("the Secret is there: %v, want removed = %v", storedLicense(t, client) != "", tc.removed)
			}
		})
	}
}

// A license that could not be read has no key to free, but its explanation stays on the page
// until the license itself goes.
func TestDeactivate_RemovesAnUnreadableLicense(t *testing.T) {
	client := fake.NewSimpleClientset()
	k8s := licensing.NewK8sSecretStorage(client, "vorp", nil)
	if err := k8s.Save(context.Background(), []byte("garbage"), nil); err != nil {
		t.Fatal(err)
	}
	mgr := newTestLicenseManager(t, licensing.StateNoLicense, nil)
	svc, _ := newService(t, mgr, &mockLicenseProvider{}, k8s)
	_ = mgr.ReloadFromBytes([]byte("garbage"), nil)
	if st := getStatus(t, svc); st.State != string(licensing.StateFree) || st.StatusMessage == "" {
		t.Fatalf("precondition: status = %+v, want free with an explanation", st)
	}

	if _, err := svc.Deactivate(adminCtx(), &sescoutv1.DeactivateRequest{}); err != nil {
		t.Fatal(err)
	}
	if storedLicense(t, client) != "" || getStatus(t, svc).StatusMessage != "" {
		t.Error("the unreadable license is still there")
	}
}

// --- GetStatus tests ---

func TestGetStatus_WithoutALicense(t *testing.T) {
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateNoLicense, nil), nil, nil)
	st := getStatus(t, svc)
	if st.State != string(licensing.StateFree) || st.Plan != string(licensing.PlanNone) || st.LicenseKey != "" || st.StatusMessage != "" {
		t.Errorf("status = %+v, want free and nothing else", st)
	}
}

func TestGetStatus_LicensingOff(t *testing.T) {
	svc := NewLicenseService(nil, nil, nil, testFP(), nil, nil)
	if st := getStatus(t, svc); st.State != string(licensing.StateNoLicense) {
		t.Errorf("state = %q, want no-license", st.State)
	}
}

func TestGetStatus_Active(t *testing.T) {
	data := onlineLicense()
	data.HWID = "hw-123"
	data.OrderID = "order-1"
	data.Customer = licensing.CustomerInfo{Email: "test@example.com"}
	issued := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
	data.IssuedAt = issued
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateActive, data), nil, nil)

	st := getStatus(t, svc)
	if st.State != string(licensing.StateActive) {
		t.Errorf("state = %q, want active", st.State)
	}
	if st.Plan != string(licensing.PlanServerStd) {
		t.Errorf("plan = %q, want server-std", st.Plan)
	}
	if st.Provider != string(licensing.ProviderPlatform) {
		t.Errorf("provider = %q, want polar", st.Provider)
	}
	if st.Hwid != "hw-123" {
		t.Errorf("hwid = %q, want hw-123", st.Hwid)
	}
	if st.OrderId != "order-1" {
		t.Errorf("orderId = %q, want order-1", st.OrderId)
	}
	if !strings.Contains(st.LicenseKey, "***") {
		t.Errorf("license key should be masked: %q", st.LicenseKey)
	}
	if st.CustomerEmail != "test@example.com" {
		t.Errorf("email = %q, want test@example.com", st.CustomerEmail)
	}
	if st.IsAirgapped {
		t.Error("is_airgapped should be false (TTL > 0)")
	}
	if st.DaysUntilExpiry <= 0 {
		t.Errorf("days_until_expiry = %d, want > 0", st.DaysUntilExpiry)
	}
	// From the certificate's own issue time: the platform re-signs it on every success.
	if want := issued.Format(time.RFC3339); st.LastValidated != want {
		t.Errorf("last_validated = %q, want %q", st.LastValidated, want)
	}
}

// The state is everybody's; whose license it is, its order and its key are not.
func TestGetStatus_WhoseLicenseIsForAdministratorsOnly(t *testing.T) {
	data := onlineLicense()
	data.HWID = "hw-123"
	data.OrderID = "order-1"
	data.Customer = licensing.CustomerInfo{Email: "test@example.com"}
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateActive, data), nil, nil)

	for name, ctx := range map[string]context.Context{"a user": userCtx(), "nobody": context.Background()} {
		st := getStatusAs(t, svc, ctx)
		if st.Hwid != "" || st.OrderId != "" || st.LicenseKey != "" || st.CustomerEmail != "" {
			t.Errorf("%s is told whose license it is: %+v", name, st)
		}
		if st.State != string(licensing.StateActive) || st.Plan != string(licensing.PlanServerStd) || st.Expiry == "" {
			t.Errorf("%s: status = %+v, want the state of the license", name, st)
		}
	}
}

func TestGetStatus_Airgapped(t *testing.T) {
	data := onlineLicense()
	data.TTL = 0
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateActive, data), nil, nil)
	if !getStatus(t, svc).IsAirgapped {
		t.Error("is_airgapped should be true (TTL=0)")
	}
}

// Past its end a license is in force for 14 days more, and the page counts them.
func TestGetStatus_Expired(t *testing.T) {
	data := onlineLicense()
	data.Expiry = time.Now().Add(-24 * time.Hour)
	svc, _ := newService(t, newTestLicenseManager(t, licensing.StateExpired, data), nil, nil)

	st := getStatus(t, svc)
	if st.State != string(licensing.StateExpired) || st.DaysUntilExpiry != 0 || st.GraceDaysRemaining <= 0 {
		t.Errorf("status = %+v, want expired with days left", st)
	}
}

// A refused license gives no seats, so the hub is free — but the page must still show which
// license it was and the platform's own explanation: the moment the administrator most needs
// to be told why.
func TestGetStatus_RefusedLicenseSaysWhichAndWhy(t *testing.T) {
	const refusal = "This license is in use on another hub."
	data := onlineLicense()
	mgr := newTestLicenseManager(t, licensing.StateActive, data)
	mgr.ForceStateWithMessage(data, licensing.StateInvalid, refusal)
	svc, _ := newService(t, mgr, nil, nil)

	st := getStatus(t, svc)
	if st.State != string(licensing.StateFree) {
		t.Errorf("State = %q, want %q", st.State, licensing.StateFree)
	}
	if st.StatusMessage != refusal {
		t.Errorf("StatusMessage = %q — the refusal reached the user as silence, want %q", st.StatusMessage, refusal)
	}
	if st.Plan != string(licensing.PlanServerStd) || st.LicenseKey == "" || st.Expiry == "" {
		t.Errorf("status = %+v, want the refused license described", st)
	}
}

// --- maskLicenseKey tests ---

func TestMaskLicenseKey(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", ""},
		{"short", "*****"},
		{"1234567890123", "*************"},
		{"valid_key_abc123xyz", "valid_key_***xyz"},
		{"valid_key_verylong_key_12345", "valid_key_***345"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := maskLicenseKey(tt.input)
			if got != tt.want {
				t.Errorf("maskLicenseKey(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestTruncateFP(t *testing.T) {
	if got := truncateFP("short"); got != "short" {
		t.Errorf("truncateFP(short) = %q, want short", got)
	}
	if got := truncateFP("0123456789abcdef"); got != "0123456789ab" {
		t.Errorf("truncateFP(16-char) = %q, want first 12 chars", got)
	}
}
