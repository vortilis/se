// response_test.go tests DiagnosticsResponse building: payload structure, timestamp
// freshness, mode, and provider fields.
package licensing

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// BuildDiagnosticsResponse is the answer of a hub whose only flag is the perimeter.
func BuildDiagnosticsResponse(mgr *LicenseManager, fp string, mode OperatingMode, oidc bool) (*pbv1.DiagnosticsResponse, error) {
	return BuildDiagnosticsResponseFor(mgr, fp, mode, DeploymentFlags{OIDC: oidc})
}

func makeActiveManager(t *testing.T) *LicenseManager {
	t.Helper()
	// newTestManager wires a mock provider returning an active server-std license.
	mgr := newTestManager(t)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	return mgr
}

func TestBuildDiagnosticsResponse(t *testing.T) {
	mgr := makeActiveManager(t)

	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse: %v", err)
	}
	if len(resp.Payload) == 0 {
		t.Error("payload is empty")
	}
	if len(resp.Sig) != 0 {
		t.Errorf("the answer carries a signature (%d bytes); nobody checks one", len(resp.Sig))
	}
	if resp.Ts == 0 {
		t.Error("ts is zero")
	}
}

func TestBuildDiagnosticsResponseNilManager(t *testing.T) {
	resp, err := BuildDiagnosticsResponse(nil, "", "", false)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse(nil): %v", err)
	}

	// Payload is plaintext JSON -- parse directly
	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.State != string(StateNoLicense) {
		t.Errorf("state = %q, want %q", payload.State, StateNoLicense)
	}
	if payload.Plan != string(PlanNone) {
		t.Errorf("plan = %q, want %q", payload.Plan, PlanNone)
	}
}

func TestBuildDiagnosticsResponsePayloadReadable(t *testing.T) {
	mgr := makeActiveManager(t)

	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatal(err)
	}

	// Payload is plaintext JSON -- no decryption needed
	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload.State != string(StateActive) {
		t.Errorf("state = %q, want %q", payload.State, StateActive)
	}
	if payload.Plan != string(PlanServerStd) {
		t.Errorf("plan = %q, want %q", payload.Plan, PlanServerStd)
	}
}

// TestBuildPayload_NoFeatureEntitlements: every hub has every feature, so the payload
// lists none.
func TestBuildPayload_NoFeatureEntitlements(t *testing.T) {
	for name, mgr := range map[string]*LicenseManager{"active": makeActiveManager(t), "none": nil} {
		resp, err := BuildDiagnosticsResponse(mgr, "", ModeStandalone, false)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		if err := json.Unmarshal(resp.Payload, &raw); err != nil {
			t.Fatalf("%s: unmarshal raw: %v", name, err)
		}
		if _, has := raw["featureEntitlements"]; has {
			t.Errorf("%s: payload still carries featureEntitlements", name)
		}
	}
}

func TestBuildDiagnosticsResponseFreshTimestamp(t *testing.T) {
	resp, err := BuildDiagnosticsResponse(nil, "", "", false)
	if err != nil {
		t.Fatal(err)
	}

	age := time.Now().Unix() - resp.Ts
	if age > 5 {
		t.Errorf("timestamp age = %ds, want < 5s", age)
	}
}

func TestBuildDiagnosticsResponseGraceDaysRemaining(t *testing.T) {
	mgr := makeActiveManager(t)

	// Active state: graceDaysRemaining absent (omitempty)
	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.GraceDaysRemaining != 0 {
		t.Errorf("Active: GraceDaysRemaining = %d, want 0", payload.GraceDaysRemaining)
	}

	// Simulate StateExpired: graceDaysRemaining > 0
	mgr.mu.Lock()
	mgr.state = StateExpired
	mgr.mu.Unlock()

	resp2, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	var payload2 diagnosticsPayload
	if err := json.Unmarshal(resp2.Payload, &payload2); err != nil {
		t.Fatal(err)
	}
	if payload2.GraceDaysRemaining <= 0 {
		t.Errorf("Expired: GraceDaysRemaining = %d, want > 0", payload2.GraceDaysRemaining)
	}
}

func TestBuildDiagnosticsResponseIncludesMode(t *testing.T) {
	mgr := makeActiveManager(t)

	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatal(err)
	}

	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Mode != string(mgr.Mode()) {
		t.Errorf("payload.Mode = %q, want %q", payload.Mode, mgr.Mode())
	}
}

func TestBuildDiagnosticsResponseNilManagerModeFromCaller(t *testing.T) {
	resp, err := BuildDiagnosticsResponse(nil, "", ModeStandalone, false)
	if err != nil {
		t.Fatal(err)
	}

	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Mode != string(ModeStandalone) {
		t.Errorf("nil manager: payload.Mode = %q, want %q", payload.Mode, ModeStandalone)
	}
}

// --- Provider field tests ---

func TestBuildDiagnosticsResponseIncludesProvider(t *testing.T) {
	dir := t.TempDir()

	licPath := filepath.Join(dir, "license.polar")
	pemData := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	if err := os.WriteFile(licPath, pemData, 0600); err != nil {
		t.Fatal(err)
	}

	mock := &mockProvider{
		result: &LicenseData{
			ID:       "polar-diag-1",
			Plan:     PlanServerStd,
			Provider: ProviderPlatform,
			Created:  time.Now().Add(-24 * time.Hour),
			Expiry:   time.Now().Add(365 * 24 * time.Hour),
		},
	}

	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(mock)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}

	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatal(err)
	}

	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Provider != string(ProviderPlatform) {
		t.Errorf("payload.Provider = %q, want %q", payload.Provider, ProviderPlatform)
	}
}

func TestBuildDiagnosticsResponseNilManagerProviderEmpty(t *testing.T) {
	resp, err := BuildDiagnosticsResponse(nil, "", "", false)
	if err != nil {
		t.Fatal(err)
	}

	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Provider != "" {
		t.Errorf("nil manager: payload.Provider = %q, want empty", payload.Provider)
	}
}

func TestBuildDiagnosticsResponseDaysUntilExpiry(t *testing.T) {
	mgr := makeActiveManager(t)

	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatal(err)
	}

	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatal(err)
	}

	// activeLicense() ends in a year, so DaysUntilExpiry is positive.
	if payload.DaysUntilExpiry <= 0 {
		t.Errorf("DaysUntilExpiry = %d, want > 0 for active license", payload.DaysUntilExpiry)
	}

	if payload.Expiry == "" {
		t.Error("Expiry field should not be empty for active license")
	}
}

func TestBuildDiagnosticsResponse_WithFingerprint(t *testing.T) {
	mgr := makeActiveManager(t)
	resp, err := BuildDiagnosticsResponse(mgr, "HWID-1234-5678-9abc-def0-1234-5678", "", false)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse: %v", err)
	}
	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Fingerprint != "HWID-1234-5678-9abc-def0-1234-5678" {
		t.Errorf("fingerprint = %q, want HWID-...", payload.Fingerprint)
	}
}

// A hub without a license in force says "free" and nothing about the license that is gone:
// its plan and dates would read as the ones in force.
func TestBuildPayload_WithoutALicenseInForceIsFree(t *testing.T) {
	ended := &LicenseData{Plan: PlanServerStd, Provider: ProviderPlatform, Expiry: time.Now().Add(-30 * 24 * time.Hour), TTL: 3600}
	for name, mgr := range map[string]*LicenseManager{
		"never licensed": {mode: ModeStandalone, state: StateNoLicense},
		"over":           {mode: ModeStandalone, state: StateInvalid, current: ended},
		"unreadable":     {mode: ModeStandalone, state: StateInvalid},
	} {
		want := diagnosticsPayload{
			State: "free", Plan: "none", Mode: "standalone", LicensingRequired: true, OIDC: true, Fingerprint: "HWID-1",
		}
		if got := buildPayload(mgr, "HWID-1", ModeStandalone, true); got != want {
			t.Errorf("%s: payload = %+v, want %+v", name, got, want)
		}
	}
}

// --- isAirgapped in the payload ---
//
// Construction goes through manual struct init (no real .lic file needed) — this matches
// testing_helpers.go style and avoids coupling these tests to specific testdata fixtures.

// TestBuildDiagnosticsResponse_IsAirgapped verifies that TTL==0 surfaces
// as JSON field "isAirgapped":true in the payload, as LicenseStatus.is_airgapped does.
func TestBuildDiagnosticsResponse_IsAirgapped(t *testing.T) {
	mgr := &LicenseManager{
		state: StateActive,
		current: &LicenseData{
			Plan:     PlanServerPro,
			Provider: ProviderPlatform,
			TTL:      0, // air-gapped
		},
	}

	resp, err := BuildDiagnosticsResponse(mgr, "HWID-airgap-test", "", false)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse: %v", err)
	}

	var payload diagnosticsPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !payload.IsAirgapped {
		t.Errorf("payload.IsAirgapped = false, want true (TTL was 0)")
	}

	// Confirm wire-form JSON key.
	var raw map[string]any
	if err := json.Unmarshal(resp.Payload, &raw); err != nil {
		t.Fatal(err)
	}
	if v, ok := raw["isAirgapped"]; !ok || v != true {
		t.Errorf("raw payload missing 'isAirgapped':true, got %v (present=%v)", v, ok)
	}
}

// TestBuildDiagnosticsResponse_DefaultsOmitted verifies omitempty —
// for an active online license (TTL>0) "isAirgapped" does not appear in
// the raw JSON, nor does "extended".
func TestBuildDiagnosticsResponse_DefaultsOmitted(t *testing.T) {
	mgr := &LicenseManager{
		state: StateActive,
		current: &LicenseData{
			Plan:     PlanServerStd,
			Provider: ProviderPlatform,
			TTL:      86400, // online — non-zero TTL
		},
	}

	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(resp.Payload, &raw); err != nil {
		t.Fatalf("unmarshal raw: %v", err)
	}
	if _, has := raw["extended"]; has {
		t.Errorf("raw payload should not carry the 'extended' key, got: %v", raw["extended"])
	}
	if _, has := raw["isAirgapped"]; has {
		t.Errorf("raw payload should not carry 'isAirgapped' key when false (omitempty), got: %v", raw["isAirgapped"])
	}
}

// TestBuildPayload_ServerBeta_RequiresLicense pins the server-beta payload: an ordinary
// license with plan server-beta, LicensingRequired=true (its one structural
// meaning), CheckoutStale the always-false wire-compat constant.
func TestBuildPayload_ServerBeta_RequiresLicense(t *testing.T) {
	mgr := &LicenseManager{
		mode:  ModeStandalone,
		state: StateActive,
		current: &LicenseData{
			Plan:     PlanServerBeta,
			Provider: ProviderPlatform,
			Expiry:   time.Now().Add(180 * 24 * time.Hour),
		},
	}

	p := buildPayload(mgr, "", "", false)

	if p.State != string(StateActive) {
		t.Errorf("State = %q, want %q", p.State, StateActive)
	}
	if p.Plan != string(PlanServerBeta) {
		t.Errorf("Plan = %q, want %q", p.Plan, PlanServerBeta)
	}
	if p.Provider != string(ProviderPlatform) {
		t.Errorf("Provider = %q, want %q", p.Provider, ProviderPlatform)
	}
	if !p.LicensingRequired {
		t.Errorf("LicensingRequired = false, want true")
	}
	if p.CheckoutStale {
		t.Errorf("CheckoutStale = true, want false (wire-compat constant)")
	}
}

// TestBuildDiagnosticsResponse_NoCEKey: the payload carries no `ce` key
// — Server CE is the open core's Scout, never this one — on either
// branch.
func TestBuildDiagnosticsResponse_NoCEKey(t *testing.T) {
	for name, mgr := range map[string]*LicenseManager{"manager": makeActiveManager(t), "nil manager": nil} {
		resp, err := BuildDiagnosticsResponse(mgr, "", "", true)
		if err != nil {
			t.Fatalf("%s: BuildDiagnosticsResponse: %v", name, err)
		}
		var raw map[string]any
		if err := json.Unmarshal(resp.Payload, &raw); err != nil {
			t.Fatal(err)
		}
		if _, ok := raw["ce"]; ok {
			t.Errorf("%s: payload carries a ce key: %s", name, resp.Payload)
		}
	}
}

// --- oidc flag in the payload ---

// TestBuildDiagnosticsResponse_OIDC_True verifies oidc=true surfaces as "oidc":true.
func TestBuildDiagnosticsResponse_OIDC_True(t *testing.T) {
	mgr := makeActiveManager(t)
	resp, err := BuildDiagnosticsResponse(mgr, "", "", true)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(resp.Payload, &raw); err != nil {
		t.Fatal(err)
	}
	v, ok := raw["oidc"]
	if !ok {
		t.Fatal("raw payload missing 'oidc' key")
	}
	if v != true {
		t.Errorf("oidc = %v, want true", v)
	}
}

// TestBuildDiagnosticsResponse_OIDC_FalsePresent is the regression guard against a
// stray omitempty: on oidc=false the key MUST still be present (value false), so an
// old Scout (no key) is distinguishable from "new Scout, no perimeter".
func TestBuildDiagnosticsResponse_OIDC_FalsePresent(t *testing.T) {
	mgr := makeActiveManager(t)
	resp, err := BuildDiagnosticsResponse(mgr, "", "", false)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(resp.Payload, &raw); err != nil {
		t.Fatal(err)
	}
	v, ok := raw["oidc"]
	if !ok {
		t.Fatal("raw payload missing 'oidc' key on oidc=false — omitempty regression")
	}
	if v != false {
		t.Errorf("oidc = %v, want false", v)
	}
}

// TestBuildDiagnosticsResponse_OIDC_NilManager protects the branch without a license
// manager: a perimeter in front still surfaces as oidc=true.
func TestBuildDiagnosticsResponse_OIDC_NilManager(t *testing.T) {
	resp, err := BuildDiagnosticsResponse(nil, "", "", true)
	if err != nil {
		t.Fatalf("BuildDiagnosticsResponse(nil): %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(resp.Payload, &raw); err != nil {
		t.Fatal(err)
	}
	if v, ok := raw["oidc"]; !ok || v != true {
		t.Errorf("nil manager: oidc = %v (present=%v), want true", v, ok)
	}
}
