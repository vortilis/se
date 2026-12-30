// license_diagnostics_test.go tests the license half of MetaService through the
// core's MetaService: what the payload says with a license, without one and with
// licensing off, and the deployment flags.
package licenseservice

import (
	"context"
	"encoding/json"
	"testing"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// newTestMetaLogger returns a logger suitable for unit tests
// (text output to stdout, info level). MetaService.SyncDiagnostics
// invokes log.TypedWithFields(...).Info/Error — must not be nil.
func newTestMetaLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	log, err := logpkg.New(&logpkg.Config{
		Level:  logpkg.LevelInfo,
		Format: "text",
		Output: "stdout",
	})
	if err != nil {
		t.Fatalf("logger init: %v", err)
	}
	return log
}

// diagnosticsOf calls SyncDiagnostics over a standalone hub with the manager and
// returns the parsed JSON payload.
func diagnosticsOf(t *testing.T, resolver *licensing.Resolver, flags licensing.DeploymentFlags) map[string]any {
	t.Helper()
	svc := service.NewMetaService(NewLicenseDiagnostics(resolver, testFP(), flags), false, newTestMetaLogger(t))
	resp, err := svc.SyncDiagnostics(context.Background(), &pbv1.DiagnosticsRequest{})
	if err != nil {
		t.Fatalf("SyncDiagnostics: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(resp.Payload, &raw); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return raw
}

func hubResolver(mgr *licensing.LicenseManager) *licensing.Resolver {
	return licensing.NewResolver(mgr, licensing.ModeStandalone, nil)
}

// With licensing off (a process built without it) the payload still carries the
// resolver's mode, and no fingerprint is collected.
func TestDiagnostics_LicensingOff(t *testing.T) {
	payload := diagnosticsOf(t, licensing.NewResolver(nil, licensing.ModeStandalone, nil), licensing.DeploymentFlags{})
	if payload["state"] != string(licensing.StateNoLicense) || payload["plan"] != string(licensing.PlanNone) ||
		payload["mode"] != "standalone" || payload["licensingRequired"] != false {
		t.Errorf("payload = %v", payload)
	}
	if fp, has := payload["fingerprint"]; has && fp != "" {
		t.Errorf("fingerprint = %v, want none without a manager", fp)
	}
	if payload := diagnosticsOf(t, nil, licensing.DeploymentFlags{}); payload["state"] != string(licensing.StateNoLicense) {
		t.Errorf("no resolver: payload = %v", payload)
	}
}

func TestDiagnostics_LicenseInForce(t *testing.T) {
	payload := diagnosticsOf(t, hubResolver(newTestLicenseManager(t, licensing.StateActive, onlineLicense())), licensing.DeploymentFlags{})
	if payload["state"] != string(licensing.StateActive) || payload["plan"] != string(licensing.PlanServerStd) ||
		payload["provider"] != string(licensing.ProviderPlatform) || payload["licensingRequired"] != true || payload["fingerprint"] != "fp-test" {
		t.Errorf("payload = %v", payload)
	}
}

// Without a license in force the hub is free, whatever the reason: the reported
// state is what the UI builds on, and it must not name a plan that gives nothing.
func TestDiagnostics_FreeWithoutALicenseInForce(t *testing.T) {
	refused := newTestLicenseManager(t, licensing.StateActive, onlineLicense())
	refused.ForceStateWithMessage(onlineLicense(), licensing.StateInvalid, "not activated")
	for name, mgr := range map[string]*licensing.LicenseManager{
		"never entered": newTestLicenseManager(t, licensing.StateNoLicense, nil),
		"refused":       refused,
	} {
		payload := diagnosticsOf(t, hubResolver(mgr), licensing.DeploymentFlags{})
		if payload["state"] != string(licensing.StateFree) || payload["plan"] != string(licensing.PlanNone) ||
			payload["licensingRequired"] != true || payload["fingerprint"] != "fp-test" {
			t.Errorf("%s: payload = %v", name, payload)
		}
	}
}

// --- the perimeter flag is report-only ---

// TestDiagnostics_PerimeterFlagIsReportOnly: the perimeter flag surfaces verbatim as
// oidc=true in the payload (the FE shows Sign out on it) and the payload
// carries no ce key: a VorPilot Server Scout is never Server CE. Session
// enforcement never follows the payload: it runs where the hub builds its OIDC
// guard (and HubSessionService).
func TestDiagnostics_PerimeterFlagIsReportOnly(t *testing.T) {
	payload := diagnosticsOf(t, nil, licensing.DeploymentFlags{OIDC: true})
	if got, _ := payload["oidc"].(bool); !got {
		t.Errorf("payload oidc = %v, want true (perimeter must surface for FE Sign out)", payload["oidc"])
	}
	if _, ok := payload["ce"]; ok {
		t.Errorf("payload carries a ce key: %v", payload)
	}
}

// The UI-hidden flag travels in the payload beside the state, with and
// without a license. Off, the key is absent (omitempty), which the UI reads as
// false.
func TestDiagnostics_UIHiddenRidesWithTheState(t *testing.T) {
	cases := map[string]*licensing.Resolver{
		"licensing off":  nil,
		"free":           hubResolver(newTestLicenseManager(t, licensing.StateNoLicense, nil)),
		"active license": hubResolver(licensing.NewManagerForTest(licensing.PlanServerStd)),
	}
	for name, resolver := range cases {
		hidden := diagnosticsOf(t, resolver, licensing.DeploymentFlags{OIDC: true, UIHidden: true})
		if got, _ := hidden["uiHidden"].(bool); !got {
			t.Errorf("%s: payload uiHidden = %v, want true", name, hidden["uiHidden"])
		}
		if _, ok := hidden["state"]; !ok {
			t.Errorf("%s: payload without its state: %v", name, hidden)
		}
		shown := diagnosticsOf(t, resolver, licensing.DeploymentFlags{OIDC: true})
		if _, ok := shown["uiHidden"]; ok {
			t.Errorf("%s: payload carries uiHidden with the flag off: %v", name, shown)
		}
	}
}
