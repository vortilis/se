// response.go builds the DiagnosticsResponse of a hub: plaintext JSON that tells the web
// UI which deployment it talks to and what its license is. It only informs. The seats
// and every refusal are the hub's own, so the answer is not signed: whoever forges it
// changes nothing but their own page.
package licensing

import (
	"encoding/json"
	"fmt"
	"math"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// diagnosticsPayload is the JSON structure inside DiagnosticsResponse.payload.
//
// IsAirgapped is here so the FE can react to it on the always-on 5-min
// SyncDiagnostics poll cycle, instead of needing a parallel GetStatus poll. omitempty
// for backward compatibility — older scout serving newer FE defaults to false; newer
// scout serving older FE — extra keys ignored.
type diagnosticsPayload struct {
	State             string `json:"state"`
	Plan              string `json:"plan"`
	Mode              string `json:"mode"`
	Provider          string `json:"provider,omitempty"` // "polar"
	LicensingRequired bool   `json:"licensingRequired"`
	// There is no `ce` key any more: Server CE runs the open core's own
	// Scout, whose diagnostics say so. This web UI never reads one.
	//
	// OIDC reports whether an oauth2-proxy perimeter fronts this Scout — the sole
	// precondition for the FE Sign out redirect. Deliberately NOT omitempty: a
	// false must stay on the wire so the FE distinguishes "new Scout, no
	// perimeter" from "old Scout without the field". Independent of
	// the licensing axis.
	OIDC            bool   `json:"oidc"`
	Fingerprint     string `json:"fingerprint,omitempty"` // HWID-... (standalone with a license manager), otherwise empty
	Expiry          string `json:"expiry,omitempty"`
	DaysUntilExpiry int    `json:"daysUntilExpiry"`
	// CheckoutStale is retained for wire-compat with the web UI and is ALWAYS
	// false: nothing sets it. Drop the key together with the UI's reading of it
	// (protocol surface).
	CheckoutStale      bool `json:"checkoutStale"`
	GraceDaysRemaining int  `json:"graceDaysRemaining,omitempty"`
	IsAirgapped        bool `json:"isAirgapped,omitempty"` // air-gapped install (TTL==0); same derivation as LicenseStatus.is_airgapped
	// UIHidden: the deployment keeps licensing out of the UI
	// (SCOUT_LICENSE_UI_HIDDEN) — no License tab and no warnings about it. Beside
	// the state, so the UI knows it together with what it would warn about; a
	// status fetched afterwards would let a warning flash first. Presentation
	// only, like OIDC: it reaches no enforcement path.
	UIHidden bool `json:"uiHidden,omitempty"`
}

// DeploymentFlags are the deployment's report-only flags in the payload.
type DeploymentFlags struct {
	// OIDC: an oauth2-proxy perimeter fronts this Scout.
	OIDC bool
	// UIHidden: licensing is kept out of the UI (diagnosticsPayload.UIHidden).
	UIHidden bool
}

// BuildDiagnosticsResponseFor answers SyncDiagnostics. A nil manager produces a
// "no-license" response.
// fp is the hub's ID: the HWID when a license manager exists, empty otherwise (a Scout
// without licensing collects none) or when it could not be read. Everyone who signs in gets
// it: it is not a secret.
// mode is the operating mode, reported when there is no manager.
// flags are REPORT-ONLY: they flow to the payload, never to any enforcement path.
func BuildDiagnosticsResponseFor(mgr *LicenseManager, fp string, mode OperatingMode, flags DeploymentFlags) (*pbv1.DiagnosticsResponse, error) {
	payload := buildPayload(mgr, fp, mode, flags.OIDC)
	payload.UIHidden = flags.UIHidden

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	return &pbv1.DiagnosticsResponse{Payload: payloadJSON, Ts: time.Now().Unix()}, nil
}

// buildPayload constructs the JSON payload from LicenseManager state.
// oidc is surfaced verbatim on BOTH the nil and non-nil branches.
//
// The nil-manager branch is a Scout without licensing.
func buildPayload(mgr *LicenseManager, fp string, mode OperatingMode, oidc bool) diagnosticsPayload {
	if mgr == nil {
		return diagnosticsPayload{
			State:             string(StateNoLicense),
			Plan:              string(PlanNone),
			Mode:              string(mode),
			LicensingRequired: false,
			OIDC:              oidc,
		}
	}

	state := mgr.State()
	data := mgr.Data()

	// No license in force: the hub runs free, whatever the reason (Resolver). The payload says
	// that and nothing about the license that is gone — its plan and dates would read as the
	// ones in force. Why it is gone is LicenseStatus's to tell, to the License page.
	if !grantsAccess(state) {
		return diagnosticsPayload{
			State:             string(StateFree),
			Plan:              string(PlanNone),
			Mode:              string(mgr.Mode()),
			LicensingRequired: true,
			OIDC:              oidc,
			Fingerprint:       fp,
		}
	}

	p := diagnosticsPayload{
		State:             string(state),
		Plan:              string(mgr.Plan()),
		Mode:              string(mgr.Mode()),
		Provider:          string(mgr.Provider()),
		LicensingRequired: true,
		OIDC:              oidc,
		Fingerprint:       fp,
	}

	if state == StateExpired {
		p.GraceDaysRemaining = mgr.GraceDaysRemaining()
	}

	// LicensingRequired carries a single, structural meaning ("this deployment
	// requires a license") for every state. A per-state override here would make a
	// licensed server look unlicensed on the FE.

	if data != nil {
		populateLicenseData(&p, data)
	}

	return p
}

func populateLicenseData(payload *diagnosticsPayload, data *LicenseData) {
	payload.IsAirgapped = data.TTL == 0
	if data.Expiry.IsZero() {
		return
	}
	payload.Expiry = data.Expiry.Format(time.RFC3339)
	payload.DaysUntilExpiry = daysUntilExpiry(data.Expiry)
}

func daysUntilExpiry(expiry time.Time) int {
	days := time.Until(expiry).Hours() / 24
	switch {
	case days < 0:
		return 0
	case days > math.MaxInt32:
		return math.MaxInt32
	default:
		return int(days)
	}
}
