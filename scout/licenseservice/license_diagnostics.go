// license_diagnostics.go is the license half of MetaService: the
// diagnostics payload, read from the license state, which MetaService
// takes through the core's service.LicenseDiagnostics interface so that the
// core knows no licensing.
package licenseservice

import (
	"context"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/service"
)

// licenseDiagnostics is service.LicenseDiagnostics over the license resolver.
type licenseDiagnostics struct {
	resolver   *licensing.Resolver             // nil = licensing off
	fpProvider fingerprint.FingerprintProvider // nil = no fingerprint in diagnostics
	flags      licensing.DeploymentFlags       // report-only: they reach no enforcement path
}

// NewLicenseDiagnostics returns the license half of MetaService. Without a
// resolver, or with one that has no manager, the payloads say "no-license";
// fpProvider may be nil (fingerprint omitted).
func NewLicenseDiagnostics(resolver *licensing.Resolver, fpProvider fingerprint.FingerprintProvider, flags licensing.DeploymentFlags) service.LicenseDiagnostics {
	return &licenseDiagnostics{resolver: resolver, fpProvider: fpProvider, flags: flags}
}

// Diagnostics answers one SyncDiagnostics. There is no CE flag: a VorPilot Server
// Scout is never Server CE.
func (d *licenseDiagnostics) Diagnostics(ctx context.Context) (*pbv1.DiagnosticsResponse, error) {
	// The fingerprint goes only into a payload that has a manager.
	mgr := d.resolver.Manager()
	var fp string
	if mgr != nil && d.fpProvider != nil {
		fp, _ = d.fpProvider.Get(ctx) // best-effort, empty on error
	}
	return licensing.BuildDiagnosticsResponseFor(mgr, fp, d.resolver.Mode(), d.flags)
}
