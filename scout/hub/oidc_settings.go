// oidc_settings.go loads the OIDC guard's settings (oidcconfig)
// in Prepare: the guard exists exactly
// where the core requires it (PrepareDeps.Authenticate), and there an invalid
// verifier setting, or no admin group, refuses the process before the extension
// allocates anything. The report-only perimeter flag is read on every App that is not
// embedded, for the diagnostics. The kube-proxy process loads the
// settings itself (kubeproxy_process.go).
package hub

import (
	"fmt"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

// oidcSettings are the guard's settings (nil where no guard runs) and the
// perimeter flag the diagnostics report.
type oidcSettings struct {
	guard     *oidcconfig.Config
	perimeter bool
}

// loadOIDCSettings reads the settings from env for a process of cfg;
// authenticate is the core's decision that the guard is required.
func loadOIDCSettings(cfg *config.Config, authenticate bool, env config.EnvSource) (oidcSettings, error) {
	loaded := oidcconfig.Load(env)
	settings := oidcSettings{perimeter: loaded.Enabled && !cfg.Embedded}
	if !authenticate {
		return settings, nil
	}
	if err := loaded.ValidateVerifier(); err != nil {
		return oidcSettings{}, fmt.Errorf("invalid OIDC verifier config: %w", err)
	}
	if err := loaded.RequireAdminGroups(); err != nil {
		return oidcSettings{}, err
	}
	settings.guard = loaded
	return settings, nil
}
