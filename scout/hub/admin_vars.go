// admin_vars.go builds the Admins area "Global variables" answer:
// Wire resolves the
// core's rows against this replica's environment once and merges the rows of
// the sections Prepare loaded (the instance's adminVariables). The answer is
// served to admins by this extension's HubAdminService
// (hub_admin.go). Without the OIDC guard nobody is an admin, so nothing is built.
package hub

import (
	"os"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// globalVariables is the Admins area answer for w's process, with oidcCfg the
// guard's settings (nil without a guard: nothing is built, nil). env is the
// environment the core loaded w.Config from; extra are the rows of the
// sections the instance loaded, the guard's own rows join them.
func globalVariables(w app.Wiring, oidcCfg *oidcconfig.Config, env config.EnvSource, extra []adminvars.Row) *sescoutv1.ListGlobalVariablesResponse {
	if oidcCfg == nil {
		return nil
	}
	defaults, err := config.Defaults()
	if err != nil {
		// The defaults alone failing validation is a Scout bug a test guards
		// against; the page then shows no "Scout default" rather than failing.
		w.Log.TypedWarnf(logpkg.LogTypeSystem, "Admins area: Scout defaults do not validate: %v", err)
		defaults = nil
	}
	rows := adminvars.Core(env, w.Config, defaults)
	// The guard's rows merge apart from the sections', so one section's broken
	// row cannot take the sign-in settings off the page with it.
	for _, part := range []struct {
		what string
		rows []adminvars.Row
	}{{"OIDC guard", oidcCfg.AdminVariables(env)}, {"extension", extra}} {
		if merged, err := adminvars.Merge(rows, part.rows); err != nil {
			// A bug its tests guard against: leave these rows out rather than
			// show what the registry's rules refuse.
			w.Log.TypedWarnf(logpkg.LogTypeSystem, "Admins area: the %s variables left out: %v", part.what, err)
		} else {
			rows = merged
		}
	}
	return adminvars.Response(rows, replicaName())
}

// replicaName is the pod name, or the hostname outside Kubernetes — the same
// identity leader election uses.
func replicaName() string {
	if name := os.Getenv("POD_NAME"); name != "" {
		return name
	}
	hostname, _ := os.Hostname()
	return hostname
}
