// hub_admin.go registers this extension's HubAdminService
// (rpc/hub_admin.go) on the main Scout: the hub admin's user management over the policy
// document (wireClusterVisibility installs it) and this replica's "Global
// variables" answer (admin_vars.go). It is registered on every main Scout,
// guard or not — a hub without a guard answers PermissionDenied — and never on
// scout-pf, which Envoy does not route them to.
package hub

import (
	"fmt"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

// registerHubAdmin registers HubAdminService on w's main Scout with oidcCfg
// the guard's settings (nil without a guard), env the environment the core
// loaded w.Config from and extra the sections' Admins area rows; signIn is what
// the sign-in methods read and write. A process of another role registers
// nothing and gets nil.
func registerHubAdmin(w app.Wiring, oidcCfg *oidcconfig.Config, env config.EnvSource, extra []adminvars.Row, signIn hubAdminSignIn) (*rpc.HubAdminService, error) {
	if w.Config == nil || !w.Config.IsMainRole() {
		return nil, nil
	}
	svc := rpc.NewHubAdminService(oidcCfg, globalVariables(w, oidcCfg, env, extra), w.Log)
	if signIn.policy != nil {
		var groups rpc.UserGroupsReader
		if signIn.groups != nil {
			groups = signIn.groups
		}
		svc.WithSignIn(signIn.policy, groups)
	}
	if err := w.Registrar.RegisterService(&sescoutv1.HubAdminService_ServiceDesc, svc); err != nil {
		return nil, fmt.Errorf("register hub admin service: %w", err)
	}
	return svc, nil
}

// hubAdminSignIn is the sign-in methods' policy store (nil without one: they
// answer Unavailable) and the UserGroups source (nil with UserGroups off).
type hubAdminSignIn struct {
	policy *visibility.Store
	groups *usergroups.Source
}
