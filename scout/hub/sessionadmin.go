// sessionadmin.go registers this extension's HubSessionService
// (rpc/hub_session.go) on
// the main Scout: the caller's session over the guard's session registry and
// the license's seat limit. Registered exactly where the guard runs — Desktop
// and Server CE have no sessions, and their UI never asks — and never on
// scout-pf, which Envoy does not route it to. Kicking, unblocking and listing
// blocked users are this extension's own HubAdminService (hub_admin.go).
package hub

import (
	"fmt"

	"vortilis.com/vorpilot/internal/app"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
)

// registerHubSession registers HubSessionService on w's main Scout with
// oidcCfg the guard's settings, sessions its registry and seats the seat
// limit of the license in force (nil = unlimited). It returns the service, so
// kubectl access can observe the sessions; nil without a guard or in a process
// of another role, where nothing is registered.
func registerHubSession(w app.Wiring, oidcCfg *oidcconfig.Config, sessions *oidc.SessionRegistry, seats func() int) (*rpc.HubSessionService, error) {
	if oidcCfg == nil || w.Config == nil || !w.Config.IsMainRole() {
		return nil, nil
	}
	svc := rpc.NewHubSessionService(oidcCfg, sessions, seats)
	if err := w.Registrar.RegisterService(&sescoutv1.HubSessionService_ServiceDesc, svc); err != nil {
		return nil, fmt.Errorf("register hub session service: %w", err)
	}
	return svc, nil
}
