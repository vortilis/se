// Package enterprise is the root of VorPilot Server's Scout code, laid into the open
// core as internal/enterprise. Extension is what the Server
// binary (cmd/scout) hands to the core's scoutmain.Main: its parts wired
// into a Scout process (hub) — the cluster catalog and the agents, the agent and
// tunnel gateway roles, leader election and the OIDC guard with its sessions
// (hub/auth.go over leadership and oidc), the cluster visibility policy and
// kubectl access through the hub, the license (hub/license.go over licensing,
// licenseservice and fingerprint) and hub port-forward's control plane
// (hub/portforward.go over pfauthority).
package enterprise

import (
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/enterprise/hub"
)

// Extension returns the Server extension for scoutmain.Main. It must keep the
// optional interfaces the core asks for (RoleRunner, LicenseProvider,
// PortForwardProvider, AppRoleProvider): a wrapper that hides one silently
// drops that part (extension_test.go).
func Extension() app.Extension { return hub.Extension{} }
