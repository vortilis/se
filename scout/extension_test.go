// extension_test.go pins that the extension the Server binary hands to scoutmain
// keeps every optional interface the core asks for by type assertion: losing
// one would compile and silently drop that part (the agent and tunnel gateway
// roles would be refused as "not in this build"; so would scout-pf, which the
// core builds an App for only on the extension's word).
package enterprise

import (
	"testing"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func TestExtension_KeepsTheOptionalInterfaces(t *testing.T) {
	ext := Extension()
	if _, ok := ext.(app.RoleRunner); !ok {
		t.Error("the Server extension must run the agent and tunnel gateway roles (app.RoleRunner)")
	}
	if _, ok := ext.(app.LicenseProvider); !ok {
		t.Error("the Server extension must provide the license (app.LicenseProvider)")
	}
	if _, ok := ext.(app.PortForwardProvider); !ok {
		t.Error("the Server extension must provide hub port-forward (app.PortForwardProvider)")
	}
	if roles, ok := ext.(app.AppRoleProvider); !ok || !roles.BuildsApp(pfconfig.Role) {
		t.Error("the Server extension must claim scout-pf's role (app.AppRoleProvider)")
	}
}
