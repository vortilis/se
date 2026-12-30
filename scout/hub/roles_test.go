// roles_test.go covers which roles Extension.RunRole takes from scoutmain:
// the kube-proxy, the agent, the tunnel gateway and the
// internal Envoy's CA bundle init;
// every role that builds an App (main, scout-pf) goes back to the core.
// Running the processes themselves needs their environment and is covered by
// their packages (kubeproxy_process_test.go); only an
// unconfigured kube-proxy is run here, which refuses before it builds
// anything.
package hub

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/cabundle"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func TestRunRole_AppRolesStayTheCore(t *testing.T) {
	for _, role := range []config.ProcessRole{config.ProcessRoleDefault, pfconfig.Role, "unknown"} {
		if handled, _ := (Extension{}).RunRole(role); handled {
			t.Errorf("%q: handled by Server, want the core's", role)
		}
	}
}

// Outside a licensed hub the kube-proxy process exits 1 before it builds
// anything: the role is VorPilot Server's, and its refusal is too.
func TestRunRole_RunsTheKubeProxy(t *testing.T) {
	t.Setenv("SCOUT_PROCESS_ROLE", string(kubeaccessconfig.Role))
	t.Setenv("SCOUT_LICENSING_REQUIRED", "false")
	t.Setenv("SCOUT_KUBE_ACCESS_ENABLED", "true")
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if handled, exitCode := (Extension{}).RunRole(kubeaccessconfig.Role); !handled || exitCode != 1 {
		t.Fatalf("RunRole(kube-proxy) = %v, %d; want VorPilot Server's refusal", handled, exitCode)
	}
	if got := out.String(); !strings.Contains(got, "Failed to load kube-proxy configuration") || !strings.Contains(got, "Server CE") {
		t.Fatalf("refusal logged %q, want the licensing reason", got)
	}
}

// The CA bundle init is VorPilot Server's: without its paths it exits 1 before reading
// anything (its building is covered by the cabundle package).
func TestRunRole_RunsTheCABundleInit(t *testing.T) {
	t.Setenv("SCOUT_CA_BUNDLE_CUSTOM", "")
	t.Setenv("SCOUT_CA_BUNDLE_OUT", "")
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if handled, exitCode := (Extension{}).RunRole(cabundle.Role); !handled || exitCode != 1 {
		t.Fatalf("RunRole(ca-bundle) = %v, %d; want VorPilot Server's refusal", handled, exitCode)
	}
	if got := out.String(); !strings.Contains(got, "SCOUT_CA_BUNDLE_CUSTOM") {
		t.Fatalf("refusal logged %q, want the missing paths", got)
	}
}

// BuildsApp claims scout-pf only: the main Scout is the core's own,
// the other roles never build an App, and a typo must stay refused.
func TestBuildsApp_OnlyScoutPF(t *testing.T) {
	for role, want := range map[config.ProcessRole]bool{
		pfconfig.Role: true, config.ProcessRoleDefault: false, "": false, kubeaccessconfig.Role: false,
		agentconfig.ProcessRoleTunnelGateway: false, agentconfig.ProcessRoleRemoteAgent: false, "port-froward": false,
		cabundle.Role: false,
	} {
		if got := (Extension{}).BuildsApp(role); got != want {
			t.Errorf("BuildsApp(%q) = %v, want %v", role, got, want)
		}
	}
}
