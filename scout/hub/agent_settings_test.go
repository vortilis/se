// agent_settings_test.go covers the agents' settings of a hub App:
// Prepare refuses invalid ones before anything is allocated and hands valid
// ones to the instance with their Admins area rows; Wire needs the core's
// runtime config seam; and the session close timeout defaults agree with the
// core's.
package hub

import (
	"strings"
	"testing"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
)

func TestPrepare_RefusesInvalidAgentSettings(t *testing.T) {
	t.Setenv("SCOUT_AGENT_ENROLLMENT_ENABLED", "true") // no registry endpoint
	got, err := prepare(prepareDeps(t, enrollmentConfig(), nil, nil))
	if err == nil || got != nil || !strings.Contains(err.Error(), "agent registry address") {
		t.Fatalf("Prepare = %v, %v; want the agent settings refused", got, err)
	}
	t.Setenv("SCOUT_AGENT_ENROLLMENT_ENABLED", "maybe")
	if _, err := prepare(prepareDeps(t, enrollmentConfig(), nil, nil)); err == nil ||
		!strings.Contains(err.Error(), "SCOUT_AGENT_ENROLLMENT_ENABLED") {
		t.Fatalf("malformed agent switch: err = %v", err)
	}
}

func TestPrepare_HandsTheAgentSettingsToTheInstance(t *testing.T) {
	t.Setenv("SCOUT_AGENT_ENROLLMENT_ENABLED", "true")
	t.Setenv("SCOUT_AGENT_REGISTRY_ADDRESS", "registry:50053")
	t.Setenv("SCOUT_AGENT_REGISTRY_SERVER_NAME", "registry.test")
	got, err := prepare(prepareDeps(t, enrollmentConfig(), nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer got.Release()
	agents := instanceOf(got).agents
	if agents == nil || !agents.settings.Enrollment.Enabled || agents.settings.Enrollment.RegistryAddress != "registry:50053" {
		t.Fatalf("instance agents = %+v", agents)
	}
	if len(agents.adminVars) == 0 || agents.adminVars[0].Var.Name != "SCOUT_AGENT_ENROLLMENT_ENABLED" || agents.adminVars[0].Value != "true" {
		t.Fatalf("agent rows = %+v", agents.adminVars)
	}
}

func TestExposeAgentEnrollment_NeedsTheSeam(t *testing.T) {
	if err := exposeAgentEnrollment(app.Wiring{}, *agentconfig.DefaultSettings()); err == nil {
		t.Fatal("a missing runtime config seam was accepted")
	}
	var key, value string
	w := app.Wiring{ExposeConfig: func(k, v string) error { key, value = k, v; return nil }}
	if err := exposeAgentEnrollment(w, *agentconfig.DefaultSettings()); err != nil || key != "SCOUT_AGENT_ENROLLMENT_ENABLED" || value != "false" {
		t.Fatalf("exposed %q=%q, err %v", key, value, err)
	}
}

// The core's session manager closes with its own default until the agents'
// setting is configured: both defaults must agree, or a hub without agents
// would close sessions with another bound than one with them.
func TestCredentialSessionCloseTimeout_DefaultsAgree(t *testing.T) {
	if got := agentconfig.DefaultAgentEnrollmentConfig().CredentialSessionCloseTimeout; got != session.DefaultCredentialSessionCloseTimeout {
		t.Fatalf("agentconfig default %s, core default %s", got, session.DefaultCredentialSessionCloseTimeout)
	}
}
