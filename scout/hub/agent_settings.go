// agent_settings.go loads the agents' settings for a hub App: the
// enrollment boundary and the gateway's settings (agentconfig), read from the
// process environment by Prepare, not by the core's config.Load, and validated
// for the role — a malformed or invalid one stops the main Scout and scout-pf
// before anything is allocated. Wire hands the agent switch to the core's
// runtime config, where the UI reads it (the Cluster agents tab), and the
// instance shows its Admins area rows. The kube-proxy and the tunnel gateway
// processes load the same settings themselves (kubeproxy_process.go,
// roles.go).
package hub

import (
	"fmt"
	"strconv"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
)

// agentEnrollmentExposedKey is the runtime config key of the agent switch.
const agentEnrollmentExposedKey = "SCOUT_AGENT_ENROLLMENT_ENABLED"

// agentSettings are the agents' settings Prepare loaded, with their Admins
// area rows.
type agentSettings struct {
	settings  agentconfig.Settings
	adminVars []adminvars.Row
}

// loadAgentSettings reads and validates the agents' settings for cfg's role.
func loadAgentSettings(cfg *config.Config, env config.EnvSource) (*agentSettings, error) {
	settings, err := agentconfig.LoadSettings(cfg, env)
	if err != nil {
		return nil, err
	}
	return &agentSettings{settings: *settings, adminVars: settings.AdminVariables(env)}, nil
}

// exposeAgentEnrollment hands the agent switch to the core's runtime config.
// Every App wires the seam; without it the Cluster agents tab would vanish
// without a word, so a missing seam is a construction error.
func exposeAgentEnrollment(w app.Wiring, agents agentconfig.Settings) error {
	if w.ExposeConfig == nil {
		return fmt.Errorf("expose %s: the core gave no runtime config seam", agentEnrollmentExposedKey)
	}
	if err := w.ExposeConfig(agentEnrollmentExposedKey, strconv.FormatBool(agents.Enrollment.Enabled)); err != nil {
		return fmt.Errorf("expose %s: %w", agentEnrollmentExposedKey, err)
	}
	return nil
}
