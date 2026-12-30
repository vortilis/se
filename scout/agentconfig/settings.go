// Package agentconfig is the agents' settings: the enrollment boundary
// (SCOUT_AGENT_*: the registry client of the hub's processes, the bootstrap,
// token and signing side of the tunnel gateway), the tunnel gateway's own
// (SCOUT_GATEWAY_*), the agent's (SCOUT_REMOTE_AGENT_*) and the install
// parameters a hub hands an admin.
//
// settings.go is what a hub process loads: Settings, read from the process
// environment where the process starts — Prepare for the main Scout and
// scout-pf, the kube-proxy and the tunnel gateway processes — and validated for
// its role, as the core's config.Load does. A malformed or
// invalid value stops these processes and nothing else. The agent loads its own
// settings (runtime.go).
package agentconfig

import (
	"fmt"

	"vortilis.com/vorpilot/internal/config"
)

// Settings are the agent settings of a hub process.
type Settings struct {
	Enrollment AgentEnrollmentConfig
	Gateway    GatewayConfig
	// Discovery is the timing of the replica's agent-cluster discovery
	// (discovery.go): lenient, never validated.
	Discovery DiscoveryConfig
}

// DefaultSettings returns the settings of an empty environment: agent
// enrollment off.
func DefaultSettings() *Settings {
	return &Settings{
		Enrollment: *DefaultAgentEnrollmentConfig(), Gateway: *DefaultGatewayConfig(), Discovery: DefaultDiscoveryConfig(),
	}
}

// LoadSettings strictly reads SCOUT_AGENT_* and SCOUT_GATEWAY_* from env and
// validates them for core's process role (an empty role is the main Scout):
// every bound everywhere, the role's own endpoints, agent enrollment only in
// VorPilot Server (SCOUT_LICENSING_REQUIRED), and the gateway's control capacity
// on the tunnel gateway. SCOUT_AGENT_DISCOVERY_* are read leniently (discovery.go).
func LoadSettings(core *config.Config, env config.EnvSource) (*Settings, error) {
	if core == nil {
		return nil, fmt.Errorf("agent settings need the Scout configuration")
	}
	gateway, err := LoadGatewayConfig(env)
	if err != nil {
		return nil, fmt.Errorf("invalid gateway config: %w", err)
	}
	enrollment, err := LoadAgentEnrollmentConfig(env)
	if err != nil {
		return nil, fmt.Errorf("invalid agent enrollment config: %w", err)
	}
	settings := &Settings{Enrollment: *enrollment, Gateway: *gateway, Discovery: LoadDiscoveryConfig(env)}
	if err := settings.Validate(core); err != nil {
		return nil, err
	}
	return settings, nil
}

// Validate checks the settings for core's process role.
func (s *Settings) Validate(core *config.Config) error {
	role := core.ProcessRole
	if role == "" {
		role = config.ProcessRoleDefault
	}
	if err := s.Gateway.Validate(role); err != nil {
		return fmt.Errorf("invalid gateway config: %w", err)
	}
	if err := s.Enrollment.Validate(role, core.LicensingRequired, core.Embedded); err != nil {
		return fmt.Errorf("invalid agent enrollment config: %w", err)
	}
	if role == ProcessRoleTunnelGateway && s.Enrollment.Enabled {
		if err := s.Enrollment.ValidateControlCapacity(s.Gateway.MaxLiveClusters); err != nil {
			return fmt.Errorf("invalid agent control capacity: %w", err)
		}
	}
	return nil
}
