// leader_readiness_test.go verifies /readyz/leader: READY only while this
// replica leads, registered on the main Scout of a hub with leader election
// and nowhere else (scout-pf, no election, no registrar).
package hub

import (
	"testing"

	k8sfake "k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

type readinessChecks struct{ checks map[string]func() string }

func (r *readinessChecks) ConfigureReadiness(name string, check func() string) {
	if r.checks == nil {
		r.checks = map[string]func() string{}
	}
	r.checks[name] = check
}

func TestLeaderReadiness_ReadyOnlyWhileLeading(t *testing.T) {
	if got := leaderReadiness(func() bool { return true }); got != "READY" {
		t.Fatalf("leader: %q", got)
	}
	if got := leaderReadiness(func() bool { return false }); got != "NOT_LEADER" {
		t.Fatalf("follower: %q", got)
	}
	if got := leaderReadiness(nil); got != "NOT_LEADER" {
		t.Fatalf("no election: %q", got)
	}
}

func TestConfigureLeaderReadiness_MainScoutWithElectionOnly(t *testing.T) {
	leases := leadership.NewLeaseManager(k8sfake.NewSimpleClientset(), "default", "pod", leadership.LeaseConfig{}, quietCatalogLogger(t))
	withElection := &instance{auth: &authParts{leases: leases}}
	main := &config.Config{ProcessRole: config.ProcessRoleDefault}

	registrar := &readinessChecks{}
	configureLeaderReadiness(main, registrar, withElection)
	check := registrar.checks["leader"]
	if check == nil {
		t.Fatal("the main Scout registered no /readyz/leader")
	}
	if got := check(); got != "NOT_LEADER" {
		t.Fatalf("a replica that never won an election answered %q", got)
	}

	for name, tc := range map[string]struct {
		cfg      *config.Config
		instance *instance
	}{
		"scout-pf":    {&config.Config{ProcessRole: pfconfig.Role}, withElection},
		"no election": {main, &instance{auth: &authParts{}}},
		"no instance": {main, nil},
	} {
		t.Run(name, func(t *testing.T) {
			registrar := &readinessChecks{}
			if tc.instance == nil {
				configureLeaderReadiness(tc.cfg, registrar, nil)
			} else {
				configureLeaderReadiness(tc.cfg, registrar, tc.instance)
			}
			if _, ok := registrar.checks["leader"]; ok {
				t.Fatal("/readyz/leader registered where no leader is elected")
			}
		})
	}
	configureLeaderReadiness(main, nil, withElection) // no registrar: nothing to do, no panic
}
