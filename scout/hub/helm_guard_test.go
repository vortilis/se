// helm_guard_test.go pins which releases the hub refuses: the agent chart on
// an agent cluster only.
package hub

import (
	"context"
	"testing"

	"vortilis.com/vorpilot/internal/service"
)

func TestAgentReleaseGuard(t *testing.T) {
	ctx := context.Background()
	agent := service.GuardedRelease{Namespace: "vorp-agent", Name: "vorp-agent", Chart: "vorpilot-agent"}
	if agentReleaseGuard(ctx, "rc-0f3a", agent) != agentReleaseReason {
		t.Fatal("the agent's release on its cluster must be refused")
	}
	if agentReleaseGuard(ctx, "rc-0f3a", service.GuardedRelease{Namespace: "x", Name: "old", Chart: "vorp-agent"}) == "" {
		t.Fatal("the agent chart's old name must be refused too")
	}
	if agentReleaseGuard(ctx, "rc-0f3a", service.GuardedRelease{Namespace: "apps", Name: "web", Chart: "web"}) != "" {
		t.Fatal("another release on an agent cluster")
	}
	if agentReleaseGuard(ctx, "prod", agent) != "" {
		t.Fatal("the agent chart on a direct cluster is not this hub's agent")
	}
}
