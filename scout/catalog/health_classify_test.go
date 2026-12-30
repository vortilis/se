// health_classify_test.go pins the layer, terminality and staleness of every
// agent-cluster health outcome: client-build errors, HTTP
// answers of each step, denied reviews, the tunnel's refusal reasons,
// timeouts told apart by how far the tunnel dial got, and plain
// transport errors.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	"google.golang.org/grpc/codes"

	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// dialError is a refusal of the tunnel gateway as net/http and the tunnel
// dialer wrap it.
func dialError(code codes.Code, reason tunnelwire.Reason) error {
	return &url.Error{Op: "Get", URL: "https://route/readyz",
		Err: fmt.Errorf("dial remote cluster through tunnel: %w", tunnelwire.Error(code, reason, "refused"))}
}

// noAgentAnywhere is NO_AGENT from every listed replica, as the dialer marks it.
func noAgentAnywhere() error {
	return &url.Error{Op: "Get", URL: "https://route/readyz",
		Err: fmt.Errorf("%w: dial remote cluster through tunnel: %w", remotecluster.ErrTunnelAgentNotConnected,
			tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonNoAgent, "refused"))}
}

// wantVerdict is the expected shape of a verdict.
type wantVerdict struct {
	reason   healthReason
	terminal bool
	stale    bool
	local    bool
	outage   bool
}

func (w wantVerdict) check(t *testing.T, verdict healthVerdict) {
	t.Helper()
	if verdict.healthy || verdict.reason != w.reason || verdict.terminal != w.terminal || verdict.stale != w.stale || verdict.local != w.local || verdict.outage != w.outage {
		t.Fatalf("verdict = %+v, want %+v", verdict, w)
	}
	if !w.stale && verdict.detail == "" {
		t.Fatal("a failure carries a detail for error_message")
	}
}

func TestClassifyHealthBuildError(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want wantVerdict
	}{
		{"revoked", fmt.Errorf("resolve: %w", registry.ErrAccessCredentialRevoked), wantVerdict{reason: healthReasonRevoked, terminal: true}},
		{"registration replaced", registry.ErrAccessCredentialDeleted, wantVerdict{reason: healthReasonRevoked, terminal: true}},
		{"expired", fmt.Errorf("%w: %w", registry.ErrAccessCredentialUnavailable, registry.ErrAccessCredentialExpired), wantVerdict{reason: healthReasonAccess, terminal: true}},
		{"rejected version still served", fmt.Errorf("%w: %w", registry.ErrAccessCredentialUnavailable, registry.ErrAccessCredentialRejected), wantVerdict{reason: healthReasonAuth}},
		{"registry unreachable", errors.Join(registry.ErrAccessCredentialUnavailable, errors.New("watch failed")), wantVerdict{reason: healthReasonAccess}},
		{"credential cache full", registry.ErrAccessCredentialCacheCapacity, wantVerdict{stale: true, local: true}},
		{"registration gone", kubernetes.NewClusterNotFoundError("rc-gone"), wantVerdict{reason: healthReasonAccess}},
		{"rotation in flight", fmt.Errorf("dialer: %w", remotecluster.ErrTunnelCredentialInvalidated), wantVerdict{stale: true}},
		{"tunnel not configured", remotecluster.ErrTunnelDialerUnavailable, wantVerdict{reason: healthReasonGateway}},
		{"anything else", errors.New("boom"), wantVerdict{reason: healthReasonAccess}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.want.check(t, classifyHealthBuildError(tt.err))
		})
	}
}

func TestClassifyHealthObservation(t *testing.T) {
	readyz, users := AgentHealthStepReadyz, AgentHealthStepImpersonateUsers
	transport := func(step string, err error) AgentHealthObservation {
		return AgentHealthObservation{Step: step, Err: &url.Error{Op: "Get", URL: "x", Err: err}}
	}
	for _, tt := range []struct {
		name        string
		observation AgentHealthObservation
		stage       remotecluster.DialStage
		want        wantVerdict
	}{
		{"credential rejected", AgentHealthObservation{Step: readyz, Status: 401, Err: errors.New("Unauthorized")}, remotecluster.DialStageConnected, wantVerdict{reason: healthReasonAuth}},
		{"readyz forbidden", AgentHealthObservation{Step: readyz, Status: 403, Err: errors.New("Forbidden")}, remotecluster.DialStageConnected, wantVerdict{reason: healthReasonRBAC}},
		{"API not ready", AgentHealthObservation{Step: readyz, Status: 500, Err: errors.New("readyz check failed")}, remotecluster.DialStageConnected, wantVerdict{reason: healthReasonAPI}},
		{"review failed", AgentHealthObservation{Step: users, Status: 503, Err: errors.New("unavailable")}, remotecluster.DialStageConnected, wantVerdict{reason: healthReasonAPI}},
		{"impersonation denied", AgentHealthObservation{Step: users, Denied: true, Reason: "no policy"}, remotecluster.DialStageConnected, wantVerdict{reason: healthReasonRBAC}},
		{"review forbidden", AgentHealthObservation{Step: users, Status: 403, Err: errors.New("Forbidden")}, remotecluster.DialStageConnected, wantVerdict{reason: healthReasonRBAC}},
		// Only NO_AGENT from every listed replica is an outage; one
		// replica's (the Service address) may hide the agent on another.
		{"no agent connected anywhere", AgentHealthObservation{Step: readyz, Err: noAgentAnywhere()}, remotecluster.DialStageAgent, wantVerdict{reason: healthReasonTunnel, outage: true}},
		{"no agent on one replica", AgentHealthObservation{Step: readyz, Err: dialError(codes.Unavailable, tunnelwire.ReasonNoAgent)}, remotecluster.DialStageAgent, wantVerdict{reason: healthReasonTunnel}},
		{"agent cannot reach API", AgentHealthObservation{Step: readyz, Err: dialError(codes.Unavailable, tunnelwire.ReasonAgentDialFailed)}, remotecluster.DialStageAgent, wantVerdict{reason: healthReasonAPI}},
		{"agent did not answer", AgentHealthObservation{Step: readyz, Err: dialError(codes.DeadlineExceeded, tunnelwire.ReasonAgentTimeout)}, remotecluster.DialStageAgent, wantVerdict{reason: healthReasonTunnel}},
		// The gateway's or the agent's stream budget is a tunnel failure,
		// unlike this replica's own connection limit below.
		{"stream budget of the tunnel", AgentHealthObservation{Step: readyz, Err: dialError(codes.ResourceExhausted, tunnelwire.ReasonStreamLimit)}, remotecluster.DialStageAgent, wantVerdict{reason: healthReasonTunnel}},
		{"a replica draining, the others without the agent", AgentHealthObservation{Step: readyz, Err: dialError(codes.Unavailable, tunnelwire.ReasonGatewayDraining)}, remotecluster.DialStageGateway, wantVerdict{reason: healthReasonGateway}},
		{"gateway unreachable", transport(readyz, fmt.Errorf("%w: open the tunnel stream: %w", remotecluster.ErrTunnelGatewayUnreachable, context.DeadlineExceeded)), remotecluster.DialStageGateway, wantVerdict{reason: healthReasonGateway}},
		{"tunnel stalled", transport(users, fmt.Errorf("read: %w", tunnelwire.Error(codes.Aborted, tunnelwire.ReasonStalledReader, "stalled"))), remotecluster.DialStageConnected, wantVerdict{reason: healthReasonTunnel}},
		{"connection limit of this replica", transport(readyz, remotecluster.ErrTunnelConnectionLimit), remotecluster.DialStageGateway, wantVerdict{stale: true, local: true}},
		{"rotation in flight", transport(readyz, remotecluster.ErrTunnelCredentialInvalidated), remotecluster.DialStageGateway, wantVerdict{stale: true}},
		{"revoked mid-check", transport(users, registry.ErrAccessCredentialRevoked), remotecluster.DialStageConnected, wantVerdict{reason: healthReasonRevoked, terminal: true}},
		// net/http detaches the dial: a timed-out request carries a bare
		// deadline, and only the trace says which hop was silent.
		{"gateway silent", transport(readyz, context.DeadlineExceeded), remotecluster.DialStageGateway, wantVerdict{reason: healthReasonGateway}},
		{"agent silent", transport(readyz, context.DeadlineExceeded), remotecluster.DialStageAgent, wantVerdict{reason: healthReasonTunnel}},
		{"API silent after connect", transport(readyz, context.DeadlineExceeded), remotecluster.DialStageConnected, wantVerdict{reason: healthReasonAPI}},
		{"API silent on a reused connection", transport(users, context.DeadlineExceeded), remotecluster.DialStageNone, wantVerdict{reason: healthReasonAPI}},
		{"anything else", AgentHealthObservation{Step: readyz, Err: errors.New("EOF")}, remotecluster.DialStageConnected, wantVerdict{reason: healthReasonAPI}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.want.check(t, classifyHealthObservation(tt.observation, tt.stage))
		})
	}
	if verdict := classifyHealthObservation(AgentHealthObservation{}, remotecluster.DialStageConnected); !verdict.healthy {
		t.Fatalf("a clean observation = %+v, want healthy", verdict)
	}
	for _, err := range []error{noAgentAnywhere(), dialError(codes.Unavailable, tunnelwire.ReasonNoAgent)} {
		noAgent := classifyHealthObservation(AgentHealthObservation{Step: readyz, Err: err}, remotecluster.DialStageAgent)
		if noAgent.detail != noAgentDetail {
			t.Fatalf("no-agent detail = %q: the upgrade-required text replaces exactly this one", noAgent.detail)
		}
	}
}

// A registration whose agent must be upgraded says so instead of "no agent
// connected"; every other detail is left alone.
func TestUpgradeAware(t *testing.T) {
	state := &epochState{agents: map[string]AgentRecord{
		"rc-old": {ClusterID: "rc-old", UpgradeRequired: true},
		"rc-new": {ClusterID: "rc-new"},
	}}
	if got := upgradeAware(state, "rc-old", agentHealth{detail: noAgentDetail}).detail; got != upgradeRequiredDetail {
		t.Fatalf("old agent detail = %q", got)
	}
	if got := upgradeAware(state, "rc-new", agentHealth{detail: noAgentDetail}).detail; got != noAgentDetail {
		t.Fatalf("current agent detail = %q", got)
	}
	other := "the agent cannot reach the Kubernetes API"
	if got := upgradeAware(state, "rc-old", agentHealth{detail: other}).detail; got != other {
		t.Fatalf("other failure of an old agent = %q", got)
	}
}
