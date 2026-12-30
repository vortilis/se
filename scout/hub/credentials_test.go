// credentials_test.go verifies what a rotated or removed agent credential does
// to the cluster it was for: its sessions, health, discovery and informers are
// told, and a burst of rotations is told as few times as it takes.
package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/kubernetes/access"
	"vortilis.com/vorpilot/internal/kubernetes/informer"
)

// The agent credential lifecycle drives the access registry
// it is given; no registry must reach it as nil, not as a nil-holding interface.
func TestAccessScopesOf_HandsTheRegistryOrNil(t *testing.T) {
	if scopes := accessScopesOf(nil); scopes != nil {
		t.Fatalf("accessScopesOf(nil) = %#v, want nil", scopes)
	}
	registry := access.NewRegistry(nil, access.Config{}, nil)
	if scopes := accessScopesOf(registry); scopes != accessScopes(registry) {
		t.Fatal("accessScopesOf must hand over the registry itself")
	}
}

// lifecycleTestSession is a registered session that does nothing.
type lifecycleTestSession struct{ id string }

func (s lifecycleTestSession) ID() string              { return s.id }
func (lifecycleTestSession) Type() session.SessionType { return session.SessionTypeExec }
func (lifecycleTestSession) Start() error              { return nil }
func (lifecycleTestSession) Stop() error               { return nil }
func (lifecycleTestSession) IsActive() bool            { return true }
func (lifecycleTestSession) LastActivity() time.Time   { return time.Now() }

type lifecycleTestRemoteProvider struct{}

func (lifecycleTestRemoteProvider) OwnsRemoteCluster(clusterID string) bool {
	return agentconfig.IsAgentClusterKey(clusterID)
}

func (lifecycleTestRemoteProvider) ResolveRemoteRestConfig(context.Context, string, kubernetes.RemoteRestConfigProfile) (*rest.Config, bool, error) {
	return nil, true, nil
}

func TestAgentCredentialLifecycleNotifyCoalescesAndKeepsNewestCutoff(t *testing.T) {
	clusters, err := kubernetes.NewClusterManager(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	clusters.SetRemoteRestConfigProvider(lifecycleTestRemoteProvider{})
	l := &agentCredentialLifecycle{
		ctx: context.Background(), clusters: clusters,
		pending: make(map[string]credentialReconcile), wake: make(chan struct{}, 1),
	}
	first := time.Now()
	second := first.Add(time.Second)
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", OccurredAt: first})
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: "credential-available"})
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", OccurredAt: second})
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "direct", OccurredAt: second})
	pending := l.takePending()
	if len(pending) != 1 || !pending["rc-agent"].cutoff.Equal(second) || !pending["rc-agent"].invalidate || !pending["rc-agent"].terminate {
		t.Fatalf("coalesced pending = %#v", pending)
	}
	if len(l.wake) != 1 || len(l.takePending()) != 0 {
		t.Fatal("notification queue was not bounded and drained")
	}
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: "credential-available"})
	available := l.takePending()["rc-agent"]
	if available.invalidate || !available.cutoff.IsZero() {
		t.Fatalf("availability alone must only revive stopped informers: %#v", available)
	}
}

func TestAgentCredentialLifecycleNotifyPreservesSessionsOnlyOnRoutineRenewal(t *testing.T) {
	clusters, err := kubernetes.NewClusterManager(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	clusters.SetRemoteRestConfigProvider(lifecycleTestRemoteProvider{})
	l := &agentCredentialLifecycle{
		ctx: context.Background(), clusters: clusters,
		pending: make(map[string]credentialReconcile), wake: make(chan struct{}, 1),
	}
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: "credential-updated", RoutineRenewal: true})
	if got := l.takePending()["rc-agent"]; !got.invalidate || got.terminate {
		t.Fatalf("routine renewal = %#v", got)
	}
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: "credential-updated", RoutineRenewal: true})
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: "api-unauthorized"})
	if got := l.takePending()["rc-agent"]; !got.invalidate || !got.terminate {
		t.Fatalf("401 must dominate coalesced routine renewal: %#v", got)
	}
}

// TestAgentCredentialLifecycleRoutineRenewalSetsNoFenceCutoff: a
// routine renewal neither fences sessions nor moves the pending cutoff, so a
// non-routine event of the same batch keeps the cutoff its fence set and the
// reconcile's release matches it.
func TestAgentCredentialLifecycleRoutineRenewalSetsNoFenceCutoff(t *testing.T) {
	clusters, err := kubernetes.NewClusterManager(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	clusters.SetRemoteRestConfigProvider(lifecycleTestRemoteProvider{})
	l := &agentCredentialLifecycle{
		ctx: context.Background(), clusters: clusters, sessions: session.NewSessionManager(),
		pending: make(map[string]credentialReconcile), wake: make(chan struct{}, 1),
	}
	routine := registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: "credential-updated", RoutineRenewal: true, OccurredAt: time.Now()}
	// An exec or port-forward resolving its client across the renewal is
	// admitted: clients of the replaced version keep working.
	inWindow := l.sessions.BeginSessionAdmission("rc-agent")
	l.notify(routine)
	if got := l.takePending()["rc-agent"]; !got.cutoff.IsZero() || !got.invalidate || got.terminate {
		t.Fatalf("a routine renewal set a fence cutoff: %#v", got)
	}
	if err := l.sessions.RegisterWithAdmission(lifecycleTestSession{id: "in-window"}, inWindow); err != nil {
		t.Fatalf("a session opened across a routine renewal was refused: %v", err)
	}
	inWindow.Release()

	beforeCut := l.sessions.BeginSessionAdmission("rc-agent")
	defer beforeCut.Release()
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: "api-unauthorized"})
	if err := l.sessions.RegisterWithAdmission(lifecycleTestSession{id: "before-cut"}, beforeCut); !errors.Is(err, session.ErrCredentialRotated) {
		t.Fatalf("a session resolved before a non-routine event: %v", err)
	}
	fenced := l.pending["rc-agent"].cutoff
	if fenced.IsZero() {
		t.Fatal("a non-routine event set no fence cutoff")
	}
	routine.OccurredAt = fenced.Add(time.Hour)
	l.notify(routine)
	if got := l.takePending()["rc-agent"]; !got.cutoff.Equal(fenced) || !got.terminate {
		t.Fatalf("a later routine renewal moved the fence cutoff: %#v (fence %v)", got, fenced)
	}
}

// TestAgentCredentialLifecycleNotifiesHealthOfAgentEvents: every
// credential event of an agent cluster reaches the catalog's health monitor
// with its kind, a direct key never does.
func TestAgentCredentialLifecycleNotifiesHealthOfAgentEvents(t *testing.T) {
	clusters, err := kubernetes.NewClusterManager(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	clusters.SetRemoteRestConfigProvider(lifecycleTestRemoteProvider{})
	type observation struct {
		clusterID string
		change    catalog.AgentCredentialChange
	}
	var observed []observation
	l := &agentCredentialLifecycle{
		ctx: context.Background(), clusters: clusters,
		pending: make(map[string]credentialReconcile), wake: make(chan struct{}, 1),
		observeCredential: func(clusterID string, change catalog.AgentCredentialChange) {
			observed = append(observed, observation{clusterID, change})
		},
	}
	for _, reason := range []string{"credential-updated", "credential-available", "api-unauthorized", "capacity-evicted", "credential-tombstone"} {
		l.notify(registry.AccessCredentialInvalidation{ClusterID: "rc-agent", Reason: reason})
	}
	l.notify(registry.AccessCredentialInvalidation{ClusterID: "direct", Reason: "credential-updated"})
	want := []observation{
		{"rc-agent", catalog.AgentCredentialReplaced},
		{"rc-agent", catalog.AgentCredentialAvailable},
		{"rc-agent", catalog.AgentCredentialRejected},
		{"rc-agent", catalog.AgentCredentialEvicted},
		{"rc-agent", catalog.AgentCredentialReplaced},
	}
	if !slices.Equal(observed, want) {
		t.Fatalf("observed = %v, want %v", observed, want)
	}
}

// TestAgentDiscoveryDropRule pins when this replica's agent discovery snapshot
// is dropped: on anything that ends the old credential and when the key
// stops being an agent key, never on a routine access-token renewal or on
// availability alone.
func TestAgentDiscoveryDropRule(t *testing.T) {
	for _, tt := range []struct {
		name  string
		event registry.AccessCredentialInvalidation
		ends  bool
	}{
		{"routine renewal", registry.AccessCredentialInvalidation{Reason: "credential-updated", RoutineRenewal: true}, false},
		{"availability", registry.AccessCredentialInvalidation{Reason: "credential-available"}, false},
		{"route or identity change", registry.AccessCredentialInvalidation{Reason: "credential-updated"}, true},
		{"expiry", registry.AccessCredentialInvalidation{Reason: "credential-expired"}, true},
		{"revocation", registry.AccessCredentialInvalidation{Reason: "credential-revoked"}, true},
		{"capacity eviction", registry.AccessCredentialInvalidation{Reason: "capacity-evicted"}, true},
		{"cluster 401", registry.AccessCredentialInvalidation{Reason: "api-unauthorized"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := terminatesAccess(tt.event); got != tt.ends {
				t.Fatalf("terminatesAccess = %v, want %v", got, tt.ends)
			}
			state := credentialReconcile{invalidate: tt.event.Reason != "credential-available", terminate: tt.ends}
			if got := dropsAgentDiscovery(true, state); got != tt.ends {
				t.Fatalf("agent key: dropsAgentDiscovery = %v, want %v", got, tt.ends)
			}
			if !dropsAgentDiscovery(false, state) {
				t.Fatal("a key that is no longer an agent key always drops its agent discovery")
			}
			// An ended credential resets the agent's access
			// scopes (followers re-evaluate); only a key that stopped being an
			// agent's is forgotten.
			if forget, reset := accessScopeAction(true, state); forget || reset != tt.ends {
				t.Fatalf("agent key: accessScopeAction = forget %v reset %v, want reset %v", forget, reset, tt.ends)
			}
			if forget, reset := accessScopeAction(false, state); !forget || reset {
				t.Fatal("a key that is no longer an agent key is forgotten, not reset")
			}
		})
	}
}

type recordingInformers struct{ calls []string }

func (r *recordingInformers) SwapClusterCredential(context.Context, string) error {
	r.calls = append(r.calls, "swap")
	return nil
}

func (r *recordingInformers) RefreshClusterCredential(_ context.Context, _ string, available bool) error {
	r.calls = append(r.calls, fmt.Sprintf("refresh(%v)", available))
	return nil
}

func (r *recordingInformers) RetryClusterCredential(_ context.Context, _ string, available bool) error {
	r.calls = append(r.calls, fmt.Sprintf("retry(%v)", available))
	return nil
}

// TestRefreshCredentialInformersPath pins which informer path each folded reconcile
// state takes: only a routine renewal with a current credential swaps
// clients, and it also revives held entries left stopped — the queue may have folded
// an availability event or a failed rebuild's retry into the renewal.
func TestRefreshCredentialInformersPath(t *testing.T) {
	routine := registry.AccessCredentialInvalidation{Reason: "credential-updated", RoutineRenewal: true}
	revoked := registry.AccessCredentialInvalidation{Reason: "credential-revoked"}
	for _, tt := range []struct {
		name      string
		state     credentialReconcile
		available bool
		want      []string
	}{
		{"routine renewal", credentialReconcile{invalidate: true, terminate: terminatesAccess(routine)}, true, []string{"swap", "retry(true)"}},
		{"routine renewal, credential gone", credentialReconcile{invalidate: true}, false, []string{"refresh(false)"}},
		{"ended credential", credentialReconcile{invalidate: true, terminate: terminatesAccess(revoked)}, true, []string{"refresh(true)"}},
		{"availability or retry", credentialReconcile{}, true, []string{"retry(true)"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			informers := &recordingInformers{}
			if err := refreshCredentialInformers(context.Background(), informers, "rc-agent", tt.state, tt.available); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(informers.calls, tt.want) {
				t.Fatalf("calls = %v, want %v", informers.calls, tt.want)
			}
		})
	}
}

// Entries the credential no longer acts as are a warning; any other cause in
// the same reconcile keeps the error.
func TestOnlyIdentityNotActed(t *testing.T) {
	notActed := fmt.Errorf("refresh informer prod/pods: %w", informer.ErrIdentityNotActed)
	other := errors.New("session close timed out")
	for name, test := range map[string]struct {
		err  error
		want bool
	}{
		"one refusal":            {notActed, true},
		"several refusals":       {errors.Join(notActed, errors.Join(notActed, notActed)), true},
		"a refusal and an error": {errors.Join(notActed, other), false},
		"another error":          {other, false},
	} {
		if got := onlyIdentityNotActed(test.err); got != test.want {
			t.Errorf("%s: onlyIdentityNotActed = %v, want %v", name, got, test.want)
		}
	}
}
