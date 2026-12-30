// agent_sessions_test.go pins readiness, recheck, replacement, and exact-token cleanup.
package registry

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
)

type agentSessionStore struct {
	snapshots []Snapshot
}

func (s *agentSessionStore) Check(context.Context) error { return nil }
func (s *agentSessionStore) Resolve(context.Context, ResolveRequest) (Registration, bool, error) {
	return Registration{}, false, nil
}
func (s *agentSessionStore) Get(context.Context, string) (Registration, error) {
	return Registration{}, nil
}
func (s *agentSessionStore) List(context.Context, ListOptions) (Snapshot, error) {
	if len(s.snapshots) == 0 {
		return Snapshot{}, io.EOF
	}
	result := s.snapshots[0]
	s.snapshots = s.snapshots[1:]
	return result, nil
}
func (s *agentSessionStore) Watch(context.Context, string) (watch.Interface, error) {
	return nil, io.EOF
}
func (s *agentSessionStore) Decode(runtime.Object) (Registration, error) {
	return Registration{}, nil
}

func newReadyAgentSessions(t *testing.T, maxClusters, maxInstances int) *AgentSessionCoordinator {
	t.Helper()
	coordinator, err := NewAgentSessionCoordinator(
		&agentSessionStore{snapshots: []Snapshot{{ResourceVersion: "1"}}},
		time.Millisecond,
		10,
		maxClusters,
		maxInstances,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	coordinator.ApplyAgentCAKeyHash("ca-key")
	return coordinator
}

// testIssuedAt is the issue time of the test certificates; renewals add to it.
var testIssuedAt = time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

func testAgentPrincipal(clusterID string, identity, lifecycle uint64) AgentPrincipal {
	return AgentPrincipal{
		ClusterID: clusterID, IdentityRevision: identity, LifecycleGeneration: lifecycle,
		CertificateSerial: "1", PublicKeyHash: "key", CAKeyHash: "ca-key",
		IssuedAt: testIssuedAt, ExpiresAt: testIssuedAt.Add(14 * 24 * time.Hour),
	}
}

// renewedPrincipal is principal's certificate renewed: a new serial and key,
// issued after it, expiring at issue time plus ttl.
func renewedPrincipal(principal AgentPrincipal, serial string, issuedAfter, ttl time.Duration) AgentPrincipal {
	renewed := principal
	renewed.CertificateSerial, renewed.PublicKeyHash = serial, "key-"+serial
	renewed.IssuedAt = principal.IssuedAt.Add(issuedAfter)
	renewed.ExpiresAt = renewed.IssuedAt.Add(ttl)
	return renewed
}

func activeRecheck(principal AgentPrincipal) AgentSessionRecheck {
	return func(context.Context) (AgentPrincipal, Registration, error) {
		return principal, testAgentRegistration(principal, RegistrationPhaseActive), nil
	}
}

func admitTunnel(t *testing.T, coordinator *AgentSessionCoordinator, principal AgentPrincipal, instance string) *AgentSession {
	t.Helper()
	session, err := coordinator.AdmitTunnel(context.Background(), principal, instance, activeRecheck(principal))
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func testAgentRegistration(principal AgentPrincipal, phase RegistrationPhase) Registration {
	return Registration{
		ClusterID: principal.ClusterID, IdentityRevision: principal.IdentityRevision,
		LifecycleGeneration: principal.LifecycleGeneration, Phase: phase,
	}
}

func TestAgentSessionCoordinator_RecheckClosesAdmissionRace(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	principal := testAgentPrincipal("cluster-a", 1, 1)
	session, err := coordinator.Admit(context.Background(), principal, "instance-a", func(context.Context) (AgentPrincipal, Registration, error) {
		coordinator.ApplyRegistration(Registration{ClusterID: "cluster-a", IdentityRevision: 2, LifecycleGeneration: 2, Phase: RegistrationPhasePending})
		return principal, testAgentRegistration(principal, RegistrationPhasePending), nil
	})
	if !errors.Is(err, ErrAgentSessionLifecycle) || session != nil {
		t.Fatalf("Admit() = %#v, %v", session, err)
	}
}

func TestAgentSessionCoordinator_ExactHandlePreventsABACleanup(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	principal := testAgentPrincipal("cluster-a", 1, 1)
	recheck := func(context.Context) (AgentPrincipal, Registration, error) {
		return principal, testAgentRegistration(principal, RegistrationPhaseActive), nil
	}
	first, err := coordinator.Admit(context.Background(), principal, "instance-a", recheck)
	if err != nil {
		t.Fatal(err)
	}
	second, err := coordinator.Admit(context.Background(), principal, "instance-a", recheck)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-first.Done():
		if !errors.Is(first.Err(), ErrAgentSessionReplaced) {
			t.Fatalf("first session cause = %v", first.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("replaced session remained open")
	}
	first.Close()
	select {
	case <-second.Done():
		t.Fatalf("late first Close removed replacement: %v", second.Err())
	default:
	}
	coordinator.ApplyRegistration(Registration{ClusterID: "cluster-a", IdentityRevision: 1, LifecycleGeneration: 2, Phase: RegistrationPhaseRevoked})
	select {
	case <-second.Done():
		if !errors.Is(second.Err(), ErrAgentSessionLifecycle) {
			t.Fatalf("second session cause = %v", second.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("revoked session remained open")
	}
}

// The control stream and the tunnel of one instance count once against the
// instance bound, and replacing one leaves the other alone.
func TestAgentSessionCoordinator_ControlAndTunnelCapacityAndExactReplacement(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 1, 1)
	principal := testAgentPrincipal("cluster-a", 1, 1)
	controlOne, err := coordinator.Admit(context.Background(), principal, "instance-a", activeRecheck(principal))
	if err != nil {
		t.Fatal(err)
	}
	tunnelOne := admitTunnel(t, coordinator, principal, "instance-a")
	if _, err := coordinator.AdmitTunnel(context.Background(), principal, "instance-b", activeRecheck(principal)); !errors.Is(err, ErrLiveInstanceLimit) {
		t.Fatalf("second logical instance error = %v", err)
	}
	controlTwo, err := coordinator.Admit(context.Background(), principal, "instance-a", activeRecheck(principal))
	if err != nil {
		t.Fatal(err)
	}
	assertAgentSessionCause(t, controlOne, ErrAgentSessionReplaced)
	assertAgentSessionOpen(t, tunnelOne)
	controlOne.Close()
	assertAgentSessionOpen(t, controlTwo)
}

// The tunnel endpoint refuses a duplicate only while the same agent process
// holds an admitted, open connection under the same certificate.
func TestAgentSessionCoordinator_HoldsTunnel(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	principal := testAgentPrincipal("cluster-a", 1, 1)
	holds := func(instance, serial, key string) bool {
		return coordinator.HoldsTunnel("cluster-a", instance, serial, key)
	}
	var provisional bool
	tunnel, err := coordinator.AdmitTunnel(context.Background(), principal, "instance-a", func(context.Context) (AgentPrincipal, Registration, error) {
		provisional = holds("instance-a", "1", "key")
		return principal, testAgentRegistration(principal, RegistrationPhaseActive), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if provisional {
		t.Fatal("a tunnel still being admitted counted as held")
	}
	if !holds("instance-a", "1", "key") {
		t.Fatal("admitted tunnel not reported")
	}
	for name, held := range map[string]bool{
		"other serial":   holds("instance-a", "2", "key"),
		"other key":      holds("instance-a", "1", "other"),
		"other instance": holds("instance-b", "1", "key"),
		"other cluster":  coordinator.HoldsTunnel("cluster-b", "instance-a", "1", "key"),
	} {
		if held {
			t.Fatalf("%s reported as the same tunnel", name)
		}
	}
	// A renewal keeps the outgoing connection held as well.
	renewed := admitTunnel(t, coordinator, renewedPrincipal(principal, "2", time.Hour, 14*24*time.Hour), "instance-a")
	if !holds("instance-a", "1", "key") || !holds("instance-a", "2", "key-2") {
		t.Fatal("the current and the outgoing connection must both count as held")
	}
	tunnel.Close()
	renewed.Close()
	if holds("instance-a", "1", "key") || holds("instance-a", "2", "key-2") {
		t.Fatal("closed tunnels still reported")
	}
}

// A renewed certificate's connection takes over: the previous one goes
// outgoing and stays open; a third one closes the outgoing one.
func TestAgentSessionCoordinator_TunnelHandover(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	first := testAgentPrincipal("cluster-a", 1, 1)
	second := renewedPrincipal(first, "2", 9*24*time.Hour, 14*24*time.Hour)
	third := renewedPrincipal(second, "3", 9*24*time.Hour, 14*24*time.Hour)
	tunnelOne := admitTunnel(t, coordinator, first, "instance-a")
	if tunnelOne.Outgoing() {
		t.Fatal("the only connection is outgoing")
	}
	tunnelTwo := admitTunnel(t, coordinator, second, "instance-a")
	assertAgentSessionOpen(t, tunnelOne)
	if !tunnelOne.Outgoing() || tunnelTwo.Outgoing() {
		t.Fatalf("after the renewal outgoing = %v/%v, want the first only", tunnelOne.Outgoing(), tunnelTwo.Outgoing())
	}
	tunnelThree := admitTunnel(t, coordinator, third, "instance-a")
	assertAgentSessionCause(t, tunnelOne, ErrAgentTunnelHandedOver)
	assertAgentSessionOpen(t, tunnelTwo)
	if !tunnelTwo.Outgoing() || tunnelThree.Outgoing() {
		t.Fatal("the third connection did not take over")
	}
	// The outgoing one ending leaves the current one alone.
	tunnelTwo.Close()
	assertAgentSessionOpen(t, tunnelThree)
}

// Certificates are ordered by issue time: lowering the certificate TTL makes
// a renewal expire before its predecessor, and it is still the newer one.
// An older certificate than the one served is refused (Aborted on the wire);
// equal issue and expiry times (both whole seconds) let the latest win.
func TestAgentSessionCoordinator_TunnelOrderByIssueTime(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	long := testAgentPrincipal("cluster-a", 1, 1)
	shorter := renewedPrincipal(long, "2", time.Hour, time.Hour)
	if !shorter.ExpiresAt.Before(long.ExpiresAt) {
		t.Fatal("test setup: the renewal must expire first")
	}
	old := admitTunnel(t, coordinator, long, "instance-a")
	renewed := admitTunnel(t, coordinator, shorter, "instance-a")
	if !old.Outgoing() || renewed.Outgoing() {
		t.Fatal("a renewal with a lower TTL was not taken as newer")
	}
	if _, err := coordinator.AdmitTunnel(context.Background(), long, "instance-a", activeRecheck(long)); !errors.Is(err, ErrAgentTunnelStale) {
		t.Fatalf("an older certificate error = %v, want ErrAgentTunnelStale", err)
	}
	assertAgentSessionOpen(t, renewed)
	twin := renewedPrincipal(shorter, "3", 0, time.Hour)
	latest := admitTunnel(t, coordinator, twin, "instance-a")
	if !renewed.Outgoing() || latest.Outgoing() {
		t.Fatal("on equal issue and expiry the latest admission must win")
	}
}

// The same certificate admitted again means the agent lost the connection
// (it passed the duplicate check): it replaces the current one at once and
// leaves an outgoing one alone.
func TestAgentSessionCoordinator_SameCertificateReplacesTheLostConnection(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	first := testAgentPrincipal("cluster-a", 1, 1)
	second := renewedPrincipal(first, "2", time.Hour, 14*24*time.Hour)
	outgoing := admitTunnel(t, coordinator, first, "instance-a")
	lost := admitTunnel(t, coordinator, second, "instance-a")
	again := admitTunnel(t, coordinator, second, "instance-a")
	assertAgentSessionCause(t, lost, ErrAgentSessionReplaced)
	assertAgentSessionOpen(t, outgoing)
	if !outgoing.Outgoing() || again.Outgoing() {
		t.Fatal("the replacement must be current and the outgoing connection stay outgoing")
	}
}

// Rotation happens only after the new connection's recheck: while it
// rechecks, the current connection is still current, and a failed recheck
// leaves the current and the outgoing connection untouched.
func TestAgentSessionCoordinator_TunnelRotatesOnlyAfterRecheck(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	first := testAgentPrincipal("cluster-a", 1, 1)
	second := renewedPrincipal(first, "2", time.Hour, 14*24*time.Hour)
	third := renewedPrincipal(second, "3", time.Hour, 14*24*time.Hour)
	outgoing := admitTunnel(t, coordinator, first, "instance-a")
	current := admitTunnel(t, coordinator, second, "instance-a")
	transient := errors.New("the API server is briefly unavailable")
	var duringRecheck bool
	if _, err := coordinator.AdmitTunnel(context.Background(), third, "instance-a", func(context.Context) (AgentPrincipal, Registration, error) {
		duringRecheck = current.Outgoing() || outgoing.Err() != nil
		return AgentPrincipal{}, Registration{}, transient
	}); !errors.Is(err, transient) {
		t.Fatalf("failed recheck error = %v", err)
	}
	if duringRecheck {
		t.Fatal("the connections rotated before the recheck")
	}
	assertAgentSessionOpen(t, outgoing)
	assertAgentSessionOpen(t, current)
	if !outgoing.Outgoing() || current.Outgoing() {
		t.Fatal("a failed recheck rotated the connections")
	}
}

// A new trust epoch (recovery) closes every connection of the cluster at once.
func TestAgentSessionCoordinator_NewEpochClosesOutgoingToo(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	first := testAgentPrincipal("cluster-a", 1, 1)
	outgoing := admitTunnel(t, coordinator, first, "instance-a")
	current := admitTunnel(t, coordinator, renewedPrincipal(first, "2", time.Hour, 14*24*time.Hour), "instance-a")
	coordinator.ApplyRegistration(Registration{ClusterID: "cluster-a", IdentityRevision: 1, LifecycleGeneration: 2, Phase: RegistrationPhasePending})
	assertAgentSessionCause(t, outgoing, ErrAgentSessionLifecycle)
	assertAgentSessionCause(t, current, ErrAgentSessionLifecycle)
}

func assertAgentSessionCause(t *testing.T, session *AgentSession, cause error) {
	t.Helper()
	select {
	case <-session.Done():
		if !errors.Is(session.Err(), cause) {
			t.Fatalf("session cause = %v, want %v", session.Err(), cause)
		}
	case <-time.After(time.Second):
		t.Fatalf("session remained open; want %v", cause)
	}
}

func assertAgentSessionOpen(t *testing.T, session *AgentSession) {
	t.Helper()
	select {
	case <-session.Done():
		t.Fatalf("session unexpectedly closed: %v", session.Err())
	default:
	}
}

func TestAgentSessionCoordinator_ReadinessAndBoundsFailClosed(t *testing.T) {
	store := &agentSessionStore{snapshots: []Snapshot{{ResourceVersion: "1"}}}
	coordinator, err := NewAgentSessionCoordinator(store, time.Millisecond, 10, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	principal := testAgentPrincipal("cluster-a", 1, 1)
	coordinator.ApplyAgentCAKeyHash(principal.CAKeyHash)
	recheck := func(context.Context) (AgentPrincipal, Registration, error) {
		return principal, testAgentRegistration(principal, RegistrationPhasePending), nil
	}
	if _, err := coordinator.Admit(context.Background(), principal, "instance-a", recheck); !errors.Is(err, ErrAgentSessionNotReady) {
		t.Fatalf("pre-snapshot admission error = %v", err)
	}
	if err := coordinator.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	first, err := coordinator.Admit(context.Background(), principal, "instance-a", recheck)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.Admit(context.Background(), principal, "instance-b", recheck); !errors.Is(err, ErrLiveInstanceLimit) {
		t.Fatalf("instance bound error = %v", err)
	}
	other := testAgentPrincipal("cluster-b", 1, 1)
	if _, err := coordinator.Admit(context.Background(), other, "instance-a", func(context.Context) (AgentPrincipal, Registration, error) {
		return other, testAgentRegistration(other, RegistrationPhasePending), nil
	}); !errors.Is(err, ErrLiveClusterLimit) {
		t.Fatalf("cluster bound error = %v", err)
	}
	first.Close()
}

func TestAgentSessionCoordinator_ShutdownClosesEveryHandle(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	principal := testAgentPrincipal("cluster-a", 1, 1)
	session, err := coordinator.Admit(context.Background(), principal, "instance-a", func(context.Context) (AgentPrincipal, Registration, error) {
		return principal, testAgentRegistration(principal, RegistrationPhaseActive), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	coordinator.shutdown()
	select {
	case <-session.Done():
		if !errors.Is(session.Err(), context.Canceled) {
			t.Fatalf("shutdown cause = %v", session.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown left an active session")
	}
	if _, err := coordinator.Admit(context.Background(), principal, "instance-b", func(context.Context) (AgentPrincipal, Registration, error) {
		return principal, testAgentRegistration(principal, RegistrationPhaseActive), nil
	}); !errors.Is(err, ErrAgentSessionNotReady) {
		t.Fatalf("post-shutdown admission error = %v", err)
	}
}

func TestAgentSessionCoordinator_CAKeyChangeClosesEstablishedHandle(t *testing.T) {
	coordinator := newReadyAgentSessions(t, 2, 2)
	principal := testAgentPrincipal("cluster-a", 1, 1)
	session, err := coordinator.Admit(context.Background(), principal, "instance-a", func(context.Context) (AgentPrincipal, Registration, error) {
		return principal, testAgentRegistration(principal, RegistrationPhaseActive), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	coordinator.ApplyAgentCAKeyHash(principal.CAKeyHash)
	select {
	case <-session.Done():
		t.Fatalf("same CA key closed session: %v", session.Err())
	default:
	}
	coordinator.ApplyAgentCAKeyHash("replacement-ca-key")
	select {
	case <-session.Done():
		if !errors.Is(session.Err(), ErrAgentCAKeyChanged) {
			t.Fatalf("CA replacement cause = %v", session.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("CA key replacement left session open")
	}
	if _, err := coordinator.Admit(context.Background(), principal, "late-old-ca", func(context.Context) (AgentPrincipal, Registration, error) {
		return principal, testAgentRegistration(principal, RegistrationPhaseActive), nil
	}); !errors.Is(err, ErrAgentCAKeyChanged) {
		t.Fatalf("late old-CA admission error = %v", err)
	}
}

func TestCompareAgentEpochRejectsMixedRegression(t *testing.T) {
	if got := compareAgentEpoch(3, 1, 2, 2); got >= 0 {
		t.Fatalf("mixed epoch comparison = %d, want stale", got)
	}
}
