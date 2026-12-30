// registry_source_catalog_test.go runs the registry source inside a real
// catalog epoch and checks what subscribers observe: the agent event
// semantics (ADDED, MODIFIED for phase/name, revoke and recovery as MODIFIED,
// DELETED → REMOVED, noise suppressed, provider filter), removals computed
// across a disconnect and a resync, the last view kept while the gateway is
// down, and a race/leak run with concurrent readers.
package catalog

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// startRegistryCatalog runs a catalog whose only source is a registry source
// over reg, with the recording backoff wait.
func startRegistryCatalog(t *testing.T, reg *fakeRegistry) (*runningCatalog, *delayRecorder) {
	t.Helper()
	src, delays := newTestRegistrySource(t, reg, registryOptions(t))
	return startCatalog(t, testOptions(t), src), delays
}

func requireUpdate(t *testing.T, sub *Subscription, action pbv1.ClusterUpdate_Action, key string) *pbv1.ClusterUpdate {
	t.Helper()
	update := next(t, sub)
	require.Equal(t, action, update.GetAction(), "update %v", update)
	require.Equal(t, key, update.GetCluster().GetId())
	return update
}

// The agent event semantics as a subscriber sees them.
func TestRegistrySourceCatalog_AgentEventSemantics(t *testing.T) {
	reg := newFakeRegistry()
	c, _ := startRegistryCatalog(t, reg)
	stream := reg.stream(t)
	stream.send(t, snapshot("1", false, registration(uuidA, "prod", regActive)))
	sub, initial := subscribe(t, c.Catalog, admin)
	require.Equal(t, []string{uuidA}, keysOf(initial))

	// Creation of a CR → ADDED.
	stream.send(t, changeMsg("2", changeAdded, registration(uuidB, "edge", regPending)))
	added := requireUpdate(t, sub, pbv1.ClusterUpdate_ADDED, uuidB)
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_PENDING, added.GetCluster().GetPhase())
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, added.GetCluster().GetStatus())

	// Phase change → MODIFIED/METADATA.
	stream.send(t, changeMsg("3", changeModified, registration(uuidB, "edge", regActive)))
	activated := requireUpdate(t, sub, pbv1.ClusterUpdate_MODIFIED, uuidB)
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_METADATA, activated.GetChangeType())
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE, activated.GetCluster().GetPhase())

	// Display-name change → MODIFIED/METADATA under the same key.
	stream.send(t, changeMsg("4", changeModified, registration(uuidB, "edge-2", regActive)))
	renamed := requireUpdate(t, sub, pbv1.ClusterUpdate_MODIFIED, uuidB)
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_METADATA, renamed.GetChangeType())
	assert.Equal(t, "edge-2", renamed.GetCluster().GetName())

	// A CR update without public difference (access / identity churn) → nothing.
	noisy := registration(uuidB, "edge-2", regActive)
	noisy.RouteHost, noisy.IdentityRevision, noisy.CredentialSecretName = "tunnel.internal", 7, "secret"
	stream.send(t, changeMsg("5", changeModified, noisy))
	expectQuiet(t, sub)

	// Revoke → MODIFIED phase=REVOKED, not REMOVED.
	stream.send(t, changeMsg("6", changeModified, registration(uuidB, "edge-2", regRevoked)))
	revoked := requireUpdate(t, sub, pbv1.ClusterUpdate_MODIFIED, uuidB)
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED, revoked.GetCluster().GetPhase())

	// Recovery → MODIFIED phase=PENDING.
	stream.send(t, changeMsg("7", changeModified, registration(uuidB, "edge-2", regPending)))
	recovered := requireUpdate(t, sub, pbv1.ClusterUpdate_MODIFIED, uuidB)
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_PENDING, recovered.GetCluster().GetPhase())

	// Deletion of the CR → REMOVED.
	stream.send(t, changeMsg("8", changeDeleted, registration(uuidB, "edge-2", regPending)))
	requireUpdate(t, sub, pbv1.ClusterUpdate_REMOVED, uuidB)

	// Only provider=AGENT: a new non-AGENT registration never appears, and a
	// member whose provider flips away from AGENT is removed.
	stream.send(t, changeMsg("9", changeAdded,
		withProvider(registration(uuidC, "direct-reg", regActive), controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_DIRECT)))
	expectQuiet(t, sub)
	stream.send(t, changeMsg("10", changeModified,
		withProvider(registration(uuidA, "prod", regActive), controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_UNSPECIFIED)))
	requireUpdate(t, sub, pbv1.ClusterUpdate_REMOVED, uuidA)
	expectQuiet(t, sub)
	assert.Equal(t, 1, reg.openCount())
}

// A CR deleted while the stream was down is REMOVED after the reconnect
// snapshot (resync=false), and an in-stream resync=true snapshot computes
// removals and additions the same way.
func TestRegistrySourceCatalog_FullSnapshotComputesRemovals(t *testing.T) {
	reg := newFakeRegistry()
	c, delays := startRegistryCatalog(t, reg)
	stream := reg.stream(t)
	stream.send(t, snapshot("1", false, registration(uuidA, "a", regActive), registration(uuidB, "b", regActive)))
	sub, initial := subscribe(t, c.Catalog, admin)
	require.Equal(t, []string{uuidA, uuidB}, keysOf(initial))

	stream.fail(t, status.Error(codes.Unavailable, "gateway rollout"))
	delays.next(t)
	expectQuiet(t, sub) // the disconnect itself publishes nothing

	// B was deleted during the outage; A is unchanged.
	reopened := reg.stream(t)
	reopened.send(t, snapshot("40", false, registration(uuidA, "a", regActive)))
	requireUpdate(t, sub, pbv1.ClusterUpdate_REMOVED, uuidB)
	expectQuiet(t, sub)

	// The watch revision expired: the gateway relists in the same stream.
	reopened.send(t, snapshot("90", true, registration(uuidC, "c", regPending)))
	requireUpdate(t, sub, pbv1.ClusterUpdate_REMOVED, uuidA)
	requireUpdate(t, sub, pbv1.ClusterUpdate_ADDED, uuidC)
	expectQuiet(t, sub)
}

// After readiness, an unreachable gateway keeps the last durable view:
// no REMOVED, no empty Replace, List still serves the members; the snapshot
// after recovery publishes only real differences.
func TestRegistrySourceCatalog_KeepsLastViewWhileGatewayDown(t *testing.T) {
	reg := newFakeRegistry()
	c, delays := startRegistryCatalog(t, reg)
	stream := reg.stream(t)
	stream.send(t, snapshot("1", false, registration(uuidA, "a", regActive)))
	sub, _ := subscribe(t, c.Catalog, admin)

	unavailable := status.Error(codes.Unavailable, "gateway down")
	reg.mu.Lock()
	reg.openErrs = []error{unavailable, unavailable, unavailable, unavailable}
	reg.mu.Unlock()
	stream.fail(t, unavailable)
	for i := 0; i < 5; i++ {
		delays.next(t)
	}
	list, err := c.List(context.Background(), admin)
	require.NoError(t, err)
	require.Len(t, list.GetClusters(), 1)
	assert.Equal(t, uuidA, list.GetClusters()[0].GetId())
	expectQuiet(t, sub)

	reg.stream(t).send(t, snapshot("50", false, registration(uuidA, "a", regActive)))
	expectQuiet(t, sub) // identical snapshot: nothing changed publicly
	require.NoError(t, sub.Err())
}

// Concurrent subscribers and readers while the source churns through
// snapshots, changes, violations and reconnects. Run under -race; on exit no
// goroutine of the source, the catalog or the streams survives.
func TestRegistrySourceCatalog_ConcurrentChurnNoRaceNoLeak(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	reg := newFakeRegistry()
	c, delays := startRegistryCatalog(t, reg)

	first := reg.stream(t)
	first.send(t, snapshot("0", false, registration(uuidA, "a", regActive)))

	readersCtx, stopReaders := context.WithCancel(context.Background())
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func(viewer Viewer) {
			defer readers.Done()
			for readersCtx.Err() == nil {
				s, _, err := c.Subscribe(readersCtx, viewer)
				if err != nil {
					return
				}
				for {
					if _, err := s.Next(readersCtx, nil); err != nil {
						break // overflow or cancellation: resubscribe or stop
					}
				}
				s.Close()
			}
		}([]Viewer{admin, nonAdmin}[i%2])
	}
	readers.Add(1)
	go func() {
		defer readers.Done()
		for readersCtx.Err() == nil {
			_, _ = c.List(readersCtx, admin)
			_, _ = c.Get(readersCtx, admin, uuidA)
		}
	}()

	stream := first
	phases := []controlv1.RemoteClusterRegistrationPhase{regPending, regActive, regRevoked}
	for round := 0; round < 20; round++ {
		for i := 0; i < 10; i++ {
			stream.send(t, changeMsg("c", changeModified, registration(uuidB, "b", phases[(round+i)%len(phases)])))
		}
		stream.send(t, snapshot("r", true, registration(uuidA, "a", phases[round%len(phases)])))
		if round%3 == 0 {
			stream.send(t, chunk("x", 5, true, false)) // violation: abandon and reopen
		} else {
			stream.fail(t, status.Error(codes.Unavailable, "flap"))
		}
		delays.next(t)
		stream = reg.stream(t)
		stream.send(t, snapshot("s", false, registration(uuidA, "a", regActive), registration(uuidC, "c", regActive)))
	}

	stopReaders()
	readers.Wait()
	c.stop(t)
	_, err := c.List(context.Background(), admin)
	require.True(t, errors.Is(err, ErrNotRunning))
	goleak.VerifyNone(t, baseline)
	assert.Greater(t, reg.openCount(), 20)
}
