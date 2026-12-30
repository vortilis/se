// policy_helpers_test.go builds the fixtures of the visibility policy tests:
// real visibility.Snapshot values (read by a visibility.Store from a fake
// clientset, the only way the leaf package publishes one) and policy viewers
// for chosen identities.
package catalog

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

const policyTestNamespace = "scout-system"

// policyRevision makes every fixture snapshot a distinct revision.
var policyRevision atomic.Uint64

// policyEntry is one document entry of a fixture.
type policyEntry struct {
	id       string
	provider string
	mode     string
	groups   []string
}

func groupsPolicy(id, provider string, groups ...string) policyEntry {
	return policyEntry{id: id, provider: provider, mode: string(visibility.ModeGroups), groups: groups}
}

func modePolicy(id, provider string, mode visibility.Mode) policyEntry {
	return policyEntry{id: id, provider: provider, mode: string(mode)}
}

// policySnapshot returns the loaded snapshot of a document with entries (none:
// every key gets the built-in default). It runs a Store until the first read.
func policySnapshot(t *testing.T, entries ...policyEntry) *visibility.Snapshot {
	t.Helper()
	clusters := map[string]map[string]any{}
	for _, entry := range entries {
		value := map[string]any{"provider": entry.provider, "mode": entry.mode}
		if entry.groups != nil {
			value["groups"] = entry.groups
		}
		clusters[entry.id] = value
	}
	document, err := json.Marshal(map[string]any{"schemaVersion": visibility.SchemaVersion, "clusters": clusters})
	require.NoError(t, err)
	return snapshotOfDocument(t, document)
}

// snapshotOfDocument reads raw document bytes through a Store.
func snapshotOfDocument(t *testing.T, document []byte) *visibility.Snapshot {
	t.Helper()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: visibility.SecretName, Namespace: policyTestNamespace,
			ResourceVersion: strconv.FormatUint(policyRevision.Add(1), 10),
		},
		Data: map[string][]byte{visibility.DataKey: document},
	}
	store, err := visibility.NewStore(fake.NewClientset(secret), policyTestNamespace, visibility.Options{
		WatchRetryMin: time.Millisecond, WatchRetryMax: 10 * time.Millisecond, WriteTimeout: time.Second,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	require.Eventually(t, func() bool { return store.Snapshot().Loaded() }, testWait, time.Millisecond)
	snapshot := store.Snapshot()
	cancel()
	<-done
	return snapshot
}

// identityViewer is the policy viewer of an identity on c.
func identityViewer(c *Catalog, identity visibility.Identity) Viewer {
	return c.PolicyVisibility(func(context.Context) visibility.Identity { return identity })(context.Background())
}

// groupViewer is a non-admin with groups.
func groupViewer(c *Catalog, groups ...string) Viewer {
	return identityViewer(c, visibility.Identity{Groups: groups})
}

// policyAdmin is an admin policy viewer.
func policyAdmin(c *Catalog) Viewer {
	return identityViewer(c, visibility.Identity{Admin: true})
}

// actionKeys drains n updates and renders each as "ACTION key".
func actionKeys(t *testing.T, s *Subscription, n int) []string {
	t.Helper()
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		update := next(t, s)
		out = append(out, strings.Join([]string{update.GetAction().String(), update.GetCluster().GetId()}, " "))
	}
	return out
}
