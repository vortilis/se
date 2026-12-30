// entry_test.go covers the registry → public mapping: explicit enum switches
// (different numbering, unknown values), the provider filter and the
// whitelist guarantee that no internal registration field is ever published.
package catalog

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func TestProviderFromRegistry_ExplicitMapping(t *testing.T) {
	cases := []struct {
		in   controlv1.RemoteClusterProvider
		want pbv1.ClusterProvider
	}{
		// control/v1 numbers AGENT=1, DIRECT=2; scout.v1 numbers DIRECT=1, AGENT=2.
		{controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT, pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE},
		{controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_DIRECT, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		{controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_UNSPECIFIED, pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED},
		{controlv1.RemoteClusterProvider(99), pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED},
		{controlv1.RemoteClusterProvider(-1), pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED},
	}
	for _, tc := range cases {
		t.Run(tc.in.String(), func(t *testing.T) {
			assert.Equal(t, tc.want, ProviderFromRegistry(tc.in))
		})
	}
	// A numeric cast would get both real values wrong — pin that it is not one.
	assert.NotEqual(t, int32(controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT),
		int32(ProviderFromRegistry(controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT)))
}

func TestPhaseFromRegistry_ExplicitMapping(t *testing.T) {
	cases := []struct {
		in   controlv1.RemoteClusterRegistrationPhase
		want pbv1.ClusterPhase
	}{
		{controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_PENDING, pbv1.ClusterPhase_CLUSTER_PHASE_PENDING},
		{controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ACTIVE, pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE},
		{controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_REVOKED, pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED},
		{controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ERROR, pbv1.ClusterPhase_CLUSTER_PHASE_ERROR},
		{controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_UNSPECIFIED, pbv1.ClusterPhase_CLUSTER_PHASE_UNSPECIFIED},
		{controlv1.RemoteClusterRegistrationPhase(42), pbv1.ClusterPhase_CLUSTER_PHASE_UNSPECIFIED},
	}
	for _, tc := range cases {
		t.Run(tc.in.String(), func(t *testing.T) {
			assert.Equal(t, tc.want, PhaseFromRegistry(tc.in))
		})
	}
}

func TestAgentEntryFromRegistration_ProviderFilter(t *testing.T) {
	for _, provider := range []controlv1.RemoteClusterProvider{
		controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_DIRECT,
		controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_UNSPECIFIED,
		controlv1.RemoteClusterProvider(7),
	} {
		_, err := AgentEntryFromRegistration(&controlv1.RemoteClusterRegistration{ClusterId: "rc-1", Provider: provider})
		assert.ErrorIs(t, err, ErrNotAgentRegistration, provider.String())
	}
	_, err := AgentEntryFromRegistration(nil)
	assert.ErrorIs(t, err, ErrInvalidEntry)
	_, err = AgentEntryFromRegistration(&controlv1.RemoteClusterRegistration{
		ClusterId: "not-rc", Provider: controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT,
	})
	assert.ErrorIs(t, err, ErrInvalidEntry)
}

func TestDirectEntry_RequiresTheDirectProjection(t *testing.T) {
	_, err := DirectEntry(nil)
	assert.ErrorIs(t, err, ErrInvalidEntry)
	_, err = DirectEntry(&pbv1.Cluster{Id: "a"}) // provider UNSPECIFIED: not from DirectClusterProto
	assert.ErrorIs(t, err, ErrInvalidEntry)
	_, err = AgentEntry(AgentRecord{ClusterID: "rc-"})
	assert.ErrorIs(t, err, ErrInvalidEntry)
}

// sentinelRegistration fills every field of a registration with a
// recognizable value; the three public facts use plain values.
func sentinelRegistration() *controlv1.RemoteClusterRegistration {
	return &controlv1.RemoteClusterRegistration{
		SchemaVersion:   93939393,
		ClusterId:       "rc-0f1e2d3c-aaaa-bbbb-cccc-000000000001",
		ResourceVersion: "SENTINEL-resource-version",
		Generation:      424242424,
		Provider:        controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT,
		DisplayName:     "prod",
		RouteHost:       "SENTINEL-route-host.gateway.local",
		Identity: &controlv1.AgentInstallationIdentity{
			InstallationIdHash: "SENTINEL-installation-hash",
			ClusterFingerprint: "SENTINEL-cluster-fingerprint",
		},
		Visibility: &controlv1.ClusterVisibilityPolicy{Groups: []string{"SENTINEL-group"}},
		Metadata: &controlv1.ClusterMetadata{Attributes: map[string]string{
			"uid": "SENTINEL-uid-8c1f", "SENTINEL-attr-key": "SENTINEL-attr-value",
		}},
		CredentialSecretName:      "SENTINEL-credential-secret",
		Phase:                     controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ACTIVE,
		CreatedAt:                 &timestamppb.Timestamp{Seconds: 1111111111},
		UpdatedAt:                 &timestamppb.Timestamp{Seconds: 1234567890},
		IdentityRevision:          515151515,
		AgentCredentialSecretName: "SENTINEL-agent-credential-secret",
		LifecycleGeneration:       616161616,
	}
}

// TestAgentProjection_Whitelist publishes a fully populated registration
// through the real catalog paths (List, Get, Watch snapshot and delta) and
// asserts no internal field value appears anywhere in the output.
func TestAgentProjection_Whitelist(t *testing.T) {
	registration := sentinelRegistration()
	entry, err := AgentEntryFromRegistration(registration)
	require.NoError(t, err)

	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{})
	c := startCatalog(t, testOptions(t), newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{}), agents)
	sink := agents.sink(t)
	sub, _ := subscribe(t, c.Catalog, admin)
	require.NoError(t, sink.Replace([]Entry{entry}))
	delta := next(t, sub)

	list, err := c.List(context.Background(), admin)
	require.NoError(t, err)
	require.Len(t, list.GetClusters(), 1)
	got, err := c.Get(context.Background(), admin, registration.GetClusterId())
	require.NoError(t, err)
	_, snapshot := subscribe(t, c.Catalog, admin)
	require.Len(t, snapshot, 1)

	info := list.GetClusters()[0]
	assert.Equal(t, registration.GetClusterId(), info.GetId())
	assert.Equal(t, registration.GetClusterId(), info.GetContext())
	assert.Equal(t, "prod", info.GetName())
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, info.GetProvider())
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE, info.GetPhase())
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, info.GetStatus())
	assert.Empty(t, info.GetServer())
	assert.Empty(t, info.GetUsername())
	assert.Empty(t, info.GetNamespace())
	assert.Nil(t, info.GetLastCheck())
	assert.False(t, info.GetIsActive())

	forbidden := []string{
		"SENTINEL", "93939393", "424242424", "515151515", "616161616", "1111111111", "1234567890", "8c1f",
	}
	for _, message := range []proto.Message{info, got, snapshot[0], delta} {
		text := prototext.Format(message)
		for _, needle := range forbidden {
			assert.False(t, strings.Contains(text, needle), "published %T leaks %q:\n%s", message, needle, text)
		}
	}
}
