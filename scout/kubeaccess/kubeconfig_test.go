// kubeconfig_test.go covers the kubeconfig of kubectl access: the
// selection (kubectl rule on top of visibility, revoked agents left out,
// unsupported direct clusters apart), shell-friendly unique context names, and
// the rendered file (servers, CA, prefix, one user, current-context, the token
// on the one line the setup scripts replace).
package kubeaccess

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/clientcmd"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

type fakeCredentials map[string]Credential

func (f fakeCredentials) KubeAccessCredentialOf(id string) (Credential, bool) {
	kind, ok := f[id]
	return kind, ok
}

const agentID = "rc-aaaaaaaa-1111-2222-3333-444444444444"

func TestSelectKubeconfigClusters(t *testing.T) {
	members := []*pbv1.Cluster{
		{Id: "prod", Context: "prod", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		{Id: "eks", Context: "eks", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		{Id: agentID, Context: agentID, Name: "edge", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE},
		{Id: "rc-bbbbbbbb-1111-2222-3333-444444444444", Name: "gone", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, Phase: pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED},
	}
	credentials := fakeCredentials{"prod": CredentialToken, "eks": CredentialUnsupported}
	// No entries: admin-only defaults for visibility and kubectl.
	snapshot := visibility.ParseSnapshot("1", []byte(`{"schemaVersion":1,"clusters":{}}`))

	clusters, unsupported := SelectKubeconfigClusters(members, visibility.Identity{Admin: true}, snapshot, credentials)
	require.Len(t, clusters, 2)
	assert.Equal(t, "prod", clusters[0].DisplayName)
	assert.Equal(t, "edge", clusters[1].DisplayName)
	assert.Equal(t, EncodeClusterID(agentID), clusters[1].CID)
	require.Len(t, unsupported, 1)
	assert.Equal(t, "eks", unsupported[0].ID)

	clusters, unsupported = SelectKubeconfigClusters(members, visibility.Identity{Groups: []string{"dev"}}, snapshot, credentials)
	assert.Empty(t, clusters, "a non-admin sees nothing under admin-only defaults")
	assert.Empty(t, unsupported)
}

func TestContextNames(t *testing.T) {
	cluster := func(id, name string) KubeconfigCluster { return KubeconfigCluster{ID: id, DisplayName: name} }
	assert.Equal(t, []string{"vp-prod-eu-west-1"}, ContextNames([]KubeconfigCluster{cluster("a", "prod:eu/west 1")}, "vp-"))
	assert.Equal(t,
		[]string{"vp-rc-0a1b", "vp-team-dev-a", "vp-team-dev-b"},
		ContextNames([]KubeconfigCluster{cluster("rc-0a1b", "集群"), cluster("team@dev-a", "prod"), cluster("team@dev-b", "Prod")}, "vp-"),
	)
	assert.Equal(t, []string{"a-b", "a-b-2"}, ContextNames([]KubeconfigCluster{cluster("x", "a-b"), cluster("a b", "")}, ""))
}

func TestBuildKubeconfig(t *testing.T) {
	clusters := []KubeconfigCluster{
		{ID: "k3d", CID: EncodeClusterID("k3d"), DisplayName: "k3d"},
		{ID: agentID, CID: EncodeClusterID(agentID), DisplayName: "edge spoke"},
	}
	raw, names, err := BuildKubeconfig(KubeconfigInput{Origin: "https://hub.example.com/", Clusters: clusters, Prefix: "vp-", Token: "vpt_a_b"})
	require.NoError(t, err)
	assert.Equal(t, []string{"vp-k3d", "vp-edge-spoke"}, names)

	config, err := clientcmd.Load(raw)
	require.NoError(t, err)
	assert.Equal(t, "vp-k3d", config.CurrentContext)
	assert.Equal(t, "https://hub.example.com/kube/"+EncodeClusterID(agentID), config.Clusters["vp-edge-spoke"].Server)
	assert.Empty(t, config.Clusters["vp-k3d"].CertificateAuthorityData)
	assert.Equal(t, "vp-hub-example-com", config.Contexts["vp-edge-spoke"].AuthInfo)
	assert.Equal(t, "vpt_a_b", config.AuthInfos["vp-hub-example-com"].Token)

	// The setup scripts' --download-only swaps the line "token: <token>" for
	// the token file (setup.sh save_own, setup.ps1 Save-Own): a real token is
	// one plain line, and nowhere else in the file.
	token, _, _, err := NewToken()
	require.NoError(t, err)
	raw, _, err = BuildKubeconfig(KubeconfigInput{Origin: "https://hub.example.com", Clusters: clusters, Prefix: "vp-", Token: token})
	require.NoError(t, err)
	var tokenLines, mentions int
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimLeft(line, " ") == "token: "+token {
			tokenLines++
		} else if strings.Contains(line, token) {
			mentions++
		}
	}
	assert.Equal(t, 1, tokenLines, "the token line in\n%s", raw)
	assert.Zero(t, mentions, "the token elsewhere in\n%s", raw)

	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	raw, _, err = BuildKubeconfig(KubeconfigInput{Origin: "https://10.0.0.5:8443", Clusters: clusters, CABundle: pem, Token: "t"})
	require.NoError(t, err)
	config, err = clientcmd.Load(raw)
	require.NoError(t, err)
	assert.Equal(t, pem, string(config.Clusters["k3d"].CertificateAuthorityData))
	assert.Contains(t, config.AuthInfos, "10-0-0-5-8443")

	raw, _, err = BuildKubeconfig(KubeconfigInput{Origin: "https://hub", Token: "t"})
	require.NoError(t, err)
	config, err = clientcmd.Load(raw)
	require.NoError(t, err)
	assert.Empty(t, config.CurrentContext)
}
