// kubeconfig.go is the kubeconfig of kubectl access through the hub:
// which clusters a user's kubeconfig carries and the
// file itself. One implementation for every way a user gets the file — the
// leader's ListKubeconfigClusters, and the kube-proxy role's /kube/-/kubeconfig
// that Settings and the setup script download — so their names agree.
//
//   - The clusters are the catalog members the user may reach with kubectl
//     (visibility AND the kubectl rule), whatever their health, without revoked
//     agents; a visible direct cluster kubectl cannot serve (exec plugin,
//     auth-provider, basic auth) is reported apart with the reason.
//   - Every cluster is `<origin>/kube/<cid>`; the hub's CA goes in when its edge
//     certificate is not publicly trusted.
//   - Names start with the policy's prefix ("vp-" by default); one user entry,
//     `<prefix><host>` without dots, serves every context. Context names are the members'
//     names made shell-friendly, the cluster id for an empty or repeated one,
//     a numeric suffix as the last resort.
//   - current-context is the first cluster: the file works on its own with
//     `kubectl --kubeconfig`. The setup script merges entries one by one and
//     leaves the user's current context alone.
package kubeaccess

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

// UnsupportedReason explains a direct cluster kubectl cannot serve.
const UnsupportedReason = "the cluster authenticates with an exec plugin, an auth-provider or basic auth"

// KubeconfigMember is the catalog member shape both callers hold
// (*pbv1.ClusterInfo from the catalog, *pbv1.Cluster from catalog.ResolveMembers).
type KubeconfigMember interface {
	GetId() string
	GetProvider() pbv1.ClusterProvider
	GetName() string
	GetContext() string
	GetPhase() pbv1.ClusterPhase
}

// CredentialClassifier tells how a direct cluster authenticates (Clusters).
type CredentialClassifier interface {
	KubeAccessCredentialOf(clusterID string) (Credential, bool)
}

// KubeconfigCluster is a cluster a kubeconfig carries.
type KubeconfigCluster struct {
	ID          string
	CID         string
	DisplayName string
	Provider    pbv1.ClusterProvider
}

// UnsupportedCluster is a visible cluster kubectl cannot serve.
type UnsupportedCluster struct {
	ID          string
	DisplayName string
	Reason      string
}

// MemberKey is the visibility key of a catalog member.
func MemberKey(id string, provider pbv1.ClusterProvider) visibility.Key {
	key := visibility.Key{ID: id, Provider: visibility.ProviderDirect, AgentShaped: agentconfig.IsAgentClusterKey(id)}
	if provider == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE {
		key.Provider = visibility.ProviderAgent
	}
	return key
}

// UnsupportedFor reports a direct cluster kubectl cannot serve, with the
// reason; agent clusters are always served.
func UnsupportedFor(credentials CredentialClassifier, key visibility.Key) (bool, string) {
	if key.Provider != visibility.ProviderDirect {
		return false, ""
	}
	if kind, known := credentials.KubeAccessCredentialOf(key.ID); known && kind != CredentialUnsupported {
		return false, ""
	}
	return true, UnsupportedReason
}

// UserEntryName is the kubeconfig user entry of a hub: the prefix and the hub
// host without dots. The setup script sets its tokenFile with
// `kubectl config set users.<name>.tokenFile`, which splits the path at dots
// and misreads a label equal to a field name (token, exec, …).
func UserEntryName(prefix, origin string) string {
	return strings.ReplaceAll(prefix+HubHost(origin), ".", "-")
}

// MemberDisplayName is what the UI calls a member: the published name of an
// agent cluster, the context of a direct one.
func MemberDisplayName(member KubeconfigMember) string {
	if member.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE && member.GetName() != "" {
		return member.GetName()
	}
	if member.GetContext() != "" {
		return member.GetContext()
	}
	return member.GetId()
}

// SelectKubeconfigClusters picks the members identity may reach with kubectl,
// in the members' order. Pure; an unreadable kubectl section yields nothing
// (KubectlDecide fails closed).
func SelectKubeconfigClusters[M KubeconfigMember](members []M, identity visibility.Identity, snapshot *visibility.Snapshot, credentials CredentialClassifier) ([]KubeconfigCluster, []UnsupportedCluster) {
	var clusters []KubeconfigCluster
	var unsupported []UnsupportedCluster
	for _, member := range members {
		if member.GetPhase() == pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED {
			continue
		}
		key := MemberKey(member.GetId(), member.GetProvider())
		if !visibility.KubectlDecide(identity, snapshot, key).Visible() {
			continue
		}
		name := MemberDisplayName(member)
		if refused, reason := UnsupportedFor(credentials, key); refused {
			unsupported = append(unsupported, UnsupportedCluster{ID: key.ID, DisplayName: name, Reason: reason})
			continue
		}
		clusters = append(clusters, KubeconfigCluster{ID: key.ID, CID: EncodeClusterID(key.ID), DisplayName: name, Provider: member.GetProvider()})
	}
	return clusters, unsupported
}

var (
	unsafeNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	repeatedDashes  = regexp.MustCompile(`-{2,}`)
	nameEdges       = regexp.MustCompile(`^[-.]+|[-.]+$`)
)

// sanitizeName keeps characters every shell and kubeconfig tool takes.
func sanitizeName(name string) string {
	name = unsafeNameChars.ReplaceAllString(name, "-")
	name = repeatedDashes.ReplaceAllString(name, "-")
	return nameEdges.ReplaceAllString(name, "")
}

// ContextNames gives every cluster one unique name: its display name made
// shell-friendly, else its id (an empty or repeated display name, e.g. one in
// Cyrillic or two clusters called "prod"), then a numeric suffix.
func ContextNames(clusters []KubeconfigCluster, prefix string) []string {
	counts := make(map[string]int, len(clusters))
	for _, cluster := range clusters {
		counts[strings.ToLower(sanitizeName(cluster.DisplayName))]++
	}
	taken := make(map[string]bool, len(clusters))
	names := make([]string, len(clusters))
	for i, cluster := range clusters {
		base := sanitizeName(cluster.DisplayName)
		if base == "" || counts[strings.ToLower(base)] > 1 {
			base = sanitizeName(cluster.ID)
			if base == "" {
				base = "cluster"
			}
		}
		name := prefix + base
		for n := 2; taken[strings.ToLower(name)]; n++ {
			name = prefix + base + "-" + strconv.Itoa(n)
		}
		taken[strings.ToLower(name)] = true
		names[i] = name
	}
	return names
}

// HubHost is the hub host as it appears in user and file names.
func HubHost(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return "hub"
	}
	if host := sanitizeName(parsed.Host); host != "" {
		return host
	}
	return "hub"
}

// KubeconfigInput is everything a kubeconfig is built from.
type KubeconfigInput struct {
	// Origin is the hub's address as the user reaches it, e.g.
	// https://vorp.example.com.
	Origin   string
	Clusters []KubeconfigCluster
	// CABundle is the PEM CA of a privately signed hub edge, empty otherwise.
	CABundle string
	Prefix   string
	Token    string
}

// BuildKubeconfig renders the kubeconfig and returns it with the context
// names in cluster order.
func BuildKubeconfig(input KubeconfigInput) ([]byte, []string, error) {
	origin := strings.TrimRight(input.Origin, "/")
	user := UserEntryName(input.Prefix, origin)
	names := ContextNames(input.Clusters, input.Prefix)

	config := clientcmdapi.NewConfig()
	config.AuthInfos[user] = &clientcmdapi.AuthInfo{Token: input.Token}
	for i, cluster := range input.Clusters {
		entry := &clientcmdapi.Cluster{Server: origin + "/kube/" + cluster.CID}
		if strings.TrimSpace(input.CABundle) != "" {
			entry.CertificateAuthorityData = []byte(input.CABundle)
		}
		config.Clusters[names[i]] = entry
		config.Contexts[names[i]] = &clientcmdapi.Context{Cluster: names[i], AuthInfo: user}
	}
	if len(names) > 0 {
		config.CurrentContext = names[0]
	}
	raw, err := clientcmd.Write(*config)
	if err != nil {
		return nil, nil, fmt.Errorf("render kubeconfig: %w", err)
	}
	return raw, names, nil
}
