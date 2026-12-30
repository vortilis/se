// credential.go is kubectl access's own credential policy:
// how a cluster authenticates the kube-proxy's
// requests to its API, decided from the parsed kubeconfig (no plugin is run).
// Kubectl access supports agent clusters and direct clusters with static
// credentials only — never an exec plugin, an auth-provider
// or basic auth.
//
// Clusters adapts the core's neutral ClusterManager surface (KubeconfigUserAuth,
// RestConfigOwnCredential) to this policy: the visibility gate first,
// then the classification, and a base config only for a supported credential,
// so the exec-plugin machinery never runs for kubectl access.
package kubeaccess

import (
	"context"
	"errors"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// ErrUnsupportedCredential refuses kubectl access to a direct cluster whose
// kubeconfig user is not a static token or client certificate.
var ErrUnsupportedCredential = errors.New("kubectl through the hub does not support clusters that authenticate with an exec plugin, an auth-provider or basic auth")

// Credential is how a cluster authenticates the proxy's own requests to its
// API, which decides what the proxy's wire guard expects in the Authorization
// header.
type Credential int

const (
	// CredentialUnsupported: the context authenticates with an exec plugin,
	// an auth-provider or basic auth, or not at all. Kubectl access refuses it.
	CredentialUnsupported Credential = iota
	// CredentialToken: a static bearer token (token or tokenFile), with or
	// without a client certificate, or an agent cluster's access credential.
	// Every request carries Authorization.
	CredentialToken
	// CredentialCertificate: a client certificate and no token. No request
	// carries Authorization.
	CredentialCertificate
)

// String names the credential kind for logs and errors.
func (k Credential) String() string {
	switch k {
	case CredentialToken:
		return "token"
	case CredentialCertificate:
		return "client certificate"
	default:
		return "unsupported"
	}
}

// classifyUserAuth classifies a kubeconfig user positively: only a static
// token and/or a client certificate are supported. An exec plugin or an
// auth-provider sets Authorization itself (the client-go oidc auth-provider is
// registered in Scout), basic auth sends credentials the proxy cannot reason
// about, and no credentials at all would be anonymous.
func classifyUserAuth(auth kubernetes.KubeconfigUserAuth) Credential {
	if !auth.Present || auth.Exec || auth.AuthProvider || auth.BasicAuth {
		return CredentialUnsupported
	}
	if auth.Token || auth.TokenFile {
		return CredentialToken
	}
	if auth.ClientCertificate && auth.ClientKey {
		return CredentialCertificate
	}
	return CredentialUnsupported
}

// ClusterSource is what kubectl access uses: the core ClusterManager's neutral
// surface (visibility, the kubeconfig user, the config with the cluster's own
// credential) and the process's caller credential's impersonation decision
// (ImpersonationFor), which the proxy stamps itself. The hub builds it.
type ClusterSource interface {
	CheckAccess(ctx context.Context, clusterID string) error
	AccessKey(clusterID string) (visibility.Key, bool)
	ImpersonationFor(ctx context.Context) (rest.ImpersonationConfig, bool)
	KubeconfigUserAuth(clusterID string) (kubernetes.KubeconfigUserAuth, bool)
	RestConfigOwnCredential(ctx context.Context, clusterID string) (*rest.Config, error)
}

// Clusters is the ClusterManager seen through kubectl access's credential
// policy: it serves ClusterAccess and CredentialClassifier.
type Clusters struct {
	ClusterSource
}

// KubeAccessCredentialOf reports how clusterID authenticates for kubectl
// access. A direct kubeconfig context is classified from the parsed
// kubeconfig; an agent cluster always authenticates with its access
// credential's bearer token. known is false for an id that is neither a
// kubeconfig context nor agent-shaped. Direct contexts have exact-name
// priority, as in the core's resolve path.
func (c Clusters) KubeAccessCredentialOf(clusterID string) (kind Credential, known bool) {
	if auth, direct := c.KubeconfigUserAuth(clusterID); direct {
		return classifyUserAuth(auth), true
	}
	if agentconfig.IsAgentClusterKey(clusterID) {
		return CredentialToken, true
	}
	return CredentialUnsupported, false
}

// KubeAccessBaseConfig returns clusterID's rest.Config for the proxy with the
// cluster's own credential, after the visibility gate for the caller in ctx (a hidden
// cluster is indistinguishable from a missing one). The proxy builds its
// cached transport from it and stamps ImpersonationFor per request. An
// unsupported credential is refused before any config is built. The returned
// config is the caller's.
func (c Clusters) KubeAccessBaseConfig(ctx context.Context, clusterID string) (*rest.Config, Credential, error) {
	if err := c.CheckAccess(ctx, clusterID); err != nil {
		return nil, CredentialUnsupported, err
	}
	kind, known := c.KubeAccessCredentialOf(clusterID)
	if !known {
		return nil, CredentialUnsupported, kubernetes.NewClusterNotFoundError(clusterID)
	}
	if kind == CredentialUnsupported {
		return nil, kind, ErrUnsupportedCredential
	}
	config, err := c.RestConfigOwnCredential(ctx, clusterID)
	if err != nil {
		return nil, kind, err
	}
	return config, kind, nil
}
