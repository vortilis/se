// provider.go defines the FingerprintProvider interface and its implementation,
// ClusterProvider: the kube-system namespace UUID and the hub's own namespace, the
// identity a Server license is bound to. Outside a cluster there is no
// provider, and a license that needs an identity is invalid there.
//
// The provider exposes the vector as the primary identity and the HWID derived from it
// (DisplayID), which people see and air-gapped licenses are issued for.
package fingerprint

import (
	"context"
	"fmt"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// FingerprintProvider abstracts the hub's identity for licensing.
type FingerprintProvider interface {
	// GetVector returns the identity vector — the authoritative form, sent to the
	// licensing platform and compared against the certificate.
	GetVector(ctx context.Context) (Vector, error)

	// GetVectorPrev returns this hub under the PREVIOUS identity scheme, or nil
	// outside a bridge build. Nil is the normal answer, not a failure (scheme.go).
	//
	// It exists because only the hub can bridge two schemes: the version is inside
	// the hash and the platform never saw the raw value, so it cannot recompute it.
	GetVectorPrev(ctx context.Context) (*Vector, error)

	// Get returns the vector's DisplayID, the HWID-XXXX-… form.
	Get(ctx context.Context) (string, error)
}

// Compile-time interface check.
var _ FingerprintProvider = (*ClusterProvider)(nil)

// ClusterProvider identifies a hub by its cluster and its namespace: the kube-system
// namespace UUID, immutable per cluster, and the NAME of the hub's namespace. Every pod
// of one hub produces the same vector, and two hubs in one cluster produce different
// ones, so each needs a license of its own. The name and not the
// namespace's UUID: a hub reinstalled into a namespace of the same name keeps its license.
// Both are one signal, cluster_uid.
type ClusterProvider struct {
	clientset kubernetes.Interface
	namespace string
	log       *logpkg.Logger

	// The identity is cached for the process lifetime, so the kube-system GET happens
	// ONCE per process rather than on every diagnostics request. A failure is not cached.
	mu     sync.Mutex
	cached *identity
}

// NewClusterProvider creates a provider for the hub in namespace.
// clientset is typically built from rest.InClusterConfig().
func NewClusterProvider(clientset kubernetes.Interface, namespace string, log *logpkg.Logger) *ClusterProvider {
	return &ClusterProvider{clientset: clientset, namespace: namespace, log: log}
}

// GetVector fetches the kube-system namespace UID and hashes it with the hub's namespace
// into a vector. Deterministic: the same hub always yields the same vector.
//
// A failure here (network, or an RBAC denial of `get namespaces`) surfaces as an
// error, which the license manager treats as "no identity". The warning line is what
// distinguishes those two causes for an operator.
func (p *ClusterProvider) GetVector(ctx context.Context) (Vector, error) {
	id, err := p.identity(ctx)
	if err != nil {
		return Vector{}, err
	}
	return id.current, nil
}

// GetVectorPrev returns the hub under the previous scheme, or nil. A scheme bump
// costs a hub its identity (the version is inside the hash), so a bridge build
// sends both.
func (p *ClusterProvider) GetVectorPrev(ctx context.Context) (*Vector, error) {
	id, err := p.identity(ctx)
	if err != nil {
		return nil, err
	}
	return id.prev, nil
}

// identity fetches the kube-system UID once and derives every active scheme from it.
func (p *ClusterProvider) identity(ctx context.Context) (identity, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.cached != nil {
		return *p.cached, nil
	}

	ns, err := p.clientset.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		logWarn(p.log, "fingerprint: get kube-system namespace: %v", err)
		return identity{}, fmt.Errorf("get kube-system namespace: %w", err)
	}

	// Half an identity would be shared: without the UID by every cluster, without the
	// namespace by every hub of one cluster.
	if ns.UID == "" || p.namespace == "" {
		logWarn(p.log, "fingerprint: no identity: kube-system UID %q, hub namespace %q", ns.UID, p.namespace)
		return identity{}, ErrNoIdentity
	}

	id, err := buildIdentity(string(ns.UID)+"/"+p.namespace, p.log)
	if err != nil {
		return identity{}, err
	}
	cached := id
	p.cached = &cached
	return id, nil
}

// Get returns the hub's identity in the HWID-XXXX-…-XXXX form that support and
// the FE already display.
func (p *ClusterProvider) Get(ctx context.Context) (string, error) {
	v, err := p.GetVector(ctx)
	if err != nil {
		return "", err
	}
	return v.DisplayID(), nil
}
