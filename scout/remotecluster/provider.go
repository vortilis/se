// Package remotecluster builds Kubernetes rest.Config values for explicit
// agent-connected cluster IDs from private rotating access credentials.
package remotecluster

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"

	"k8s.io/client-go/rest"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/kubernetes"
)

var ErrTunnelDialerUnavailable = errors.New("remote cluster tunnel dialer is unavailable")

// AccessCredentialResolver is the secret-bearing cache seam used by the
// provider. BeginRequest admits a client of the current version or of a routine
// predecessor with the current token. Refresh is exact-version and
// never replays the failed request.
type AccessCredentialResolver interface {
	Resolve(context.Context, string) (registry.CachedAccessCredential, error)
	BeginRequest(string, registry.AccessCredentialVersion, uint64) (registry.AccessGrant, error)
	Refresh(string, registry.AccessCredentialVersion) bool
	SetInvalidationHandler(registry.AccessCredentialInvalidationFunc)
}

// TunnelAuthorizer is the token-free admission the tunnel dialer asks before it
// opens a tunnel (registry.AccessCredentialCache.AuthorizeTunnel): the current
// version and generation for a client of the current version or of a routine
// predecessor. It must be a pure read: the dialer calls it under its own lock.
type TunnelAuthorizer interface {
	AuthorizeTunnel(string, registry.AccessCredentialVersion, uint64) (registry.AccessCredentialVersion, uint64, error)
}

// ContextDialer is the context-bound transport returned for one exact access
// credential version.
type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// TunnelDialerResolver owns bounded gateway dialers and closes exact stale
// versions when the access cache invalidates them.
type TunnelDialerResolver interface {
	ResolveDialer(context.Context, registry.CachedAccessCredential, kubernetes.RemoteRestConfigProfile) (ContextDialer, error)
	Invalidate(registry.AccessCredentialInvalidation)
	Close() error
}

// Provider is both the ClusterManager source boundary and the bridge from
// credential invalidation to owned tunnel dialers.
type Provider struct {
	access  AccessCredentialResolver
	dialers TunnelDialerResolver

	invalidationMu sync.RWMutex
	onInvalidate   registry.AccessCredentialInvalidationFunc

	closeOnce sync.Once
	closeErr  error
}

// NewProvider wires access invalidation before the provider is published to
// ClusterManager. A nil dialer resolver keeps the incomplete feature fail closed.
func NewProvider(access AccessCredentialResolver, dialers TunnelDialerResolver) (*Provider, error) {
	if access == nil {
		return nil, fmt.Errorf("access credential resolver is required")
	}
	if dialers == nil {
		dialers = unavailableTunnelDialerResolver{}
	}
	provider := &Provider{access: access, dialers: dialers}
	// The dialer admits tunnels through the same cache as requests.
	if binder, ok := dialers.(interface{ Bind(TunnelAuthorizer) }); ok {
		if authorizer, ok := access.(TunnelAuthorizer); ok {
			binder.Bind(authorizer)
		}
	}
	access.SetInvalidationHandler(provider.handleInvalidation)
	if availability, ok := access.(interface{ SetAvailabilityHandler(func(string)) }); ok {
		availability.SetAvailabilityHandler(provider.handleAvailability)
	}
	return provider, nil
}

// SetInvalidationHandler attaches the replica-local client/session lifecycle
// consumer. Dialer fencing always runs first, even if no consumer is attached.
// App clears this handler before stopping its pools.
func (p *Provider) SetInvalidationHandler(handler registry.AccessCredentialInvalidationFunc) {
	p.invalidationMu.Lock()
	p.onInvalidate = handler
	p.invalidationMu.Unlock()
}

func (p *Provider) handleInvalidation(event registry.AccessCredentialInvalidation) {
	p.dialers.Invalidate(event)
	p.forwardLifecycle(event)
}

func (p *Provider) handleAvailability(clusterID string) {
	p.forwardLifecycle(registry.AccessCredentialInvalidation{ClusterID: clusterID, Reason: "credential-available"})
}

func (p *Provider) forwardLifecycle(event registry.AccessCredentialInvalidation) {
	p.invalidationMu.RLock()
	handler := p.onInvalidate
	p.invalidationMu.RUnlock()
	if handler != nil {
		handler(event)
	}
}

// OwnsRemoteCluster reports the agent key shape: the core asks it which keys
// are remote, and knows no key format itself. Membership is not checked here
// (the catalog's rule; ResolveRemoteRestConfig fails for an unknown agent).
func (p *Provider) OwnsRemoteCluster(clusterID string) bool {
	return agentconfig.IsAgentClusterKey(clusterID)
}

// ResolveRemoteRestConfig handles only stable remote IDs. ClusterManager checks
// direct contexts first, so an existing kubeconfig context named rc-* still wins.
func (p *Provider) ResolveRemoteRestConfig(ctx context.Context, clusterID string, profile kubernetes.RemoteRestConfigProfile) (*rest.Config, bool, error) {
	if !p.OwnsRemoteCluster(clusterID) {
		return nil, false, nil
	}
	snapshot, err := p.access.Resolve(ctx, clusterID)
	if errors.Is(err, registry.ErrClusterNotRegistered) {
		// No such agent cluster: exactly the core's missing-cluster error, the
		// text a hidden cluster's refusal carries too, so neither the rest
		// config nor the type resolution tells "absent" from "hidden".
		return nil, true, kubernetes.NewClusterNotFoundError(clusterID)
	}
	if err != nil {
		return nil, true, err
	}
	dialer, err := p.dialers.ResolveDialer(ctx, snapshot, profile)
	if err != nil {
		return nil, true, err
	}
	credential := snapshot.Credential
	if credential == nil {
		return nil, true, registry.ErrAccessCredentialUnavailable
	}
	// The route host only names the cluster in the request URL: the tunnel
	// dialer routes by cluster ID, and the agent connects to its own
	// Kubernetes API, whatever the address. TLS still verifies the API's
	// certificate against TLSServerName.
	target := net.JoinHostPort(credential.GetRouteHost(), strconv.Itoa(int(credential.GetApiPort())))
	config := &rest.Config{
		Host: "https://" + target,
		// Never a proxy: HTTPS_PROXY is for the hub's way out, and the tunnel
		// takes no other address than the route host. A function rather than nil
		// keeps this per-call Dial-bearing transport out of client-go's unbounded
		// global TLS cache.
		Proxy: func(*http.Request) (*url.URL, error) { return nil, nil },
		TLSClientConfig: rest.TLSClientConfig{
			CAData:     append([]byte(nil), credential.GetCaBundlePem()...),
			ServerName: credential.GetTlsServerName(),
		},
		Dial: dialer.DialContext,
	}
	config.WrapTransport = func(base http.RoundTripper) http.RoundTripper {
		return &accessBearerRoundTripper{
			base: base, access: p.access, clusterID: clusterID,
			version: snapshot.Version(), generation: snapshot.AuthorizationGeneration,
		}
	}
	return config, true, nil
}

// Close releases resolver-owned dialers. Access cache shutdown is owned by App.
func (p *Provider) Close() error {
	p.closeOnce.Do(func() {
		p.closeErr = p.dialers.Close()
	})
	return p.closeErr
}

type unavailableTunnelDialerResolver struct{}

func (unavailableTunnelDialerResolver) ResolveDialer(context.Context, registry.CachedAccessCredential, kubernetes.RemoteRestConfigProfile) (ContextDialer, error) {
	return nil, ErrTunnelDialerUnavailable
}

func (unavailableTunnelDialerResolver) Invalidate(registry.AccessCredentialInvalidation) {}
func (unavailableTunnelDialerResolver) Close() error                                     { return nil }

// accessBearerRoundTripper admits each request against the cache and sends the
// token of the grant — the current one, also for a client built before a
// routine renewal — so it keeps no token of its own.
type accessBearerRoundTripper struct {
	base       http.RoundTripper
	access     AccessCredentialResolver
	clusterID  string
	version    registry.AccessCredentialVersion
	generation uint64
}

func (r *accessBearerRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	grant, err := r.access.BeginRequest(r.clusterID, r.version, r.generation)
	if err != nil {
		if request.Body != nil {
			_ = request.Body.Close()
		}
		return nil, err
	}
	defer grant.Finish()
	clone := request.Clone(request.Context())
	ours := clone.Header.Get("Authorization") == ""
	if ours {
		clone.Header.Set("Authorization", "Bearer "+grant.Token)
	}
	response, err := r.base.RoundTrip(clone)
	// Only a 401 to our own token says anything about the credential: the
	// version poisoned is the one whose token went out.
	if ours && err == nil && response != nil && response.StatusCode == http.StatusUnauthorized {
		r.access.Refresh(r.clusterID, grant.Version)
	}
	return response, err
}

var _ kubernetes.RemoteRestConfigProvider = (*Provider)(nil)
