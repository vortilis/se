// transport.go caches the kube-proxy's cluster transports. Building one per
// request would open a new TCP + TLS connection for every call — through an
// agent tunnel, each holding a tunnel stream for the idle timeout — so a
// single kubectl run would spend dozens of the tunnel's streams. One entry
// per cluster holds two transports over the cluster's base config (which has
// no impersonation: the proxy stamps it per request):
//
//   - an HTTP/2-capable one for ordinary requests;
//   - an HTTP/1.1-only one for upgrades: Go's HTTP/2 transport refuses an
//     Upgrade request other than websocket, and SPDY (kubectl exec, cp,
//     attach, port-forward before WebSocket, and any fallback to an old API
//     server) is exactly that.
//
// Both are guardTransport → client-go auth wrappers → net/http, so the guard
// sees the final headers. The cache is bounded; an agent cluster's entry is
// dropped when its access credential is invalidated (rotation, revocation)
// and its idle connections closed. A direct cluster's entry lives as long as
// the pod: its kubeconfig is written once at start (a change restarts the
// role), so neither its token nor its client certificate can change under it.
//
// The visibility gate and the credential classification run for every
// caller; the base config — a kubeconfig read for a direct cluster, an access
// credential snapshot for an agent — is built only on a miss. A miss records
// the cluster's invalidation epoch first and does not cache what it built if
// an invalidation came in meanwhile: a transport over a rotated agent
// credential would otherwise stay cached and fail every request until the
// next invalidation.
package kubeaccess

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/kubernetes"
)

const (
	dialTimeout         = 30 * time.Second
	dialKeepAlive       = 30 * time.Second
	tlsHandshakeTimeout = 10 * time.Second
	idleConnTimeout     = 90 * time.Second
	maxIdlePerHost      = 16
)

// clusterTransport is one cached cluster.
type clusterTransport struct {
	server     *url.URL
	credential Credential
	agent      bool
	regular    http.RoundTripper
	upgrade    http.RoundTripper
	closers    []*http.Transport
}

// closeIdle releases the pooled connections of an evicted agent transport.
func (c *clusterTransport) closeIdle() {
	if !c.agent {
		return
	}
	for _, t := range c.closers {
		t.CloseIdleConnections()
	}
}

// configSource is the surface the cache uses (Clusters): the visibility gate
// and the classification for every caller, the base config on a miss.
type configSource interface {
	CheckAccess(ctx context.Context, clusterID string) error
	KubeAccessCredentialOf(clusterID string) (Credential, bool)
	KubeAccessBaseConfig(ctx context.Context, clusterID string) (*rest.Config, Credential, error)
}

// transportCache is bounded and safe for concurrent use.
type transportCache struct {
	source configSource
	mu     sync.Mutex
	cache  *lru.Cache[string, *clusterTransport]
	// epochs counts invalidations per cluster (bounded by the clusters the
	// hub knows).
	epochs map[string]uint64
}

func newTransportCache(source configSource, size int) (*transportCache, error) {
	cache, err := lru.NewWithEvict(size, func(_ string, entry *clusterTransport) { entry.closeIdle() })
	if err != nil {
		return nil, err
	}
	return &transportCache{source: source, cache: cache, epochs: map[string]uint64{}}, nil
}

// get returns clusterID's transports for the caller in ctx. The visibility
// gate and the classification run on every call; a cached transport is
// returned without building a config.
func (c *transportCache) get(ctx context.Context, clusterID string) (*clusterTransport, error) {
	if err := c.source.CheckAccess(ctx, clusterID); err != nil {
		return nil, err
	}
	credential, known := c.source.KubeAccessCredentialOf(clusterID)
	switch {
	case !known:
		return nil, kubernetes.NewClusterNotFoundError(clusterID)
	case credential == CredentialUnsupported:
		return nil, ErrUnsupportedCredential
	}
	c.mu.Lock()
	if entry, ok := c.cache.Get(clusterID); ok && entry.credential == credential {
		c.mu.Unlock()
		return entry, nil
	}
	epoch := c.epochs[clusterID]
	c.mu.Unlock()

	config, credential, err := c.source.KubeAccessBaseConfig(ctx, clusterID)
	if err != nil {
		return nil, err
	}
	entry, err := buildClusterTransport(config, credential, agentconfig.IsAgentClusterKey(clusterID) && config.Dial != nil)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epochs[clusterID] == epoch {
		c.cache.Add(clusterID, entry)
	}
	return entry, nil
}

// invalidate drops clusterID's entry (agent credential rotation or removal)
// and makes a build that started before it uncacheable.
func (c *transportCache) invalidate(clusterID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epochs[clusterID]++
	c.cache.Remove(clusterID)
}

func buildClusterTransport(config *rest.Config, credential Credential, agent bool) (*clusterTransport, error) {
	server, err := url.Parse(config.Host)
	if err != nil || server.Scheme == "" || server.Host == "" {
		return nil, fmt.Errorf("cluster server %q is not a URL", config.Host)
	}
	tlsConfig, err := rest.TLSConfigFor(config)
	if err != nil {
		return nil, fmt.Errorf("cluster TLS config: %w", err)
	}
	regular := newNetTransport(config, tlsConfig, true)
	upgrade := newNetTransport(config, tlsConfig, false)
	regularRT, err := rest.HTTPWrappersForConfig(config, guardTransport{next: regular})
	if err != nil {
		return nil, fmt.Errorf("cluster transport: %w", err)
	}
	upgradeRT, err := rest.HTTPWrappersForConfig(config, guardTransport{next: upgrade})
	if err != nil {
		return nil, fmt.Errorf("cluster upgrade transport: %w", err)
	}
	return &clusterTransport{
		server:     server,
		credential: credential,
		agent:      agent,
		regular:    regularRT,
		upgrade:    upgradeRT,
		closers:    []*http.Transport{regular, upgrade},
	}, nil
}

// newNetTransport is the net/http transport of a cluster; http2 false pins
// HTTP/1.1 (ALPN and the TLSNextProto map both).
func newNetTransport(config *rest.Config, tlsConfig *tls.Config, http2 bool) *http.Transport {
	dial := config.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: dialTimeout, KeepAlive: dialKeepAlive}).DialContext
	}
	proxy := config.Proxy
	if proxy == nil {
		proxy = http.ProxyFromEnvironment // client-go's default for a config without one
	}
	netTransport := &http.Transport{
		Proxy:               proxy,
		DialContext:         dial,
		TLSHandshakeTimeout: tlsHandshakeTimeout,
		IdleConnTimeout:     idleConnTimeout,
		MaxIdleConnsPerHost: maxIdlePerHost,
		ForceAttemptHTTP2:   http2,
	}
	if tlsConfig != nil {
		clone := tlsConfig.Clone()
		if !http2 {
			clone.NextProtos = []string{"http/1.1"}
		}
		netTransport.TLSClientConfig = clone
	}
	if !http2 {
		netTransport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return netTransport
}
