// proxy.go is the kube-proxy handler: /kube/<cid>/<path> → the cluster's
// Kubernetes API, as the token's user, with the user's RBAC.
//
// Order of a request (each step refuses before the next runs):
//
//  1. the URL names a cluster (path.go);
//  2. exactly one "Authorization: Bearer vpt_…" — no token in the query —
//     whose secret matches a stored token;
//  3. the user name is not a reserved one, and an administrator keeps the
//     user out neither by a block nor, for a few minutes, by freeing their
//     seat — 403 with a Warning, administrators included;
//  4. the token's expiries and the user's lease (lease.go) — a lease to
//     renew is 401 with a Warning naming the renewal page, a user whose
//     UserGroups object turned kubectl off is 403 with a Warning;
//  5. no Impersonate-* header from the client (kubectl --as), in either
//     spelling (Impersonate_User too, see headerKey) — 403;
//  6. the caller's identity (the grant's group snapshot) in the context, and
//     the license: ImpersonationFor must answer, or the request would leave
//     with the ServiceAccount's own permissions — 503;
//  7. visibility AND the kubectl rule (visibility.KubectlDecide) — 404;
//  8. the cluster's cached transport (the visibility gate runs again inside);
//  9. registration with the stream registry and the limits — 429;
//  10. httputil.ReverseProxy with Rewrite: the client's Authorization and
//     Proxy-Authorization, cookies, Forwarded, Impersonate-*, X-Remote-*,
//     X-Forwarded-* and X-Auth-Request-* (in either spelling) never reach the
//     cluster, nor a bearer token in the WebSocket subprotocol; the
//     impersonation is set from step 6 and checked again on the wire.
//
// A 401 from the cluster means the hub's own credential was refused; it is
// answered 502, never passed on as "your token is wrong". A redirect is answered
// 502 too: a client follows it with the hub token, which is good for every
// cluster of its user, so a cluster would choose where that token goes.
package kubeaccess

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// RenewPath is the hub page that renews a user's lease (a light page of the
// frontend that only calls RenewLease).
const RenewPath = "/kubectl-renew.html"

// recheckTimeout bounds one registry re-check (a cache-miss read at most).
const recheckTimeout = 5 * time.Second

// errClusterRejected marks a 401 from the cluster (the hub's credential).
var errClusterRejected = errors.New("cluster rejected the hub's credential")

// errClusterRedirected marks a redirect answered by the cluster.
var errClusterRedirected = errors.New("cluster answered with a redirect")

// ClusterAccess is what the proxy asks of the clusters (Clusters over the
// ClusterManager).
type ClusterAccess interface {
	configSource
	AccessKey(clusterID string) (visibility.Key, bool)
	ImpersonationFor(ctx context.Context) (rest.ImpersonationConfig, bool)
}

// PolicySource gives the current visibility snapshot.
type PolicySource interface {
	Snapshot() *visibility.Snapshot
}

// ProxyOptions parameterize the handler.
type ProxyOptions struct {
	Store    *Store
	Clusters ClusterAccess
	Policy   PolicySource
	// IsAdmin decides the admin flag of a group set (the OIDC admin groups).
	IsAdmin            func(groups []string) bool
	TrustedProxyHops   int
	Limits             RegistryLimits
	TransportCacheSize int
	Logger             *logpkg.Logger
	// DiagnosticLogInterval is the least time between two log lines of one
	// token's (or one client's) refusals for one reason (refusals.go).
	DiagnosticLogInterval time.Duration
	// Setup serves /kube/-/ (setup.go); nil answers 404 there.
	Setup *SetupOptions
}

// Proxy is the kube-proxy handler. Safe for concurrent use.
type Proxy struct {
	opts       ProxyOptions
	transports *transportCache
	registry   *streamRegistry
	refusalLog *LogThrottle
	now        func() time.Time
	// membersGroup shares one member listing between concurrent /kube/-/kubeconfig requests.
	membersGroup singleflight.Group
}

// NewProxy builds the handler and registers its stream registry with the
// store.
func NewProxy(opts ProxyOptions) (*Proxy, error) {
	if opts.Store == nil || opts.Clusters == nil || opts.Policy == nil || opts.IsAdmin == nil {
		return nil, fmt.Errorf("kube-proxy needs a store, clusters, a policy and an admin check")
	}
	transports, err := newTransportCache(opts.Clusters, opts.TransportCacheSize)
	if err != nil {
		return nil, err
	}
	p := &Proxy{opts: opts, transports: transports, refusalLog: NewLogThrottle(opts.DiagnosticLogInterval), now: time.Now}
	p.registry = newStreamRegistry(p.recheck, opts.Limits)
	opts.Store.AddListener(p.registry)
	return p, nil
}

// PolicyChanged re-checks every open request (visibility or kubectl policy,
// license state).
func (p *Proxy) PolicyChanged() { p.registry.recheckAll() }

// InvalidateCluster drops a cluster's cached transport (agent credential
// rotation or removal).
func (p *Proxy) InvalidateCluster(clusterID string) { p.transports.invalidate(clusterID) }

// admission is a request that passed steps 1-7.
type admission struct {
	path        kubePath
	rawToken    string
	token       Token
	groups      []string
	groupsHash  string
	deadline    time.Time
	ctx         context.Context
	impersonate rest.ImpersonationConfig
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, SetupPathPrefix) {
		p.serveSetup(w, r)
		return
	}
	start := p.now()
	recorder := &statusRecorder{ResponseWriter: w}
	var user, clusterID string
	// A refusal is logged by noteRefusal (throttled) instead of the request log.
	var refused *refusal
	defer func() {
		if refused != nil {
			p.noteRefusal(r, *refused, clusterID)
			return
		}
		p.logRequest(user, clusterID, r, recorder.status(), p.now().Sub(start))
	}()
	refuse := func(answer refusal) {
		refused = &answer
		writeStatus(recorder, answer.code, answer.message, answer.warning)
	}

	admitted, refusedAt := p.admit(r)
	if admitted == nil {
		clusterID = refusedAt.clusterID
		refuse(refusedAt)
		return
	}
	user, clusterID = admitted.token.User, admitted.path.clusterID
	known := func(answer refusal) refusal {
		answer.user, answer.tokenID = user, admitted.token.ID
		return answer
	}

	// Register before anything slow (the transport may need an access
	// credential read for an agent): from here on every token, grant, policy
	// or license event re-checks this request. One synchronous re-check then
	// covers an event that came between the checks above and the
	// registration, which no listener would replay.
	ctx, cancel := context.WithCancel(admitted.ctx)
	defer cancel()
	info := streamInfo{TokenID: admitted.token.ID, User: user, ClusterID: clusterID, GroupsHash: admitted.groupsHash}
	release, err := p.registry.admit(info, isLongLived(r), admitted.deadline, cancel)
	if err != nil {
		refuse(known(newRefusal(RefusedTooMany, http.StatusTooManyRequests, msgTooMany)))
		return
	}
	defer release()
	if allowed, _ := p.recheck(info); !allowed {
		refuse(known(newRefusal(RefusedAccessChanged, http.StatusServiceUnavailable, msgAccessChanged)))
		return
	}

	entry, err := p.transports.get(ctx, clusterID)
	if err != nil {
		code, message := clusterErrorStatus(err)
		writeStatus(recorder, code, message, false)
		return
	}
	target, err := targetURL(entry.server, admitted.path, r.URL.RawQuery)
	if err != nil {
		writeStatus(recorder, http.StatusNotFound, msgNotFound, false)
		return
	}
	ctx = withWireExpectation(ctx, wireExpectation{
		user:      admitted.impersonate.UserName,
		groups:    admitted.impersonate.Groups,
		tokenAuth: entry.credential == CredentialToken,
		hubToken:  admitted.rawToken,
	})
	p.opts.Store.TouchLastUsed(admitted.token, p.clientIP(r), r.UserAgent(), p.now())

	roundTripper := entry.regular
	if isUpgrade(r) {
		roundTripper = entry.upgrade
	}
	proxy := &httputil.ReverseProxy{
		Rewrite:        func(pr *httputil.ProxyRequest) { rewrite(pr, target, admitted.impersonate) },
		Transport:      roundTripper,
		ModifyResponse: checkClusterResponse,
		ErrorHandler: func(w http.ResponseWriter, out *http.Request, err error) {
			if r.Context().Err() != nil {
				recorder.code = statusClientGone
				return
			}
			p.proxyError(w, out, err)
		},
	}
	proxy.ServeHTTP(recorder, r.WithContext(ctx))
}

// refusal is an answer written instead of proxying, with what the log and
// the metric need (refusals.go).
type refusal struct {
	code    int
	message string
	// warning repeats message as a Warning header: kubectl drops the message
	// of a 401 but prints every warning, and client-go's discovery replaces it
	// with a generic text too.
	warning bool
	reason  string
	// user and tokenID: the token was recognized (its secret matched).
	user, tokenID string
	// clusterID: the cluster the URL names, when it parsed.
	clusterID string
	// leaseEnd: when the lease of a lease_expired refusal ended; zero when the
	// user never had one or it was reset.
	leaseEnd time.Time
}

// newRefusal is an answer for reason; every 401 carries its warning.
func newRefusal(reason string, code int, message string) refusal {
	return refusal{code: code, message: message, warning: code == http.StatusUnauthorized, reason: reason}
}

// admit runs steps 1-7; a nil admission comes with the answer to write.
func (p *Proxy) admit(r *http.Request) (*admission, refusal) {
	path, err := parseKubePath(r.URL.EscapedPath())
	if err != nil {
		return nil, newRefusal(RefusedBadPath, http.StatusNotFound, msgNotFound)
	}
	admitted, refused := p.authenticate(r)
	if admitted == nil {
		refused.clusterID = path.clusterID
		return nil, refused
	}
	admitted.path = path
	if refused := p.authorize(r, admitted); refused.code != 0 {
		refused.user, refused.tokenID, refused.clusterID = admitted.token.User, admitted.token.ID, path.clusterID
		return nil, refused
	}
	return admitted, refusal{}
}

// authenticate runs steps 2-4: the token, the user name, the expiries.
func (p *Proxy) authenticate(r *http.Request) (*admission, refusal) {
	rawToken, ok := bearerToken(r)
	if !ok {
		return nil, newRefusal(RefusedNoToken, http.StatusUnauthorized, msgUnauthorized)
	}
	id, secret, _ := ParseToken(rawToken)
	token, found, err := p.opts.Store.Token(r.Context(), id)
	if err != nil {
		return nil, newRefusal(RefusedPolicyNotLoaded, http.StatusServiceUnavailable, msgPolicyNotLoaded)
	}
	// An unknown id and a wrong secret get the same answer, and neither names
	// the token in the log: a guessed id must not be confirmed.
	if !found || !SecretMatches(secret, token.TokenHash) {
		return nil, newRefusal(RefusedUnknownToken, http.StatusUnauthorized, msgUnauthorized)
	}
	known := func(answer refusal) refusal {
		answer.user, answer.tokenID = token.User, token.ID
		return answer
	}
	if reservedUser(token.User) {
		return nil, known(newRefusal(RefusedReservedUser, http.StatusForbidden, msgReservedUser))
	}
	snapshot := p.opts.Policy.Snapshot()
	if refused, out := keptOut(snapshot, token.User, p.now()); out {
		return nil, known(refused)
	}
	settings, err := snapshot.Kubectl()
	if err != nil {
		return nil, known(newRefusal(RefusedPolicyNotLoaded, http.StatusServiceUnavailable, msgPolicyNotLoaded))
	}
	grant, err := p.opts.Store.Grant(r.Context(), token.User)
	if err != nil {
		return nil, known(newRefusal(RefusedPolicyNotLoaded, http.StatusServiceUnavailable, msgPolicyNotLoaded))
	}
	verdict := Evaluate(token, grant, p.opts.Store.UserLastUsed(token.User), settings, p.now())
	switch verdict.Reason {
	case ReasonNone:
	case ReasonLeaseExpired:
		refused := known(newRefusal(RefusedLeaseExpired, http.StatusUnauthorized, fmt.Sprintf(msgLeaseExpiredFmt, token.User, renewURL(r))))
		if end, ok := leaseEnd(grant, settings); ok {
			refused.leaseEnd = end
		}
		return nil, refused
	case ReasonIdle:
		return nil, known(newRefusal(RefusedIdle, http.StatusUnauthorized, idleMessage(settings.Idle())))
	case ReasonDisabled:
		refused := known(newRefusal(RefusedDisabled, http.StatusForbidden, msgDisabled))
		refused.warning = true
		return nil, refused
	default:
		return nil, known(newRefusal(RefusedExpired, http.StatusUnauthorized, msgExpired))
	}
	return &admission{
		rawToken: rawToken, token: token, groups: append([]string{}, grant.Groups...),
		groupsHash: grant.GroupsHash, deadline: verdict.Deadline,
	}, refusal{}
}

// keptOut is the refusal of a user an administrator keeps out; out is false for
// anyone else. The lease is ended too, but only the policy is certain to say so:
// ending it is a second write that may fail.
func keptOut(snapshot *visibility.Snapshot, user string, now time.Time) (refused refusal, out bool) {
	if snapshot.Blocked(user) {
		refused = newRefusal(RefusedBlocked, http.StatusForbidden, msgBlocked)
	} else if hold := snapshot.Hold(user, now); hold > 0 {
		refused = newRefusal(RefusedSeatFreed, http.StatusForbidden, fmt.Sprintf(msgSeatFreedFmt, int((hold+time.Minute-1)/time.Minute)))
	} else {
		return refusal{}, false
	}
	refused.warning = true
	return refused, true
}

// authorize runs steps 5-7: no client impersonation, the license through
// ImpersonationFor, visibility AND the kubectl rule. It fills the identity
// context and the impersonation of admitted.
func (p *Proxy) authorize(r *http.Request, admitted *admission) refusal {
	if hasImpersonationHeader(r.Header) {
		refused := newRefusal(RefusedImpersonation, http.StatusForbidden, msgImpersonate)
		refused.warning = true
		return refused
	}
	admitted.ctx = identity.ContextWithIdentity(identity.ContextWithoutIdentity(r.Context()), admitted.token.User, admitted.groups)
	impersonate, ok := p.opts.Clusters.ImpersonationFor(admitted.ctx)
	if !ok || impersonate.UserName != admitted.token.User {
		return newRefusal(RefusedNoLicense, http.StatusServiceUnavailable, msgNoLicense)
	}
	admitted.impersonate = impersonate
	key, member := p.opts.Clusters.AccessKey(admitted.path.clusterID)
	if !member {
		return newRefusal(RefusedNotVisible, http.StatusNotFound, msgNotFound)
	}
	identity := visibility.Identity{Admin: p.opts.IsAdmin(admitted.groups), Groups: admitted.groups}
	switch visibility.KubectlDecide(identity, p.opts.Policy.Snapshot(), key) {
	case visibility.OutcomeVisible:
		return refusal{}
	case visibility.OutcomeNotLoaded:
		return newRefusal(RefusedPolicyNotLoaded, http.StatusServiceUnavailable, msgPolicyNotLoaded)
	default:
		return newRefusal(RefusedNotVisible, http.StatusNotFound, msgNotFound)
	}
}

// recheck is the registry's re-decision of an open request.
func (p *Proxy) recheck(info streamInfo) (bool, time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), recheckTimeout)
	defer cancel()
	token, found, err := p.opts.Store.Token(ctx, info.TokenID)
	if err != nil || !found || token.User != info.User {
		return false, time.Time{}
	}
	snapshot := p.opts.Policy.Snapshot()
	if _, out := keptOut(snapshot, token.User, p.now()); out {
		return false, time.Time{}
	}
	settings, err := snapshot.Kubectl()
	if err != nil {
		return false, time.Time{}
	}
	grant, err := p.opts.Store.Grant(ctx, token.User)
	if err != nil || grant == nil || grant.GroupsHash != info.GroupsHash {
		return false, time.Time{}
	}
	verdict := Evaluate(token, grant, p.opts.Store.UserLastUsed(token.User), settings, p.now())
	if !verdict.Allowed() {
		return false, time.Time{}
	}
	groups := append([]string{}, grant.Groups...)
	identityCtx := identity.ContextWithIdentity(identity.ContextWithoutIdentity(ctx), token.User, groups)
	if _, ok := p.opts.Clusters.ImpersonationFor(identityCtx); !ok {
		return false, time.Time{}
	}
	key, member := p.opts.Clusters.AccessKey(info.ClusterID)
	if !member || !visibility.KubectlDecide(visibility.Identity{Admin: p.opts.IsAdmin(groups), Groups: groups}, snapshot, key).Visible() {
		return false, time.Time{}
	}
	return true, verdict.Deadline
}

// rewrite builds the outgoing request: target URL, no client credentials or
// forwarding headers, the caller's impersonation.
func rewrite(pr *httputil.ProxyRequest, target *url.URL, impersonate rest.ImpersonationConfig) {
	pr.Out.URL = target
	pr.Out.Host = ""
	header := pr.Out.Header
	for name := range header {
		key := headerKey(name)
		switch {
		case key == "Authorization", key == "Proxy-Authorization", key == "Cookie", key == "Forwarded",
			strings.HasPrefix(key, "Impersonate-"), strings.HasPrefix(key, "X-Remote-"),
			strings.HasPrefix(key, "X-Forwarded-"), strings.HasPrefix(key, "X-Auth-Request-"),
			// The subprotocol header in another spelling: only the canonical
			// one is a subprotocol, and stripBearerSubprotocol reads that one.
			key == "Sec-Websocket-Protocol" && name != key:
			// delete, not Del: Del canonicalizes the name and would miss a key
			// stored in another form (X_Remote_User).
			delete(header, name)
		}
	}
	stripBearerSubprotocol(header)
	header.Set("Impersonate-User", impersonate.UserName)
	for _, group := range impersonate.Groups {
		header.Add("Impersonate-Group", group)
	}
}

// statusClientGone is what the request log shows for a client that left before
// an answer.
const statusClientGone = 499

// proxyError answers a failed proxied request whose client still waits. One the
// registry cancelled (revocation, expiry, a change of the policy) before the
// cluster answered may or may not have been carried out: without an answer here
// net/http would send 200, and a deletion would look done.
func (p *Proxy) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
		writeStatus(w, http.StatusServiceUnavailable, msgInterrupted, false)
		return
	}
	if errors.Is(err, errClusterRejected) {
		writeStatus(w, http.StatusBadGateway, msgClusterRejected, false)
		return
	}
	if errors.Is(err, errClusterRedirected) {
		if p.opts.Logger != nil {
			p.opts.Logger.TypedWarnf(logpkg.LogTypeAuth, "kubectl access: refused a redirect the cluster answered to %s", r.URL.Path)
		}
		writeStatus(w, http.StatusBadGateway, msgClusterRedirected, false)
		return
	}
	if errors.Is(err, errGuardRefused) && p.opts.Logger != nil {
		p.opts.Logger.TypedErrorf(logpkg.LogTypeAuth, "kubectl access: the wire guard refused a request to %s", r.URL.Path)
	}
	code, message := clusterErrorStatus(err)
	writeStatus(w, code, message, false)
}

// checkClusterResponse refuses the answers of a cluster that must not reach the
// client: a 401 (errClusterRejected) and every redirect (errClusterRedirected),
// wherever it points — to another cluster of this hub as much as to another
// host. A 304 is no redirect, it answers a conditional request; but it passes
// without a Location, since curl -L follows one there too.
func checkClusterResponse(resp *http.Response) error {
	switch {
	case resp.StatusCode == http.StatusNotModified:
		resp.Header.Del("Location")
	case resp.StatusCode == http.StatusUnauthorized:
		return errClusterRejected
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return errClusterRedirected
	}
	return nil
}

// bearerToken returns the request's kubectl token: exactly one
// Authorization header with a well-formed vpt_ bearer, and no token in the
// query.
func bearerToken(r *http.Request) (string, bool) {
	query := r.URL.Query()
	if query.Has("access_token") || query.Has("token") {
		return "", false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	token, found := strings.CutPrefix(values[0], "Bearer ")
	if !found {
		return "", false
	}
	if _, _, ok := ParseToken(token); !ok {
		return "", false
	}
	return token, true
}

func hasImpersonationHeader(header http.Header) bool {
	for name := range header {
		if strings.HasPrefix(headerKey(name), "Impersonate-") {
			return true
		}
	}
	return false
}

// headerKey is a header name as a server that reads "_" and "-" alike would
// take it: Impersonate_User is Impersonate-User. Every check of the headers a
// client sent, and of what leaves for the cluster, compares this form, so an
// underscore spelling neither slips past the refusal and the stripping nor
// turns into the hub's impersonation behind a proxy that rewrites it.
func headerKey(name string) string {
	return http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-"))
}

// stripBearerSubprotocol drops the WebSocket subprotocol client-go may use to
// carry a bearer token (base64url.bearer.authorization.k8s.io.<token>).
func stripBearerSubprotocol(header http.Header) {
	values := header.Values("Sec-Websocket-Protocol")
	if len(values) == 0 {
		return
	}
	var kept []string
	for _, value := range values {
		for _, protocol := range strings.Split(value, ",") {
			protocol = strings.TrimSpace(protocol)
			if protocol != "" && !strings.HasPrefix(protocol, "base64url.bearer.authorization.k8s.io.") {
				kept = append(kept, protocol)
			}
		}
	}
	header.Del("Sec-Websocket-Protocol")
	if len(kept) > 0 {
		header.Set("Sec-Websocket-Protocol", strings.Join(kept, ", "))
	}
}

// reservedUser refuses the names the guard refuses for the UI: the Kubernetes
// system: namespace, the users Scout impersonates for itself, and a name with
// spaces around it, which would reach the cluster as the name without them.
func reservedUser(user string) bool {
	return strings.HasPrefix(user, identity.KubernetesReservedPrefix) || syntheticusers.Is(user) ||
		user != strings.TrimSpace(user)
}

// clientIP is the address our edge recorded: of the X-Forwarded-For entries the
// one the outermost trusted hop added (TrustedProxyHops from the right end; what
// is left of it the client could write itself), else the peer address.
func (p *Proxy) clientIP(r *http.Request) string {
	var entries []string
	for _, value := range r.Header.Values("X-Forwarded-For") {
		for _, entry := range strings.Split(value, ",") {
			if entry = strings.TrimSpace(entry); entry != "" {
				entries = append(entries, entry)
			}
		}
	}
	hops := p.opts.TrustedProxyHops
	if hops > 0 && len(entries) >= hops {
		if ip := net.ParseIP(entries[len(entries)-hops]); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

// renewURL is the renewal page on the host the client called.
func renewURL(r *http.Request) string {
	return "https://" + r.Host + RenewPath
}

func (p *Proxy) logRequest(user, clusterID string, r *http.Request, status int, duration time.Duration) {
	if p.opts.Logger == nil {
		return
	}
	// The query is never logged: it carries exec commands. The path is quoted:
	// it is the client's, and a line break in it would start a line of its own.
	p.opts.Logger.TypedInfof(logpkg.LogTypeAuth, "kubectl: user=%q cluster=%q %s %q -> %d in %s",
		user, clusterID, r.Method, r.URL.Path, status, duration.Round(time.Millisecond))
}

// statusRecorder records the status code; Unwrap lets ReverseProxy reach the
// underlying writer's Flush and Hijack.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.code == 0 {
		s.code = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(body []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(body)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusRecorder) status() int {
	if s.code == 0 {
		return http.StatusSwitchingProtocols
	}
	return s.code
}
