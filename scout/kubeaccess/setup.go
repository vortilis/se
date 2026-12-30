// setup.go serves /kube/-/ on the kube-proxy role: the kubeconfig
// of a token's user, and the one-command setup scripts.
//
//   - GET /kube/-/kubeconfig — "Authorization: Bearer vpt_…", the same token,
//     user and expiry checks as the proxy (steps 2-4 of proxy.go); the answer
//     is the kubeconfig the user may have now (kubeconfig.go). A lease to renew
//     is 401 with the renewal page, an unknown or revoked token 401: the
//     script tells them apart by the Warning header. Fetching the file is not
//     a use of the token: "Last used" in Settings would show
//     a token just downloaded, never used by kubectl, as a working one.
//   - DELETE /kube/-/token — "Authorization: Bearer vpt_…": deletes that very
//     token. A setup run makes a new token every time and
//     revokes the earlier run's with it, which is no longer on the machine.
//     The secret is the whole authority: its holder can use the token, so
//     deleting it gives them nothing more. Only the secret is checked, not the
//     expiries: a token past them still counts against the user's limit until
//     the hub's GC. An unknown id and a wrong secret get the same 401.
//   - GET /kube/-/setup.sh, /kube/-/setup.ps1 — the scripts with the hub's
//     address filled in. Unauthenticated: they carry nothing but the address.
//
// "-" is never a cluster segment: a one-character segment is not valid
// base64url of a cluster id. The hub's address is the request's Host, which
// must be a plain host[:port] — a Host that is not lands neither in a script
// nor in a kubeconfig.
package kubeaccess

import (
	"context"
	_ "embed"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// SetupPathPrefix is the prefix of the setup endpoints.
const SetupPathPrefix = PathPrefix + "-/"

// hubPlaceholder is replaced by the hub's address in the scripts.
const hubPlaceholder = "__VORPILOT_HUB__"

// msgRevokeUnavailable answers a revocation the hub could not carry out now.
const msgRevokeUnavailable = "the token could not be revoked right now; try again shortly"

// membersTimeout bounds listing the members for one kubeconfig.
const membersTimeout = 10 * time.Second

// UserHeader names the user a served kubeconfig acts as.
const UserHeader = "X-Vorpilot-User"

// NamePrefixHeader carries the prefix every entry name of a served kubeconfig
// starts with (the policy's kubectl context prefix, possibly empty). The setup
// scripts replace an entry of the same name only under a non-empty prefix: then
// it is this hub's, from an earlier run or a file merged by hand; without a
// prefix it may be the user's own.
const NamePrefixHeader = "X-Vorpilot-Name-Prefix"

//go:embed setup/setup.sh
var setupShell string

//go:embed setup/setup.ps1
var setupPowerShell string

// MemberLister lists the catalog members with their published names
// (catalog.ResolveMembers over the hub's kubeconfig and the agent registry).
type MemberLister func(ctx context.Context) ([]*pbv1.Cluster, error)

// SetupOptions turn on /kube/-/; nil leaves it answering 404.
type SetupOptions struct {
	Members     MemberLister
	Credentials CredentialClassifier
	// CABundle is the PEM CA of a privately signed hub edge, empty otherwise.
	CABundle string
}

// hostPattern is a plain host or [IPv6] with an optional port.
var hostPattern = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)

// hubOrigin is the hub's address as the client reached it, if its Host is a
// plain host[:port].
func hubOrigin(r *http.Request) (string, bool) {
	if !hostPattern.MatchString(r.Host) {
		return "", false
	}
	return "https://" + r.Host, true
}

func (p *Proxy) serveSetup(w http.ResponseWriter, r *http.Request) {
	start := p.now()
	recorder := &statusRecorder{ResponseWriter: w}
	defer func() { p.logRequest("", "", r, recorder.status(), p.now().Sub(start)) }()
	p.serveSetupPath(recorder, r)
}

func (p *Proxy) serveSetupPath(w http.ResponseWriter, r *http.Request) {
	if p.opts.Setup == nil {
		writeStatus(w, http.StatusNotFound, msgNotFound, false)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, SetupPathPrefix)
	if path == "token" {
		p.serveRevoke(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeStatus(w, http.StatusMethodNotAllowed, "only GET is served here", false)
		return
	}
	origin, ok := hubOrigin(r)
	if !ok {
		writeStatus(w, http.StatusBadRequest, "the request names no valid host", false)
		return
	}
	switch path {
	case "kubeconfig":
		p.serveKubeconfig(w, r, origin)
	case "setup.sh":
		serveScript(w, setupShell, origin)
	case "setup.ps1":
		serveScript(w, setupPowerShell, origin)
	default:
		writeStatus(w, http.StatusNotFound, msgNotFound, false)
	}
}

func serveScript(w http.ResponseWriter, script, origin string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(strings.ReplaceAll(script, hubPlaceholder, origin)))
}

func (p *Proxy) serveKubeconfig(w http.ResponseWriter, r *http.Request, origin string) {
	admitted, refused := p.authenticate(r)
	if admitted == nil {
		p.noteRefusal(r, refused, "")
		writeStatus(w, refused.code, refused.message, refused.warning)
		return
	}
	// The proxy's license gate (step 6): a file that cannot be used now is
	// refused with the same reason.
	identityCtx := identity.ContextWithIdentity(identity.ContextWithoutIdentity(r.Context()), admitted.token.User, admitted.groups)
	if _, ok := p.opts.Clusters.ImpersonationFor(identityCtx); !ok {
		writeStatus(w, http.StatusServiceUnavailable, msgNoLicense, false)
		return
	}
	snapshot := p.opts.Policy.Snapshot()
	settings, err := snapshot.Kubectl()
	if err != nil {
		writeStatus(w, http.StatusServiceUnavailable, msgPolicyNotLoaded, false)
		return
	}
	members, err := p.listMembers(r.Context())
	if err != nil {
		p.logError("kubectl: listing clusters for %s failed: %v", admitted.token.User, err)
		writeStatus(w, http.StatusServiceUnavailable, "the cluster list is not available right now; try again shortly", false)
		return
	}
	identity := visibility.Identity{Admin: p.opts.IsAdmin(admitted.groups), Groups: admitted.groups}
	clusters, _ := SelectKubeconfigClusters(members, identity, snapshot, p.opts.Setup.Credentials)
	raw, _, err := BuildKubeconfig(KubeconfigInput{
		Origin: origin, Clusters: clusters, CABundle: p.opts.Setup.CABundle,
		Prefix: settings.ContextPrefix, Token: admitted.rawToken,
	})
	if err != nil {
		p.logError("kubectl: rendering the kubeconfig of %s failed: %v", admitted.token.User, err)
		writeStatus(w, http.StatusInternalServerError, "the kubeconfig could not be built", false)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Cache-Control", "no-store")
	// Whom the file acts as: the script prints it, so a user who approved a
	// link someone else opened would see the stranger's name.
	w.Header().Set(UserHeader, admitted.token.User)
	w.Header().Set(NamePrefixHeader, settings.ContextPrefix)
	_, _ = w.Write(raw)
}

// serveRevoke deletes the token the request carries (see the file comment).
func (p *Proxy) serveRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		writeStatus(w, http.StatusMethodNotAllowed, "only DELETE is served here", false)
		return
	}
	rawToken, ok := bearerToken(r)
	if !ok {
		p.refuseRevoke(w, r, newRefusal(RefusedNoToken, http.StatusUnauthorized, msgUnauthorized))
		return
	}
	id, secret, _ := ParseToken(rawToken)
	token, found, err := p.opts.Store.Token(r.Context(), id)
	if err != nil {
		writeStatus(w, http.StatusServiceUnavailable, msgRevokeUnavailable, false)
		return
	}
	// As in authenticate: a guessed id is never confirmed.
	if !found || !SecretMatches(secret, token.TokenHash) {
		p.refuseRevoke(w, r, newRefusal(RefusedUnknownToken, http.StatusUnauthorized, msgUnauthorized))
		return
	}
	if err := p.opts.Store.DeleteToken(r.Context(), token.ID); err != nil {
		if errors.Is(err, ErrTokenNotFound) {
			// Revoked in between: the same answer as for a token already gone.
			p.refuseRevoke(w, r, newRefusal(RefusedUnknownToken, http.StatusUnauthorized, msgUnauthorized))
			return
		}
		p.logError("kubectl access: revoking token %s of %s failed: %v", token.ID, token.User, err)
		writeStatus(w, http.StatusServiceUnavailable, msgRevokeUnavailable, false)
		return
	}
	if p.opts.Logger != nil {
		p.opts.Logger.TypedInfof(logpkg.LogTypeAuth, "kubectl access: token %s of %s revoked by its holder", token.ID, token.User)
	}
	w.WriteHeader(http.StatusNoContent)
}

// refuseRevoke counts and answers a refused revocation like a refused request.
func (p *Proxy) refuseRevoke(w http.ResponseWriter, r *http.Request, refused refusal) {
	p.noteRefusal(r, refused, "")
	writeStatus(w, refused.code, refused.message, false)
}

// listMembers shares one registry walk between concurrent kubeconfig
// requests: the gateway is not listed once per waiting script.
func (p *Proxy) listMembers(ctx context.Context) ([]*pbv1.Cluster, error) {
	result, err, _ := p.membersGroup.Do("members", func() (any, error) {
		// Detached from the first caller: its cancellation must not fail the
		// others that joined the walk.
		walkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), membersTimeout)
		defer cancel()
		return p.opts.Setup.Members(walkCtx)
	})
	if err != nil {
		return nil, err
	}
	return result.([]*pbv1.Cluster), nil
}

func (p *Proxy) logError(format string, args ...any) {
	if p.opts.Logger != nil {
		p.opts.Logger.TypedErrorf(logpkg.LogTypeAuth, format, args...)
	}
}
