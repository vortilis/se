// caller_credential.go is how a VorPilot Server process acts as the caller of a
// request on a cluster (kubernetes.CallerCredential):
// it impersonates the verified caller of the
// request while the license is active, with every group under the configured
// prefix and reserved system: names dropped, so an IdP group can never become
// system:masters whatever the mapping.
//
// One decision (caller) answers all four consumers, so none can disagree with
// the others: the core's per-request configs (ForCaller) and informer keys
// (CallerKey), the server access registry's scope identity (CallerIdentity,
// review_backend.go) and kubectl access, which stamps requests itself
// (ImpersonationFor). The core asks ForCaller and CallerKey only in a
// standalone deployment and for a context with a user; the other two are
// asked by this extension's own parts, which run in standalone processes only.
package impersonationconfig

import (
	"context"
	"strings"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// CallerCredential is kubernetes.CallerCredential over the license and the
// group prefix.
type CallerCredential struct {
	// active reports whether the license is in force now (nil = never):
	// entitlement is "active", never "has a plan".
	active func() bool
	prefix string
	log    *logpkg.Logger // nil: no debug log of what was applied
}

var _ kubernetes.CallerCredential = (*CallerCredential)(nil)

// NewCallerCredential returns the credential of a process whose license
// reports itself with active (nil: no license, Scout acts as nobody), with
// settings c (nil: the default prefix) and log (nil: none).
func NewCallerCredential(active func() bool, c *Config, log *logpkg.Logger) *CallerCredential {
	prefix := Default().GroupPrefix
	if c != nil {
		prefix = c.GroupPrefix
	}
	return &CallerCredential{active: active, prefix: prefix, log: log}
}

// caller is THE decision: the verified user and groups of ctx (the groups as
// the token has them) while the license is active; ok is false without a user
// or an active license.
func (c *CallerCredential) caller(ctx context.Context) (user string, groups []string, ok bool) {
	if c == nil || c.active == nil || !c.active() {
		return "", nil, false
	}
	user = identity.UserFromContext(ctx)
	if user == "" {
		return "", nil, false
	}
	return user, identity.GroupsFromContext(ctx), true
}

// Groups maps groups to the names sent to the API server: each under the
// prefix, then every name in the reserved system: namespace or with spaces
// around it dropped: HTTP/1.1 sends a header value without those spaces, so
// the cluster would see another group than the hub. A new slice (the context's
// groups are shared), nil for none; a pure function of its input for the life
// of the process, as informers are keyed by the groups before it.
func (c *CallerCredential) Groups(groups []string) []string {
	mapped, _ := c.mapGroups(groups)
	return mapped
}

// mapGroups is Groups with the number of names dropped.
func (c *CallerCredential) mapGroups(groups []string) (mapped []string, dropped int) {
	if len(groups) == 0 {
		return nil, 0
	}
	prefix := ""
	if c != nil {
		prefix = c.prefix
	}
	mapped = make([]string, 0, len(groups))
	for _, group := range groups {
		name := prefix + group
		if name != strings.TrimSpace(name) || strings.HasPrefix(name, identity.KubernetesReservedPrefix) {
			dropped++
			continue
		}
		mapped = append(mapped, name)
	}
	return mapped, dropped
}

// key is the informer key of a caller's groups: their hash, as the token has
// them (before the mapping), so the keys stay what they were.
func key(groups []string) string { return groupshash.Hash(groups) }

// ForCaller implements kubernetes.CallerCredential: Impersonate replaced as a
// whole by the caller and its mapped groups — whatever the config carried
// (a kubeconfig `as:`, its UID or extras) does not reach the caller's request.
func (c *CallerCredential) ForCaller(ctx context.Context, cfg *rest.Config) string {
	user, groups, ok := c.caller(ctx)
	if !ok {
		return ""
	}
	mapped, dropped := c.mapGroups(groups)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: mapped}
	if c.log != nil {
		c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
			"user": user, "groups_count": len(mapped), "groups_dropped": dropped,
		}).Debug("Applied the caller credential to rest.Config")
	}
	return key(groups)
}

// CallerKey implements kubernetes.CallerCredential: the key ForCaller returns.
func (c *CallerCredential) CallerKey(ctx context.Context) string {
	_, groups, ok := c.caller(ctx)
	if !ok {
		return ""
	}
	return key(groups)
}

// ImpersonationFor is the impersonation ForCaller applies, for kubectl access,
// which stamps its own cached transport per request: ok is false whenever
// ForCaller would act as nobody, and the proxy must then refuse rather than
// send the request as Scout.
func (c *CallerCredential) ImpersonationFor(ctx context.Context) (rest.ImpersonationConfig, bool) {
	user, groups, ok := c.caller(ctx)
	if !ok {
		return rest.ImpersonationConfig{}, false
	}
	return rest.ImpersonationConfig{UserName: user, Groups: c.Groups(groups)}, true
}

// CallerIdentity is the caller's scope identity for the server access
// registry: the informer key, the groups as the token has them and the user;
// ok is false whenever ForCaller would act as nobody.
func (c *CallerCredential) CallerIdentity(ctx context.Context) (string, []string, string, bool) {
	user, groups, ok := c.caller(ctx)
	if !ok {
		return "", nil, "", false
	}
	return key(groups), groups, user, true
}
