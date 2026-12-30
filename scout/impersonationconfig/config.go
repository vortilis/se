// Package impersonationconfig holds the settings of impersonation on the
// hub's clusters: the prefix put
// before every group the hub impersonates, and whose groups a user's list
// informers read with. The hub installs the caller credential built over them and its
// license on ClusterManager (caller_credential.go) and gives the same one to
// the server access registry (review_backend.go) and kubectl access; the
// token-identity switch goes to the registry too.
package impersonationconfig

import (
	"fmt"
	"os"
	"strings"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/identity"
)

// DefaultGroupPrefix is the default GroupPrefix.
const DefaultGroupPrefix = "vorpilot:"

// Config is impersonation's settings.
type Config struct {
	// GroupPrefix is prepended to every group the hub impersonates on a
	// cluster. Empty means no prefix.
	// ENV: SCOUT_IMPERSONATE_GROUP_PREFIX (set but empty = no prefix)
	GroupPrefix string

	// TokenIdentity: a user's list informers read with every group of the
	// token instead of the groups RBAC names — for clusters whose
	// list rights do not come from RBAC alone (an authorization webhook
	// denying by group, rights by user name outside RBAC). One informer per
	// user then.
	// ENV: SCOUT_INFORMER_IDENTITY (relevant | token; default relevant)
	TokenIdentity bool
}

// Default returns the default settings.
func Default() *Config {
	return &Config{GroupPrefix: DefaultGroupPrefix}
}

// Load reads the settings from env. It is lenient: a prefix in the
// Kubernetes-reserved namespace falls back to the default, and an informer
// identity that is neither "relevant" nor "token" means relevant, with a
// warning on stderr.
func Load(env config.EnvSource) *Config {
	c := Default()
	// Set but empty means no prefix, so the variable is looked up rather than
	// read with a default. A prefix in the reserved namespace would turn every
	// group into a built-in one (system:masters, ...).
	if v, ok := env("SCOUT_IMPERSONATE_GROUP_PREFIX"); ok {
		c.GroupPrefix = strings.TrimSpace(v)
	}
	if strings.HasPrefix(c.GroupPrefix, identity.KubernetesReservedPrefix) {
		c.GroupPrefix = DefaultGroupPrefix
	}
	raw, _ := env("SCOUT_INFORMER_IDENTITY")
	if mode := strings.ToLower(strings.TrimSpace(raw)); mode != "" {
		c.TokenIdentity = mode == "token"
		if mode != "token" && mode != "relevant" {
			fmt.Fprintf(os.Stderr, "[CONFIG WARNING] SCOUT_INFORMER_IDENTITY=%q is neither \"relevant\" nor \"token\"; using relevant\n", mode)
		}
	}
	return c
}
