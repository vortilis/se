// config.go is the setting of the hub's own chart sources: whether admins may
// let a source of the list reach internal addresses (allowInternal). Off by
// default: such a source makes Scout send requests into the cluster's and the
// network's own addresses, which only whoever controls the hub chart's values
// could allow before the Admins area could add sources. With it off a source
// already saved with allowInternal is used without it. Cloud metadata
// addresses stay refused either way (the core's chart client).
//
// The main Scout reads it in Prepare from the process environment, strictly:
// a malformed value stops the process. The Admins area shows it
// (admin_vars.go).
package helmsources

import "vortilis.com/vorpilot/internal/config"

// EnvAllowInternal is the setting's variable (the chart's
// scout.helmSourcesAdmin.allowInternal).
const EnvAllowInternal = "SCOUT_HELM_ADMIN_ALLOW_INTERNAL"

// Config is the list's setting.
type Config struct {
	// AllowInternal: admins may set allowInternal on the list's sources.
	AllowInternal bool
}

// LoadConfig strictly reads the setting from env.
func LoadConfig(env config.EnvSource) (Config, error) {
	allow, err := env.Bool(EnvAllowInternal, false)
	if err != nil {
		return Config{}, err
	}
	return Config{AllowInternal: allow}, nil
}
