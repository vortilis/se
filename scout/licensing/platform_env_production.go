//go:build !vorpilot_staging

// platform_env_production.go selects the production license platform at compile
// time, the default of a build: its address and the public key of its signatures.
// platform_env_staging.go is the staging mirror, by the same tag pair as buildtier.
// The open core talks to no platform.
package licensing

import _ "embed"

// The key the production platform's certificates are verified with. A build knows the
// key of its own platform only: what another one signs is no license to it.
//
//go:embed keys/polar_public.pem
var platformPublicPEM []byte

// PlatformURL is the licensing platform's base URL baked into this build — the
// /license/* surface, to which the client appends /validate, /free-key, etc.
// Compile-time constant, no runtime override.
const PlatformURL = "https://api.vortilis.com/license"

// SiteURL is the website the production platform links to.
const SiteURL = "https://vortilis.com/"
