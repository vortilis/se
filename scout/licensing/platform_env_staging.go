//go:build vorpilot_staging

// platform_env_staging.go selects the staging license platform at compile time
// (`-tags vorpilot_staging`), its address and the public key of its signatures;
// without the tag platform_env_production.go is used.
package licensing

import _ "embed"

// The key the staging platform's certificates are verified with.
//
//go:embed keys/polar_public_staging.pem
var platformPublicPEM []byte

// PlatformURL is the licensing platform's base URL baked into this build
// (staging) — the /license/* surface, to which the client appends /validate,
// /free-key, etc. Compile-time constant, no runtime override.
const PlatformURL = "https://api-staging.vortilis.com/license"

// SiteURL is the website the staging platform links to.
const SiteURL = "https://staging.vortilis.com/"
