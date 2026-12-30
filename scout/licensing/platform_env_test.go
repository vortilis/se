// platform_env_test.go verifies that the license platform and the website compiled in
// are the ones of the active tier: buildtier.Tier and the addresses are chosen by the same tag, each in
// its own pair of files, and must not drift apart. Which tier a build gets is
// buildtier's own test.
package licensing

import (
	"testing"

	"vortilis.com/vorpilot/internal/enterprise/buildtier"
)

func TestPlatformAndSiteAreTheTiers(t *testing.T) {
	want := map[string][2]string{
		"production": {"https://api.vortilis.com/license", "https://vortilis.com/"},
		"staging":    {"https://api-staging.vortilis.com/license", "https://staging.vortilis.com/"},
	}[buildtier.Tier]
	if got := [2]string{PlatformURL, SiteURL}; got != want {
		t.Errorf("platform and site = %q, want %q for the %s tier", got, want, buildtier.Tier)
	}
}
