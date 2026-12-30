// tier_test.go verifies which tier a build gets: production without a tag. A run
// under a tag names the tier it expects in EXPECT_TIER, so a tag that does nothing
// (misspelled here or by the caller) fails instead of passing as the default.
package buildtier

import (
	"os"
	"testing"
)

func TestTier(t *testing.T) {
	want := os.Getenv("EXPECT_TIER")
	if want == "" {
		want = "production"
	}
	if Tier != want {
		t.Fatalf("Tier = %q, want %q", Tier, want)
	}
}
