// license_policy_test.go covers the deployment block over the real license
// Resolver: a hub is never blocked by its
// license, a process without licensing is, and a nil resolver
// gives no policy.
package hub

import (
	"testing"

	"vortilis.com/vorpilot/internal/enterprise/licensing"
)

// Losing the license leaves the hub on the free seats: nothing is blocked and no
// open stream is torn down.
func TestLicenseDeploymentPolicy_LosingTheLicenseBlocksNothing(t *testing.T) {
	mgr := licensing.NewManagerForTest(licensing.PlanServerStd)
	resolver := licensing.NewResolver(mgr, licensing.ModeStandalone, nil)
	policy := newLicenseDeploymentPolicy(resolver, quietLogger(t))
	torn, changed := false, false
	policy.OnBlocked(func() { torn = true })
	resolver.OnStateChange(func(_, _ licensing.LicenseState) { changed = true })

	mgr.ForceStateWithMessage(mgr.Data(), licensing.StateInvalid, "refused")

	if !changed || torn || policy.Blocked() {
		t.Fatalf("changed %v, streams torn %v, blocked %v; want only the change", changed, torn, policy.Blocked())
	}
}

func TestLicenseDeploymentPolicy_BlocksAProcessWithoutLicensing(t *testing.T) {
	if !newLicenseDeploymentPolicy(licensing.NewResolver(nil, licensing.ModeStandalone, nil), quietLogger(t)).Blocked() {
		t.Fatal("a standalone process built without licensing must be blocked")
	}
}

func TestNewLicenseDeploymentPolicy_NilResolverIsNoPolicy(t *testing.T) {
	if newLicenseDeploymentPolicy(nil, nil) != nil {
		t.Fatal("a nil resolver must give no policy, not a typed nil")
	}
}
