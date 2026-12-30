// types_test.go tests license type definitions: which plans a hub takes, the default
// path of the license file and the provider's wire string.
package licensing

import (
	"strings"
	"testing"
)

func TestIsPlanCompatibleWithMode(t *testing.T) {
	for plan, want := range map[Plan]bool{
		PlanServerStd:  true,
		PlanServerPro:  true,
		PlanServerBeta: true, // the free key
		PlanNone:       false,
		"another":      false, // a plan this hub does not take
	} {
		if got := IsPlanCompatibleWithMode(plan, ModeStandalone); got != want {
			t.Errorf("IsPlanCompatibleWithMode(%q) = %v, want %v", plan, got, want)
		}
	}
	if IsPlanCompatibleWithMode(PlanServerStd, "unknown") {
		t.Error("an unknown mode takes no plan")
	}
}

func TestDefaultLicenseFilePath(t *testing.T) {
	path := DefaultLicenseFilePath()
	if path == "" {
		t.Fatal("DefaultLicenseFilePath() returned empty string")
	}
	if !strings.Contains(path, "vorp") || !strings.Contains(path, "license.polar") {
		t.Errorf("DefaultLicenseFilePath() = %q, want path containing 'vorp/license.polar'", path)
	}
}

func TestProviderConstants(t *testing.T) {
	if ProviderPlatform != "polar" {
		t.Errorf("ProviderPlatform = %q, want %q", ProviderPlatform, "polar")
	}
}
