// rpcpolicy_test.go pins the methods that pass without a license and without
// session enforcement: one more name here opens a method to a blocked user, so
// it is added in both places on purpose.
package rpcpolicy

import (
	"maps"
	"slices"
	"testing"
)

func TestAlwaysAllowed_IsExactlyThisList(t *testing.T) {
	want := []string{
		"/scout.v1.LicenseService/GetStatus",
		"/scout.v1.MetaService/SyncDiagnostics",
		"/scout.v1.SystemService/GetConfig",
		"/scout.v1.SystemService/GetVersion",
	}
	if got := slices.Sorted(maps.Keys(alwaysAllowed)); !slices.Equal(got, want) {
		t.Fatalf("always allowed = %v, want %v", got, want)
	}
	for _, method := range want {
		if !IsAlwaysAllowed(method) {
			t.Errorf("%s is listed and refused", method)
		}
	}
	if IsAlwaysAllowed("/scout.v1.LicenseService/Deactivate") {
		t.Error("a method that changes the license passes")
	}
}
