// policy_test.go covers RuntimePolicy over its license Entitlement:
// scout-pf forwards only where the hub's license interceptor would let it — the
// license grants port-forward and the deployment is not blocked — so a missing
// entitlement and a blocked hub never forward; MaxUsers
// and change callbacks come from the entitlement. The same rule over the real
// license Resolver is tested with the app's license adapter.
package pfauthority

import (
	"testing"
	"time"
)

// fakeEntitlement is an Entitlement with fixed answers.
type fakeEntitlement struct {
	allowed, blocked bool
	maxUsers         int
	callbacks        []func()
}

func (f *fakeEntitlement) PortForwardAllowed() bool { return f.allowed }
func (f *fakeEntitlement) Blocked() bool            { return f.blocked }
func (f *fakeEntitlement) MaxUsers() int            { return f.maxUsers }
func (f *fakeEntitlement) OnChange(fn func())       { f.callbacks = append(f.callbacks, fn) }

func TestRuntimePolicy_DeploymentAllowed(t *testing.T) {
	cases := []struct {
		name string
		p    *RuntimePolicy
		want bool
	}{
		{"nil policy", nil, false},
		{"no entitlement", NewRuntimePolicy(nil, nil, time.Minute), false},
		{"license without port-forward", NewRuntimePolicy(&fakeEntitlement{}, nil, time.Minute), false},
		{"blocked hub", NewRuntimePolicy(&fakeEntitlement{allowed: true, blocked: true}, nil, time.Minute), false},
		{"licensed hub", NewRuntimePolicy(&fakeEntitlement{allowed: true}, nil, time.Minute), true},
	}
	for _, c := range cases {
		if got := c.p.DeploymentAllowed(); got != c.want {
			t.Errorf("%s: DeploymentAllowed = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRuntimePolicy_SeatsAndChangesComeFromTheEntitlement(t *testing.T) {
	entitlement := &fakeEntitlement{maxUsers: 7}
	policy := NewRuntimePolicy(entitlement, nil, time.Minute)
	if got := policy.MaxUsers(); got != 7 {
		t.Fatalf("MaxUsers = %d, want 7", got)
	}
	fired := false
	policy.OnDeploymentChange(func() { fired = true })
	if len(entitlement.callbacks) != 1 {
		t.Fatalf("OnChange registrations = %d, want 1", len(entitlement.callbacks))
	}
	entitlement.callbacks[0]()
	if !fired {
		t.Fatal("a license change must reach OnDeploymentChange")
	}
	if got := NewRuntimePolicy(nil, nil, time.Minute).MaxUsers(); got != 0 {
		t.Fatalf("no entitlement: MaxUsers = %d, want 0", got)
	}
}
