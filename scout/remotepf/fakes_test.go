// fakes_test.go provides function-backed doubles of the data-plane contract
// (contract.go) for this package's white-box tests.
package remotepf

import (
	"context"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// FakeAuthorityClient is a function-backed PortForwardAuthority test double.
type FakeAuthorityClient struct {
	AdmitFunc   func(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error)
	TouchFunc   func(context.Context, *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error)
	ReleaseFunc func(context.Context, *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error)
}

// AdmitPortForward delegates to AdmitFunc.
func (f *FakeAuthorityClient) AdmitPortForward(ctx context.Context, req *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
	return f.AdmitFunc(ctx, req)
}

// TouchPortForwards delegates to TouchFunc.
func (f *FakeAuthorityClient) TouchPortForwards(ctx context.Context, req *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	return f.TouchFunc(ctx, req)
}

// ReleasePortForward delegates to ReleaseFunc; without one it succeeds.
func (f *FakeAuthorityClient) ReleasePortForward(ctx context.Context, req *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error) {
	if f.ReleaseFunc == nil {
		return &controlv1.ReleasePortForwardResponse{}, nil
	}
	return f.ReleaseFunc(ctx, req)
}

// FakePolicyCache is a function-backed PolicyCache test double.
type FakePolicyCache struct {
	CheckNewFunc           func(context.Context, NewOperationCheck) error
	ValidateAndPublishFunc func(context.Context, NewOperationCheck, func() error, func() error) error
}

// CheckNew delegates to CheckNewFunc; without one it allows.
func (f *FakePolicyCache) CheckNew(ctx context.Context, check NewOperationCheck) error {
	if f.CheckNewFunc == nil {
		return nil
	}
	return f.CheckNewFunc(ctx, check)
}

// ValidateAndPublish delegates to ValidateAndPublishFunc; without one it
// checks, validates and publishes in order.
func (f *FakePolicyCache) ValidateAndPublish(ctx context.Context, check NewOperationCheck, validate, publish func() error) error {
	if f.ValidateAndPublishFunc != nil {
		return f.ValidateAndPublishFunc(ctx, check, validate, publish)
	}
	if err := f.CheckNew(ctx, check); err != nil {
		return err
	}
	if validate != nil {
		if err := validate(); err != nil {
			return err
		}
	}
	return publish()
}

var (
	_ PortForwardAuthority = (*FakeAuthorityClient)(nil)
	_ PolicyCache          = (*FakePolicyCache)(nil)
)
