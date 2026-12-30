// service_display_name_test.go pins SetRegistrationDisplayName on the private
// registry API: Unimplemented without enrollment, cluster_id required, the
// stored registration returned, and store errors mapped to their status.
package registry

import (
	"context"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type fakeDisplayNames struct {
	clusterID, name string
	err             error
}

func (f *fakeDisplayNames) SetDisplayNameOverride(_ context.Context, clusterID, name string) (Registration, error) {
	f.clusterID, f.name = clusterID, name
	if f.err != nil {
		return Registration{}, f.err
	}
	registration := testRegistration(clusterID, "7")
	registration.DisplayName, registration.AgentDisplayName, registration.DisplayNameOverridden = name, "spoke", name != ""
	return registration, nil
}

func TestService_SetRegistrationDisplayName(t *testing.T) {
	ctx := context.Background()
	without := newTestRegistryServiceWithLimitsAndOptions(t, &scriptedStore{}, 16, 1024*1024)
	if _, err := without.SetRegistrationDisplayName(ctx, &controlv1.SetRegistrationDisplayNameRequest{ClusterId: "rc-1"}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("without enrollment: status = %s", status.Code(err))
	}

	names := &fakeDisplayNames{}
	service := newTestRegistryServiceWithLimitsAndOptions(t, &scriptedStore{}, 16, 1024*1024, WithDisplayNames(names))
	if _, err := service.SetRegistrationDisplayName(ctx, &controlv1.SetRegistrationDisplayNameRequest{DisplayName: "x"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("no cluster_id: status = %s", status.Code(err))
	}
	response, err := service.SetRegistrationDisplayName(ctx, &controlv1.SetRegistrationDisplayNameRequest{ClusterId: "rc-1", DisplayName: "prod-east"})
	if err != nil {
		t.Fatal(err)
	}
	registration := response.GetRegistration()
	if names.clusterID != "rc-1" || names.name != "prod-east" || registration.GetDisplayName() != "prod-east" ||
		registration.GetAgentDisplayName() != "spoke" || !registration.GetDisplayNameOverridden() {
		t.Fatalf("forwarded %q %q, registration = %v", names.clusterID, names.name, registration)
	}

	for _, tc := range []struct {
		err  error
		want codes.Code
	}{
		{fmt.Errorf("%w: too long", ErrInvalidRegistrationInput), codes.InvalidArgument},
		{apierrors.NewNotFound(schema.GroupResource{Resource: "remoteclusterregistrations"}, "rc-1"), codes.NotFound},
	} {
		names.err = tc.err
		if _, err := service.SetRegistrationDisplayName(ctx, &controlv1.SetRegistrationDisplayNameRequest{ClusterId: "rc-1", DisplayName: "x"}); status.Code(err) != tc.want {
			t.Fatalf("%v: status = %s, want %s", tc.err, status.Code(err), tc.want)
		}
	}
	if err := WithDisplayNames(nil)(service); err == nil {
		t.Fatal("WithDisplayNames(nil) was accepted")
	}
}
