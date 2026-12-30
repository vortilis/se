// service_display_name.go serves SetRegistrationDisplayName over the private
// mTLS registry API: the hub's rename of an agent cluster.
// The store keeps the override beside the agent's own name
// (kubernetes_display_name.go); the catalog sees the registration change and
// publishes the new name.
package registry

import (
	"context"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// DisplayNames writes the hub's override of an agent cluster's name
// (kubernetes_display_name.go). The agent's own name is written by the tunnel
// gateway, not through this API.
type DisplayNames interface {
	SetDisplayNameOverride(ctx context.Context, clusterID, name string) (Registration, error)
}

// WithDisplayNames enables SetRegistrationDisplayName.
func WithDisplayNames(names DisplayNames) ServiceOption {
	return func(service *Service) error {
		if names == nil {
			return fmt.Errorf("display names are required")
		}
		service.displayNames = names
		return nil
	}
}

// SetRegistrationDisplayName sets or clears the hub's override of a
// registration's display name.
func (s *Service) SetRegistrationDisplayName(ctx context.Context, request *controlv1.SetRegistrationDisplayNameRequest) (*controlv1.SetRegistrationDisplayNameResponse, error) {
	if s.displayNames == nil {
		return nil, status.Error(codes.Unimplemented, "agent enrollment is not enabled")
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	registration, err := s.displayNames.SetDisplayNameOverride(ctx, request.GetClusterId(), request.GetDisplayName())
	if err != nil {
		return nil, registryStatusError(err)
	}
	return &controlv1.SetRegistrationDisplayNameResponse{Registration: registrationToProto(registration)}, nil
}
