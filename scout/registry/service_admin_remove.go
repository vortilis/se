// service_admin_remove.go serves RemoveAgentRegistration over the private mTLS
// registry API: the end of an agent cluster's lifecycle after an
// individual revoke. The store refuses anything but a REVOKED registration,
// loses to a concurrent recovery, and blocks the removed installation from
// enrolling again; the catalog then sees the deletion and every viewer's
// cluster list drops the cluster.
package registry

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// WithRegistrationRemover enables RemoveAgentRegistration.
func WithRegistrationRemover(remover RegistrationRemover) ServiceOption {
	return func(service *Service) error {
		if remover == nil {
			return fmt.Errorf("registration remover is required")
		}
		service.remover = remover
		return nil
	}
}

// RemoveAgentRegistration deletes a revoked registration for good.
func (s *Service) RemoveAgentRegistration(ctx context.Context, request *controlv1.RemoveAgentRegistrationRequest) (*controlv1.RemoveAgentRegistrationResponse, error) {
	if s.remover == nil {
		return nil, status.Error(codes.Unimplemented, "agent lifecycle management is disabled")
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	err := s.remover.RemoveRevokedRegistration(ctx, request.GetClusterId())
	switch {
	case errors.Is(err, ErrRemovalMarkUnconfirmed):
		// The registration is gone; the mark set before the delete normally
		// still holds, but nothing will re-check it: an operator should.
		s.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"cluster_id": request.GetClusterId(), "error": err.Error(),
		}).Error("Agent registration removed; the removed-installation mark was not re-confirmed")
		err = nil
	case errors.Is(err, ErrRemovalCleanupIncomplete):
		// The registration is gone; leftover recovery tokens authorize nothing
		// and the periodic token cleanup deletes them.
		s.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"cluster_id": request.GetClusterId(), "error": err.Error(),
		}).Warn("Agent registration removed; recovery token cleanup deferred")
		err = nil
	}
	if err != nil {
		return nil, registryStatusError(err)
	}
	return &controlv1.RemoveAgentRegistrationResponse{}, nil
}
