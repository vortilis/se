// cluster_visibility_default.go serves SetDefaultClusterVisibility:
// the policy of every cluster without an entry of its own,
// and with it, when asked, the kubectl default — one write of the document
// (visibility.Store.SetDefault says why). The checks run in the order of
// cluster_visibility.go.
package rpc

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// SetDefaultClusterVisibility sets or resets the hub-wide default. Every call
// that reaches a deployment with a backend is audited, refusals included.
func (s *ClusterVisibilityService) SetDefaultClusterVisibility(ctx context.Context, request *sescoutv1.SetDefaultClusterVisibilityRequest) (*sescoutv1.SetDefaultClusterVisibilityResponse, error) {
	backend, err := s.requireBackend()
	if err != nil {
		return nil, err
	}
	response, err := s.setDefault(ctx, backend, request)
	s.auditSetDefault(ctx, request, response, err)
	return response, err
}

func (s *ClusterVisibilityService) setDefault(ctx context.Context, backend *clusterVisibilityBackend, request *sescoutv1.SetDefaultClusterVisibilityRequest) (*sescoutv1.SetDefaultClusterVisibilityResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	change, err := defaultChangeFromProto(request)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := backend.view(); err != nil {
		return nil, err
	}
	revision, err := backend.store.SetDefault(ctx, change, request.GetExpectedRevision())
	if err != nil {
		return nil, visibilityWriteStatus(err)
	}
	// Built from what was written, as SetClusterVisibility's row is.
	return &sescoutv1.SetDefaultClusterVisibilityResponse{Revision: revision, DefaultPolicy: defaultToProto(change.Policy, nil)}, nil
}

func defaultChangeFromProto(request *sescoutv1.SetDefaultClusterVisibilityRequest) (visibility.DefaultChange, error) {
	var change visibility.DefaultChange
	if request.GetResetToBuiltIn() == (request.GetPolicy() != nil) {
		return change, errors.New("exactly one of policy and reset_to_built_in is required")
	}
	if requested := request.GetPolicy(); requested != nil {
		policy, err := policyFromProto(requested)
		if err != nil {
			return change, err
		}
		if err := policy.Validate(); err != nil {
			return change, err
		}
		change.Policy = &policy
	}
	if requested := request.GetKubectlRule(); requested != nil {
		rule, err := ruleFromProto(requested)
		if err != nil {
			return change, err
		}
		change.Kubectl = &rule
	}
	return change, nil
}

// defaultToProto renders the stored default (Snapshot.Default).
func defaultToProto(policy *visibility.Policy, err error) *sescoutv1.ClusterVisibilityDefault {
	out := &sescoutv1.ClusterVisibilityDefault{Configured: policy != nil || err != nil, Invalid: err != nil}
	if err == nil && policy != nil {
		out.Policy = policyToProto(*policy)
	}
	return out
}

// auditSetDefault records every attempt at LogTypeAuth: who, what was asked
// and how it ended.
func (s *ClusterVisibilityService) auditSetDefault(ctx context.Context, request *sescoutv1.SetDefaultClusterVisibilityRequest, response *sescoutv1.SetDefaultClusterVisibilityResponse, err error) {
	requested := "reset"
	if !request.GetResetToBuiltIn() {
		requested = request.GetPolicy().GetMode().String()
	}
	kubectl := "unchanged"
	if rule := request.GetKubectlRule(); rule != nil {
		kubectl = rule.GetMode().String()
	}
	fields := map[string]any{
		"admin": identity.UserFromContext(ctx), "mode": requested, "groups": len(request.GetPolicy().GetGroups()),
		"kubectl_mode": kubectl, "kubectl_groups": len(request.GetKubectlRule().GetGroups()),
		"expected_revision": request.GetExpectedRevision(), "result": status.Code(err).String(),
	}
	if err != nil {
		fields["error"] = status.Convert(err).Message()
		s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Default cluster visibility change refused")
		return
	}
	fields["revision"] = response.GetRevision()
	s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Info("Default cluster visibility changed")
}
