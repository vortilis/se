// cluster_visibility_bulk.go serves BulkSetClusterVisibility:
// one policy for, or a reset of, many clusters in a single write of the
// visibility document — one compare-and-swap, one new revision, all or
// nothing. The checks run in SetClusterVisibility's order (backend, admin,
// request shape, policy loaded and catalog ready, unreadable document, NotFound,
// policy, the store's CAS); every id is checked before anything is written,
// and NotFound names the ids that do not qualify.
package rpc

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	// MaxBulkVisibilityClusters bounds one BulkSetClusterVisibility. The
	// document's size limit (visibility.MaxDocumentBytes) still applies.
	MaxBulkVisibilityClusters = 1000
	// bulkIDsListed is how many ids an error message or an audit line names.
	bulkIDsListed = 10
)

// BulkSetClusterVisibility sets or resets the policy of many clusters at
// once. Every call that reaches a deployment with a backend is audited,
// refusals included.
func (s *ClusterVisibilityService) BulkSetClusterVisibility(ctx context.Context, request *sescoutv1.BulkSetClusterVisibilityRequest) (*sescoutv1.BulkSetClusterVisibilityResponse, error) {
	backend, err := s.requireBackend()
	if err != nil {
		return nil, err
	}
	response, err := s.bulkSet(ctx, backend, request)
	s.auditBulkSet(ctx, request, response, err)
	return response, err
}

func (s *ClusterVisibilityService) bulkSet(ctx context.Context, backend *clusterVisibilityBackend, request *sescoutv1.BulkSetClusterVisibilityRequest) (*sescoutv1.BulkSetClusterVisibilityResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	ids := request.GetClusterIds()
	if err := validateBulkIDs(ids); err != nil {
		return nil, err
	}
	reset := request.GetResetToDefault()
	if reset == (request.GetPolicy() != nil) {
		return nil, status.Error(codes.InvalidArgument, "exactly one of policy and reset_to_default is required")
	}
	view, err := backend.view()
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, id := range ids {
		if !view.qualifies(id, reset) {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		what := "not in the cluster catalog"
		if reset {
			what = "neither in the catalog nor in the visibility policy"
		}
		return nil, status.Errorf(codes.NotFound, "clusters %s (%d): %s; nothing was changed", what, len(missing), listIDs(missing))
	}
	gone := make(map[string]bool, len(request.GetGoneClusterIds()))
	for _, id := range request.GetGoneClusterIds() {
		gone[id] = true
	}
	changes := make([]visibility.ClusterChange, len(ids))
	entries := make([]*sescoutv1.ClusterVisibilityEntry, len(ids))
	for i, id := range ids {
		change, entry, err := view.plan(id, reset, request.GetPolicy())
		if err != nil {
			return nil, status.Errorf(status.Code(err), "cluster %q: %s; nothing was changed", id, status.Convert(err).Message())
		}
		if gone[id] {
			if change, err = view.forget(id, reset); err != nil {
				return nil, err
			}
		}
		changes[i], entries[i] = visibility.ClusterChange{ClusterID: id, Change: change}, entry
	}
	revision, err := backend.store.SetMany(ctx, changes, request.GetExpectedRevision())
	if err != nil {
		return nil, visibilityWriteStatus(err)
	}
	return &sescoutv1.BulkSetClusterVisibilityResponse{Revision: revision, Entries: entries}, nil
}

// validateBulkIDs: 1 to MaxBulkVisibilityClusters non-empty, distinct ids.
func validateBulkIDs(ids []string) error {
	switch {
	case len(ids) == 0:
		return status.Error(codes.InvalidArgument, "cluster_ids is required")
	case len(ids) > MaxBulkVisibilityClusters:
		return status.Errorf(codes.InvalidArgument, "at most %d clusters per request, got %d", MaxBulkVisibilityClusters, len(ids))
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" {
			return status.Error(codes.InvalidArgument, "cluster_ids must not contain an empty id")
		}
		if seen[id] {
			return status.Errorf(codes.InvalidArgument, "cluster %q is listed twice", id)
		}
		seen[id] = true
	}
	return nil
}

// listIDs names the first bulkIDsListed ids and how many more there are.
func listIDs(ids []string) string {
	if len(ids) <= bulkIDsListed {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ids[:bulkIDsListed], ", "), len(ids)-bulkIDsListed)
}

// auditBulkSet records every bulk attempt at LogTypeAuth: who, how many
// clusters (the first ids by name), what was asked and how it ended.
func (s *ClusterVisibilityService) auditBulkSet(ctx context.Context, request *sescoutv1.BulkSetClusterVisibilityRequest, response *sescoutv1.BulkSetClusterVisibilityResponse, err error) {
	requested := "reset"
	if !request.GetResetToDefault() {
		requested = request.GetPolicy().GetMode().String()
	}
	fields := map[string]any{
		"admin": identity.UserFromContext(ctx), "clusters": len(request.GetClusterIds()),
		"cluster_ids": listIDs(request.GetClusterIds()), "mode": requested,
		"groups": len(request.GetPolicy().GetGroups()), "expected_revision": request.GetExpectedRevision(),
		"result": status.Code(err).String(),
	}
	if err != nil {
		fields["error"] = status.Convert(err).Message()
		s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Cluster visibility bulk change refused")
		return
	}
	fields["revision"] = response.GetRevision()
	s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Info("Cluster visibility changed in bulk")
}
