// review_backend.go is the access registry's review backend
// (access.ReviewBackend):
// the core's adapter for the ClusterManager plus what only a process that acts
// as its callers can answer — the caller's scope identity, the mapped group
// names a RoleBinding must carry, the clients a scope and a personal layer
// review with, the refusal of the review user that is a configuration problem,
// and the users that name no person. A review client is refused unless the
// client the core built really impersonates the user asked for, so a scope is
// never evaluated with Scout's own rights or anyone else's.
package impersonationconfig

import (
	"context"
	"errors"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8sclient "k8s.io/client-go/kubernetes"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/kubernetes/access"
)

// problemReviewUser is the problem a scope shows when the cluster refuses
// Scout impersonating its review user.
const problemReviewUser = "Scout may not impersonate its access-review user " + syntheticusers.AccessReviewUser +
	" in this cluster; allow it in Scout's impersonate rule"

// ErrReviewWithoutImpersonation: the client would not impersonate the review
// user or the caller (the credential declines now), so a review would run with
// Scout's own rights — refused.
var ErrReviewWithoutImpersonation = errors.New("access review needs impersonation, which is not active")

// ReviewBackend is access.ReviewBackend over the core's AccessBackend and the
// process's caller credential.
type ReviewBackend struct {
	kubernetes.AccessBackend
	credential *CallerCredential
}

var _ access.ReviewBackend = ReviewBackend{}

// NewReviewBackend wraps backend with credential — the one the process
// installed on its ClusterManager (SetCallerCredential), so a scope and the
// informers it feeds always agree.
func NewReviewBackend(backend kubernetes.AccessBackend, credential *CallerCredential) ReviewBackend {
	return ReviewBackend{AccessBackend: backend, credential: credential}
}

// CallerIdentity implements access.ReviewBackend: the credential's decision.
func (b ReviewBackend) CallerIdentity(ctx context.Context) (string, []string, string, bool) {
	return b.credential.CallerIdentity(ctx)
}

// SubjectGroups implements access.ReviewBackend: the same mapping as
// every request, so a RoleBinding is matched exactly as the API server will
// match it.
func (b ReviewBackend) SubjectGroups(groups []string) []string {
	return b.credential.Groups(groups)
}

// ReviewClient implements access.ReviewBackend: a client impersonating the
// reserved review user with groups, built from a context with no other
// identity, so nothing of the starting call leaks in.
func (b ReviewBackend) ReviewClient(ctx context.Context, clusterID string, groups []string) (k8sclient.Interface, error) {
	reviewCtx := identity.ContextWithIdentity(identity.ContextWithoutIdentity(ctx), syntheticusers.AccessReviewUser, groups)
	return b.clientAs(reviewCtx, clusterID, syntheticusers.AccessReviewUser)
}

// ReviewProblem implements access.ReviewBackend: the API server's refusal of
// Scout impersonating the review user — a 403 about impersonation, not about
// the reviewed resource — is a configuration the administrator must change.
func (ReviewBackend) ReviewProblem(err error) string {
	if err != nil && apierrors.IsForbidden(err) && strings.Contains(err.Error(), "cannot impersonate") {
		return problemReviewUser
	}
	return ""
}

// Synthetic implements access.ReviewBackend: the review user and the shared
// informers' user name no person.
func (ReviewBackend) Synthetic(user string) bool { return syntheticusers.Is(user) }

// CallerClient implements access.ReviewBackend: a client impersonating user
// with groups — a caller's own rights, for its personal layer of a scope.
func (b ReviewBackend) CallerClient(ctx context.Context, clusterID, user string, groups []string) (k8sclient.Interface, error) {
	callerCtx := identity.ContextWithIdentity(identity.ContextWithoutIdentity(ctx), user, append([]string{}, groups...))
	return b.clientAs(callerCtx, clusterID, user)
}

// clientAs builds the client for ctx and refuses it unless it impersonates
// exactly user.
func (b ReviewBackend) clientAs(ctx context.Context, clusterID, user string) (k8sclient.Interface, error) {
	client, info, err := b.ClientForWithInfo(ctx, clusterID)
	if err != nil {
		return nil, err
	}
	if !info.IsImpersonated() || info.ImpersonatedUser() != user {
		return nil, ErrReviewWithoutImpersonation
	}
	return client, nil
}
