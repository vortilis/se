// Package syntheticusers names the users VorPilot Server acts as that are no person:
// the review user its access scopes are evaluated as and the user
// its shared list informers read as. Their values are fixed: they appear in
// the clusters' RBAC bindings and in the API server's refusals. The OIDC guard
// refuses a verified identity carrying one, kubectl access refuses one as a
// token user, the grants index flags a binding that names one, and the access
// registry gives none a personal layer.
//
// A leaf package with no imports, so the guard, kubectl access and the grants
// index share one predicate without pulling in impersonation.
package syntheticusers

// AccessReviewUser is the user VorPilot Server impersonates, with a caller's
// groups, to evaluate what that groups set may read where: group permissions
// only, the same for everyone in the set. An administrator who narrows
// Scout's impersonate right with resourceNames must allow it.
const AccessReviewUser = "vorpilot:namespace-scope"

// InformerGroupsetUser is the user a shared list informer reads as, with the
// caller's groups that the cluster's bindings name: a user no binding should
// name, so what the informer reads is what those groups may read.
const InformerGroupsetUser = "vorpilot:groupset"

// Is reports a user that names no person: one of the users above.
func Is(user string) bool {
	return user == AccessReviewUser || user == InformerGroupsetUser
}
