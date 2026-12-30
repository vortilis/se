// Package labels holds Kubernetes metadata constants shared by packages that
// must not depend on each other: the visibility policy Secret and
// the license Secret carry the same managed-by stamp. A leaf package.
//
// Secrets of old hubs carry the value "scout" and are NOT migrated: Scout locates
// its Secrets by fixed name, not by label selector, so Get/Update still works.
package labels

const (
	// ManagedByKey is the standard Kubernetes recommended label for identifying
	// the managing application. See
	// https://kubernetes.io/docs/concepts/overview/working-with-objects/common-labels/
	ManagedByKey = "app.kubernetes.io/managed-by"

	// ManagedByValue is the canonical product identifier stamped into ManagedByKey.
	ManagedByValue = "vorpilot"
)
