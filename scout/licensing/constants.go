// constants.go names the K8s metadata the license Secret is stamped with: the
// shared managed-by label (package labels), kept here under the
// licensing names its callers use.
package licensing

import "vortilis.com/vorpilot/internal/enterprise/labels"

const (
	// ManagedByLabelKey is labels.ManagedByKey.
	ManagedByLabelKey = labels.ManagedByKey

	// ManagedByValue is labels.ManagedByValue.
	ManagedByValue = labels.ManagedByValue
)
