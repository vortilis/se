// Package usergroups is UserGroups (identity.vortilis.com): one object per user
// in the hub namespace, written by the admin's own reconciler (a job that
// reads LDAP, an identity provider's API or an HR system), with the user's
// authoritative groups and whether kubectl is turned off for them. While a user
// has a valid object its groups are the user's groups for the whole hub: the
// OIDC guard puts them in the request context (oidc/guard.go), and the kubectl
// lease takes them from there and from the leader's applier
// (kubeaccess/usergroups_apply.go).
//
//	UserGroups  name:   ug-<Key(spec.user)>
//	            spec:   user, groups, kubectlDisabled, confirmedAt?
//	            status: observedGeneration, appliedAt, state, message
//
// model.go is the strict conversion; source.go the informer every hub
// replica (and scout-pf) reads them from.
//
// The name follows from the user, so one user has at most one object; an
// object under another name is refused (state Invalid) and never applied.
// Groups are stored as written: the impersonation prefixes them and drops
// system: names, as it does with the groups of an ID token.
package usergroups

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/identity"
)

// APIGroup and Version of UserGroups.
const (
	APIGroup = "identity.vortilis.com"
	Version  = "v1alpha1"
)

const namePrefix = "ug-"

// Bounds of spec.groups, the same as a kubectl grant's status.groups (the CRD
// holds them too).
const (
	maxGroups      = 1024
	maxGroupLength = 1024
)

// GVR is the UserGroups resource.
var GVR = schema.GroupVersionResource{Group: APIGroup, Version: Version, Resource: "usergroups"}

// States of an object, written by the hub's leader.
const (
	StateApplied = "Applied"
	StateWaiting = "Waiting"
	StateInvalid = "Invalid"
)

// Key is the 40-hex-digit SHA-256 prefix of a user name, the same key the
// kubectl grants use (kubeaccess.UserKey): a user name (an e-mail address) is
// not a valid object name.
func Key(user string) string {
	sum := sha256.Sum256([]byte(user))
	return hex.EncodeToString(sum[:20])
}

// Name is the object name of user's UserGroups.
func Name(user string) string { return namePrefix + Key(user) }

// UserGroups is one object as stored.
type UserGroups struct {
	Name       string
	UID        string
	Generation int64
	User       string
	Groups     []string
	// KubectlDisabled turns kubectl off for the user (spec.kubectlDisabled).
	KubectlDisabled bool
	// Manager and ManagedAt are the field manager and time of the latest
	// managedFields entry: the name the writing client gave itself, shown in
	// the log, not proof of who wrote (the API server's audit log has that).
	Manager   string
	ManagedAt time.Time
	// The status the leader wrote last.
	ObservedGeneration int64
	State              string
	Message            string
}

// FromObject converts an object strictly. A non-empty invalid is why the
// object is refused (its status message); the result then still names the
// object for its status.
func FromObject(obj *unstructured.Unstructured) (ug UserGroups, invalid string) {
	ug = UserGroups{Name: obj.GetName(), UID: string(obj.GetUID()), Generation: obj.GetGeneration()}
	ug.ObservedGeneration, _, _ = unstructured.NestedInt64(obj.Object, "status", "observedGeneration")
	ug.State, _, _ = unstructured.NestedString(obj.Object, "status", "state")
	ug.Message, _, _ = unstructured.NestedString(obj.Object, "status", "message")
	ug.Manager, ug.ManagedAt = latestManager(obj)

	user, _, err := unstructured.NestedString(obj.Object, "spec", "user")
	if err != nil || user == "" {
		return ug, "spec.user must name the user"
	}
	ug.User = user
	if want := Name(user); ug.Name != want {
		return ug, fmt.Sprintf("the object of this user must be named %s", want)
	}
	// The names the sign-in guard refuses.
	if strings.HasPrefix(user, identity.KubernetesReservedPrefix) || syntheticusers.Is(user) || user != strings.TrimSpace(user) {
		return ug, "this user name cannot be used in VorPilot"
	}
	groups, _, err := unstructured.NestedStringSlice(obj.Object, "spec", "groups")
	if err != nil {
		return ug, "spec.groups must be a list of strings"
	}
	if len(groups) > maxGroups {
		return ug, fmt.Sprintf("spec.groups has more than %d groups", maxGroups)
	}
	seen := make(map[string]bool, len(groups))
	for _, group := range groups {
		if group == "" || len(group) > maxGroupLength {
			return ug, fmt.Sprintf("every group must have 1 to %d characters", maxGroupLength)
		}
		if !seen[group] {
			seen[group] = true
			ug.Groups = append(ug.Groups, group)
		}
	}
	if ug.KubectlDisabled, _, err = unstructured.NestedBool(obj.Object, "spec", "kubectlDisabled"); err != nil {
		return ug, "spec.kubectlDisabled must be true or false"
	}
	return ug, ""
}

// latestManager is the manager and time of the newest managedFields entry.
func latestManager(obj *unstructured.Unstructured) (string, time.Time) {
	var manager string
	var at time.Time
	for _, entry := range obj.GetManagedFields() {
		if entry.Time == nil {
			continue
		}
		if entryAt := entry.Time.UTC(); manager == "" || entryAt.After(at) {
			manager, at = entry.Manager, entryAt
		}
	}
	return manager, at
}
