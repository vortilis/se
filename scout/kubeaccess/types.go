// types.go is the custom-resource model of kubectl access: KubeAccessToken
// (one per issued token) and KubeAccessGrant (one per user), their GVRs and
// object names, and the strict conversion from unstructured objects. The CRDs
// themselves ship with the hub chart; their spec is immutable (CEL) and only
// status changes after creation.
//
//	KubeAccessToken  spec:   user, tokenHash, label, expiresAt?
//	                 status: lastUsedAt, lastUsedIP, lastUsedUserAgent,
//	                         streamSeenAt (a stream was open then; it holds
//	                         the user's seat, leases.go)
//	KubeAccessGrant  spec:   user
//	                 status: groups, groupsHash, renewedAt, leaseExpiresAt,
//	                         lastActivityAt, and from a UserGroups object
//	                         (package usergroups): disabled,
//	                         userGroupsUID, userGroupsGeneration
//
// A token object that does not convert is dropped by the cache: it never
// authenticates anyone.
package kubeaccess

import (
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	// Group is the API group of both resources.
	Group   = "kubeaccess.vortilis.com"
	Version = "v1alpha1"

	// UserLabel carries UserKey(user) on every token, so a user's tokens are
	// one label selector away.
	UserLabel = Group + "/user"

	tokenNamePrefix = "kat-"
	grantNamePrefix = "kag-"

	// MaxLabelLength bounds the user-chosen token label.
	MaxLabelLength = 64
)

var (
	// TokenGVR is the KubeAccessToken resource.
	TokenGVR = schema.GroupVersionResource{Group: Group, Version: Version, Resource: "kubeaccesstokens"}
	// GrantGVR is the KubeAccessGrant resource.
	GrantGVR = schema.GroupVersionResource{Group: Group, Version: Version, Resource: "kubeaccessgrants"}
)

// TokenName is the object name of token id.
func TokenName(id string) string { return tokenNamePrefix + id }

// GrantName is the object name of user's grant.
func GrantName(user string) string { return grantNamePrefix + UserKey(user) }

// Token is one issued token as stored.
type Token struct {
	ID        string
	User      string
	TokenHash string
	Label     string
	CreatedAt time.Time
	// ExpiresAt is the absolute expiry stamped at issue; zero when none was.
	ExpiresAt         time.Time
	LastUsedAt        time.Time
	LastUsedIP        string
	LastUsedUserAgent string
}

// Grant is one user's group snapshot and lease.
type Grant struct {
	User      string
	CreatedAt time.Time
	Groups    []string
	// GroupsHash is the session's groups hash when the snapshot was taken.
	GroupsHash     string
	RenewedAt      time.Time
	LeaseExpiresAt time.Time
	LastActivityAt time.Time
	// ResourceVersion of the object read: the leader's own passes write on
	// this version only, so it never undoes a reset made in between.
	ResourceVersion string
	// Disabled: the user's UserGroups object turned kubectl off;
	// every token of the user is refused while it is set.
	Disabled bool
	// UserGroupsUID and UserGroupsGeneration name the UserGroups
	// object last applied to this grant; empty when the groups come from
	// sign-ins.
	UserGroupsUID        string
	UserGroupsGeneration int64
}

// FromUserGroups reports whether the grant's groups come from a
// UserGroups object.
func (g *Grant) FromUserGroups() bool { return g != nil && g.UserGroupsUID != "" }

// tokenFromObject converts an object strictly: the name must match the id
// shape and the spec must carry a user and a hash.
func tokenFromObject(obj *unstructured.Unstructured) (Token, error) {
	name := obj.GetName()
	if len(name) <= len(tokenNamePrefix) || name[:len(tokenNamePrefix)] != tokenNamePrefix {
		return Token{}, fmt.Errorf("token object %q has an unexpected name", name)
	}
	id := name[len(tokenNamePrefix):]
	if !ValidID(id) {
		return Token{}, fmt.Errorf("token object %q has an invalid id", name)
	}
	user, _, _ := unstructured.NestedString(obj.Object, "spec", "user")
	hash, _, _ := unstructured.NestedString(obj.Object, "spec", "tokenHash")
	if user == "" || len(hash) != 64 {
		return Token{}, fmt.Errorf("token object %q has no user or hash", name)
	}
	if obj.GetLabels()[UserLabel] != UserKey(user) {
		return Token{}, fmt.Errorf("token object %q has a user label that does not match its user", name)
	}
	label, _, _ := unstructured.NestedString(obj.Object, "spec", "label")
	token := Token{
		ID:        id,
		User:      user,
		TokenHash: hash,
		Label:     label,
		CreatedAt: obj.GetCreationTimestamp().UTC(),
	}
	var err error
	if token.ExpiresAt, err = nestedTime(obj, "spec", "expiresAt"); err != nil {
		return Token{}, fmt.Errorf("token object %q: %w", name, err)
	}
	// Status is advisory (the token list, the idle clock): a malformed field
	// reads as absent instead of disabling the token.
	token.LastUsedAt, _ = nestedTime(obj, "status", "lastUsedAt")
	token.LastUsedIP, _, _ = unstructured.NestedString(obj.Object, "status", "lastUsedIP")
	token.LastUsedUserAgent, _, _ = unstructured.NestedString(obj.Object, "status", "lastUsedUserAgent")
	return token, nil
}

// grantFromObject converts a grant. A malformed status reads as an expired
// lease (zero times, no groups) — never as a live one — and a malformed
// disabled as disabled.
func grantFromObject(obj *unstructured.Unstructured) (Grant, error) {
	user, _, _ := unstructured.NestedString(obj.Object, "spec", "user")
	if user == "" || obj.GetName() != GrantName(user) {
		return Grant{}, fmt.Errorf("grant object %q does not match its user", obj.GetName())
	}
	grant := Grant{User: user, CreatedAt: obj.GetCreationTimestamp().UTC(), ResourceVersion: obj.GetResourceVersion()}
	if raw, found, _ := unstructured.NestedFieldNoCopy(obj.Object, "status", "disabled"); found && raw != nil {
		disabled, ok := raw.(bool)
		grant.Disabled = disabled || !ok
	}
	grant.UserGroupsUID, _, _ = unstructured.NestedString(obj.Object, "status", "userGroupsUID")
	grant.UserGroupsGeneration, _, _ = unstructured.NestedInt64(obj.Object, "status", "userGroupsGeneration")
	groups, found, err := unstructured.NestedStringSlice(obj.Object, "status", "groups")
	renewedAt, renewedErr := nestedTime(obj, "status", "renewedAt")
	leaseExpiresAt, leaseErr := nestedTime(obj, "status", "leaseExpiresAt")
	if err != nil || renewedErr != nil || leaseErr != nil || (!found && !renewedAt.IsZero()) {
		return grant, nil
	}
	grant.Groups = groups
	grant.GroupsHash, _, _ = unstructured.NestedString(obj.Object, "status", "groupsHash")
	grant.RenewedAt = renewedAt
	grant.LeaseExpiresAt = leaseExpiresAt
	grant.LastActivityAt, _ = nestedTime(obj, "status", "lastActivityAt")
	return grant, nil
}

// nestedTime reads an RFC 3339 field; absent is the zero time.
func nestedTime(obj *unstructured.Unstructured, fields ...string) (time.Time, error) {
	raw, found, err := unstructured.NestedString(obj.Object, fields...)
	if err != nil {
		return time.Time{}, fmt.Errorf("%v: %w", fields, err)
	}
	if !found || raw == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%v: %w", fields, err)
	}
	return parsed.UTC(), nil
}

// formatTime is the stored form of a time.
func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// newTokenObject is the object IssueToken creates.
func newTokenObject(namespace, id, user, hash, label string, expiresAt time.Time) *unstructured.Unstructured {
	spec := map[string]any{"user": user, "tokenHash": hash}
	if label != "" {
		spec["label"] = label
	}
	if !expiresAt.IsZero() {
		spec["expiresAt"] = formatTime(expiresAt)
	}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": Group + "/" + Version,
		"kind":       "KubeAccessToken",
		"metadata": map[string]any{
			"name":      TokenName(id),
			"namespace": namespace,
			"labels":    map[string]any{UserLabel: UserKey(user)},
		},
		"spec": spec,
	}}
	return obj
}

// newGrantObject is the object a first IssueToken creates; its status is
// written right after, through the status subresource.
func newGrantObject(namespace, user string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": Group + "/" + Version,
		"kind":       "KubeAccessGrant",
		"metadata": map[string]any{
			"name":      GrantName(user),
			"namespace": namespace,
			"labels":    map[string]any{UserLabel: UserKey(user)},
		},
		"spec": map[string]any{"user": user},
	}}
}
