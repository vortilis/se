// binding_projection.go — the reduced RoleBinding / ClusterRoleBinding the
// binding indexes cache: identity, Group and
// User subjects only. The projection runs as the informer's transform and
// builds a NEW object, so its setters write to a private object, never to a
// cached one; it lives in this file alone so the unstructured-writes check can
// allow it without exempting the index.
package serverscope

import "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

// projectBindingSubjects keeps a binding's identity and its Group and User
// subjects (ServiceAccount subjects name no person Scout impersonates). The
// resourceVersion is part of the identity: bindingHandler declines resyncs,
// and client-go withholds from it an update whose resourceVersion did not
// change.
func projectBindingSubjects(u *unstructured.Unstructured) *unstructured.Unstructured {
	out := &unstructured.Unstructured{Object: map[string]interface{}{}}
	out.SetAPIVersion(u.GetAPIVersion())
	out.SetKind(u.GetKind())
	out.SetName(u.GetName())
	out.SetNamespace(u.GetNamespace())
	out.SetUID(u.GetUID())
	out.SetResourceVersion(u.GetResourceVersion())
	var subjects []interface{}
	for name := range subjectNames(u, "Group") {
		subjects = append(subjects, map[string]interface{}{"kind": "Group", "name": name})
	}
	for name := range subjectNames(u, "User") {
		subjects = append(subjects, map[string]interface{}{"kind": "User", "name": name})
	}
	if len(subjects) > 0 {
		out.Object["subjects"] = subjects
	}
	return out
}

// groupSubjects returns the names of an object's Group subjects.
func groupSubjects(u *unstructured.Unstructured) map[string]struct{} {
	return subjectNames(u, "Group")
}

// userSubjects returns the names of an object's User subjects.
func userSubjects(u *unstructured.Unstructured) map[string]struct{} {
	return subjectNames(u, "User")
}

// subjectNames returns the names of an object's subjects of kind.
func subjectNames(u *unstructured.Unstructured, kind string) map[string]struct{} {
	subjects, _, _ := unstructured.NestedSlice(u.Object, "subjects")
	out := make(map[string]struct{})
	for _, raw := range subjects {
		subject, ok := raw.(map[string]interface{})
		if !ok || subject["kind"] != kind {
			continue
		}
		if name, ok := subject["name"].(string); ok && name != "" {
			out[name] = struct{}{}
		}
	}
	return out
}
