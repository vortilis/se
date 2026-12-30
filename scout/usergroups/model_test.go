// model_test.go verifies the strict conversion of UserGroups: the name follows
// from the user, reserved and VorPilot's own user names are refused, groups are
// de-duplicated in order, and the latest field manager is kept for the log.
package usergroups

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
)

const (
	testNamespace = "vorp-system"
	alice         = "alice@example.com"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// newObject is the object a reconciler writes for user.
func newObject(user string, generation int64, groups []string, kubectlDisabled bool) *unstructured.Unstructured {
	list := make([]any, len(groups))
	for i, group := range groups {
		list[i] = group
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": APIGroup + "/" + Version,
		"kind":       "UserGroups",
		"metadata": map[string]any{
			"name":       Name(user),
			"namespace":  testNamespace,
			"uid":        "uid-" + Key(user)[:8],
			"generation": generation,
		},
		"spec": map[string]any{"user": user, "groups": list, "kubectlDisabled": kubectlDisabled},
	}}
}

func setSpec(obj *unstructured.Unstructured, field string, value any) {
	_ = unstructured.SetNestedField(obj.Object, value, "spec", field)
}

func TestFromObject_StrictConversion(t *testing.T) {
	obj := newObject(alice, 3, []string{"dev", "sre", "dev"}, true)
	earlier, later := metav1.NewTime(now.Add(-time.Hour)), metav1.NewTime(now)
	obj.SetManagedFields([]metav1.ManagedFieldsEntry{
		{Manager: "kubectl-client-side-apply", Time: &earlier},
		{Manager: "ldap-sync", Time: &later},
	})
	ug, invalid := FromObject(obj)
	if invalid != "" {
		t.Fatalf("a valid object was refused: %s", invalid)
	}
	if ug.User != alice || ug.Generation != 3 || !ug.KubectlDisabled || strings.Join(ug.Groups, ",") != "dev,sre" {
		t.Fatalf("converted %+v", ug)
	}
	if ug.Manager != "ldap-sync" || !ug.ManagedAt.Equal(now) {
		t.Fatalf("latest manager = %q at %s", ug.Manager, ug.ManagedAt)
	}

	rename := func(o *unstructured.Unstructured, user string) {
		setSpec(o, "user", user)
		o.SetName(Name(user))
	}
	cases := map[string]func(*unstructured.Unstructured){
		"another name":   func(o *unstructured.Unstructured) { o.SetName("alice") },
		"reserved user":  func(o *unstructured.Unstructured) { rename(o, "system:admin") },
		"a space after":  func(o *unstructured.Unstructured) { rename(o, alice+" ") },
		"VorPilot's own": func(o *unstructured.Unstructured) { rename(o, syntheticusers.AccessReviewUser) },
		"no user":        func(o *unstructured.Unstructured) { setSpec(o, "user", "") },
		"empty group":    func(o *unstructured.Unstructured) { setSpec(o, "groups", []any{"dev", ""}) },
		"not a list":     func(o *unstructured.Unstructured) { setSpec(o, "groups", "dev") },
		"disabled text":  func(o *unstructured.Unstructured) { setSpec(o, "kubectlDisabled", "yes") },
	}
	for name, mutate := range cases {
		obj := newObject(alice, 1, []string{"dev"}, false)
		mutate(obj)
		if _, invalid := FromObject(obj); invalid == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	wrong := newObject(alice, 1, nil, false)
	wrong.SetName("alice")
	if _, invalid := FromObject(wrong); !strings.Contains(invalid, Name(alice)) {
		t.Fatalf("the refusal does not name the right object name: %q", invalid)
	}
}
