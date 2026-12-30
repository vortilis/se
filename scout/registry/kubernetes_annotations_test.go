// kubernetes_annotations_test.go — annotatedCopy edits only its copy.
package registry

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestAnnotatedCopyLeavesTheReadObjectAlone(t *testing.T) {
	current := &unstructured.Unstructured{Object: map[string]interface{}{}}
	current.SetAnnotations(map[string]string{"keep": "1", "drop": "1"})

	updated := annotatedCopy(current, func(annotations map[string]string) map[string]string {
		delete(annotations, "drop")
		annotations["add"] = "1"
		return annotations
	})

	if got := current.GetAnnotations(); len(got) != 2 || got["drop"] != "1" || got["add"] != "" {
		t.Fatalf("the read object changed: %v", got)
	}
	if got := updated.GetAnnotations(); len(got) != 2 || got["keep"] != "1" || got["add"] != "1" {
		t.Fatalf("copy annotations = %v", got)
	}

	empty := &unstructured.Unstructured{Object: map[string]interface{}{}}
	added := annotatedCopy(empty, func(annotations map[string]string) map[string]string {
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations["mark"] = "true"
		return annotations
	})
	if added.GetAnnotations()["mark"] != "true" || len(empty.GetAnnotations()) != 0 {
		t.Fatal("an object without annotations gets them on the copy only")
	}
}
