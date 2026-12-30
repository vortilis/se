// kubernetes_annotations.go — the one place the registry store edits a
// registration's annotations: always on a deep copy of an object it has just
// read live from the API server, before writing that copy back with Update
// (the resourceVersion is the compare-and-swap). Never on a cached object; it
// lives in this file alone so the unstructured-writes check can allow it
// without exempting the rest of the store.
package registry

import "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

// annotatedCopy returns a deep copy of current whose annotations are edit's result.
// edit gets the copy's own annotation map (nil when there is none) and may change
// and return it.
func annotatedCopy(current *unstructured.Unstructured, edit func(map[string]string) map[string]string) *unstructured.Unstructured {
	updated := current.DeepCopy()
	updated.SetAnnotations(edit(updated.GetAnnotations()))
	return updated
}
