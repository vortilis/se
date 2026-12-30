// binding_projection_test.go — the projection keeps the identity, the
// resourceVersion included: bindingHandler declines resyncs, and client-go
// withholds from it any update whose resourceVersion did not change.
package serverscope

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestProjectBindingSubjects_KeepsTheIdentity(t *testing.T) {
	binding := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]interface{}{
			"name": "b", "namespace": "ns", "uid": "uid-1", "resourceVersion": "42",
		},
		"subjects": []interface{}{
			map[string]interface{}{"kind": "Group", "name": "devs"},
			map[string]interface{}{"kind": "ServiceAccount", "name": "sa"},
		},
	}}
	projected := projectBindingSubjects(binding)
	assert.Equal(t, "42", projected.GetResourceVersion())
	assert.Equal(t, "b", projected.GetName())
	assert.Equal(t, "ns", projected.GetNamespace())
	assert.EqualValues(t, "uid-1", projected.GetUID())
	assert.Equal(t, map[string]struct{}{"devs": {}}, groupSubjects(projected))
}
