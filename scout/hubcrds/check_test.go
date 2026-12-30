// check_test.go verifies the CRD check: the revision decides when present,
// the schema when not, and the wait ends on cancellation.
package hubcrds

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var testSchema = Schema{
	Name:     "kubeaccesstokens.kubeaccess.vortilis.com",
	Revision: 2,
	Paths:    []string{"spec", "spec.user", "status", "status.tags", "status.tags[]", "status.labels", "status.labels{}"},
}

// crd builds a CRD with the given revision annotation ("" for none) whose
// storage version holds paths; a second, served-only version holds more.
func crd(revision string, withTags bool) *unstructured.Unstructured {
	status := map[string]any{"type": "object", "properties": map[string]any{
		"labels": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
	}}
	if withTags {
		status["properties"].(map[string]any)["tags"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	}
	storage := map[string]any{
		"name": "v1alpha1", "served": true, "storage": true,
		"schema": map[string]any{"openAPIV3Schema": map[string]any{"type": "object", "properties": map[string]any{
			"spec":   map[string]any{"type": "object", "properties": map[string]any{"user": map[string]any{"type": "string"}}},
			"status": status,
		}}},
	}
	served := map[string]any{"name": "v1beta0", "served": true, "storage": false,
		"schema": map[string]any{"openAPIV3Schema": map[string]any{"type": "object", "properties": map[string]any{
			"status": map[string]any{"type": "object", "properties": map[string]any{
				"tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}}}}}}
	object := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": testSchema.Name},
		"spec":       map[string]any{"versions": []any{served, storage}},
	}}
	if revision != "" {
		object.SetAnnotations(map[string]string{RevisionAnnotation: revision})
	}
	return object
}

func client(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{crdResource: "CustomResourceDefinitionList"}, objects...)
}

func incompatible(t *testing.T, err error) *IncompatibleError {
	t.Helper()
	var target *IncompatibleError
	if !errors.As(err, &target) {
		t.Fatalf("error = %v, want *IncompatibleError", err)
	}
	return target
}

func TestCheck_RevisionDecidesWhenPresent(t *testing.T) {
	ctx := context.Background()
	for _, revision := range []string{"2", "3"} {
		// The schema would fail; the revision says it is new enough.
		if err := Check(ctx, client(crd(revision, false)), testSchema); err != nil {
			t.Fatalf("revision %s: %v", revision, err)
		}
	}
	err := incompatible(t, Check(ctx, client(crd("1", true)), testSchema))
	if err.Found != 1 || err.Required != 2 || !strings.Contains(err.Error(), "revision 1, this hub needs 2") {
		t.Fatalf("older revision: %v", err)
	}
}

// Installed before the annotation existed: the storage schema decides, and
// a field only another version serves does not count.
func TestCheck_SchemaDecidesWithoutRevision(t *testing.T) {
	ctx := context.Background()
	if err := Check(ctx, client(crd("", true)), testSchema); err != nil {
		t.Fatalf("complete schema: %v", err)
	}
	err := incompatible(t, Check(ctx, client(crd("", false)), testSchema))
	if err.Found != -1 || strings.Join(err.Missing, ",") != "status.tags,status.tags[]" {
		t.Fatalf("missing paths: %#v", err)
	}
	// A malformed annotation proves nothing either.
	if err := Check(ctx, client(crd("next", true)), testSchema); err != nil {
		t.Fatalf("malformed revision, complete schema: %v", err)
	}
}

func TestCheck_AbsentCRD(t *testing.T) {
	err := incompatible(t, Check(context.Background(), client(), testSchema))
	if !err.Absent || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("absent: %v", err)
	}
}

// Monitor keeps reading the CRDs while it runs and stops with its context;
// it only logs (nothing to assert there beyond not stopping).
func TestMonitor_ChecksUntilCancelled(t *testing.T) {
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "json", Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	fake := client(crd("1", true))
	var reads atomic.Int32
	fake.PrependReactor("get", "customresourcedefinitions", func(k8stesting.Action) (bool, runtime.Object, error) {
		reads.Add(1)
		return false, nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); Monitor(ctx, fake, []Schema{testSchema}, time.Millisecond, logger) }()
	deadline := time.Now().Add(5 * time.Second)
	for reads.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("Monitor did not keep checking")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Monitor ignored the cancellation")
	}
}

func TestWaitCompatible_EndsOnCancellation(t *testing.T) {
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "json", Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- WaitCompatible(ctx, client(crd("1", true)), []Schema{testSchema}, time.Hour, logger) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("wait = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait ignored the cancellation")
	}
	if err := WaitCompatible(context.Background(), client(crd("2", false)), []Schema{testSchema}, time.Hour, logger); err != nil {
		t.Fatalf("compatible: %v", err)
	}
}
