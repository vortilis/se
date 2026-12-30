// status_test.go verifies the leader's status writer for a hub without
// kubectl access: a valid object is Applied, an invalid or
// misnamed one Invalid with why, a new generation is written again, and a
// status that already says it is left alone.
package usergroups

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

func objectStatus(t *testing.T, h *sourceHarness, name string) (state, message string, observed int64) {
	t.Helper()
	obj, err := h.client.Resource(GVR).Namespace(testNamespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ = unstructured.NestedString(obj.Object, "status", "state")
	message, _, _ = unstructured.NestedString(obj.Object, "status", "message")
	observed, _, _ = unstructured.NestedInt64(obj.Object, "status", "observedGeneration")
	return state, message, observed
}

func TestStatusWriter_AppliedOrInvalidWithWhy(t *testing.T) {
	h := newSourceHarness(t, true)
	var patches atomic.Int32
	h.client.PrependReactor("patch", "usergroups", func(k8stesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	writer, err := NewStatusWriter(h.client, h.source, time.Hour, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go writer.Run(ctx)

	objects := h.client.Resource(GVR).Namespace(testNamespace)
	if _, err := objects.Create(ctx, newObject(alice, 1, []string{"dev"}, false), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	misnamed := newObject("bob@example.com", 1, []string{"dev"}, false)
	misnamed.SetName("ug-" + strings.Repeat("0", 40))
	if _, err := objects.Create(ctx, misnamed, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "Applied", func() bool {
		state, message, observed := objectStatus(t, h, Name(alice))
		return state == StateApplied && message == "" && observed == 1
	})
	waitUntil(t, "Invalid", func() bool {
		state, message, _ := objectStatus(t, h, misnamed.GetName())
		return state == StateInvalid && strings.Contains(message, Name("bob@example.com"))
	})

	// A new generation is written again; a status that says it gets no write.
	h.patch(t, Name(alice), map[string]any{"metadata": map[string]any{"generation": 2}, "spec": map[string]any{"groups": []any{"dev", "sre"}}})
	waitUntil(t, "the new generation", func() bool {
		_, _, observed := objectStatus(t, h, Name(alice))
		return observed == 2
	})
	settled := patches.Load()
	writer.add(Name(alice))
	writer.add(misnamed.GetName())
	time.Sleep(200 * time.Millisecond)
	if extra := patches.Load() - settled; extra != 0 {
		t.Fatalf("%d writes of a status that already said it", extra)
	}
}

func TestNewStatusWriter_NeedsEverything(t *testing.T) {
	h := newSourceHarness(t, false)
	if _, err := NewStatusWriter(nil, h.source, time.Hour, time.Second, nil); err == nil {
		t.Fatal("no client accepted")
	}
	if _, err := NewStatusWriter(h.client, h.source, 0, time.Second, nil); err == nil {
		t.Fatal("no resync accepted")
	}
}
