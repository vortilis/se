// source_test.go verifies the UserGroups source on a fake dynamic client: a
// lookup before the first full list is ErrNotSynced, a user without an object
// has none, an invalid object under the user's name is ErrInvalid (never the
// identity provider's groups), and so is an object meant for the user under
// another name or with spec.user in another case; the error names the object;
// a nil Source is the feature off, and a listener hears every event of an
// object with its user — the cache, not the event, is the answer.
package usergroups

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

type sourceHarness struct {
	client *dynamicfake.FakeDynamicClient
	source *Source

	mu      sync.Mutex
	changed []string
}

func newSourceHarness(t *testing.T, run bool) *sourceHarness {
	t.Helper()
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{GVR: "UserGroupsList"})
	source, err := NewSource(client, testNamespace)
	if err != nil {
		t.Fatal(err)
	}
	h := &sourceHarness{client: client, source: source}
	source.AddListener(func(_, user string) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.changed = append(h.changed, user)
	})
	if run {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go source.Run(ctx)
		if !source.WaitForSync(ctx, 5*time.Second) {
			t.Fatal("the source did not sync")
		}
	}
	return h
}

func (h *sourceHarness) changes() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.changed)
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (h *sourceHarness) patch(t *testing.T, name string, body map[string]any, subresources ...string) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.Resource(GVR).Namespace(testNamespace).Patch(context.Background(), name, types.MergePatchType, data, metav1.PatchOptions{}, subresources...); err != nil {
		t.Fatal(err)
	}
}

func TestSource_LookupsAndFailClosed(t *testing.T) {
	var off *Source
	if groups, found, err := off.GroupsOf(alice); groups != nil || found || err != nil || !off.HasSynced() {
		t.Fatalf("a nil source answered %v %t %v", groups, found, err)
	}

	unsynced := newSourceHarness(t, false)
	if _, _, err := unsynced.source.GroupsOf(alice); !errors.Is(err, ErrNotSynced) {
		t.Fatalf("before the sync: %v", err)
	}

	h := newSourceHarness(t, true)
	if groups, found, err := h.source.GroupsOf(alice); groups != nil || found || err != nil {
		t.Fatalf("no object: %v %t %v", groups, found, err)
	}
	if _, err := h.client.Resource(GVR).Namespace(testNamespace).Create(context.Background(), newObject(alice, 1, []string{"sre", "dev"}, false), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the object", func() bool { return h.source.Object(Name(alice)) != nil })
	if groups, found, err := h.source.GroupsOf(alice); !found || err != nil || strings.Join(groups, ",") != "sre,dev" {
		t.Fatalf("object: %v %t %v", groups, found, err)
	}
	h.patch(t, Name(alice), map[string]any{"metadata": map[string]any{"generation": 2}, "spec": map[string]any{"groups": []any{""}}})
	waitUntil(t, "the invalid object", func() bool {
		_, _, err := h.source.GroupsOf(alice)
		return errors.Is(err, ErrInvalid)
	})
	if _, _, err := h.source.GroupsOf(alice); !strings.Contains(err.Error(), Name(alice)) {
		t.Fatalf("the error does not name the object: %v", err)
	}
}

// A job's mistake must not leave the user with the identity provider's
// groups: an object meant for the user but not under the user's name.
func TestSource_AnObjectMeantForTheUserUnderAnotherNameIsInvalid(t *testing.T) {
	h := newSourceHarness(t, true)
	objects := h.client.Resource(GVR).Namespace(testNamespace)

	misnamed := newObject(alice, 1, []string{"dev"}, false)
	misnamed.SetName("ug-" + strings.Repeat("0", 40)) // e.g. the hash of the name with a newline
	if _, err := objects.Create(context.Background(), misnamed, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the misnamed object", func() bool { return h.source.Object(misnamed.GetName()) != nil })
	if _, _, err := h.source.GroupsOf(alice); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), misnamed.GetName()) {
		t.Fatalf("a misnamed object: %v", err)
	}
	if err := objects.Delete(context.Background(), misnamed.GetName(), metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}

	// The identity provider says Alice@…, the job wrote alice@….
	if _, err := objects.Create(context.Background(), newObject(alice, 1, []string{"dev"}, false), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the object", func() bool { return h.source.Object(Name(alice)) != nil && h.source.Object(misnamed.GetName()) == nil })
	if _, _, err := h.source.GroupsOf(strings.ToUpper(alice)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("another case of the user: %v", err)
	}
	if _, found, err := h.source.GroupsOf(alice); !found || err != nil {
		t.Fatalf("the user's own object: %t %v", found, err)
	}
	if _, found, err := h.source.GroupsOf("bob@example.com"); found || err != nil {
		t.Fatalf("another user: %t %v", found, err)
	}
}

func TestSource_ListenerHearsEveryEventOfTheUsersObject(t *testing.T) {
	h := newSourceHarness(t, true)
	objects := h.client.Resource(GVR).Namespace(testNamespace)
	if _, err := objects.Create(context.Background(), newObject(alice, 1, []string{"dev"}, false), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the object appearing", func() bool { return h.changes() == 1 })
	h.patch(t, Name(alice), map[string]any{"status": map[string]any{"state": StateApplied, "observedGeneration": 1}}, "status")
	waitUntil(t, "a status write", func() bool { return h.changes() == 2 })
	h.patch(t, Name(alice), map[string]any{"metadata": map[string]any{"generation": 2}, "spec": map[string]any{"groups": []any{"dev", "sre"}}})
	waitUntil(t, "new groups", func() bool { return h.changes() == 3 })
	if err := objects.Delete(context.Background(), Name(alice), metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the object going away", func() bool { return h.changes() == 4 })
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, user := range h.changed {
		if user != alice {
			t.Fatalf("changes for %q", user)
		}
	}
}
