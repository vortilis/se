// store_write_test.go covers the Store write contract on a fake clientset with
// RV stamping and CAS: fresh-Get base, revision CAS, Create / Update, the
// unreadable-document guard, lost races, byte-for-byte neighbors, reset of
// invalid and orphan entries, local application with exactly one signal,
// SetMany as one all-or-nothing write, and DeleteIf by provider with Conflict
// retries until the write deadline.
package visibility

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/enterprise/labels"
)

var (
	directGroupsDev = Entry{Provider: ProviderDirect, Policy: Policy{Mode: ModeGroups, Groups: []string{"dev"}}}
	agentAllAuth    = Entry{Provider: ProviderAgent, Policy: Policy{Mode: ModeAllAuthenticated}}
)

// storedRaw returns the raw entries of the stored document.
func storedRaw(t *testing.T, api *fakeAPI) map[string]string {
	t.Helper()
	secret := api.stored(t)
	if secret == nil {
		t.Fatal("Secret missing")
	}
	doc, err := decodeDocument(secret.Data[DataKey])
	if err != nil {
		t.Fatalf("stored document: %v", err)
	}
	out := map[string]string{}
	for id, raw := range doc.clusters {
		out[id] = string(raw)
	}
	return out
}

func TestSet_CreateThenSecondSetWithReturnedRevisionKeepsFirst(t *testing.T) {
	api := newFakeAPI(t)
	store := newTestStore(t, api)
	ctx := context.Background()

	r1, err := store.Set(ctx, "prod", Assign(directGroupsDev, false), "")
	if err != nil {
		t.Fatalf("first Set: %v", err)
	}
	created := api.stored(t)
	if created.Labels[labels.ManagedByKey] != labels.ManagedByValue || created.Type != corev1.SecretTypeOpaque {
		t.Errorf("created Secret labels=%v type=%q", created.Labels, created.Type)
	}
	if store.Snapshot().Revision() != r1 {
		t.Errorf("created object not applied locally: %q vs %q", store.Snapshot().Revision(), r1)
	}

	r2, err := store.Set(ctx, "rc-1", Assign(agentAllAuth, true), r1)
	if err != nil {
		t.Fatalf("second Set with the returned revision: %v", err)
	}
	if r2 == r1 {
		t.Fatal("second Set did not produce a new revision")
	}
	raw := storedRaw(t, api)
	if raw["prod"] != `{"provider":"direct","mode":"groups","groups":["dev"]}` || raw["rc-1"] != `{"provider":"agent","mode":"all-authenticated"}` {
		t.Fatalf("stored entries = %v", raw)
	}
	if api.creates.Load() != 1 || api.updates.Load() != 1 {
		t.Errorf("creates=%d updates=%d, want 1/1", api.creates.Load(), api.updates.Load())
	}
}

func TestSet_CreatedAppliedLocallyWithOneSignal_SameRVWatchEventNotAgain(t *testing.T) {
	api := newFakeAPI(t)
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)
	watcher := feed.opened(t)

	signal, cancel := store.Subscribe()
	defer cancel()
	revision, err := store.Set(context.Background(), "prod", Assign(directGroupsDev, false), "")
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if store.Snapshot().Revision() != revision || pending(signal) != 1 {
		t.Fatalf("after Set: rev=%q want %q, pending=%d", store.Snapshot().Revision(), revision, pending(signal))
	}
	drain(signal)
	applied := store.Snapshot()

	watcher.Add(api.stored(t)) // the watch event of the same create
	settle(watcher)
	if pending(signal) != 0 || store.Snapshot() != applied {
		t.Fatalf("same-RV watch event re-signaled or re-published (pending=%d)", pending(signal))
	}
}

func TestSet_UpdateAppliedWithOneSignal_SameRVWatchEventNotAgain(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)
	watcher := feed.opened(t)

	signal, cancel := store.Subscribe()
	defer cancel()
	revision, err := store.Set(context.Background(), "prod", Assign(directGroupsDev, false), "100")
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if pending(signal) != 1 || store.Snapshot().Revision() != revision {
		t.Fatalf("update not applied once: pending=%d rev=%q", pending(signal), store.Snapshot().Revision())
	}
	if Decide(user, store.Snapshot(), directProd) != OutcomeVisible {
		t.Error("applied snapshot must carry the new policy")
	}
	drain(signal)
	watcher.Modify(api.stored(t))
	settle(watcher)
	if pending(signal) != 0 {
		t.Fatal("same-RV watch event signaled again")
	}
}

func TestSet_WrittenObjectNotNewerThanSnapshot_NotApplied(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)
	watcher := feed.opened(t)

	watcher.Modify(policySecretObject("5000", docWith("")))
	settle(watcher)
	signal, cancel := store.Subscribe()
	defer cancel()
	if _, err := store.Set(context.Background(), "prod", Assign(directGroupsDev, false), "100"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if store.Snapshot().Revision() != "5000" || pending(signal) != 0 {
		t.Fatalf("an older written RV must be left to the watch: rev=%q pending=%d", store.Snapshot().Revision(), pending(signal))
	}
}

func TestSet_StaleRevision_CASWithoutWrite(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	store := newTestStore(t, api)
	ctx := context.Background()
	for _, expected := range []string{"99", ""} {
		if _, err := store.Set(ctx, "prod", Assign(directGroupsDev, false), expected); !errors.Is(err, ErrRevisionMismatch) {
			t.Errorf("expected %q: %v, want ErrRevisionMismatch", expected, err)
		}
		if _, err := store.Set(ctx, "prod", Reset(), expected); !errors.Is(err, ErrRevisionMismatch) {
			t.Errorf("reset, expected %q: %v, want ErrRevisionMismatch", expected, err)
		}
	}
	if api.updates.Load() != 0 {
		t.Fatalf("stale revision wrote: %d updates", api.updates.Load())
	}

	absent := newFakeAPI(t)
	if _, err := newTestStore(t, absent).Set(ctx, "prod", Assign(directGroupsDev, false), "100"); !errors.Is(err, ErrRevisionMismatch) {
		t.Errorf("missing Secret with a revision: %v", err)
	}
	if absent.creates.Load() != 0 {
		t.Error("CAS failure created the Secret")
	}
}

func TestSet_NeighborKeepsInvalidEntryAndUnknownFieldsByteForByte(t *testing.T) {
	invalid := `{ "mode" : "groups", "groups" : [ ] }`
	future := `{"provider":"agent","mode":"groups","groups":["a"],"users":["u"]}`
	extra := `{"note" : "kept"}`
	doc := `{"schemaVersion":1,"meta":` + extra + `,"clusters":{"bad":` + invalid + `,"rc-7":` + future + `}}`
	api := newFakeAPI(t, policySecretObject("100", doc))
	store := newTestStore(t, api)

	if _, err := store.Set(context.Background(), "prod", Assign(directGroupsDev, false), "100"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	raw := storedRaw(t, api)
	if raw["bad"] != invalid || raw["rc-7"] != future {
		t.Fatalf("neighbors changed: bad=%s rc-7=%s", raw["bad"], raw["rc-7"])
	}
	if !strings.Contains(string(api.stored(t).Data[DataKey]), `"meta":`+extra) {
		t.Fatalf("unknown top-level field changed: %s", api.stored(t).Data[DataKey])
	}
}

func TestSet_ResetRemovesInvalidProviderlessAndOrphanKeepsNeighbors(t *testing.T) {
	neighbor := `{"provider":"direct" , "mode":"admin-only"}`
	doc := docWith(`"prod":{"mode":"all-authenticated"},"rc-gone":{"provider":"agent","mode":"groups","groups":["x"]},"keep":` + neighbor)
	api := newFakeAPI(t, policySecretObject("100", doc))
	store := newTestStore(t, api)
	ctx := context.Background()

	r1, err := store.Set(ctx, "prod", Reset(), "100")
	if err != nil {
		t.Fatalf("reset invalid entry: %v", err)
	}
	if _, err := store.Set(ctx, "rc-gone", Reset(), "100"); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("reset with a stale revision: %v", err)
	}
	if _, err := store.Set(ctx, "rc-gone", Reset(), r1); err != nil {
		t.Fatalf("reset orphan: %v", err)
	}
	raw := storedRaw(t, api)
	if len(raw) != 1 || raw["keep"] != neighbor {
		t.Fatalf("after resets: %v", raw)
	}
}

func TestSet_NoChangeWritesNothing(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":{"provider":"direct","mode":"groups","groups":["dev"]}`)))
	store := newTestStore(t, api)
	ctx := context.Background()
	if rev, err := store.Set(ctx, "prod", Assign(directGroupsDev, false), "100"); err != nil || rev != "100" {
		t.Fatalf("identical assign: rev=%q err=%v", rev, err)
	}
	if rev, err := store.Set(ctx, "absent", Reset(), "100"); err != nil || rev != "100" {
		t.Fatalf("reset of an absent entry: rev=%q err=%v", rev, err)
	}
	if api.updates.Load() != 0 {
		t.Fatalf("no-op Set wrote %d times", api.updates.Load())
	}
	missing := newFakeAPI(t)
	if rev, err := newTestStore(t, missing).Set(ctx, "prod", Reset(), ""); err != nil || rev != "" || missing.creates.Load() != 0 {
		t.Fatalf("reset with no Secret: rev=%q err=%v creates=%d", rev, err, missing.creates.Load())
	}
}

func TestSet_KeepsOtherDataKeysAndLabels(t *testing.T) {
	seed := policySecretObject("100", docWith(""))
	seed.Data["other"] = []byte("untouched")
	seed.Labels = map[string]string{"team": "platform"}
	api := newFakeAPI(t, seed)
	if _, err := newTestStore(t, api).Set(context.Background(), "prod", Assign(directGroupsDev, false), "100"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	stored := api.stored(t)
	if string(stored.Data["other"]) != "untouched" || stored.Labels["team"] != "platform" || stored.Labels[labels.ManagedByKey] != labels.ManagedByValue {
		t.Fatalf("data=%v labels=%v", stored.Data, stored.Labels)
	}
}

func TestSetAndDeleteIf_UnreadableDocumentWritesNothing(t *testing.T) {
	for _, doc := range []string{`{"schemaVersion":1,"clusters":{"rc-1":`, `{"schemaVersion":2,"clusters":{"rc-1":{"provider":"agent","mode":"admin-only"}}}`} {
		api := newFakeAPI(t, policySecretObject("100", doc))
		store := newTestStore(t, api)
		ctx := context.Background()
		for _, expected := range []string{"100", "99", ""} {
			if _, err := store.Set(ctx, "rc-1", Assign(agentAllAuth, true), expected); !errors.Is(err, ErrDocumentUnreadable) {
				t.Errorf("%s: Set expected=%q: %v, want ErrDocumentUnreadable", doc, expected, err)
			}
			if _, err := store.Set(ctx, "rc-1", Reset(), expected); !errors.Is(err, ErrDocumentUnreadable) {
				t.Errorf("%s: reset expected=%q: %v, want ErrDocumentUnreadable", doc, expected, err)
			}
		}
		if removed, err := store.DeleteIf(ctx, "rc-1", ProviderAgent); removed || !errors.Is(err, ErrDocumentUnreadable) {
			t.Errorf("%s: DeleteIf = %t, %v", doc, removed, err)
		}
		stored := api.stored(t)
		if api.updates.Load() != 0 || api.creates.Load() != 0 || stored.ResourceVersion != "100" || string(stored.Data[DataKey]) != doc {
			t.Errorf("%s: object touched: updates=%d creates=%d rv=%s", doc, api.updates.Load(), api.creates.Load(), stored.ResourceVersion)
		}
	}
}

func TestSet_LostRaceIsCASWithoutRetry(t *testing.T) {
	tests := []struct {
		name   string
		seed   []*corev1.Secret
		verb   string
		err    error
		expect string
	}{
		{"update conflict", []*corev1.Secret{policySecretObject("100", docWith(""))}, "update",
			apierrors.NewConflict(secretsGVR.GroupResource(), SecretName, errors.New("modified")), "100"},
		{"update not found", []*corev1.Secret{policySecretObject("100", docWith(""))}, "update",
			apierrors.NewNotFound(secretsGVR.GroupResource(), SecretName), "100"},
		{"create already exists", nil, "create",
			apierrors.NewAlreadyExists(secretsGVR.GroupResource(), SecretName), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeAPI(t, tc.seed...)
			var attempts atomic.Int32
			api.cs.PrependReactor(tc.verb, "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
				attempts.Add(1)
				return true, nil, tc.err
			})
			store := newTestStore(t, api)
			before := store.Snapshot()
			if _, err := store.Set(context.Background(), "prod", Assign(directGroupsDev, false), tc.expect); !errors.Is(err, ErrRevisionMismatch) {
				t.Fatalf("Set = %v, want ErrRevisionMismatch", err)
			}
			if attempts.Load() != 1 {
				t.Fatalf("lost race retried: %d attempts", attempts.Load())
			}
			if store.Snapshot() != before {
				t.Fatal("a failed write changed the snapshot")
			}
		})
	}
}

func TestSet_CreateNotFoundIsNotARace(t *testing.T) {
	api := newFakeAPI(t)
	api.cs.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, apierrors.NewNotFound(corev1.Resource("namespaces"), testNamespace)
	})
	_, err := newTestStore(t, api).Set(context.Background(), "prod", Assign(directGroupsDev, false), "")
	if err == nil || errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("missing namespace on Create = %v, want a plain API error", err)
	}
}

func TestSet_InvalidChangeRejectedBeforeAPI(t *testing.T) {
	api := newFakeAPI(t)
	store := newTestStore(t, api)
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"agent on prod": func() error {
			_, err := store.Set(ctx, "prod", Assign(agentAllAuth, false), "")
			return err
		},
		"empty groups": func() error {
			_, err := store.Set(ctx, "prod", Assign(Entry{Provider: ProviderDirect, Policy: Policy{Mode: ModeGroups}}, false), "")
			return err
		},
		"unknown provider": func() error {
			_, err := store.Set(ctx, "prod", Assign(Entry{Provider: "x", Policy: Policy{Mode: ModeAdminOnly}}, false), "")
			return err
		},
		"empty id": func() error {
			_, err := store.Set(ctx, "", Reset(), "")
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: %v, want ErrInvalidPolicy", name, err)
		}
	}
	if api.gets.Load() != 0 {
		t.Fatalf("invalid change reached the API: %d gets", api.gets.Load())
	}
}

func TestSet_DocumentTooLargeWritesNothing(t *testing.T) {
	big := `"` + strings.Repeat("x", MaxDocumentBytes-100) + `"`
	api := newFakeAPI(t, policySecretObject("100", `{"schemaVersion":1,"clusters":{},"blob":`+big+`}`))
	_, err := newTestStore(t, api).Set(context.Background(), "prod", Assign(directGroupsDev, false), "100")
	if !errors.Is(err, ErrDocumentTooLarge) {
		t.Fatalf("Set = %v, want ErrDocumentTooLarge", err)
	}
	if api.updates.Load() != 0 {
		t.Fatal("oversized document written")
	}
}

func TestSetMany_OneWriteForEveryChange(t *testing.T) {
	neighbor := `{"provider":"direct","mode":"admin-only"}`
	api := newFakeAPI(t, policySecretObject("100", docWith(`"rc-gone":{"provider":"agent","mode":"groups","groups":["x"]},"keep":`+neighbor)))
	store := newTestStore(t, api)
	revision, err := store.SetMany(context.Background(), []ClusterChange{
		{ClusterID: "prod", Change: Assign(directGroupsDev, false)},
		{ClusterID: "rc-1", Change: Assign(agentAllAuth, true)},
		{ClusterID: "rc-gone", Change: Reset()},
		{ClusterID: "absent", Change: Reset()},
	}, "100")
	if err != nil {
		t.Fatalf("SetMany: %v", err)
	}
	if api.updates.Load() != 1 || store.Snapshot().Revision() != revision || revision == "100" {
		t.Fatalf("updates=%d revision=%q snapshot=%q, want one write applied locally", api.updates.Load(), revision, store.Snapshot().Revision())
	}
	raw := storedRaw(t, api)
	if len(raw) != 3 || raw["keep"] != neighbor || raw["prod"] != `{"provider":"direct","mode":"groups","groups":["dev"]}` ||
		raw["rc-1"] != `{"provider":"agent","mode":"all-authenticated"}` {
		t.Fatalf("stored entries = %v", raw)
	}
	// The same batch again changes nothing and writes nothing.
	again, err := store.SetMany(context.Background(), []ClusterChange{
		{ClusterID: "prod", Change: Assign(directGroupsDev, false)},
		{ClusterID: "rc-gone", Change: Reset()},
	}, revision)
	if err != nil || again != revision || api.updates.Load() != 1 {
		t.Fatalf("no-op batch: rev=%q err=%v updates=%d", again, err, api.updates.Load())
	}
}

func TestSetMany_AllOrNothing(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	store := newTestStore(t, api)
	ctx := context.Background()
	for name, changes := range map[string][]ClusterChange{
		"none":      nil,
		"repeated":  {{ClusterID: "prod", Change: Reset()}, {ClusterID: "prod", Change: Assign(directGroupsDev, false)}},
		"empty id":  {{ClusterID: "prod", Change: Reset()}, {ClusterID: "", Change: Reset()}},
		"one wrong": {{ClusterID: "prod", Change: Assign(directGroupsDev, false)}, {ClusterID: "dev", Change: Assign(agentAllAuth, false)}},
	} {
		if _, err := store.SetMany(ctx, changes, "100"); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: %v, want ErrInvalidPolicy", name, err)
		}
	}
	if api.gets.Load() != 0 {
		t.Fatalf("an invalid batch reached the API: %d gets", api.gets.Load())
	}
	if _, err := store.SetMany(ctx, []ClusterChange{{ClusterID: "prod", Change: Reset()}, {ClusterID: "rc-1", Change: Assign(agentAllAuth, true)}}, "99"); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("stale batch: %v, want ErrRevisionMismatch", err)
	}
	if api.updates.Load() != 0 || storedRaw(t, api)["prod"] == "" {
		t.Fatal("a refused batch changed the document")
	}
}

func TestDeleteIf_AfterExternalChangeRemovesOnlyMatchingProvider(t *testing.T) {
	agentEntry := `{"provider":"agent","mode":"groups","groups":["dev"]}`
	collision := `{"provider":"direct","mode":"admin-only"}`
	api := newFakeAPI(t, policySecretObject("100", docWith(`"rc-1":`+agentEntry+`,"rc-2":`+collision)))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)
	feed.opened(t) // snapshot at RV 100; the watch delivers nothing from here on

	added := `{"provider":"direct","mode":"all-authenticated"}`
	api.externalUpdate(t, docWith(`"rc-1":`+agentEntry+`,"rc-2":`+collision+`,"prod":`+added))
	ctx := context.Background()

	removed, err := store.DeleteIf(ctx, "rc-1", ProviderAgent)
	if err != nil || !removed {
		t.Fatalf("DeleteIf agent = %t, %v", removed, err)
	}
	raw := storedRaw(t, api)
	if _, ok := raw["rc-1"]; ok || raw["rc-2"] != collision || raw["prod"] != added {
		t.Fatalf("after DeleteIf: %v", raw)
	}
	if _, ok := store.Snapshot().Lookup("prod"); !ok {
		t.Error("the written object (newer than the local snapshot) must be applied")
	}

	if removed, err := store.DeleteIf(ctx, "rc-2", ProviderAgent); err != nil || removed {
		t.Fatalf("DeleteIf on a direct entry = %t, %v", removed, err)
	}
	if removed, err := store.DeleteIf(ctx, "absent", ProviderAgent); err != nil || removed {
		t.Fatalf("DeleteIf on an absent entry = %t, %v", removed, err)
	}
	if raw := storedRaw(t, api); raw["rc-2"] != collision {
		t.Fatalf("direct entry touched: %v", raw)
	}
}

func TestDeleteIf_InvalidEntryOfMatchingProviderRemoved(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"rc-1":{"provider":"agent","mode":"bogus"},"x":{"mode":"admin-only"}`)))
	store := newTestStore(t, api)
	if removed, err := store.DeleteIf(context.Background(), "rc-1", ProviderAgent); err != nil || !removed {
		t.Fatalf("DeleteIf = %t, %v", removed, err)
	}
	if removed, err := store.DeleteIf(context.Background(), "x", ProviderAgent); err != nil || removed {
		t.Fatalf("provider-less entry matched: %t, %v", removed, err)
	}
}

func TestDeleteIf_RetriesConflictWithFreshGet(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"rc-1":{"provider":"agent","mode":"admin-only"}`)))
	var conflicts atomic.Int32
	api.cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		if conflicts.Add(1) <= 2 {
			return true, nil, apierrors.NewConflict(secretsGVR.GroupResource(), SecretName, errors.New("modified"))
		}
		return false, nil, nil
	})
	removed, err := newTestStore(t, api).DeleteIf(context.Background(), "rc-1", ProviderAgent)
	if err != nil || !removed {
		t.Fatalf("DeleteIf = %t, %v", removed, err)
	}
	if api.gets.Load() != 3 || conflicts.Load() != 3 {
		t.Fatalf("gets=%d update attempts=%d, want 3/3", api.gets.Load(), conflicts.Load())
	}
}

func TestDeleteIf_ConflictUntilDeadline(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"rc-1":{"provider":"agent","mode":"admin-only"}`)))
	api.cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, apierrors.NewConflict(secretsGVR.GroupResource(), SecretName, errors.New("modified"))
	})
	opts := testOptions()
	opts.WriteTimeout = 30 * time.Millisecond
	store, err := NewStore(api.cs, testNamespace, opts)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	removed, err := store.DeleteIf(context.Background(), "rc-1", ProviderAgent)
	if removed || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DeleteIf = %t, %v; want a deadline error", removed, err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("DeleteIf overran its deadline: %s", elapsed)
	}
}

func TestDeleteIf_SecretMissingOrDeletedUnderUpdate(t *testing.T) {
	ctx := context.Background()
	if removed, err := newTestStore(t, newFakeAPI(t)).DeleteIf(ctx, "rc-1", ProviderAgent); err != nil || removed {
		t.Fatalf("missing Secret: %t, %v", removed, err)
	}
	api := newFakeAPI(t, policySecretObject("100", docWith(`"rc-1":{"provider":"agent","mode":"admin-only"}`)))
	api.cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, apierrors.NewNotFound(secretsGVR.GroupResource(), SecretName)
	})
	if removed, err := newTestStore(t, api).DeleteIf(ctx, "rc-1", ProviderAgent); err != nil || removed {
		t.Fatalf("deleted under the Update: %t, %v", removed, err)
	}
}
