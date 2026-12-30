// access_test.go covers the "access" section: records read one
// by one, a damaged one still blocking; a section or a document that cannot be
// read keeping the last value; the writes — on the newest document, repeated
// after a lost race, refused into an unreadable section and for a blocked
// administrator, leaving every other section and unknown field in place — and a
// block written on one replica reaching another through the Secret.
package visibility

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

const accessAdmin = "root@example.com"

var accessNow = time.Date(2026, 12, 27, 0, 52, 3, 0, time.UTC)

func accessDocument(section string) string {
	return `{"schemaVersion":1,"clusters":{},"access":` + section + `}`
}

func blockedUsers(snapshot *Snapshot) string {
	var users []string
	for _, block := range snapshot.Blocks() {
		users = append(users, block.User)
	}
	return strings.Join(users, ",")
}

func TestAccess_EveryRecordIsReadByItself(t *testing.T) {
	snapshot := ParseSnapshot("7", []byte(accessDocument(`{
		"blocked": {
			" Alice@Example.com ": {"at":"2026-12-27T00:52:03Z","by":"root@example.com"},
			"bob@example.com": {"at":"yesterday","by":7,"until":"2026-12-27T01:00:00Z"},
			"carol@example.com": null,
			"dave@example.com": "blocked",
			"  ": {}
		},
		"released": {
			"Erin@example.com": {"until":"2026-12-27T00:57:03Z","by":"root@example.com"},
			"frank@example.com": {"until":"soon"},
			"grace@example.com": 5
		},
		"later": {"kept": true}
	}`)))
	if got := blockedUsers(snapshot); got != "alice@example.com,bob@example.com,carol@example.com,dave@example.com" {
		t.Fatalf("blocked = %s", got)
	}
	if alice := snapshot.Blocks()[0]; !alice.At.Equal(accessNow) || alice.By != accessAdmin {
		t.Errorf("alice = %+v", alice)
	}
	if bob := snapshot.Blocks()[1]; !bob.At.IsZero() || bob.By != "" {
		t.Errorf("bob = %+v, want a block without what cannot be read", bob)
	}
	for user, want := range map[string]bool{"ALICE@example.com": true, " bob@example.com": true, "erin@example.com": false, "": false} {
		if snapshot.Blocked(user) != want {
			t.Errorf("Blocked(%q) = %v", user, !want)
		}
	}
	if hold := snapshot.Hold("erin@example.com ", accessNow); hold != 5*time.Minute {
		t.Errorf("erin's hold = %s", hold)
	}
	if hold := snapshot.Hold("erin@example.com", accessNow.Add(5*time.Minute)); hold != 0 {
		t.Errorf("erin's hold at its end = %s", hold)
	}
	// A hold without a readable end would never end: it is none.
	if releases := snapshot.Releases(accessNow); len(releases) != 1 || releases[0].User != "erin@example.com" ||
		!releases[0].Until.Equal(accessNow.Add(5*time.Minute)) || releases[0].By != accessAdmin {
		t.Errorf("releases = %+v, want erin's alone", releases)
	}
	if releases := snapshot.Releases(accessNow.Add(5 * time.Minute)); len(releases) != 0 {
		t.Errorf("releases at the end = %+v", releases)
	}
	var none *Snapshot
	if none.Blocked("alice@example.com") || none.Hold("erin@example.com", accessNow) != 0 || none.Blocks() != nil || none.Releases(accessNow) != nil {
		t.Error("a snapshot that is not there keeps somebody out")
	}
}

func TestAccess_WhatCannotBeReadKeepsTheLastValue(t *testing.T) {
	good := `{"blocked":{"alice@example.com":{}},"released":{"bob@example.com":{"until":"2100-01-01T00:00:00Z"}}}`
	for name, tc := range map[string]struct {
		document   string
		held       bool
		unreadable bool // a write is refused
	}{
		"not a document":          {`{`, true, true},
		"another schema":          {`{"schemaVersion":2}`, true, true},
		"the section is a list":   {accessDocument(`["alice@example.com"]`), true, true},
		"the section is null":     {accessDocument(`null`), true, true},
		"blocked is a list":       {accessDocument(`{"blocked":["alice@example.com"]}`), false, true},
		"released is a string":    {accessDocument(`{"blocked":{"alice@example.com":{}},"released":"x"}`), true, true},
		"blocked is null":         {accessDocument(`{"blocked":null}`), false, true},
		"another section is lost": {`{"schemaVersion":1,"kubectl":7,"access":` + good + `}`, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t, policySecretObject("5", accessDocument(good)))
			store := newTestStore(t, api)
			runStore(t, store)
			waitFor(t, "the first read", func() bool { return store.Snapshot().Loaded() })
			api.externalUpdate(t, tc.document)
			waitFor(t, "the new document", func() bool { return store.Snapshot().Revision() != "5" })
			snapshot := store.Snapshot()
			if blockedUsers(snapshot) != "alice@example.com" {
				t.Errorf("blocked = %q, want alice as read before", blockedUsers(snapshot))
			}
			if held := snapshot.Hold("bob@example.com", time.Now()) > 0; held != tc.held {
				t.Errorf("bob held = %v, want %v", held, tc.held)
			}

			err := store.Block(t.Context(), "carol@example.com", accessAdmin, accessNow)
			if !tc.unreadable {
				if err != nil {
					t.Fatalf("Block = %v", err)
				}
				return
			}
			if !errors.Is(err, ErrAccessUnreadable) && !errors.Is(err, ErrDocumentUnreadable) {
				t.Errorf("Block = %v, want a refusal to write over it", err)
			}
			if stored := string(api.stored(t).Data[DataKey]); stored != tc.document {
				t.Errorf("the document was rewritten: %s", stored)
			}
		})
	}
}

func TestAccess_AProcessThatStartsOnADamagedSectionBlocksNobody(t *testing.T) {
	store := newTestStore(t, newFakeAPI(t, policySecretObject("5", accessDocument(`[]`))))
	select {
	case <-store.FirstRead():
		t.Fatal("read before Run")
	default:
	}
	runStore(t, store)
	select {
	case <-store.FirstRead(): // an unreadable document is an answer too
	case <-time.After(5 * time.Second):
		t.Fatal("the first read is not reported")
	}
	if got := blockedUsers(store.Snapshot()); got != "" {
		t.Errorf("blocked = %s", got)
	}
}

func TestAccess_BlockUnblockAndReleaseWriteTheSectionAlone(t *testing.T) {
	before := `{"schemaVersion":1,"clusters":{"prod":{"provider":"direct","mode":"admin-only","new":1}},"access":{"blocked":{"Eve@example.com":{"at":"x","why":"<left>"}},"later":[1]},"future":{"a": 1}}`
	api := newFakeAPI(t, policySecretObject("5", before))
	store := newTestStore(t, api)
	ctx := t.Context()

	if err := store.Block(ctx, " Alice@Example.com", " Root@example.com", accessNow); err != nil {
		t.Fatal(err)
	}
	// The caller acts on the snapshot right after: it has the block.
	if got := blockedUsers(store.Snapshot()); got != "alice@example.com,eve@example.com" {
		t.Fatalf("blocked = %s", got)
	}
	document := string(api.stored(t).Data[DataKey])
	for _, want := range []string{
		`"alice@example.com":{"at":"2026-12-27T00:52:03Z","by":"root@example.com"}`,
		`"clusters":{"prod":{"provider":"direct","mode":"admin-only","new":1}}`, `"later":[1]`, `"future":{"a": 1}`, `"why":`,
	} {
		if !strings.Contains(document, want) {
			t.Errorf("no %s in %s", want, document)
		}
	}

	// Blocked again, under another spelling: the first record stays, nothing is written.
	updates := api.updates.Load()
	if err := store.Block(ctx, "ALICE@example.com", "other@example.com", accessNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Block(ctx, "eve@example.com", accessAdmin, accessNow); err != nil {
		t.Fatal(err)
	}
	if api.updates.Load() != updates || store.Snapshot().Blocks()[0].By != accessAdmin {
		t.Errorf("a repeated block rewrote the record: %+v", store.Snapshot().Blocks()[0])
	}

	for _, user := range []string{"alice@example.com", "EVE@example.com", "nobody@example.com"} {
		if err := store.Unblock(ctx, user, accessAdmin); err != nil {
			t.Fatal(err)
		}
	}
	if got := blockedUsers(store.Snapshot()); got != "" {
		t.Errorf("blocked after the unblocks = %s", got)
	}

	if err := store.Release(ctx, "Bob@example.com", accessAdmin, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.Release(ctx, "carol@example.com", accessAdmin, time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if release, held := store.Snapshot().Release("Carol@example.com", time.Now()); !held || release.By != accessAdmin ||
		time.Until(release.Until) < 4*time.Minute || time.Until(release.Until) > 5*time.Minute {
		t.Errorf("carol's hold = %+v, %v", release, held)
	}
	if document := string(api.stored(t).Data[DataKey]); strings.Contains(document, "bob@") || !strings.Contains(document, "carol@") {
		t.Errorf("an ended hold stays or a new one is lost: %s", document)
	}
}

func TestAccess_TheFirstBlockCreatesTheSecretAndTheLastUnblockEmptiesIt(t *testing.T) {
	api := newFakeAPI(t)
	store := newTestStore(t, api)
	if err := store.Unblock(t.Context(), "alice@example.com", accessAdmin); err != nil || api.stored(t) != nil {
		t.Fatalf("an unblock of nobody: %v, Secret %v", err, api.stored(t))
	}
	if err := store.Block(t.Context(), "alice@example.com", accessAdmin, accessNow); err != nil {
		t.Fatal(err)
	}
	if !store.Snapshot().Blocked("alice@example.com") {
		t.Fatal("not blocked")
	}
	if err := store.Unblock(t.Context(), "alice@example.com", accessAdmin); err != nil {
		t.Fatal(err)
	}
	if document := string(api.stored(t).Data[DataKey]); document != `{"schemaVersion":1,"clusters":{}}` {
		t.Errorf("document = %s, want no trace of the section", document)
	}
}

func TestAccess_AWriteThatLosesARaceIsRepeatedOnTheNewDocument(t *testing.T) {
	conflict := func(api *fakeAPI) error {
		return apierrors.NewConflict(secretsGVR.GroupResource(), SecretName, nil)
	}
	for name, tc := range map[string]struct {
		verb  string
		start []*corev1.Secret
		lose  func(*fakeAPI) error
	}{
		"another writer updated it": {"update", []*corev1.Secret{policySecretObject("5", accessDocument(`{}`))}, conflict},
		"the Secret was deleted": {"update", []*corev1.Secret{policySecretObject("5", accessDocument(`{}`))}, func(api *fakeAPI) error {
			if err := api.cs.Tracker().Delete(secretsGVR, testNamespace, SecretName); err != nil {
				return err
			}
			return apierrors.NewNotFound(secretsGVR.GroupResource(), SecretName)
		}},
		"another writer created it": {"create", nil, func(api *fakeAPI) error {
			if err := api.cs.Tracker().Add(policySecretObject("9", accessDocument(`{"blocked":{"eve@example.com":{}}}`))); err != nil {
				return err
			}
			return apierrors.NewAlreadyExists(secretsGVR.GroupResource(), SecretName)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t, tc.start...)
			lost := false
			api.cs.PrependReactor(tc.verb, "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
				if lost {
					return false, nil, nil
				}
				lost = true
				return true, nil, tc.lose(api)
			})
			store := newTestStore(t, api)
			if err := store.Block(t.Context(), "alice@example.com", accessAdmin, accessNow); err != nil {
				t.Fatalf("Block = %v", err)
			}
			want := "alice@example.com"
			if tc.verb == "create" {
				want += ",eve@example.com" // the other writer's stays
			}
			if got := blockedUsers(store.Snapshot()); got != want || !lost {
				t.Errorf("blocked = %s, want %s (race lost: %v)", got, want, lost)
			}
		})
	}
}

func TestAccess_AWriteThatFailsChangesNothingAndEnds(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("5", accessDocument(`{}`)))
	api.cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("etcd is away"))
	})
	store := newTestStore(t, api)
	if err := store.Block(t.Context(), "alice@example.com", accessAdmin, accessNow); err == nil || store.Snapshot().Blocked("alice@example.com") {
		t.Fatalf("Block = %v, blocked = %v", err, store.Snapshot().Blocked("alice@example.com"))
	}

	// Races lost for ever end with the write timeout.
	always := newFakeAPI(t, policySecretObject("5", accessDocument(`{}`)))
	always.cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, apierrors.NewConflict(secretsGVR.GroupResource(), SecretName, nil)
	})
	options := testOptions()
	options.WriteTimeout = 30 * time.Millisecond
	busy, err := NewStore(always.cs, testNamespace, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := busy.Block(context.Background(), "alice@example.com", accessAdmin, accessNow); !apierrors.IsConflict(err) {
		t.Fatalf("Block = %v, want the conflict after the timeout", err)
	}
}

func TestAccess_OfTwoAdministratorsWhoBlockEachOtherTheSecondIsRefused(t *testing.T) {
	api := newFakeAPI(t)
	store := newTestStore(t, api)
	if err := store.Block(t.Context(), "ann@example.com", "bea@example.com", accessNow); err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func() error{
		"block":   func() error { return store.Block(t.Context(), "bea@example.com", "Ann@example.com", accessNow) },
		"unblock": func() error { return store.Unblock(t.Context(), "ann@example.com", "ann@example.com") },
		"release": func() error {
			return store.Release(t.Context(), "bea@example.com", "ann@example.com", time.Now().Add(time.Minute))
		},
	} {
		if err := write(); !errors.Is(err, ErrCallerBlocked) {
			t.Errorf("%s by a blocked administrator = %v", name, err)
		}
	}
	if got := blockedUsers(store.Snapshot()); got != "ann@example.com" {
		t.Errorf("blocked = %s", got)
	}
}

func TestAccess_ARepeatedBlockCatchesUpWithTheDocument(t *testing.T) {
	// The watch lags (Run never ran): the block is another replica's.
	api := newFakeAPI(t, policySecretObject("5", accessDocument(`{"blocked":{"alice@example.com":{}}}`)))
	store := newTestStore(t, api)
	if err := store.Block(t.Context(), "alice@example.com", accessAdmin, accessNow); err != nil {
		t.Fatal(err)
	}
	if api.updates.Load() != 0 || !store.Snapshot().Blocked("alice@example.com") {
		t.Errorf("updates = %d, blocked = %v; want the document's block seen", api.updates.Load(), store.Snapshot().Blocked("alice@example.com"))
	}
}

func TestAccess_AStateReadBeforeTheDeletionDoesNotComeBack(t *testing.T) {
	old := policySecretObject("105", accessDocument(`{"blocked":{"alice@example.com":{}}}`))
	for name, gone := range map[string]func(*Store){
		"the watch brought the deletion": func(s *Store) { s.applyDeleted("106") },
		"a Get found none":               func(s *Store) { s.applyNotFound(s.Snapshot()) },
	} {
		for how, apply := range map[string]func(*Store, *corev1.Secret){"read": (*Store).applyObserved, "written": (*Store).applyWritten} {
			t.Run(name+", "+how, func(t *testing.T) {
				store := newTestStore(t, newFakeAPI(t))
				store.applyObserved(old)
				gone(store)
				apply(store, old)
				if store.Snapshot().Revision() != "" || store.Snapshot().Blocked("alice@example.com") {
					t.Error("the deleted Secret is back")
				}
				apply(store, policySecretObject("107", accessDocument(`{"blocked":{"bob@example.com":{}}}`)))
				if !store.Snapshot().Blocked("bob@example.com") {
					t.Error("the Secret created anew was dropped")
				}
			})
		}
	}
}

// The first block on a hub creates the Secret; a read that looked just before
// must not declare it deleted.
func TestAccess_ABlockWrittenWhileAReadFindsNoSecretStays(t *testing.T) {
	api := newFakeAPI(t)
	store := newTestStore(t, api)
	reads := 0
	api.getFault = func() error {
		reads++
		if reads != 1 {
			return nil
		}
		// The server found nothing for this Get; before its answer is applied
		// an administrator's block creates the Secret. By hand: the fake
		// client holds its lock in here.
		created := policySecretObject(api.nextRV(), accessDocument(`{"blocked":{"alice@example.com":{}}}`))
		if err := api.cs.Tracker().Add(created); err != nil {
			t.Error(err)
		}
		store.applyWritten(created)
		return apierrors.NewNotFound(secretsGVR.GroupResource(), SecretName)
	}
	if err := store.load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !store.Snapshot().Blocked("alice@example.com") {
		t.Fatal("the block is lost on the replica that wrote it")
	}
	store.applyObserved(api.externalUpdate(t, accessDocument(`{"blocked":{"bob@example.com":{}}}`)))
	if !store.Snapshot().Blocked("bob@example.com") {
		t.Error("later changes of the document are dropped")
	}
}

func TestAccess_AUserNameIsRequired(t *testing.T) {
	store := newTestStore(t, newFakeAPI(t))
	for _, user := range []string{"", "  ", strings.Repeat("a", maxSignInUserLength+1)} {
		if err := store.Block(t.Context(), user, accessAdmin, accessNow); !errors.Is(err, ErrInvalidAccessUser) {
			t.Errorf("Block of %d characters = %v", len(user), err)
		}
	}
}

func TestAccess_ABlockOnOneReplicaReachesTheOther(t *testing.T) {
	api := newFakeAPI(t)
	leader, follower := newTestStore(t, api), newTestStore(t, api)
	runStore(t, leader)
	runStore(t, follower)
	waitFor(t, "both to read", func() bool { return leader.Snapshot().Loaded() && follower.Snapshot().Loaded() })
	signal, cancel := follower.Subscribe()
	defer cancel()

	if err := leader.Block(t.Context(), "alice@example.com", accessAdmin, accessNow); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the block on the other replica", func() bool { return follower.Snapshot().Blocked("alice@example.com") })
	if pending(signal) == 0 {
		t.Error("the other replica's dispatcher got no signal")
	}
	// A replica that starts later has it from its first read.
	late := newTestStore(t, api)
	runStore(t, late)
	<-late.FirstRead()
	if !late.Snapshot().Blocked("alice@example.com") {
		t.Error("a restarted replica forgot the block")
	}
	if err := leader.Unblock(t.Context(), "alice@example.com", accessAdmin); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the unblock on the other replica", func() bool { return !follower.Snapshot().Blocked("alice@example.com") })
}
