// store_test.go verifies the read side on a fake dynamic client: the cache
// answers after sync and tells listeners about a revocation, a cache miss
// costs one GET bounded by the lookup rate, an id of the wrong shape costs
// none, and last-use writes are thinned per token.
package kubeaccess

import (
	"context"
	"sync"
	"testing"
	"time"

	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func newTestStore(t *testing.T, client *dynamicfake.FakeDynamicClient, qps int, lastUsed time.Duration) *Store {
	t.Helper()
	store, err := NewStore(client, StoreOptions{Namespace: testNamespace, MissLookupQPS: qps, LastUsedInterval: lastUsed})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func countGets(client *dynamicfake.FakeDynamicClient, resource string) int {
	count := 0
	for _, action := range client.Actions() {
		if action.GetVerb() == "get" && action.GetResource().Resource == resource {
			count++
		}
	}
	return count
}

type recordingListener struct {
	mu     sync.Mutex
	tokens []string
	grants []string
}

func (l *recordingListener) TokenChanged(id, _ string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tokens = append(l.tokens, id)
}

func (l *recordingListener) GrantChanged(user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.grants = append(l.grants, user)
}

func (l *recordingListener) sawToken(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, seen := range l.tokens {
		if seen == id {
			return true
		}
	}
	return false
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

func TestStore_CacheAnswersAndListenersSeeRevocation(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	_, token, err := writer.Issue(context.Background(), alice, "", settingsWith(nil))
	if err != nil {
		t.Fatal(err)
	}
	store := newTestStore(t, client, 5, 0)
	listener := &recordingListener{}
	store.AddListener(listener)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go store.Run(ctx)
	waitUntil(t, "cache sync", store.HasSynced)

	got, found, err := store.Token(ctx, token.ID)
	if err != nil || !found || got.User != alice.User {
		t.Fatalf("Token = %+v, %v, %v", got, found, err)
	}
	if grant, err := store.Grant(ctx, alice.User); err != nil || grant == nil || grant.GroupsHash != "h1" {
		t.Fatalf("Grant = %+v, %v", grant, err)
	}
	if tokens := store.TokensOf(alice.User); len(tokens) != 1 {
		t.Fatalf("TokensOf = %d", len(tokens))
	}

	if err := writer.Revoke(context.Background(), token.ID, ""); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "revocation in the cache", func() bool {
		_, found, _ := store.Token(ctx, token.ID)
		return !found
	})
	waitUntil(t, "listener told about the revocation", func() bool { return listener.sawToken(token.ID) })
}

func TestStore_ForgetsLastUseBookkeepingOfADeletedToken(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	_, token, err := writer.Issue(context.Background(), alice, "", settingsWith(nil))
	if err != nil {
		t.Fatal(err)
	}
	store := newTestStore(t, client, 5, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go store.Run(ctx)
	waitUntil(t, "cache sync", store.HasSynced)
	store.TouchLastUsed(token, "203.0.113.7", "kubectl", now)
	if err := writer.Revoke(context.Background(), token.ID, ""); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "bookkeeping dropped", func() bool {
		store.lastUsedMu.Lock()
		defer store.lastUsedMu.Unlock()
		_, kept := store.lastUsedWritten[token.ID]
		return !kept
	})
}

func TestStore_MissIsOneBoundedGet(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	_, token, err := writer.Issue(context.Background(), alice, "", settingsWith(nil))
	if err != nil {
		t.Fatal(err)
	}
	// Not started: the cache is empty, as on a replica that has not seen the
	// token yet.
	store := newTestStore(t, client, 1, 0)
	client.ClearActions()

	got, found, err := store.Token(context.Background(), token.ID)
	if err != nil || !found || got.ID != token.ID {
		t.Fatalf("miss lookup = %+v, %v, %v", got, found, err)
	}
	if countGets(client, "kubeaccesstokens") != 1 {
		t.Fatalf("gets = %d, want 1", countGets(client, "kubeaccesstokens"))
	}
	// The rate (1/s, burst 1) is spent: the next miss is refused without a read.
	if _, found, _ := store.Token(context.Background(), "0123456789abcdef0123"); found {
		t.Fatal("unknown id found")
	}
	if countGets(client, "kubeaccesstokens") != 1 {
		t.Fatal("a miss beyond the rate read the API")
	}
	// A malformed id never reads the API.
	fresh := newTestStore(t, client, 100, 0)
	client.ClearActions()
	if _, found, _ := fresh.Token(context.Background(), "../../secrets"); found || len(client.Actions()) != 0 {
		t.Fatalf("malformed id read the API: %v", client.Actions())
	}
}

func TestStore_LastUsedThinnedPerToken(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	_, token, err := writer.Issue(context.Background(), alice, "", settingsWith(nil))
	if err != nil {
		t.Fatal(err)
	}
	store := newTestStore(t, client, 5, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go store.Run(ctx)
	waitUntil(t, "cache sync", store.HasSynced)
	client.ClearActions()

	store.TouchLastUsed(token, "203.0.113.7", "kubectl/v1.33.0", now)
	store.TouchLastUsed(token, "203.0.113.7", "kubectl/v1.33.0", now.Add(time.Minute))
	waitUntil(t, "last-use write", func() bool {
		got, _, _ := store.Token(ctx, token.ID)
		return got.LastUsedIP == "203.0.113.7"
	})
	patches := 0
	for _, action := range client.Actions() {
		if patch, ok := action.(k8stesting.PatchAction); ok && patch.GetSubresource() == "status" {
			patches++
		}
	}
	if patches != 1 {
		t.Fatalf("status patches = %d, want 1", patches)
	}
}
