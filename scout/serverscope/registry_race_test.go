// registry_race_test.go — the Source under the core's access.Registry:
// evaluations, layers, subscriptions and informer identities race
// binding changes, invalidations and Forget without a data race, a deadlock or
// a leaked feed; run with -race.
package serverscope

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/kubernetes/access"
)

// registryBackend: every cluster served, every client a fake API server
// (reviews answer no rules), callers from the context.
type registryBackend struct{ *fakeCallers }

func (registryBackend) HasCluster(string) bool { return true }

func (registryBackend) ClientFor(context.Context, string) (kubernetes.Interface, error) {
	return fake.NewSimpleClientset(), nil
}

func (registryBackend) ContextNamespace(string) string              { return "default" }
func (registryBackend) RegisterInvalidation(string, string, func()) {}
func (registryBackend) UnregisterInvalidation(string, string)       {}

func (registryBackend) ReviewClient(context.Context, string, []string) (kubernetes.Interface, error) {
	return fake.NewSimpleClientset(), nil
}

func (registryBackend) CallerClient(context.Context, string, string, []string) (kubernetes.Interface, error) {
	return fake.NewSimpleClientset(), nil
}

func (registryBackend) ReviewProblem(error) string { return "" }

func (registryBackend) Synthetic(user string) bool { return syntheticusers.Is(user) }

func TestSource_UnderTheRegistryRacesCleanly(t *testing.T) {
	pools := resourcePools{rb: newFakeBindingPool(), crb: newFakeBindingPool()}
	pools.rb.setBinding(roleBinding("team-a", "dev", "1", group("vorpilot:dev")))
	pools.rb.setBinding(roleBinding("team-x", "alice", "1", user("alice@example.com")))
	backend := registryBackend{&fakeCallers{}}
	var source *Source
	registry := access.NewGrantedRegistry(backend, func(cfg access.Config, changed func(string, access.GrantsChange)) access.GrantSource {
		source = newSource(backend, pools, cfg, testLogger(t), changed)
		source.debounceAfter, source.maxDelay = 5*time.Millisecond, 20*time.Millisecond
		return source
	}, access.Config{RefreshTTL: 50 * time.Millisecond}, testLogger(t))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, name := range []string{"alice@example.com", "bob@example.com"} {
		callerCtx := as(name, "dev")
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				readCtx, done := context.WithTimeout(callerCtx, 300*time.Millisecond)
				if scope, release := registry.Acquire(callerCtx, "c1"); scope != nil {
					_, _ = scope.View(readCtx)
					stop := scope.SubscribeAs(callerCtx, func() {})
					stop()
					release()
				}
				hold := registry.HoldSubjects("c1")
				_, _, _ = registry.InformerIdentity(readCtx, "c1", "team-a")
				hold()
				done()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			extra := group(fmt.Sprintf("vorpilot:g%d", i%2)) // a change each round
			pools.rb.setBinding(roleBinding("team-a", "dev", fmt.Sprint(i+2), group("vorpilot:dev"), extra))
			pools.crb.setBinding(clusterBinding("ops", user("alice@example.com"), extra))
			source.invalidated("c1")
			if i%10 == 9 {
				registry.Forget("c1")
			}
			time.Sleep(3 * time.Millisecond)
		}
	}()
	wg.Wait()

	registry.Stop()
	_, rbRefs := pools.rb.stats()
	_, crbRefs := pools.crb.stats()
	if rbRefs != 0 || crbRefs != 0 {
		t.Fatalf("feeds left after Stop: rolebindings %d, clusterrolebindings %d", rbRefs, crbRefs)
	}
}
