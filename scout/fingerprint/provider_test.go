// provider_test.go tests ClusterProvider (kube-system UUID and the hub's namespace →
// HWID).
package fingerprint

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const testUID = "11111111-2222-3333-4444-555555555555"

// The identity of a hub must not change across releases and refactors: every license is
// bound to it. The values were computed apart from this package:
//
//	sha256("3|cluster_uid|11111111-2222-3333-4444-555555555555/VORPILOT")
//
// If this fails, fix the code; a new scheme is a new FPVersion, never new values here.
func TestClusterProvider_IdentityGolden(t *testing.T) {
	for namespace, want := range map[string]struct{ hash, hwid string }{
		"vorpilot": {
			hash: "d939c4f8e841c044f3149e9e7eb9dedde6f82f002bf295c0fa20e21c13a3b05b",
			hwid: "HWID-d939-c4f8-e841-c044-f314-9e9e",
		},
		"vorpilot2": {
			hash: "11d702f9e2fce86328495ace26ec11515a28b98a7deb05ada93eb2570f68a6ae",
			hwid: "HWID-11d7-02f9-e2fc-e863-2849-5ace",
		},
	} {
		t.Run(namespace, func(t *testing.T) {
			v, err := NewClusterProvider(newClusterFixture(testUID), namespace, nil).GetVector(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if v.Version != 3 || v.Signals[SigClusterUID] != want.hash {
				t.Errorf("vector = v%d %s, want v3 %s", v.Version, v.Signals[SigClusterUID], want.hash)
			}
			if got := v.DisplayID(); got != want.hwid {
				t.Errorf("HWID = %s, want %s", got, want.hwid)
			}
		})
	}
}

func newClusterFixture(uid string) *fake.Clientset {
	return fake.NewSimpleClientset(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(uid)},
	})
}

func TestClusterProvider(t *testing.T) {
	p := NewClusterProvider(newClusterFixture(testUID), "vorpilot", nil)

	v, err := p.GetVector(context.Background())
	if err != nil {
		t.Fatalf("GetVector: %v", err)
	}
	if len(v.Signals) != 1 {
		t.Fatalf("Signals = %v, want exactly one (cluster_uid)", v.Signals)
	}
	if !v.IsIdentity() {
		t.Error("the vector of a hub is not an identity")
	}
	if prev, err := p.GetVectorPrev(context.Background()); prev != nil || err != nil {
		t.Errorf("GetVectorPrev = %v, %v; this is not a bridge build", prev, err)
	}

	fp, err := p.Get(context.Background())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !strings.HasPrefix(fp, "HWID-") {
		t.Errorf("Get() = %q, want the HWID-… shape", fp)
	}
	// HWID-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX = "HWID-" (5) + 24 hex + 5 dashes = 34.
	if len(fp) != 34 {
		t.Errorf("Get() len = %d, want 34", len(fp))
	}
}

// Half an identity would be shared by hubs that have nothing to do with each other.
func TestClusterProvider_NoIdentityWithoutBothHalves(t *testing.T) {
	for name, p := range map[string]*ClusterProvider{
		"no cluster UID":   NewClusterProvider(newClusterFixture(""), "vorpilot", nil),
		"no hub namespace": NewClusterProvider(newClusterFixture(testUID), "", nil),
	} {
		t.Run(name, func(t *testing.T) {
			if v, err := p.GetVector(context.Background()); !errors.Is(err, ErrNoIdentity) {
				t.Fatalf("GetVector = %v, %v; want ErrNoIdentity", v, err)
			}
			if p.cached != nil {
				t.Error("a missing identity was cached")
			}
		})
	}
}

// The kube-system GET is one call per process, however often diagnostics ask.
func TestClusterProvider_CachesTheAPICall(t *testing.T) {
	cs := newClusterFixture("cached-uid")

	var gets int
	cs.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		gets++
		return false, nil, nil // fall through to the tracker
	})

	p := NewClusterProvider(cs, "vorpilot", nil)
	for i := 0; i < 3; i++ {
		if _, err := p.GetVector(context.Background()); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if gets != 1 {
		t.Errorf("kube-system fetched %d times, want 1", gets)
	}
}

func TestClusterProvider_NamespaceNotFound(t *testing.T) {
	p := NewClusterProvider(fake.NewSimpleClientset(), "vorpilot", nil) // no namespaces

	if _, err := p.GetVector(context.Background()); err == nil {
		t.Fatal("GetVector expected an error for a missing kube-system namespace")
	}
	// A failed fetch must not be cached as a valid identity.
	if p.cached != nil {
		t.Error("a failed fetch was cached")
	}
}
