// incluster_test.go covers the process's in-cluster environment: read once,
// empty outside a cluster, refused inside one without POD_NAMESPACE, and the
// environment Prepare read reaching the license and Wire's parts. It also gives
// the tests deps of an App inside a cluster.
package hub

import (
	"errors"
	"testing"

	k8sclient "k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/app"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// inClusterDeps is deps of a process inside a cluster whose own client is
// clientset, in namespace.
func inClusterDeps(deps app.PrepareDeps, clientset k8sclient.Interface, namespace string) hubPrepareDeps {
	return hubPrepareDeps{PrepareDeps: deps, inClusterEnv: inClusterEnv{InCluster: clientset, PodNamespace: namespace}}
}

// outsideCluster is deps of a process outside a cluster.
func outsideCluster(deps app.PrepareDeps) hubPrepareDeps { return hubPrepareDeps{PrepareDeps: deps} }

func TestReadInCluster_OutsideAClusterIsEmpty(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("POD_NAMESPACE", "vorp-system")
	env, err := readInCluster(nil)
	if err != nil {
		t.Fatalf("outside a cluster: %v", err)
	}
	if env.InCluster != nil || env.InClusterConfig != nil || env.PodNamespace != "" {
		t.Fatalf("outside a cluster: %+v, want nothing (not even the namespace)", env)
	}
}

func TestReadInCluster_OutsideAClusterNeedsNoNamespace(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("POD_NAMESPACE", "")
	if _, err := readInCluster(nil); err != nil {
		t.Fatalf("outside a cluster: %v, want no error without POD_NAMESPACE", err)
	}
}

// TestInClusterEnvOf_Namespace: inside a cluster the namespace is the pod's
// own, and a missing one is refused instead of guessed.
func TestInClusterEnvOf_Namespace(t *testing.T) {
	restCfg := &rest.Config{Host: "https://kubernetes.default.svc"}
	env, err := inClusterEnvOf(restCfg, "vorp-system", quietLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if env.InCluster == nil || env.InClusterConfig != restCfg || env.PodNamespace != "vorp-system" {
		t.Fatalf("inside a cluster: %+v, want the client, its config and the pod's namespace", env)
	}
	env, err = inClusterEnvOf(restCfg, "", quietLogger(t))
	if !errors.Is(err, errNoPodNamespace) {
		t.Fatalf("without POD_NAMESPACE: err = %v, want %v", err, errNoPodNamespace)
	}
	if env != (inClusterEnv{}) {
		t.Fatalf("without POD_NAMESPACE: %+v, want nothing", env)
	}
}

func TestInClusterCache_ReadsOnce(t *testing.T) {
	want := inClusterEnv{InCluster: k8sfake.NewSimpleClientset(), InClusterConfig: &rest.Config{}, PodNamespace: "vorp"}
	for name, wantErr := range map[string]error{"environment": nil, "error": errNoPodNamespace} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			cache := &inClusterCache{read: func(*logpkg.Logger) (inClusterEnv, error) { reads++; return want, wantErr }}
			for range 3 {
				if got, err := cache.get(quietLogger(t)); got != want || !errors.Is(err, wantErr) {
					t.Fatalf("get = %+v, %v, want %+v, %v", got, err, want, wantErr)
				}
			}
			if reads != 1 {
				t.Fatalf("read %d times, want once per process", reads)
			}
		})
	}
}

// TestInClusterError_StopsEveryProcess: the App (Prepare) and a process that
// builds its license without an App do not start on a failed read.
func TestInClusterError_StopsEveryProcess(t *testing.T) {
	previous := processInCluster
	t.Cleanup(func() { processInCluster = previous })
	processInCluster = &inClusterCache{read: func(*logpkg.Logger) (inClusterEnv, error) {
		return inClusterEnv{}, errNoPodNamespace
	}}
	cfg := enrollmentConfig()
	if _, err := (Extension{}).Prepare(app.PrepareDeps{Config: cfg, Log: quietLogger(t)}); !errors.Is(err, errNoPodNamespace) {
		t.Fatalf("Prepare: %v, want %v", err, errNoPodNamespace)
	}
	if _, err := (Extension{}).License(app.LicenseDeps{Config: cfg, Log: quietLogger(t)}); !errors.Is(err, errNoPodNamespace) {
		t.Fatalf("License: %v, want %v", err, errNoPodNamespace)
	}
}

// TestPrepare_InClusterEnvReachesTheLicenseAndWire: what Prepare read is what
// the license stores its Secrets with and what Wire's parts (kubectl access,
// the visibility policy) see — one environment per App.
func TestPrepare_InClusterEnvReachesTheLicenseAndWire(t *testing.T) {
	clientset := k8sfake.NewSimpleClientset()
	cfg := enrollmentConfig()
	prepared, err := prepare(prepareDeps(t, cfg, nil, clientset))
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Release()
	in := instanceOf(prepared)
	if in.inCluster.InCluster != clientset || in.inCluster.PodNamespace != visTestNamespace {
		t.Fatalf("instance in-cluster = %+v, want Prepare's", in.inCluster)
	}
	built, err := (Extension{}).License(app.LicenseDeps{Config: cfg, Instance: prepared, Log: quietLogger(t)})
	if err != nil {
		t.Fatal(err)
	}
	if license := built.(*licensingLicense); license.env.client != clientset || license.env.namespace != visTestNamespace {
		t.Fatalf("license env = %+v, want the instance's client and namespace", license.env)
	}
	if full := in.fullWiring(app.Wiring{Config: cfg}); full.InCluster != clientset || full.PodNamespace != visTestNamespace {
		t.Fatalf("Wire's wiring in-cluster = %+v, want the instance's", full.inClusterEnv)
	}
}
