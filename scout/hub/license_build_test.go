// license_build_test.go covers how the licensing subsystem is wired:
// which licensingDeps fields exist for a
// settings permutation, the Resolver that always exists,
// the consumer roles' local license without global validators,
// and the cluster identity built from the in-cluster client only.
package hub

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

// A hub without a license is complete and works on the free seats;
// outside a cluster it has no Secret storage or watcher.
func TestBuildLicensing_HubWithoutALicenseRunsFree(t *testing.T) {
	cfg, settings := isolatedLicensing(t, config.ProcessRoleDefault)
	for name, env := range map[string]licenseEnv{
		"outside a cluster": {},
		"in a cluster":      {client: fake.NewSimpleClientset(), namespace: "vorp"},
	} {
		deps := buildLicensing(cfg, &settings, env, nil, quietLogger(t))
		if deps.manager == nil || deps.platformProvider == nil || deps.fileStorage == nil || deps.validator == nil || deps.watcher == nil {
			t.Fatalf("%s: incomplete licensing: %+v", name, deps)
		}
		if inCluster := env.client != nil; (deps.k8sSecretStorage != nil) != inCluster || (deps.secretWatcher != nil) != inCluster {
			t.Errorf("%s: Secret storage %v, watcher %v", name, deps.k8sSecretStorage != nil, deps.secretWatcher != nil)
		}
		if r := deps.resolver; r.Mode() != licensing.ModeStandalone || r.EffectiveState() != licensing.StateFree ||
			r.IsDeploymentBlocked() || !r.PortForwardAllowed() || r.MaxUsers() != licensing.FreeSeats {
			t.Errorf("%s: state %q, blocked %v, port-forward %v, seats %d", name,
				r.EffectiveState(), r.IsDeploymentBlocked(), r.PortForwardAllowed(), r.MaxUsers())
		}
	}
}

// Even with licensing off the Resolver exists, so consumers never nil-check it,
// and diagnostics say "no license".
func TestBuildLicensing_ResolverAlwaysConstructed(t *testing.T) {
	cfg, settings := isolatedLicensing(t, config.ProcessRoleDefault)
	cfg.LicensingRequired = false
	deps := buildLicensing(cfg, &settings, licenseEnv{}, nil, quietLogger(t))
	if deps.resolver == nil {
		t.Fatal("resolver = nil with licensing off, want one")
	}
	if deps.manager != nil || deps.resolver.IsActive() {
		t.Fatalf("licensing off built a manager or an active resolver: %+v", deps)
	}
}

// The port-forward role keeps its local license (watchers) but builds no
// writing validator — the hub's leader validates.
func TestBuildLicensing_PortForwardKeepsLocalLicenseStateWithoutValidators(t *testing.T) {
	cfg, settings := isolatedLicensing(t, pfconfig.Role)
	deps := buildLicensing(cfg, &settings, licenseEnv{}, nil, quietLogger(t))
	if deps.manager == nil || deps.watcher == nil || deps.resolver == nil {
		t.Fatalf("PF local license missing: manager=%v watcher=%v resolver=%v", deps.manager, deps.watcher, deps.resolver)
	}
	if deps.validator != nil || deps.observer == nil {
		t.Fatalf("PF role: writing validator=%v, observer=%v", deps.validator, deps.observer)
	}
}

// Under leader election a check the writer still owes when the replica stops leading goes to
// the observer of the same process.
func TestBuildLicensing_TheObserverSucceedsTheWriter(t *testing.T) {
	cfg, settings := isolatedLicensing(t, config.ProcessRoleDefault)
	client := fake.NewSimpleClientset()
	leases := leadership.NewLeaseManager(client, "vorp", "pod", leadership.LeaseConfig{}, quietLogger(t))
	deps := buildLicensing(cfg, &settings, licenseEnv{client: client, namespace: "vorp"}, leases, quietLogger(t))
	if deps.validator == nil || deps.observer == nil || deps.validator.Successor() != deps.observer {
		t.Fatalf("writer %v, observer %v: the observer is not the writer's successor", deps.validator, deps.observer)
	}
}

// The cluster identity exists exactly when the core hands an in-cluster client:
// outside a cluster, and when the clientset failed, there is none.
func TestNewLicenseEnv_ClusterIdentityOnlyInACluster(t *testing.T) {
	if env := newLicenseEnv(hubLicenseDeps{LicenseDeps: app.LicenseDeps{Log: quietLogger(t)}}); env.provider != nil || env.client != nil {
		t.Fatalf("an identity outside a cluster: %+v", env)
	}
	client := fake.NewSimpleClientset()
	env := newLicenseEnv(hubLicenseDeps{
		LicenseDeps:  app.LicenseDeps{Log: quietLogger(t)},
		inClusterEnv: inClusterEnv{InCluster: client, PodNamespace: "vorp-system"},
	})
	if env.provider == nil || env.client != client || env.namespace != "vorp-system" {
		t.Fatalf("in a cluster: %+v", env)
	}
}

// The license is bound to the pod's own namespace: two hubs in one
// cluster have different identities, and each has the one its namespace gives it.
func TestNewLicenseEnv_IdentityOfThePodsNamespace(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "11111111-2222-3333-4444-555555555555"},
	})
	// The values of fingerprint's TestClusterProvider_IdentityGolden.
	for namespace, want := range map[string]string{
		"vorpilot":  "HWID-d939-c4f8-e841-c044-f314-9e9e",
		"vorpilot2": "HWID-11d7-02f9-e2fc-e863-2849-5ace",
	} {
		env := newLicenseEnv(hubLicenseDeps{
			LicenseDeps:  app.LicenseDeps{Log: quietLogger(t)},
			inClusterEnv: inClusterEnv{InCluster: client, PodNamespace: namespace},
		})
		got, err := env.provider.Get(context.Background())
		if err != nil || got != want {
			t.Errorf("identity in %s = %q, %v; want %q", namespace, got, err, want)
		}
	}
}

// The license reads its settings from the process environment: an
// invalid one stops the process, as config.Load did, and the values reach the
// license.
func TestExtensionLicense_LoadsItsSettings(t *testing.T) {
	cfg, _ := isolatedLicensing(t, config.ProcessRoleDefault)
	t.Setenv("SCOUT_LICENSE_EXPIRY_TICK_INTERVAL", "1s")
	if _, err := (Extension{}).License(app.LicenseDeps{Config: cfg, Log: quietLogger(t)}); err == nil ||
		!strings.Contains(err.Error(), "invalid licensing config") {
		t.Fatalf("a 1s expiry tick: err = %v", err)
	}
	t.Setenv("SCOUT_LICENSE_EXPIRY_TICK_INTERVAL", "45s")
	license, err := (Extension{}).License(app.LicenseDeps{Config: cfg, Log: quietLogger(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := license.(*licensingLicense).settings; got.ExpiryTickInterval != 45*time.Second || got.EncryptionEnabled {
		t.Fatalf("license settings = %+v", got)
	}
}
