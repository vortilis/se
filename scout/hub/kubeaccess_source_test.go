// kubeaccess_source_test.go pins kubeAccessSource's guard: kubectl access
// impersonates only where the ClusterManager would act as the caller too — a
// process whose ClusterManager has no caller credential, or is embedded, never
// impersonates, even though the credential alone would act.
package hub

import (
	"context"
	"testing"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func TestKubeAccessSource_ImpersonatesOnlyWhereTheClusterManagerActs(t *testing.T) {
	credential := impersonationconfig.NewCallerCredential(func() bool { return true },
		&impersonationconfig.Config{GroupPrefix: "vp:"}, nil)
	alice := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev"})
	if _, ok := credential.ImpersonationFor(alice); !ok {
		t.Fatal("fixture: the credential alone acts as alice")
	}
	newCM := func(t *testing.T, install bool, appConfig *config.Config) *kubernetes.ClusterManager {
		t.Helper()
		cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: "https://127.0.0.1:1"}, "prod")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cm.Stop() })
		if install {
			cm.SetCallerCredential(credential)
		}
		if appConfig != nil {
			cm.SetAppConfig(appConfig)
		}
		return cm
	}

	for name, test := range map[string]struct {
		install   bool
		appConfig *config.Config
		want      bool
	}{
		"standalone with the credential":   {true, &config.Config{}, true},
		"credential not installed":         {false, &config.Config{}, false},
		"embedded":                         {true, &config.Config{Embedded: true}, false},
		"deployment not known (no config)": {true, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			source := kubeAccessSource{ClusterManager: newCM(t, test.install, test.appConfig), credential: credential}
			impersonation, ok := source.ImpersonationFor(alice)
			if ok != test.want {
				t.Fatalf("ok = %v, want %v", ok, test.want)
			}
			if ok && impersonation.UserName != "alice@example.com" {
				t.Fatalf("impersonates %q, want alice", impersonation.UserName)
			}
		})
	}
	source := kubeAccessSource{ClusterManager: newCM(t, true, &config.Config{}), credential: credential}
	if _, ok := source.ImpersonationFor(context.Background()); ok {
		t.Fatal("no user: never impersonate")
	}
}
