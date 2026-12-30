// credential_test.go verifies kubectl access's credential policy:
// a kubeconfig user is classified positively — static
// token or client certificate only — and Clusters asks the core in the order
// visibility gate → classification → config, so an unsupported or hidden
// cluster never gets a config built.
package kubeaccess

import (
	"context"
	"errors"
	"testing"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// user is a kubeconfig user that the context names and the kubeconfig defines.
func user(auth kubernetes.KubeconfigUserAuth) kubernetes.KubeconfigUserAuth {
	auth.Present = true
	return auth
}

func TestClassifyUserAuth(t *testing.T) {
	cases := map[string]struct {
		auth kubernetes.KubeconfigUserAuth
		want Credential
	}{
		"token":                 {user(kubernetes.KubeconfigUserAuth{Token: true}), CredentialToken},
		"token file":            {user(kubernetes.KubeconfigUserAuth{TokenFile: true}), CredentialToken},
		"token and certificate": {user(kubernetes.KubeconfigUserAuth{Token: true, ClientCertificate: true, ClientKey: true}), CredentialToken},
		"certificate":           {user(kubernetes.KubeconfigUserAuth{ClientCertificate: true, ClientKey: true}), CredentialCertificate},
		"certificate no key":    {user(kubernetes.KubeconfigUserAuth{ClientCertificate: true}), CredentialUnsupported},
		"exec plugin":           {user(kubernetes.KubeconfigUserAuth{Exec: true}), CredentialUnsupported},
		"exec plus token":       {user(kubernetes.KubeconfigUserAuth{Token: true, Exec: true}), CredentialUnsupported},
		"auth-provider":         {user(kubernetes.KubeconfigUserAuth{AuthProvider: true}), CredentialUnsupported},
		"basic auth":            {user(kubernetes.KubeconfigUserAuth{BasicAuth: true}), CredentialUnsupported},
		"basic auth plus token": {user(kubernetes.KubeconfigUserAuth{Token: true, BasicAuth: true}), CredentialUnsupported},
		"no credentials":        {user(kubernetes.KubeconfigUserAuth{}), CredentialUnsupported},
		"no user":               {kubernetes.KubeconfigUserAuth{Token: true}, CredentialUnsupported},
	}
	for name, tc := range cases {
		if got := classifyUserAuth(tc.auth); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// fakeSource stands in for the core ClusterManager: direct contexts by id,
// an optional visibility refusal, and a count of configs built.
type fakeSource struct {
	direct map[string]kubernetes.KubeconfigUserAuth
	denied error
	builds int
}

func (f *fakeSource) CheckAccess(context.Context, string) error { return f.denied }

func (f *fakeSource) AccessKey(string) (visibility.Key, bool) { return visibility.Key{}, false }

func (f *fakeSource) ImpersonationFor(context.Context) (rest.ImpersonationConfig, bool) {
	return rest.ImpersonationConfig{}, false
}

func (f *fakeSource) KubeconfigUserAuth(id string) (kubernetes.KubeconfigUserAuth, bool) {
	auth, ok := f.direct[id]
	return auth, ok
}

func (f *fakeSource) RestConfigOwnCredential(_ context.Context, id string) (*rest.Config, error) {
	f.builds++
	return &rest.Config{Host: "https://" + id}, nil
}

func TestClusters_KubeAccessCredentialOf_DirectAgentAndUnknown(t *testing.T) {
	clusters := Clusters{ClusterSource: &fakeSource{direct: map[string]kubernetes.KubeconfigUserAuth{
		"prod": user(kubernetes.KubeconfigUserAuth{TokenFile: true}),
		"eks":  user(kubernetes.KubeconfigUserAuth{Exec: true}),
		"bare": {},
		// A direct context named like an agent keeps exact-name priority.
		"rc-direct": user(kubernetes.KubeconfigUserAuth{ClientCertificate: true, ClientKey: true}),
	}}}
	for id, want := range map[string]Credential{
		"prod":      CredentialToken,
		"eks":       CredentialUnsupported,
		"bare":      CredentialUnsupported,
		"rc-direct": CredentialCertificate,
		"rc-1234":   CredentialToken,
	} {
		if got, known := clusters.KubeAccessCredentialOf(id); !known || got != want {
			t.Errorf("%s: %s known=%v, want %s", id, got, known, want)
		}
	}
	if _, known := clusters.KubeAccessCredentialOf("nowhere"); known {
		t.Error("unknown id reported as known")
	}
}

func TestClusters_KubeAccessBaseConfig_BuildsOnlyForAVisibleSupportedCluster(t *testing.T) {
	source := &fakeSource{direct: map[string]kubernetes.KubeconfigUserAuth{
		"prod": user(kubernetes.KubeconfigUserAuth{Token: true}),
		"eks":  user(kubernetes.KubeconfigUserAuth{Exec: true}),
	}}
	clusters := Clusters{ClusterSource: source}

	config, kind, err := clusters.KubeAccessBaseConfig(context.Background(), "prod")
	if err != nil || kind != CredentialToken || config.Host != "https://prod" {
		t.Fatalf("prod = %+v, %s, %v", config, kind, err)
	}
	if _, kind, err := clusters.KubeAccessBaseConfig(context.Background(), "eks"); !errors.Is(err, ErrUnsupportedCredential) || kind != CredentialUnsupported {
		t.Fatalf("exec-plugin cluster = %s, %v", kind, err)
	}
	if _, _, err := clusters.KubeAccessBaseConfig(context.Background(), "nowhere"); !errors.Is(err, kubernetes.ErrClusterContextNotFound) {
		t.Fatalf("unknown cluster error = %v", err)
	}
	source.denied = visibility.ErrNotVisible
	if _, _, err := clusters.KubeAccessBaseConfig(context.Background(), "prod"); !errors.Is(err, visibility.ErrNotVisible) {
		t.Fatalf("hidden cluster error = %v", err)
	}
	if source.builds != 1 {
		t.Fatalf("configs built = %d, want only the visible supported one", source.builds)
	}
}
