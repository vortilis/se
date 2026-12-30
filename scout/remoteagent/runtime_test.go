// runtime_test.go verifies remote-agent recovery, renewal, TokenRequest, and
// Kubernetes API addressing behavior.
package remoteagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
)

func TestRunProcessFromEnvReportsConfigFailure(t *testing.T) {
	t.Setenv("SCOUT_LOG_OUTPUT", "discard")
	t.Setenv("SCOUT_LOG_FORMAT", "json")
	t.Setenv("SCOUT_REMOTE_AGENT_TOKEN_TTL", "forever")

	if code := RunProcessFromEnv(); code != 1 {
		t.Fatalf("RunProcessFromEnv() = %d, want 1", code)
	}
}

func TestRetryDelayAfterServe(t *testing.T) {
	initial := time.Second
	maximum := 30 * time.Second
	for _, test := range []struct {
		name      string
		servedFor time.Duration
		want      time.Duration
	}{
		{name: "pre-establishment failure", servedFor: 0, want: 16 * time.Second},
		{name: "short session", servedFor: maximum - time.Nanosecond, want: 16 * time.Second},
		{name: "stable session", servedFor: maximum, want: initial},
		{name: "long session", servedFor: 25 * time.Minute, want: initial},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := retryDelayAfterServe(16*time.Second, initial, maximum, test.servedFor); got != test.want {
				t.Fatalf("retry delay = %s, want %s", got, test.want)
			}
		})
	}
}

func TestSlowPreEstablishmentFailureRetainsBackoff(t *testing.T) {
	started := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	// Dial, credential publication, and watch setup can take longer than the
	// configured retry cap without ever establishing a lifecycle session.
	servedFor := establishedServeDuration(started.Add(time.Minute), time.Time{})
	if got := retryDelayAfterServe(16*time.Second, time.Second, 30*time.Second, servedFor); got != 16*time.Second {
		t.Fatalf("retry delay after slow failed setup = %s, want 16s", got)
	}
	if got := establishedServeDuration(started.Add(time.Minute), started); got != time.Minute {
		t.Fatalf("established service duration = %s, want 1m", got)
	}
}

func TestRecoverIdentityAfterRestartUsesRecoveryBootstrap(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	current := runtimeTestIdentity(now)
	cause := fmt.Errorf("publish access credential: %w", status.Error(codes.Unauthenticated, "agent certificate is not current"))
	called := false
	recovered, err := recoverIdentityAfterFailure(context.Background(), current, cause, now, func(_ context.Context, base identity) (identity, error) {
		called = true
		if base.InstallationID != current.InstallationID || base.IdentityRevision != current.IdentityRevision {
			t.Fatalf("recovery base = %#v", base)
		}
		selected := base
		selected.IdentityRevision++
		selected.LifecycleGeneration++
		return selected, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !called || recovered.IdentityRevision != current.IdentityRevision+1 || recovered.LifecycleGeneration != current.LifecycleGeneration+1 {
		t.Fatalf("recovered identity = %#v, called=%v", recovered, called)
	}
}

func TestRecoverIdentityAfterAgentCARotationHandshake(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	current := runtimeTestIdentity(now)
	cause := fmt.Errorf("open lifecycle watch: %w", status.Error(codes.Unavailable, "connection error: desc = transport: authentication handshake failed: remote error: tls: unknown certificate authority"))
	called := false
	_, err := recoverIdentityAfterFailure(context.Background(), current, cause, now, func(_ context.Context, base identity) (identity, error) {
		called = true
		return base, nil
	})
	if err != nil || !called {
		t.Fatalf("CA replacement recovery: called=%v, err=%v", called, err)
	}

	called = false
	transient := status.Error(codes.Unavailable, "connection refused")
	_, err = recoverIdentityAfterFailure(context.Background(), current, transient, now, func(_ context.Context, base identity) (identity, error) {
		called = true
		return base, nil
	})
	if !errors.Is(err, transient) || called {
		t.Fatalf("transient failure triggered recovery: called=%v, err=%v", called, err)
	}
}

func TestRecoverIdentityPreservesCurrentIdentityWhenBootstrapFails(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	current := runtimeTestIdentity(now)
	want := errors.New("recovery token is not ready")
	_, err := recoverIdentityAfterFailure(
		context.Background(), current,
		status.Error(codes.FailedPrecondition, "agent CA key changed; explicit recovery is required"),
		now,
		func(_ context.Context, base identity) (identity, error) {
			base.IdentityRevision = 99
			return identity{}, want
		},
	)
	if !errors.Is(err, want) || current.IdentityRevision != 1 {
		t.Fatalf("failed recovery error=%v, current=%#v", err, current)
	}
}

// The gateway's renew_after decides, for any TTL — not a fixed window before
// the end, which would be all the time an outage of the hub may last. A 14-day
// certificate renews after about 9 days and survives an outage of about 5 on
// its own.
func TestCertificateRenewalDeadlineIsTheGatewayRenewAfter(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	runner := &runtime{now: func() time.Time { return now }}
	for _, ttl := range []time.Duration{10 * time.Second, 24 * time.Hour, 14 * 24 * time.Hour} {
		current := runtimeTestIdentity(now)
		current.CertificateExpires = now.Add(ttl)
		current.CertificateRenewAfter = now.Add(ttl * 2 / 3)
		if got := runner.certificateRenewalDeadline(current); !got.Equal(current.CertificateRenewAfter) {
			t.Fatalf("%s: renewal deadline = %s, want %s", ttl, got, current.CertificateRenewAfter)
		}
	}
}

func runtimeTestIdentity(now time.Time) identity {
	return identity{
		InstallationID: "installation", PrivateKeyPEM: []byte("key"), CertificatePEM: []byte("certificate"),
		AgentCAPEM: []byte("ca"), ClusterID: "rc-test", RouteHost: "rc-test.agents.example.test",
		CertificateExpires: now.Add(time.Hour), CertificateRenewAfter: now.Add(30 * time.Minute),
		IdentityRevision: 1, LifecycleGeneration: 1,
	}
}

// accessCredentialRunner answers TokenRequests for agent/vorp-access with the
// audiences an API server would fill in for a request that names none.
func accessCredentialRunner(t *testing.T, defaultAudiences []string) *runtime {
	t.Helper()
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, []byte("test-ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := fake.NewSimpleClientset()
	client.Fake.PrependReactor("create", "serviceaccounts", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		create := action.(k8stesting.CreateAction)
		name := action.(k8stesting.CreateActionImpl).Name
		if create.GetNamespace() != "agent" || create.GetSubresource() != "token" || name != "vorp-access" {
			t.Fatalf("TokenRequest target = %s/%s subresource %q", create.GetNamespace(), name, create.GetSubresource())
		}
		request := create.GetObject().(*authenticationv1.TokenRequest)
		if len(request.Spec.Audiences) != 0 || request.Spec.ExpirationSeconds == nil || *request.Spec.ExpirationSeconds != 900 {
			t.Fatalf("TokenRequest = %#v", request.Spec)
		}
		return true, &authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{Audiences: defaultAudiences, ExpirationSeconds: request.Spec.ExpirationSeconds},
			Status: authenticationv1.TokenRequestStatus{
				Token: "sensitive-token", ExpirationTimestamp: metav1.NewTime(time.Now().Add(15 * time.Minute)),
			},
		}, nil
	})
	return &runtime{
		cfg: agentconfig.AgentRuntimeConfig{
			AccessServiceAccount: "vorp-access", TokenTTL: 15 * time.Minute,
			RPCTimeout: time.Second, ServiceAccountCAFile: caPath, KubernetesTLSServerName: "kubernetes.default.svc",
		},
		kube: client, namespace: "agent", restConfig: &rest.Config{Host: "https://10.43.0.1:6443"}, now: time.Now,
	}
}

// The token is requested for the API server's default audiences, so it is
// accepted on providers whose API server takes only its issuer.
func TestRequestAccessCredentialUsesServerDefaultAudience(t *testing.T) {
	const issuer = "https://container.googleapis.com/v1/projects/p/locations/l/clusters/c"
	credential, err := accessCredentialRunner(t, []string{issuer}).requestAccessCredential(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if credential.APIHost != "10.43.0.1" || credential.APIPort != 6443 || credential.BearerToken != "sensitive-token" ||
		string(credential.CABundlePEM) != "test-ca" || credential.Audience != issuer {
		t.Fatalf("credential = %#v", credential)
	}
}

// k3s reports two default audiences; the first is the value agents published
// before, so the upgrade is a routine renewal for the hub, not a replacement.
func TestRequestAccessCredentialPublishesTheFirstDefaultAudience(t *testing.T) {
	credential, err := accessCredentialRunner(t, []string{"https://kubernetes.default.svc.cluster.local", "k3s"}).requestAccessCredential(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if credential.Audience != "https://kubernetes.default.svc.cluster.local" {
		t.Fatalf("audience = %q", credential.Audience)
	}
}

// The hub refuses a credential without an audience, so an API server that
// does not report one fails here, where the error names the cause.
func TestRequestAccessCredentialRejectsMissingAudience(t *testing.T) {
	if _, err := accessCredentialRunner(t, nil).requestAccessCredential(context.Background()); err == nil || !strings.Contains(err.Error(), "no audiences") {
		t.Fatalf("error = %v, want no audiences", err)
	}
}

func TestKubernetesAPIAddressRejectsNonOrigin(t *testing.T) {
	for _, raw := range []string{"http://10.0.0.1:443", "https://10.0.0.1:443/path", "https://user@10.0.0.1:443"} {
		if _, _, err := kubernetesAPIAddress(raw); err == nil {
			t.Fatalf("address %q was accepted", raw)
		}
	}
	host, port, err := kubernetesAPIAddress("https://kubernetes.default.svc")
	if err != nil || host != "kubernetes.default.svc" || port != 443 {
		t.Fatalf("default address = %q:%d, %v", host, port, err)
	}
}

func TestReadNamespaceRejectsInvalidValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "namespace")
	if err := os.WriteFile(path, []byte("Bad Namespace\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readNamespace(path); err == nil {
		t.Fatal("invalid namespace was accepted")
	}
}
