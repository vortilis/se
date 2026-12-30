// kube_access_session_test.go covers the lease as admins and the session hook
// see it: the user's lease on every token of the admin listing, an admin's
// extension by the policy's lease, and a renewal due from a sign-in too old
// for it, logged at most once per interval for one user with the sign-in's
// age and the lease's state.
package rpc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func TestKubeAccess_AdminListShowsTheLeaseAndExtendsIt(t *testing.T) {
	h := newKubeHarness(t)
	admin := freshUser("admins")
	h.reader.set("alice@example.com",
		[]kubeaccess.Token{{ID: "0123456789abcdef0123", User: "alice@example.com"}, {ID: "0123456789abcdef0124", User: "alice@example.com"}},
		&kubeaccess.Grant{User: "alice@example.com", RenewedAt: kubeNow.Add(-time.Hour), LeaseExpiresAt: kubeNow.Add(23 * time.Hour)})
	listed, err := h.svc.ListKubeTokens(admin, &sescoutv1.ListKubeTokensRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.GetTokens()) != 2 {
		t.Fatalf("tokens = %v", listed.GetTokens())
	}
	for _, token := range listed.GetTokens() {
		if got := token.GetLeaseExpiresAt().AsTime(); !got.Equal(kubeNow.Add(23 * time.Hour)) {
			t.Fatalf("lease of %s = %s", token.GetId(), got)
		}
	}

	// An ended lease is shown as none.
	h.reader.set("alice@example.com",
		[]kubeaccess.Token{{ID: "0123456789abcdef0123", User: "alice@example.com"}},
		&kubeaccess.Grant{User: "alice@example.com", RenewedAt: kubeNow.Add(-25 * time.Hour), LeaseExpiresAt: kubeNow.Add(-time.Hour)})
	listed, err = h.svc.ListKubeTokens(admin, &sescoutv1.ListKubeTokensRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if listed.GetTokens()[0].GetLeaseExpiresAt() != nil {
		t.Fatalf("an ended lease was listed: %v", listed.GetTokens()[0].GetLeaseExpiresAt())
	}

	extended, err := h.svc.ExtendKubeLease(admin, &sescoutv1.ExtendKubeLeaseRequest{User: "alice@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got := extended.GetLeaseExpiresAt().AsTime(); !got.Equal(kubeNow.Add(24 * time.Hour)) {
		t.Fatalf("extended until %s, want the policy's 24 h from now", got)
	}
	_, err = h.svc.ExtendKubeLease(admin, &sescoutv1.ExtendKubeLeaseRequest{User: "nobody@example.com"})
	wantCode(t, err, codes.NotFound)
	_, err = h.svc.ExtendKubeLease(admin, &sescoutv1.ExtendKubeLeaseRequest{})
	wantCode(t, err, codes.InvalidArgument)
}

func TestKubeAccess_SessionHookLogsARenewalTheSignInIsTooOldFor(t *testing.T) {
	h := newKubeHarness(t)
	path := filepath.Join(t.TempDir(), "hub.log")
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelInfo, Format: "text", Output: path, Component: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	h.svc.log = log
	h.reader.set("alice@example.com",
		[]kubeaccess.Token{{ID: "0123456789abcdef0123", User: "alice@example.com"}},
		&kubeaccess.Grant{User: "alice@example.com"})
	stale := sessionWork{
		identity: kubeaccess.Identity{User: "alice@example.com", Groups: []string{"dev"}, GroupsHash: "h"},
		issuedAt: kubeNow.Add(-31 * time.Hour),
	}
	blocked := func() int {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(data), "cannot renew the lease of alice@example.com")
	}

	h.svc.observe(context.Background(), stale)
	h.svc.observe(context.Background(), stale)
	if got := blocked(); got != 1 {
		t.Fatalf("%d lines for two polls in one interval, want 1", got)
	}
	data, _ := os.ReadFile(path)
	if text := string(data); !strings.Contains(text, "the sign-in is 31h0m0s old") || !strings.Contains(text, "no live lease") {
		t.Fatalf("the line names neither the sign-in's age nor the lease: %s", text)
	}

	h.svc.now = func() time.Time { return kubeNow.Add(11 * time.Minute) }
	h.svc.observe(context.Background(), stale)
	if got := blocked(); got != 2 {
		t.Fatalf("%d lines after the interval, want 2", got)
	}

	// A fresh sign-in renews and logs nothing of the kind.
	fresh := stale
	fresh.fresh, fresh.issuedAt = true, kubeNow
	h.svc.now = func() time.Time { return kubeNow.Add(30 * time.Minute) }
	h.svc.observe(context.Background(), fresh)
	if got := blocked(); got != 2 {
		t.Fatalf("a fresh sign-in logged a blocked renewal (%d lines)", got)
	}
}
