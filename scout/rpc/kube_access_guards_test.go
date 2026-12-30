// kube_access_guards_test.go pins the decisions of KubeAccessService whose loss
// would leave kubectl open to someone who lost it: leases that were reset stay
// over when damaged rules are replaced, an older sign-in gives no group back,
// only a fresh sign-in renews, a revocation and a reset reach the user they name,
// looser expiries never revive dead tokens, and a user sees their own tokens only.
package rpc

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

func TestKubeAccess_ReplacingUnreadableRulesEndsEveryLease(t *testing.T) {
	h := newKubeHarness(t)
	h.policy.snapshot = visibility.ParseSnapshot("7", []byte(`{"schemaVersion":1,"kubectl":{"leaseHours":"many"}}`))
	admin := freshUser("admins")
	current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{})
	if err != nil || !current.GetUnreadable() {
		t.Fatalf("unreadable = %v, %v; an admin has to see why kubectl is closed", current.GetUnreadable(), err)
	}
	if _, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: current.GetPolicy(), ExpectedRevision: current.GetRevision()}); err != nil {
		t.Fatal(err)
	}
	if reset := h.policy.written[0].LeaseResetBefore; !reset.Equal(kubeNow) {
		t.Fatalf("leases are over up to %v, want now: a reset may have been in the rules that were lost", reset)
	}

	h = newKubeHarness(t)
	if current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{}); err != nil || current.GetUnreadable() {
		t.Fatalf("readable rules: unreadable = %v, %v", current.GetUnreadable(), err)
	}
}

// Two browsers of one user: the one that has not refreshed its ID token yet still
// carries a group the user lost.
func TestKubeAccess_AnOlderSignInDoesNotRenewWithItsGroups(t *testing.T) {
	h := newKubeHarness(t)
	h.reader.set("alice@example.com", []kubeaccess.Token{{ID: "0123456789abcdef0123", User: "alice@example.com"}},
		&kubeaccess.Grant{User: "alice@example.com", GroupsHash: "dev", RenewedAt: kubeNow, LeaseExpiresAt: kubeNow.Add(24 * time.Hour)})
	work := func(group string, age time.Duration) sessionWork {
		return sessionWork{
			identity: kubeaccess.Identity{User: "alice@example.com", Groups: []string{group}, GroupsHash: group},
			fresh:    true, issuedAt: kubeNow.Add(-age),
		}
	}
	renewals := func() (count int) {
		for _, call := range h.writer.called() {
			if call == "renew:alice@example.com" {
				count++
			}
		}
		return count
	}
	h.svc.observe(context.Background(), work("dev", time.Second)) // the grant's own groups: nothing to renew
	h.svc.observe(context.Background(), work("admins", 2*time.Minute))
	if renewals() != 0 {
		t.Fatalf("an older sign-in renewed the lease with %q", h.writer.lastGroups())
	}
	h.svc.observe(context.Background(), work("ops", 0))
	if renewals() != 1 || h.writer.lastGroups() != "ops" {
		t.Fatalf("a newer sign-in: %d renewals, groups %q", renewals(), h.writer.lastGroups())
	}
	// What was seen is forgotten once it is too old to renew with.
	h.svc.now = func() time.Time { return kubeNow.Add(2 * h.svc.cfg.IDTokenMaxAge) }
	h.svc.observe(context.Background(), sessionWork{identity: kubeaccess.Identity{User: "alice@example.com"}})
	if len(h.svc.hook.newest) != 0 {
		t.Fatalf("remembered for good: %v", h.svc.hook.newest)
	}
}

func TestKubeAccess_RenewalNeedsAFreshSignIn(t *testing.T) {
	h := newKubeHarness(t)
	old := identity.ContextWithVerifiedIdentity(context.Background(), "alice@example.com", []string{"dev"},
		kubeNow.Add(-h.svc.cfg.IDTokenMaxAge-time.Minute))
	if _, err := h.svc.RenewKubeLease(old, &sescoutv1.RenewKubeLeaseRequest{}); err == nil {
		t.Error("an old sign-in renewed the lease with the groups it had")
	}
	if calls := h.writer.called(); len(calls) != 0 {
		t.Errorf("writes = %v", calls)
	}
}

func TestKubeAccess_RevocationAndResetReachTheUserTheyName(t *testing.T) {
	h := newKubeHarness(t)
	admin := freshUser("admins")
	if _, err := h.svc.RevokeUserKubeTokens(admin, &sescoutv1.RevokeUserKubeTokensRequest{User: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ResetKubeLeases(admin, &sescoutv1.ResetKubeLeasesRequest{User: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	if calls := h.writer.called(); !slices.Equal(calls, []string{"revoke-user:bob@example.com", "reset:bob@example.com"}) {
		t.Fatalf("writes = %v", calls)
	}
}

type failingCollect struct{ *fakeKubeWriter }

func (failingCollect) Collect(context.Context, visibility.KubectlSettings) (int, int, error) {
	return 0, 0, errors.New("the API is down")
}

func TestKubeAccess_LooserExpiriesNeedTheDeadTokensGoneFirst(t *testing.T) {
	loosen := map[string]func(*sescoutv1.KubectlPolicy){
		"a longer idle expiry": func(p *sescoutv1.KubectlPolicy) { p.IdleDays = 60 },
		"a longer lifetime":    func(p *sescoutv1.KubectlPolicy) { p.MaxLifetimeDays = 90 },
		"no lifetime":          func(p *sescoutv1.KubectlPolicy) { p.MaxLifetimeDays = 0 },
	}
	for name, change := range loosen {
		t.Run(name, func(t *testing.T) {
			h := newKubeHarness(t)
			h.policy.snapshot = visibility.ParseSnapshot("7", []byte(`{"schemaVersion":1,"kubectl":{"defaults":{"direct":{"mode":"all-authenticated"},"agent":{"mode":"all-authenticated"}},"leaseHours":24,"idleDays":30,"maxLifetimeDays":60}}`))
			h.svc.backend.Writer = failingCollect{h.writer}
			admin := freshUser("admins")
			current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{})
			if err != nil || current.GetUnreadable() {
				t.Fatal(current.GetUnreadable(), err)
			}
			policy := current.GetPolicy()
			change(policy)
			_, err = h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()})
			wantCode(t, err, codes.Unavailable)
			if len(h.policy.written) != 0 {
				t.Fatal("the looser rules were written while dead tokens are still there")
			}
		})
	}
}

func TestKubeAccess_AUserListsOnlyTheirOwnTokens(t *testing.T) {
	h := newKubeHarness(t)
	h.reader.set("alice@example.com", []kubeaccess.Token{{ID: "0123456789abcdef0123", User: "alice@example.com"}}, nil)
	h.reader.set("bob@example.com", []kubeaccess.Token{{ID: "0123456789abcdef0124", User: "bob@example.com"}}, nil)
	listed, err := h.svc.ListMyKubeTokens(freshUser("dev"), &sescoutv1.ListMyKubeTokensRequest{})
	if err != nil || len(listed.GetTokens()) != 1 || listed.GetTokens()[0].GetId() != "0123456789abcdef0123" {
		t.Fatalf("tokens = %v, %v", listed.GetTokens(), err)
	}
}
