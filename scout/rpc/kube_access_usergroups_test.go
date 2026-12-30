// kube_access_usergroups_test.go covers UserGroups objects in
// KubeAccessService. The groups of the object reach
// the service in the request (the OIDC guard put them there, oidc's tests);
// what the service adds is kubectl's own: an object that turns kubectl off
// refuses issue, approval, renewal and the kubeconfig clusters and renews
// nothing from the GetSession hook; an invalid object or an unsynced cache
// refuses too; the admin listing shows what an object applied, and an admin
// cannot extend a disabled user's lease.
package rpc

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
)

const aliceUser = "alice@example.com"

func objectGroups(disabled bool, groups ...string) *usergroups.UserGroups {
	return &usergroups.UserGroups{Name: usergroups.Name(aliceUser), UID: "uid-1", Generation: 1, User: aliceUser, Groups: groups, KubectlDisabled: disabled}
}

func TestKubeAccess_AnObjectThatKeepsKubectlOnChangesNothingHere(t *testing.T) {
	h := newKubeHarness(t)
	h.groups.set(aliceUser, objectGroups(false, "sre"), nil)
	// The guard put the object's groups in the request.
	if _, err := h.svc.IssueKubeToken(freshUser("sre"), &sescoutv1.IssueKubeTokenRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := h.writer.lastGroups(); got != "sre" {
		t.Fatalf("issued with %q, want the request's groups", got)
	}
}

func TestKubeAccess_DisabledInvalidOrUnsyncedRefuse(t *testing.T) {
	cases := map[string]struct {
		ug   *usergroups.UserGroups
		err  error
		code codes.Code
	}{
		"disabled":   {objectGroups(true, "dev"), nil, codes.FailedPrecondition},
		"invalid":    {nil, usergroups.ErrInvalid, codes.FailedPrecondition},
		"not synced": {nil, usergroups.ErrNotSynced, codes.Unavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newKubeHarness(t)
			h.groups.set(aliceUser, tc.ug, tc.err)
			_, err := h.svc.IssueKubeToken(freshUser("dev"), &sescoutv1.IssueKubeTokenRequest{})
			wantCode(t, err, tc.code)
			_, err = h.svc.ApproveKubeToken(freshUser("dev"), &sescoutv1.ApproveKubeTokenRequest{Id: "0123456789abcdef0123", SecretHash: strings.Repeat("a", 64)})
			wantCode(t, err, tc.code)
			_, err = h.svc.RenewKubeLease(freshUser("dev"), &sescoutv1.RenewKubeLeaseRequest{})
			wantCode(t, err, tc.code)
			_, err = h.svc.ListKubeconfigClusters(freshUser("dev"), &sescoutv1.ListKubeconfigClustersRequest{})
			wantCode(t, err, tc.code)
			if calls := h.writer.called(); len(calls) != 0 {
				t.Fatalf("the writer was called: %v", calls)
			}
		})
	}
}

func TestKubeAccess_SessionHookNeverRenewsADisabledUser(t *testing.T) {
	h := newKubeHarness(t)
	h.reader.set(aliceUser, []kubeaccess.Token{{ID: "0123456789abcdef0123", User: aliceUser}},
		&kubeaccess.Grant{User: aliceUser, GroupsHash: "old", RenewedAt: kubeNow.Add(-time.Hour), LeaseExpiresAt: kubeNow.Add(23 * time.Hour), LastActivityAt: kubeNow})
	work := sessionWork{identity: kubeaccess.Identity{User: aliceUser, Groups: []string{"sre"}, GroupsHash: "h"}, fresh: true, issuedAt: kubeNow.Add(-time.Minute)}

	h.groups.set(aliceUser, objectGroups(false, "sre"), nil)
	h.svc.observe(context.Background(), work)
	if calls := h.writer.called(); len(calls) != 1 || calls[0] != "renew:"+aliceUser || h.writer.lastGroups() != "sre" {
		t.Fatalf("calls %v with %q, want one renewal with the session's groups", calls, h.writer.lastGroups())
	}

	h.writer.reset()
	h.groups.set(aliceUser, objectGroups(true, "sre"), nil)
	h.svc.observe(context.Background(), work)
	for _, call := range h.writer.called() {
		if strings.HasPrefix(call, "renew:") {
			t.Fatalf("a disabled user's lease was renewed: %v", h.writer.called())
		}
	}

	h.writer.reset()
	h.groups.set(aliceUser, nil, usergroups.ErrInvalid)
	h.svc.observe(context.Background(), work)
	if calls := h.writer.called(); len(calls) != 0 {
		t.Fatalf("an invalid object let the hook write: %v", calls)
	}
}

func TestKubeAccess_AdminListShowsTheObjectAndRefusesToExtendADisabledUser(t *testing.T) {
	h := newKubeHarness(t)
	admin := freshUser("admins")
	h.reader.set(aliceUser, []kubeaccess.Token{{ID: "0123456789abcdef0123", User: aliceUser}},
		&kubeaccess.Grant{User: aliceUser, Disabled: true, UserGroupsUID: "uid-1", UserGroupsGeneration: 1})
	listed, err := h.svc.ListKubeTokens(admin, &sescoutv1.ListKubeTokensRequest{})
	if err != nil {
		t.Fatal(err)
	}
	token := listed.GetTokens()[0]
	if !token.GetGroupsFromObject() || !token.GetKubectlDisabled() || token.GetLeaseExpiresAt() != nil {
		t.Fatalf("listed %+v", token)
	}
	_, err = h.svc.ExtendKubeLease(admin, &sescoutv1.ExtendKubeLeaseRequest{User: aliceUser})
	wantCode(t, err, codes.FailedPrecondition)
}
