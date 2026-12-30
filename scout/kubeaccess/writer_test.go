// writer_test.go verifies the hub-side writer on a fake dynamic client: issue
// creates and renews the grant (a token issued after an expired lease works
// at once), the per-user token limit counts live tokens, a user cannot revoke
// someone else's token, ResetLease ends the lease, and GC removes expired or
// idle tokens and grants that stayed empty past the grace — but never a lease-
// expired token.
package kubeaccess

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const testNamespace = "vorp-system"

func newFakeClient() *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		TokenGVR:       "KubeAccessTokenList",
		GrantGVR:       "KubeAccessGrantList",
		usergroups.GVR: "UserGroupsList",
	})
}

func newTestWriter(t *testing.T, client *dynamicfake.FakeDynamicClient, maxTokens int) *Writer {
	t.Helper()
	writer, err := NewWriter(client, WriterOptions{Namespace: testNamespace, MaxTokensPerUser: maxTokens, EmptyGrantGrace: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	writer.now = func() time.Time { return now }
	return writer
}

var alice = Identity{User: "alice@example.com", Groups: []string{"dev"}, GroupsHash: "h1"}

func readGrant(t *testing.T, client *dynamicfake.FakeDynamicClient, user string) *Grant {
	t.Helper()
	obj, err := client.Resource(GrantGVR).Namespace(testNamespace).Get(context.Background(), GrantName(user), metav1.GetOptions{})
	if err != nil {
		return nil
	}
	grant, err := grantFromObject(obj)
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	return &grant
}

func TestIssue_CreatesTokenAndRenewsTheGrant(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	settings := settingsWith(nil)

	raw, token, err := writer.Issue(context.Background(), alice, "laptop", settings)
	if err != nil {
		t.Fatal(err)
	}
	id, secret, ok := ParseToken(raw)
	if !ok || id != token.ID || !SecretMatches(secret, token.TokenHash) || token.User != alice.User || token.Label != "laptop" {
		t.Fatalf("issued %q as %+v", raw, token)
	}
	grant := readGrant(t, client, alice.User)
	if grant == nil {
		t.Fatal("no grant")
	}
	if verdict := Evaluate(token, grant, time.Time{}, settings, now); !verdict.Allowed() {
		t.Fatalf("a new token does not work at once: %+v (grant %+v)", verdict, grant)
	}
	if grant.GroupsHash != "h1" || len(grant.Groups) != 1 || grant.Groups[0] != "dev" {
		t.Fatalf("grant snapshot = %+v", grant)
	}
}

func TestIssueWithSecretHash_ClientSecretOnceOnly(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	settings := settingsWith(nil)
	// The client generated the token; only its id and hash come in.
	raw, id, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	token, err := writer.IssueWithSecretHash(context.Background(), alice, id, hash, "setup on laptop", settings)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ := ParseToken(raw)
	if token.ID != id || !SecretMatches(secret, token.TokenHash) || token.Label != "setup on laptop" {
		t.Fatalf("issued %+v", token)
	}
	if verdict := Evaluate(token, readGrant(t, client, alice.User), time.Time{}, settings, now); !verdict.Allowed() {
		t.Fatalf("an approved token does not work at once: %+v", verdict)
	}
	// Approving the same request again fails: one link, one token — and says
	// whose approval it was.
	if _, err := writer.IssueWithSecretHash(context.Background(), alice, id, hash, "", settings); !errors.Is(err, ErrTokenExists) {
		t.Fatalf("second approval: %v", err)
	}
	other := Identity{User: "mallory@example.com", Groups: []string{"x"}, GroupsHash: "h9"}
	if _, err := writer.IssueWithSecretHash(context.Background(), other, id, hash, "", settings); !errors.Is(err, ErrTokenTaken) {
		t.Fatalf("approval by another user: %v", err)
	}
	for name, request := range map[string][2]string{
		"short id":      {"abc", hash},
		"upper-case id": {strings.ToUpper(id), hash},
		"short hash":    {id, hash[:10]},
		"non-hex hash":  {id, strings.Repeat("z", 64)},
	} {
		if _, err := writer.IssueWithSecretHash(context.Background(), alice, request[0], request[1], "", settings); !errors.Is(err, ErrInvalidTokenRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Two people open one link at the same time: the second passes the first check
// before the token exists, and must still learn whose approval it was.
func TestIssueWithSecretHash_ApprovedMeanwhile(t *testing.T) {
	mallory := Identity{User: "mallory@example.com", Groups: []string{"x"}, GroupsHash: "h9"}
	for name, test := range map[string]struct {
		second Identity
		want   error
	}{
		"by another user":  {mallory, ErrTokenTaken},
		"by the same user": {alice, ErrTokenExists},
	} {
		t.Run(name, func(t *testing.T) {
			client := newFakeClient()
			writer := newTestWriter(t, client, 10)
			settings := settingsWith(nil)
			_, id, hash, err := NewToken()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.IssueWithSecretHash(context.Background(), alice, id, hash, "", settings); err != nil {
				t.Fatal(err)
			}
			missed := false
			client.PrependReactor("get", TokenGVR.Resource, func(k8stesting.Action) (bool, runtime.Object, error) {
				if missed {
					return false, nil, nil
				}
				missed = true
				return true, nil, apierrors.NewNotFound(TokenGVR.GroupResource(), TokenName(id))
			})
			if _, err := writer.IssueWithSecretHash(context.Background(), test.second, id, hash, "", settings); !errors.Is(err, test.want) {
				t.Fatalf("second approval: %v, want %v", err, test.want)
			}
		})
	}
}

func TestIssue_AfterAnExpiredLeaseRenewsIt(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	settings := settingsWith(nil)
	if _, _, err := writer.Issue(context.Background(), alice, "", settings); err != nil {
		t.Fatal(err)
	}
	if err := writer.ResetLease(context.Background(), alice.User); err != nil {
		t.Fatal(err)
	}
	_, token, err := writer.Issue(context.Background(), alice, "", settings)
	if err != nil {
		t.Fatal(err)
	}
	if verdict := Evaluate(token, readGrant(t, client, alice.User), time.Time{}, settings, now); !verdict.Allowed() {
		t.Fatalf("token issued after a reset is born dead: %+v", verdict)
	}
}

func TestIssue_LimitCountsLiveTokens(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 2)
	settings := settingsWith(nil)
	for i := 0; i < 2; i++ {
		if _, _, err := writer.Issue(context.Background(), alice, "", settings); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := writer.Issue(context.Background(), alice, "", settings); !errors.Is(err, ErrTokenLimit) || !strings.HasSuffix(err.Error(), "(2)") {
		t.Fatalf("third token: %v", err)
	}
	bob := Identity{User: "bob@example.com"}
	if _, _, err := writer.Issue(context.Background(), bob, "", settings); err != nil {
		t.Fatalf("another user hit alice's limit: %v", err)
	}
	if _, _, err := writer.Issue(context.Background(), bob, string(make([]byte, MaxLabelLength+1)), settings); !errors.Is(err, ErrInvalidLabel) {
		t.Fatalf("long label: %v", err)
	}
}

func TestIssue_StampsTheAbsoluteLifetime(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	settings := settingsWith(func(s *visibility.KubectlSettings) { s.MaxLifetimeDays = 90 })
	_, token, err := writer.Issue(context.Background(), alice, "", settings)
	if err != nil {
		t.Fatal(err)
	}
	if !token.ExpiresAt.Equal(now.Add(90 * 24 * time.Hour)) {
		t.Fatalf("expiresAt = %v", token.ExpiresAt)
	}
}

func TestRevoke_OwnerOnlyAndAdmin(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	_, token, err := writer.Issue(context.Background(), alice, "", settingsWith(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Revoke(context.Background(), token.ID, "bob@example.com"); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("bob revoked alice's token: %v", err)
	}
	if err := writer.Revoke(context.Background(), token.ID, alice.User); err != nil {
		t.Fatalf("owner revoke: %v", err)
	}
	if err := writer.Revoke(context.Background(), token.ID, ""); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("second revoke: %v", err)
	}
	if err := writer.Revoke(context.Background(), "not-an-id", ""); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("malformed id: %v", err)
	}
}

func TestRevokeUser_RemovesOnlyTheirTokens(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	settings := settingsWith(nil)
	for i := 0; i < 3; i++ {
		if _, _, err := writer.Issue(context.Background(), alice, "", settings); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := writer.Issue(context.Background(), Identity{User: "bob@example.com"}, "", settings); err != nil {
		t.Fatal(err)
	}
	removed, err := writer.RevokeUser(context.Background(), alice.User)
	if err != nil || removed != 3 {
		t.Fatalf("RevokeUser = %d, %v", removed, err)
	}
	if left, _ := writer.liveTokens(context.Background(), "bob@example.com"); len(left) != 1 {
		t.Fatalf("bob's tokens = %d", len(left))
	}
}

func TestCollect_RemovesExpiredIdleAndEmptyGrants(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	settings := settingsWith(func(s *visibility.KubectlSettings) { s.IdleDays = 7 })
	ctx := context.Background()

	writer.now = func() time.Time { return now.Add(-30 * 24 * time.Hour) }
	if _, _, err := writer.Issue(ctx, alice, "", settings); err != nil { // idle for 30 days
		t.Fatal(err)
	}
	writer.now = func() time.Time { return now.Add(-2 * 24 * time.Hour) }
	bob := Identity{User: "bob@example.com"}
	if _, _, err := writer.Issue(ctx, bob, "", settings); err != nil { // lease expired, not idle
		t.Fatal(err)
	}
	writer.now = func() time.Time { return now }

	tokens, grants, err := writer.Collect(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	if tokens != 1 || grants != 1 {
		t.Fatalf("Collect removed %d tokens and %d grants, want 1 and 1", tokens, grants)
	}
	if left, _ := writer.liveTokens(ctx, bob.User); len(left) != 1 {
		t.Fatal("a lease-expired token was collected")
	}
	if readGrant(t, client, alice.User) != nil || readGrant(t, client, bob.User) == nil {
		t.Fatal("wrong grants collected")
	}
}

func TestRenew_RecreatesAMissingGrantOnlyForAUserWithTokens(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	ctx := context.Background()
	settings := settingsWith(nil)
	if renewed, err := writer.Renew(ctx, alice, settings); err != nil || renewed {
		t.Fatalf("renewal without tokens = %v, %v", renewed, err)
	}
	if readGrant(t, client, alice.User) != nil {
		t.Fatal("a grant was created for a user without tokens")
	}
	_, token, err := writer.Issue(ctx, alice, "", settings)
	if err != nil {
		t.Fatal(err)
	}
	// A previous leader's GC removed the grant while the token was issued.
	if err := client.Resource(GrantGVR).Namespace(testNamespace).Delete(ctx, GrantName(alice.User), metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	renewed, err := writer.Renew(ctx, alice, settings)
	if err != nil || !renewed {
		t.Fatalf("renewal = %v, %v", renewed, err)
	}
	if verdict := Evaluate(token, readGrant(t, client, alice.User), time.Time{}, settings, now); !verdict.Allowed() {
		t.Fatalf("the token does not work after the grant came back: %+v", verdict)
	}
}

// The grant outlives the last token until GC: that is not a lease to renew.
func TestRenew_NothingWithoutAUsableToken(t *testing.T) {
	ctx := context.Background()
	lifetime := func(s *visibility.KubectlSettings) { s.MaxLifetimeDays = 1 }
	for name, end := range map[string]func(*testing.T, *Writer){
		"revoked": func(t *testing.T, writer *Writer) {
			if _, err := writer.RevokeUser(ctx, alice.User); err != nil {
				t.Fatal(err)
			}
		},
		"past its lifetime": func(_ *testing.T, writer *Writer) {
			writer.now = func() time.Time { return now.Add(25 * time.Hour) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := newFakeClient()
			writer := newTestWriter(t, client, 10)
			settings := settingsWith(lifetime)
			if _, _, err := writer.Issue(ctx, alice, "", settings); err != nil {
				t.Fatal(err)
			}
			before := readGrant(t, client, alice.User)
			end(t, writer)
			if renewed, err := writer.Renew(ctx, alice, settings); err != nil || renewed {
				t.Fatalf("renewal = %v, %v", renewed, err)
			}
			if _, err := writer.Extend(ctx, alice.User, settings); !errors.Is(err, ErrNoLeaseToExtend) {
				t.Fatalf("extension: %v", err)
			}
			if after := readGrant(t, client, alice.User); after == nil || !after.LeaseExpiresAt.Equal(before.LeaseExpiresAt) || !after.LastActivityAt.Equal(before.LastActivityAt) {
				t.Fatalf("the grant changed: %+v, was %+v", after, before)
			}
		})
	}
}

func TestExtend_GivesThePoliciesLeaseWithTheSameGroups(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	ctx := context.Background()
	settings := settingsWith(nil)
	if _, err := writer.Extend(ctx, alice.User, settings); !errors.Is(err, ErrNoLeaseToExtend) {
		t.Fatalf("extending a user without tokens = %v", err)
	}
	_, token, err := writer.Issue(ctx, alice, "", settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.ResetLease(ctx, alice.User); err != nil {
		t.Fatal(err)
	}
	if Evaluate(token, readGrant(t, client, alice.User), time.Time{}, settings, now).Reason != ReasonLeaseExpired {
		t.Fatal("the reset left a lease")
	}
	until, err := writer.Extend(ctx, alice.User, settings)
	if err != nil {
		t.Fatal(err)
	}
	if want := writer.now().UTC().Add(settings.Lease()); !until.Equal(want) {
		t.Fatalf("extended until %s, want %s", until, want)
	}
	grant := readGrant(t, client, alice.User)
	if !Evaluate(token, grant, time.Time{}, settings, now).Allowed() {
		t.Fatal("the token does not work after the extension")
	}
	if grant.GroupsHash != alice.GroupsHash || strings.Join(grant.Groups, ",") != strings.Join(alice.Groups, ",") {
		t.Fatalf("the extension changed the groups: %+v", grant)
	}
}

func TestRenew_LogsUntilWhen(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	path := filepath.Join(t.TempDir(), "writer.log")
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelInfo, Format: "text", Output: path, Component: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	writer.opts.Logger = logger
	ctx := context.Background()
	settings := settingsWith(nil)
	if _, _, err := writer.Issue(ctx, alice, "", settings); err != nil {
		t.Fatal(err)
	}
	if renewed, err := writer.Renew(ctx, alice, settings); err != nil || !renewed {
		t.Fatalf("renewal = %v, %v", renewed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "renewed the lease of " + alice.User + " until " + writer.now().UTC().Add(settings.Lease()).Format(time.RFC3339)
	if !strings.Contains(string(data), want) {
		t.Fatalf("no %q in the log:\n%s", want, data)
	}
}

func TestCollectGrant_ReReadsTheGrantUnderTheLock(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	ctx := context.Background()
	if _, token, err := writer.Issue(ctx, alice, "", settingsWith(nil)); err != nil {
		t.Fatal(err)
	} else if err := writer.Revoke(ctx, token.ID, ""); err != nil {
		t.Fatal(err)
	}
	// GC listed the grant as old and empty; meanwhile it was renewed.
	stale := Grant{User: alice.User, RenewedAt: now.Add(-time.Hour)}
	if removed, err := writer.collectGrant(ctx, stale, now.Add(10*time.Minute)); err != nil || removed {
		t.Fatalf("a freshly renewed grant was collected: %v, %v", removed, err)
	}
	if readGrant(t, client, alice.User) == nil {
		t.Fatal("grant gone")
	}
}

func TestCollect_KeepsAnEmptyGrantWithinTheGrace(t *testing.T) {
	client := newFakeClient()
	writer := newTestWriter(t, client, 10)
	ctx := context.Background()
	if _, token, err := writer.Issue(ctx, alice, "", settingsWith(nil)); err != nil {
		t.Fatal(err)
	} else if err := writer.Revoke(ctx, token.ID, ""); err != nil {
		t.Fatal(err)
	}
	writer.now = func() time.Time { return now.Add(5 * time.Minute) }
	if _, grants, err := writer.Collect(ctx, settingsWith(nil)); err != nil || grants != 0 {
		t.Fatalf("grant collected within the grace: %d, %v", grants, err)
	}
	writer.now = func() time.Time { return now.Add(20 * time.Minute) }
	if _, grants, err := writer.Collect(ctx, settingsWith(nil)); err != nil || grants != 1 {
		t.Fatalf("empty grant kept past the grace: %d, %v", grants, err)
	}
}
