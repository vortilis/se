// leases_test.go covers the hub's rules over kubectl leases:
// the cap, that every lease the writer writes asks the rules first and a refusal
// writes none, the keeper's pass — the trusted lease renewed by use past its
// half, only where the policy says so, only by a recent use, and never by an
// open stream; a lease over the cap shortened once, its renewal time untouched —
// a write that lost to a reset, a UserGroups renewal owed until a seat is free
// and until a new leader knows the seats, and ended by a reset; whose kubectl
// holds a seat, and the kube-proxy recording its open streams.
package kubeaccess

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

var errNoSeat = errors.New("no available seats")

// kubectlDoc is a policy document with the lease length and the renewal modes.
func kubectlDoc(leaseHours, renewal string) string {
	return `{"schemaVersion":1,"clusters":{},"kubectl":{"defaults":{"direct":{"mode":"all-authenticated"},"agent":{"mode":"all-authenticated"}},` +
		`"clusters":{},"leaseHours":` + leaseHours + `,"idleDays":30,"maxLifetimeDays":0,"leaseRenewal":` + renewal + `}}`
}

const (
	byUse    = `{"default":"kubectl-use"}`
	bySignIn = `{"default":"sign-in"}`
)

type leaseHarness struct {
	*applierHarness
	keeper  *LeaseKeeper
	refused error
	cap     int
}

func newLeaseHarness(t *testing.T, leaseHours, renewal string) *leaseHarness {
	t.Helper()
	h := &leaseHarness{applierHarness: newApplierHarness(t, newFakeClient(), true, false)}
	h.writer.opts.Rules = LeaseRules{MayRenew: func(string) error { return h.refused }, CapHours: func() int { return h.cap }}
	h.policy.set(kubectlDoc(leaseHours, renewal))
	if _, err := h.policy.Snapshot().Kubectl(); err != nil {
		t.Fatalf("policy document: %v", err)
	}
	h.keeper = NewLeaseKeeper(h.store, h.writer, h.policy, 20*time.Minute, nil)
	return h
}

// token gives alice a token used, and seen streaming, at the given times (zero =
// never) and waits for the cache.
func (h *leaseHarness) token(t *testing.T, used, streaming time.Time) {
	t.Helper()
	h.policyIssue(t)
	id := h.store.TokensOf(alice.User)[0].ID
	h.patchToken(t, id, used, streaming)
}

func (h *leaseHarness) policyIssue(t *testing.T) {
	t.Helper()
	settings, err := h.policy.Snapshot().Kubectl()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.writer.Issue(context.Background(), alice, "", settings); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "alice in the cache", func() bool {
		grant := h.store.cachedGrant(alice.User)
		return len(h.store.TokensOf(alice.User)) == 1 && grant != nil && !grant.LeaseExpiresAt.IsZero()
	})
}

func (h *leaseHarness) patchToken(t *testing.T, id string, used, streaming time.Time) {
	t.Helper()
	var fields []string
	if !used.IsZero() {
		fields = append(fields, `"lastUsedAt":"`+formatTime(used)+`"`)
	}
	if !streaming.IsZero() {
		fields = append(fields, `"streamSeenAt":"`+formatTime(streaming)+`"`)
	}
	patch := `{"status":{` + strings.Join(fields, ",") + `}}`
	if _, err := h.client.Resource(TokenGVR).Namespace(testNamespace).Patch(context.Background(), TokenName(id), types.MergePatchType, []byte(patch), metav1.PatchOptions{}, "status"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the token's use in the cache", func() bool {
		obj, _, _ := h.store.tokenInformer.GetIndexer().GetByKey(testNamespace + "/" + TokenName(id))
		latest := used
		if streaming.After(latest) {
			latest = streaming
		}
		return latestUse(objectOf(obj)).Equal(latest)
	})
}

// passAt runs one pass of the keeper at an instant and returns alice's grant.
func (h *leaseHarness) passAt(t *testing.T, at time.Time) *Grant {
	t.Helper()
	h.keeper.now = func() time.Time { return at }
	h.keeper.pass(context.Background())
	return readGrant(t, h.client, alice.User)
}

func TestLeaseRules_TheCapShortensOnlyALongerPolicy(t *testing.T) {
	month := settingsWith(func(s *visibility.KubectlSettings) { s.LeaseHours = 720 })
	capped := LeaseRules{CapHours: func() int { return 72 }}
	if got := capped.Settings(month); got.LeaseHours != 72 || month.LeaseHours != 720 {
		t.Fatalf("capped = %d h, the policy itself %d h", got.LeaseHours, month.LeaseHours)
	}
	if got := capped.Settings(settingsWith(nil)); got.LeaseHours != visibility.DefaultKubectlLeaseHours {
		t.Fatalf("a shorter policy became %d h", got.LeaseHours)
	}
	if got := (LeaseRules{}).Settings(month); got.LeaseHours != 720 {
		t.Fatalf("without a cap: %d h", got.LeaseHours)
	}
}

func TestWriter_AsksTheRulesBeforeEveryLease(t *testing.T) {
	h := newLeaseHarness(t, "24", bySignIn)
	settings := settingsWith(nil)
	ctx := context.Background()

	h.refused = errNoSeat
	if _, _, err := h.writer.Issue(ctx, alice, "", settings); !errors.Is(err, errNoSeat) {
		t.Fatalf("Issue = %v", err)
	}
	if tokens, _ := h.writer.liveTokens(ctx, alice.User); len(tokens) != 0 || readGrant(t, h.client, alice.User) != nil {
		t.Fatal("a refused issue left a token or a grant")
	}

	h.refused = nil
	h.policyIssue(t)
	before := readGrant(t, h.client, alice.User)
	h.refused = errNoSeat
	h.writer.now = func() time.Time { return now.Add(time.Hour) }
	if renewed, err := h.writer.Renew(ctx, alice, settings); renewed || !errors.Is(err, errNoSeat) {
		t.Fatalf("Renew = %v, %v", renewed, err)
	}
	if _, err := h.writer.Extend(ctx, alice.User, settings); !errors.Is(err, errNoSeat) {
		t.Fatalf("Extend = %v", err)
	}
	if after := readGrant(t, h.client, alice.User); !after.LeaseExpiresAt.Equal(before.LeaseExpiresAt) {
		t.Fatalf("a refused renewal moved the lease from %s to %s", before.LeaseExpiresAt, after.LeaseExpiresAt)
	}
	// Ending a lease never asks.
	if err := h.writer.ResetLease(ctx, alice.User); err != nil {
		t.Fatal(err)
	}
}

// reconcileSynced runs the applier for alice once the cache holds her grant and
// the object's status as they are in the API.
func (h *leaseHarness) reconcileSynced(t *testing.T) *Grant {
	t.Helper()
	name := usergroups.Name(alice.User)
	waitUntil(t, "the caches", func() bool {
		grant, stored := h.store.cachedGrant(alice.User), readGrant(t, h.client, alice.User)
		cached, _ := usergroups.FromObject(h.source.Object(name))
		state, message, observed := statusState(t, h.client, name)
		return grant != nil && grant.RenewedAt.Equal(stored.RenewedAt) && grant.LeaseExpiresAt.Equal(stored.LeaseExpiresAt) &&
			grant.UserGroupsGeneration == stored.UserGroupsGeneration && grant.UserGroupsUID == stored.UserGroupsUID &&
			cached.State == state && cached.Message == message && cached.ObservedGeneration == observed
	})
	h.reconcile(t, alice.User)
	return readGrant(t, h.client, alice.User)
}

func TestApplier_WithoutASeatTheGroupsApplyAndTheRenewalIsOwed(t *testing.T) {
	h := newLeaseHarness(t, "24", bySignIn)
	h.policyIssue(t)
	before := readGrant(t, h.client, alice.User)
	h.refused = errNoSeat
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, false))
	h.at(now.Add(time.Hour))
	h.reconcile(t, alice.User)

	after := h.reconcileSynced(t) // a second pass without a seat changes nothing
	if after.GroupsHash != groupshash.Hash([]string{"ops"}) || !after.LeaseExpiresAt.Equal(before.LeaseExpiresAt) || !after.RenewedAt.Equal(before.RenewedAt) ||
		!after.FromUserGroups() || after.UserGroupsGeneration != 0 {
		t.Fatalf("grant = %+v, want the new groups under the old lease, no generation", after)
	}
	if state, message, observed := statusState(t, h.client, usergroups.Name(alice.User)); state != usergroups.StateApplied || message != msgLeaseOwed || observed != 1 {
		t.Fatalf("status = %s %q %d, want applied with the renewal owed", state, message, observed)
	}

	// A seat is free, the lease ended meanwhile: the next pass renews.
	later := now.Add(30 * time.Hour)
	h.refused = nil
	h.at(later)
	after = h.reconcileSynced(t)
	if !after.LeaseExpiresAt.Equal(later.Add(24*time.Hour)) || after.UserGroupsGeneration != 1 {
		t.Fatalf("grant = %+v, want it renewed", after)
	}
	if _, message, _ := statusState(t, h.client, usergroups.Name(alice.User)); message != "" {
		t.Fatalf("message = %q after the renewal", message)
	}
}

func TestApplier_ANewLeaderRenewsOnceItKnowsTheSeats(t *testing.T) {
	h := newLeaseHarness(t, "24", bySignIn)
	h.policyIssue(t)
	h.at(now.Add(time.Hour))
	h.applier.settle = time.Second
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, false))
	go h.applier.Run(h.ctx)
	var grant *Grant
	waitUntil(t, "the groups applied", func() bool {
		grant = readGrant(t, h.client, alice.User)
		return grant.GroupsHash == groupshash.Hash([]string{"ops"})
	})
	if !grant.RenewedAt.Equal(now) || grant.UserGroupsGeneration != 0 {
		t.Fatalf("grant = %+v, want the renewal owed until the seats are known", grant)
	}
	waitUntil(t, "the renewal", func() bool {
		return readGrant(t, h.client, alice.User).RenewedAt.Equal(now.Add(time.Hour))
	})
}

func TestIsLongLived_ReadsTheQueryAsTheAPIServerDoes(t *testing.T) {
	for target, want := range map[string]bool{
		"/api/v1/pods":                                false,
		"/api/v1/pods?watch=true":                     true,
		"/api/v1/pods?watch=1":                        true,
		"/api/v1/pods?watch=True":                     true, // the Python client
		"/api/v1/pods?watch":                          true,
		"/api/v1/pods?watch=0":                        false,
		"/api/v1/pods?watch=False":                    false,
		"/api/v1/namespaces/a/pods/b/log":             false,
		"/api/v1/namespaces/a/pods/b/log?follow=True": true,
		"/api/v1/watch/namespaces/a/pods":             true,
		"/apis/apps/v1/watch/deployments":             true,
		"/api/v1/namespaces/watch/pods":               false,
	} {
		request, err := http.NewRequest(http.MethodGet, "http://hub"+PathPrefix+EncodeClusterID("prod")+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := isLongLived(request); got != want {
			t.Errorf("%s: %v, want %v", target, got, want)
		}
	}
}

func TestApplier_AResetEndsAnOwedRenewal(t *testing.T) {
	for name, reset := range map[string]func(*testing.T, *leaseHarness){
		"of the user": func(t *testing.T, h *leaseHarness) {
			if err := h.writer.ResetLease(context.Background(), alice.User); err != nil {
				t.Fatal(err)
			}
		},
		"of everyone": func(t *testing.T, h *leaseHarness) {
			h.policy.set(strings.Replace(kubectlDoc("24", bySignIn), `"idleDays"`, `"leaseResetBefore":"`+formatTime(now.Add(2*time.Hour))+`","idleDays"`, 1))
			if settings, err := h.policy.Snapshot().Kubectl(); err != nil || settings.LeaseResetBefore.IsZero() {
				t.Fatalf("policy = %+v, %v", settings, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLeaseHarness(t, "24", bySignIn)
			h.policyIssue(t)
			// Reset before too: the new generation asks for a lease all the same.
			if err := h.writer.ResetLease(context.Background(), alice.User); err != nil {
				t.Fatal(err)
			}
			h.refused = errNoSeat
			h.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, false))
			h.at(now.Add(time.Hour))
			if owed := h.reconcileSynced(t); owed.UserGroupsGeneration != 0 || !owed.LeaseExpiresAt.Equal(now.Add(time.Hour)) {
				t.Fatalf("grant = %+v, want the renewal owed and no access", owed)
			}

			reset(t, h)
			ended := readGrant(t, h.client, alice.User).LeaseExpiresAt
			h.refused = nil
			h.at(now.Add(3 * time.Hour))
			after := h.reconcileSynced(t)
			if !after.LeaseExpiresAt.Equal(ended) || after.UserGroupsGeneration != 1 {
				t.Fatalf("grant = %+v: the owed renewal undid the reset", after)
			}

			// A new confirmation gives a lease again.
			h.patchSpec(t, alice.User, 2, map[string]any{"confirmedAt": formatTime(now.Add(3 * time.Hour))})
			if after = h.reconcileSynced(t); !after.LeaseExpiresAt.Equal(now.Add(27*time.Hour)) || after.UserGroupsGeneration != 2 {
				t.Fatalf("grant = %+v, want the confirmation to renew", after)
			}
		})
	}
}

func TestKeeper_RenewsByUsePastHalfTheLease(t *testing.T) {
	use := now.Add(13 * time.Hour)
	day := now.Add(24 * time.Hour)
	cases := []struct {
		name       string
		renewal    string
		used       time.Time
		streaming  time.Time
		at         time.Time
		refused    error
		wantLease  time.Time
		wantGroups string
	}{
		{name: "used past the half", renewal: byUse, used: use, at: use.Add(time.Minute), wantLease: use.Add(time.Minute + 24*time.Hour)},
		{name: "used before the half", renewal: byUse, used: now.Add(11 * time.Hour), at: now.Add(11 * time.Hour), wantLease: day},
		{name: "used long ago", renewal: byUse, used: use, at: use.Add(time.Hour), wantLease: day},
		{name: "an open stream is no use", renewal: byUse, used: now.Add(time.Hour), streaming: use, at: use, wantLease: day},
		{name: "the policy asks for a sign-in", renewal: bySignIn, used: use, at: use, wantLease: day},
		{name: "her own entry", renewal: `{"default":"sign-in","users":{"alice@example.com":"kubectl-use"}}`, used: use, at: use, wantLease: use.Add(24 * time.Hour)},
		{name: "an ended lease", renewal: byUse, used: day.Add(time.Hour), at: day.Add(time.Hour), wantLease: day},
		{name: "no seat", renewal: byUse, used: use, at: use, refused: errNoSeat, wantLease: day},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newLeaseHarness(t, "24", tc.renewal)
			h.token(t, tc.used, tc.streaming)
			h.refused = tc.refused
			grant := h.passAt(t, tc.at)
			if !grant.LeaseExpiresAt.Equal(tc.wantLease) {
				t.Fatalf("lease until %s, want %s", grant.LeaseExpiresAt, tc.wantLease)
			}
			if grant.GroupsHash != alice.GroupsHash || strings.Join(grant.Groups, ",") != strings.Join(alice.Groups, ",") {
				t.Fatalf("the pass changed the groups: %+v", grant)
			}
		})
	}
}

func TestKeeper_WithoutALicenseALongLeaseIsCutToTheCapOnce(t *testing.T) {
	h := newLeaseHarness(t, "720", byUse)
	later := now.Add(5 * 24 * time.Hour)
	h.token(t, later, time.Time{})

	if grant := h.passAt(t, later); !grant.LeaseExpiresAt.Equal(now.Add(720 * time.Hour)) {
		t.Fatalf("cut to %s under a license", grant.LeaseExpiresAt)
	}
	h.cap = 72

	grant := h.passAt(t, later)
	cut := later.Add(72 * time.Hour)
	if !grant.LeaseExpiresAt.Equal(cut) || !grant.RenewedAt.Equal(now) {
		t.Fatalf("lease = %s .. %s, want it cut to %s", grant.RenewedAt, grant.LeaseExpiresAt, cut)
	}
	settings, _ := h.policy.Snapshot().Kubectl()
	if verdict := Evaluate(Token{User: alice.User, CreatedAt: now}, grant, later, settings, cut.Add(-time.Minute)); !verdict.Allowed() {
		t.Fatalf("the cut lease does not work: %+v", verdict)
	}
	waitUntil(t, "the cut in the cache", func() bool { return h.store.cachedGrant(alice.User).LeaseExpiresAt.Equal(cut) })
	if grant = h.passAt(t, later.Add(10*time.Minute)); !grant.LeaseExpiresAt.Equal(cut) {
		t.Fatalf("a second pass moved the end to %s", grant.LeaseExpiresAt)
	}
	// Used past half of the capped lease, it is renewed for the cap.
	use := later.Add(40 * time.Hour)
	h.patchToken(t, h.store.TokensOf(alice.User)[0].ID, use, time.Time{})
	if grant = h.passAt(t, use); !grant.LeaseExpiresAt.Equal(use.Add(72 * time.Hour)) {
		t.Fatalf("renewed until %s, want 72 h from the use", grant.LeaseExpiresAt)
	}
}

func TestSeatUse_WhoseKubectlHoldsASeat(t *testing.T) {
	h := newLeaseHarness(t, "24", bySignIn)
	at := now.Add(time.Hour)
	h.token(t, at, time.Time{})
	use := h.store.SeatUse(h.policy, 20*time.Minute)

	if got := use(at.Add(19 * time.Minute)); len(got) != 1 || !got[alice.User].Equal(at) {
		t.Fatalf("within the window: %v", got)
	}
	if got := use(at.Add(21 * time.Minute)); len(got) != 0 {
		t.Fatalf("past the window: %v", got)
	}
	// An open stream holds the seat on.
	h.patchToken(t, h.store.TokensOf(alice.User)[0].ID, time.Time{}, at.Add(15*time.Minute))
	if got := use(at.Add(30 * time.Minute)); len(got) != 1 {
		t.Fatalf("with a stream open: %v", got)
	}
	// Without a live lease there is no access, so no seat.
	if err := h.writer.ResetLease(context.Background(), alice.User); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the reset in the cache", func() bool { return h.store.cachedGrant(alice.User).LeaseExpiresAt.IsZero() })
	if got := use(at.Add(16 * time.Minute)); len(got) != 0 {
		t.Fatalf("after a reset: %v", got)
	}
}

func TestSeatUse_AnswersAgainForASecond(t *testing.T) {
	h := newLeaseHarness(t, "24", bySignIn)
	h.token(t, now, time.Time{})
	use := h.store.SeatUse(h.policy, 20*time.Minute)
	if len(use(now)) != 1 {
		t.Fatal("no seat for a token just used")
	}
	h.policy.set(`{"schemaVersion":1,"clusters":{},"kubectl":{"leaseHours":-1}}`) // unreadable: nobody holds a seat
	if len(use(now.Add(seatUseFresh-time.Millisecond))) != 1 {
		t.Error("read again within a second")
	}
	if len(use(now.Add(seatUseFresh))) != 0 {
		t.Error("the old answer given after a second")
	}
}

func TestProxy_RecordStreamsWritesTheOpenOnes(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	h.request(t, http.MethodGet, "prod", "/api/v1/pods", nil).Body.Close()
	if open := h.proxy.registry.openTokens(); len(open) != 0 {
		t.Fatalf("open tokens = %v after a plain request", open)
	}
	openWatch(t, h)
	openWatch(t, h)
	if open := h.proxy.registry.openTokens(); len(open) != 1 || open[0] != h.tokenID {
		t.Fatalf("open tokens = %v, want %s once", open, h.tokenID)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.proxy.RecordStreams(ctx, 20*time.Millisecond)
	waitUntil(t, "the open stream recorded", func() bool {
		obj, err := h.client.Resource(TokenGVR).Namespace(testNamespace).Get(ctx, TokenName(h.tokenID), metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		seen, _ := nestedTime(obj, "status", "streamSeenAt")
		return !seen.IsZero()
	})
}

func TestRecordStream_WritesOncePerIntervalAndLeavesTheLastUse(t *testing.T) {
	h := newLeaseHarness(t, "24", bySignIn)
	h.token(t, now, time.Time{})
	id := h.store.TokensOf(alice.User)[0].ID
	seen := func() string {
		obj, err := h.client.Resource(TokenGVR).Namespace(testNamespace).Get(context.Background(), TokenName(id), metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		used, _ := nestedTime(obj, "status", "lastUsedAt")
		if !used.Equal(now) {
			t.Fatalf("the last use moved to %s", used)
		}
		stream, _ := nestedTime(obj, "status", "streamSeenAt")
		if stream.IsZero() {
			return ""
		}
		return stream.Sub(now).String()
	}
	interval := 5 * time.Minute
	h.store.recordStream(context.Background(), id, now.Add(time.Minute), interval)
	if got := seen(); got != "" {
		t.Fatalf("written %s right after a request", got)
	}
	h.store.recordStream(context.Background(), id, now.Add(interval), interval)
	if got := seen(); got != "5m0s" {
		t.Fatalf("stream seen after %q, want 5m", got)
	}
}
