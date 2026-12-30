// kube_access_test.go verifies KubeAccessService on fakes: every
// method is FailedPrecondition with kubectl access off; issue, approve and renew
// need a fresh ID token; the kubeconfig cluster list drops revoked and refused
// members and lists unsupported direct clusters apart; admin methods need an
// admin; a policy write that loosens an expiry runs GC first and keeps the
// lease reset; reset-all stamps leaseResetBefore; the GetSession hook renews
// only from a fresh token and only users with tokens.
package rpc

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var kubeNow = time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)

type fakeKubeWriter struct {
	mu        sync.Mutex
	calls     []string
	issueErr  error
	collected []visibility.KubectlSettings
	// groups is the identity's groups of the last issue, approval or renewal.
	groups []string
}

func (f *fakeKubeWriter) recordGroups(identity kubeaccess.Identity) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.groups = append([]string(nil), identity.Groups...)
}

func (f *fakeKubeWriter) lastGroups() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.groups, ",")
}

func (f *fakeKubeWriter) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeKubeWriter) Issue(_ context.Context, identity kubeaccess.Identity, label string, _ visibility.KubectlSettings) (string, kubeaccess.Token, error) {
	f.record("issue:" + identity.User)
	f.recordGroups(identity)
	if f.issueErr != nil {
		return "", kubeaccess.Token{}, f.issueErr
	}
	return "vpt_secret", kubeaccess.Token{ID: "0123456789abcdef0123", User: identity.User, Label: label, CreatedAt: kubeNow}, nil
}
func (f *fakeKubeWriter) IssueWithSecretHash(_ context.Context, identity kubeaccess.Identity, id, hash, label string, _ visibility.KubectlSettings) (kubeaccess.Token, error) {
	f.record("approve:" + identity.User + ":" + id + ":" + hash)
	f.recordGroups(identity)
	if f.issueErr != nil {
		return kubeaccess.Token{}, f.issueErr
	}
	return kubeaccess.Token{ID: id, User: identity.User, Label: label, CreatedAt: kubeNow}, nil
}
func (f *fakeKubeWriter) Renew(_ context.Context, identity kubeaccess.Identity, _ visibility.KubectlSettings) (bool, error) {
	f.record("renew:" + identity.User)
	f.recordGroups(identity)
	return true, nil
}
func (f *fakeKubeWriter) RecordActivity(_ context.Context, user string) error {
	f.record("activity:" + user)
	return nil
}
func (f *fakeKubeWriter) ResetLease(_ context.Context, user string) error {
	f.record("reset:" + user)
	return nil
}
func (f *fakeKubeWriter) Extend(_ context.Context, user string, settings visibility.KubectlSettings) (time.Time, error) {
	f.record("extend:" + user)
	if user == "nobody@example.com" {
		return time.Time{}, kubeaccess.ErrNoLeaseToExtend
	}
	return kubeNow.Add(settings.Lease()), nil
}
func (f *fakeKubeWriter) Revoke(_ context.Context, id, owner string) error {
	f.record("revoke:" + id + ":" + owner)
	return kubeaccess.ErrTokenNotFound
}
func (f *fakeKubeWriter) RevokeUser(_ context.Context, user string) (int, error) {
	f.record("revoke-user:" + user)
	return 2, nil
}
func (f *fakeKubeWriter) Collect(_ context.Context, settings visibility.KubectlSettings) (int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "collect")
	f.collected = append(f.collected, settings)
	return 0, 0, nil
}
func (f *fakeKubeWriter) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *fakeKubeWriter) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

type fakeKubeReader struct {
	mu     sync.Mutex
	tokens map[string][]kubeaccess.Token
	grants map[string]*kubeaccess.Grant
}

// fakeUserGroups answers Of with one object or error per user.
type fakeUserGroups struct {
	mu   sync.Mutex
	ug   map[string]*usergroups.UserGroups
	errs map[string]error
}

func (f *fakeUserGroups) set(user string, ug *usergroups.UserGroups, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ug[user], f.errs[user] = ug, err
}

func (f *fakeUserGroups) Of(user string) (*usergroups.UserGroups, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ug[user], f.errs[user]
}

func (f *fakeKubeReader) set(user string, tokens []kubeaccess.Token, grant *kubeaccess.Grant) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[user] = tokens
	f.grants[user] = grant
}

func (f *fakeKubeReader) Grant(_ context.Context, user string) (*kubeaccess.Grant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.grants[user], nil
}
func (f *fakeKubeReader) TokensOf(user string) []kubeaccess.Token {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens[user]
}
func (f *fakeKubeReader) AllTokens() []kubeaccess.Token {
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []kubeaccess.Token
	for _, tokens := range f.tokens {
		all = append(all, tokens...)
	}
	return all
}

type fakeKubePolicy struct {
	snapshot *visibility.Snapshot
	written  []visibility.KubectlSettings
	revision string
	calls    *fakeKubeWriter
}

func (f *fakeKubePolicy) Snapshot() *visibility.Snapshot { return f.snapshot }
func (f *fakeKubePolicy) SetKubectl(_ context.Context, settings visibility.KubectlSettings, expected string) (string, error) {
	if expected != f.snapshot.Revision() {
		return "", visibility.ErrRevisionMismatch
	}
	if f.calls != nil {
		f.calls.record("set-policy")
	}
	f.written = append(f.written, settings)
	return "next", nil
}

type fakeKubeCatalog struct {
	members []*pbv1.ClusterInfo
}

func (f *fakeKubeCatalog) List(context.Context, catalog.Viewer) (*pbv1.ListClustersResponse, error) {
	return &pbv1.ListClustersResponse{Clusters: f.members}, nil
}
func (f *fakeKubeCatalog) AdminMembers() ([]catalog.AdminMember, bool, error) {
	out := make([]catalog.AdminMember, 0, len(f.members))
	for _, member := range f.members {
		out = append(out, catalog.AdminMember{Key: member.GetId(), Provider: member.GetProvider(), DisplayName: kubeaccess.MemberDisplayName(member)})
	}
	return out, true, nil
}

type fakeKubeCredentials map[string]kubeaccess.Credential

func (f fakeKubeCredentials) KubeAccessCredentialOf(id string) (kubeaccess.Credential, bool) {
	kind, ok := f[id]
	return kind, ok
}

// rc-1 is visible to everyone (an agent cluster is admin-only by default).
const kubePolicyDoc = `{"schemaVersion":1,"clusters":{"rc-1":{"provider":"agent","mode":"all-authenticated"}},"kubectl":{"defaults":{"direct":{"mode":"all-authenticated"},"agent":{"mode":"all-authenticated"}},` +
	`"clusters":{"blocked":{"provider":"direct","mode":"off"}},"leaseHours":24,"idleDays":30,"maxLifetimeDays":0,"leaseResetBefore":"2026-11-01T00:00:00Z"}}`

type kubeHarness struct {
	svc    *KubeAccessService
	writer *fakeKubeWriter
	reader *fakeKubeReader
	groups *fakeUserGroups
	policy *fakeKubePolicy
}

func newKubeHarness(t *testing.T) *kubeHarness {
	t.Helper()
	log, err := logpkg.New(logpkg.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	writer := &fakeKubeWriter{}
	reader := &fakeKubeReader{tokens: map[string][]kubeaccess.Token{}, grants: map[string]*kubeaccess.Grant{}}
	groups := &fakeUserGroups{ug: map[string]*usergroups.UserGroups{}, errs: map[string]error{}}
	policy := &fakeKubePolicy{snapshot: visibility.ParseSnapshot("7", []byte(kubePolicyDoc)), calls: writer}
	members := &fakeKubeCatalog{members: []*pbv1.ClusterInfo{
		{Id: "prod", Context: "prod", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		{Id: "eks", Context: "eks", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		{Id: "blocked", Context: "blocked", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		{Id: "rc-1", Name: "edge", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, Phase: pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE},
		{Id: "rc-2", Name: "gone", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, Phase: pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED},
	}}
	oidcCfg := oidcconfig.ForAdminGroups("admins")
	cfg := *kubeaccessconfig.Default()
	cfg.Enabled = true
	svc := NewKubeAccessService(&KubeAccessBackend{
		Writer: writer, Reader: reader, Policy: policy, Catalog: members, UserGroups: groups,
		Visibility:  func(context.Context) catalog.Viewer { return nil },
		Credentials: fakeKubeCredentials{"prod": kubeaccess.CredentialToken, "eks": kubeaccess.CredentialUnsupported, "blocked": kubeaccess.CredentialToken},
		CABundle:    "PEM",
	}, oidcCfg, cfg, log)
	svc.now = func() time.Time { return kubeNow }
	return &kubeHarness{svc: svc, writer: writer, reader: reader, groups: groups, policy: policy}
}

func freshUser(groups ...string) context.Context {
	return identity.ContextWithVerifiedIdentity(context.Background(), "alice@example.com", groups, kubeNow.Add(-time.Minute))
}

func wantCode(t *testing.T, err error, code codes.Code) {
	t.Helper()
	if status.Code(err) != code {
		t.Fatalf("code = %v (%v), want %v", status.Code(err), err, code)
	}
}

func TestKubeAccess_OffEverywhereWithoutTheFeature(t *testing.T) {
	log, _ := logpkg.New(logpkg.DefaultConfig())
	svc := NewKubeAccessService(nil, nil, *kubeaccessconfig.Default(), log)
	_, err := svc.IssueKubeToken(freshUser(), &sescoutv1.IssueKubeTokenRequest{})
	wantCode(t, err, codes.FailedPrecondition)
	_, err = svc.GetKubectlPolicy(freshUser("admins"), &sescoutv1.GetKubectlPolicyRequest{})
	wantCode(t, err, codes.FailedPrecondition)
	svc.ObserveSession(freshUser()) // must not panic without a backend
}

func TestKubeAccess_IssueNeedsAFreshIDToken(t *testing.T) {
	h := newKubeHarness(t)
	stale := identity.ContextWithVerifiedIdentity(context.Background(), "alice@example.com", nil, kubeNow.Add(-time.Hour))
	_, err := h.svc.IssueKubeToken(stale, &sescoutv1.IssueKubeTokenRequest{})
	wantCode(t, err, codes.FailedPrecondition)
	noIAT := identity.ContextWithIdentity(context.Background(), "alice@example.com", nil)
	_, err = h.svc.IssueKubeToken(noIAT, &sescoutv1.IssueKubeTokenRequest{})
	wantCode(t, err, codes.FailedPrecondition)
	_, err = h.svc.IssueKubeToken(context.Background(), &sescoutv1.IssueKubeTokenRequest{})
	wantCode(t, err, codes.Unauthenticated)

	response, err := h.svc.IssueKubeToken(freshUser("dev"), &sescoutv1.IssueKubeTokenRequest{Label: "laptop"})
	if err != nil || response.GetToken() != "vpt_secret" || response.GetInfo().GetLabel() != "laptop" {
		t.Fatalf("issue = %+v, %v", response, err)
	}
	h.writer.issueErr = kubeaccess.ErrTokenLimit
	_, err = h.svc.IssueKubeToken(freshUser(), &sescoutv1.IssueKubeTokenRequest{})
	wantCode(t, err, codes.ResourceExhausted)
}

func TestKubeAccess_ApproveKubeToken(t *testing.T) {
	h := newKubeHarness(t)
	stale := identity.ContextWithVerifiedIdentity(context.Background(), "alice@example.com", nil, kubeNow.Add(-time.Hour))
	_, err := h.svc.ApproveKubeToken(stale, &sescoutv1.ApproveKubeTokenRequest{})
	wantCode(t, err, codes.FailedPrecondition)

	response, err := h.svc.ApproveKubeToken(freshUser("dev"), &sescoutv1.ApproveKubeTokenRequest{Id: "0123456789abcdef0123", SecretHash: "ab", Label: "setup on laptop"})
	if err != nil || response.GetInfo().GetLabel() != "setup on laptop" {
		t.Fatalf("approve = %+v, %v", response, err)
	}
	if calls := h.writer.called(); calls[len(calls)-1] != "approve:alice@example.com:0123456789abcdef0123:ab" {
		t.Fatalf("calls = %v", calls)
	}
	for want, writerErr := range map[codes.Code]error{
		codes.AlreadyExists:     kubeaccess.ErrTokenExists,
		codes.InvalidArgument:   kubeaccess.ErrInvalidTokenRequest,
		codes.ResourceExhausted: kubeaccess.ErrTokenLimit,
	} {
		h.writer.issueErr = writerErr
		_, err = h.svc.ApproveKubeToken(freshUser(), &sescoutv1.ApproveKubeTokenRequest{})
		wantCode(t, err, want)
	}
}

func TestKubeAccess_KubeconfigClusters(t *testing.T) {
	h := newKubeHarness(t)
	response, err := h.svc.ListKubeconfigClusters(freshUser(), &sescoutv1.ListKubeconfigClustersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, cluster := range response.GetClusters() {
		ids = append(ids, cluster.GetClusterId())
		if cluster.GetCid() != kubeaccess.EncodeClusterID(cluster.GetClusterId()) {
			t.Errorf("cid of %s = %q", cluster.GetClusterId(), cluster.GetCid())
		}
	}
	// blocked is kubectl off, rc-2 is revoked, eks has an exec plugin.
	if strings.Join(ids, ",") != "prod,rc-1" {
		t.Fatalf("kubeconfig clusters = %v", ids)
	}
	if len(response.GetUnsupported()) != 1 || response.GetUnsupported()[0].GetClusterId() != "eks" {
		t.Fatalf("unsupported = %v", response.GetUnsupported())
	}
	if response.GetCaBundle() != "PEM" || response.GetClusters()[1].GetDisplayName() != "edge" {
		t.Fatalf("response = %+v", response)
	}
	// The policy's prefix names the kubeconfig entries; the harness document
	// has no contextPrefix key, so it is the default.
	if response.GetContextPrefix() != visibility.DefaultKubectlContextPrefix {
		t.Fatalf("context prefix = %q", response.GetContextPrefix())
	}
}

func TestKubeAccess_RevokeOwnAndAdminGate(t *testing.T) {
	h := newKubeHarness(t)
	_, err := h.svc.RevokeMyKubeToken(freshUser(), &sescoutv1.RevokeMyKubeTokenRequest{Id: "x"})
	wantCode(t, err, codes.NotFound)
	if calls := h.writer.called(); len(calls) != 1 || calls[0] != "revoke:x:alice@example.com" {
		t.Fatalf("revoke scoped to the owner: %v", calls)
	}
	for name, call := range map[string]func(context.Context) error{
		"list": func(ctx context.Context) error { _, err := h.svc.ListKubeTokens(ctx, nil); return err },
		"revoke": func(ctx context.Context) error {
			_, err := h.svc.RevokeUserKubeTokens(ctx, &sescoutv1.RevokeUserKubeTokensRequest{User: "bob"})
			return err
		},
		"reset": func(ctx context.Context) error {
			_, err := h.svc.ResetKubeLeases(ctx, &sescoutv1.ResetKubeLeasesRequest{All: true})
			return err
		},
		"extend": func(ctx context.Context) error {
			_, err := h.svc.ExtendKubeLease(ctx, &sescoutv1.ExtendKubeLeaseRequest{User: "bob"})
			return err
		},
		"get policy": func(ctx context.Context) error { _, err := h.svc.GetKubectlPolicy(ctx, nil); return err },
		"set policy": func(ctx context.Context) error {
			_, err := h.svc.SetKubectlPolicy(ctx, &sescoutv1.SetKubectlPolicyRequest{})
			return err
		},
	} {
		if err := call(freshUser("dev")); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s by a non-admin: %v", name, err)
		}
	}
}

func TestKubeAccess_SetPolicyLoosensAfterGCAndKeepsTheReset(t *testing.T) {
	h := newKubeHarness(t)
	admin := freshUser("admins")
	current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	policy := current.GetPolicy()
	policy.IdleDays = 0 // idle expiry off: a loosening
	policy.Overrides = map[string]*sescoutv1.KubectlRule{"rc-1": {Mode: sescoutv1.KubectlMode_KUBECTL_MODE_OFF}}
	if _, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()}); err != nil {
		t.Fatal(err)
	}
	calls := h.writer.called()
	if len(calls) < 2 || calls[len(calls)-2] != "collect" || calls[len(calls)-1] != "set-policy" {
		t.Fatalf("GC must run before the loosening write: %v", calls)
	}
	if h.writer.collected[0].IdleDays != 30 {
		t.Fatalf("GC ran under the new policy: %+v", h.writer.collected[0])
	}
	written := h.policy.written[0]
	if !written.LeaseResetBefore.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("lease reset lost: %v", written.LeaseResetBefore)
	}
	if rule := written.Clusters["rc-1"]; rule.Provider != visibility.ProviderAgent || !rule.Rule.Off {
		t.Fatalf("override = %+v", rule)
	}

	// An override of a cluster that left the catalog is dropped, not refused:
	// a Get → Set round trip must not fail forever.
	policy.Overrides = map[string]*sescoutv1.KubectlRule{"nowhere": {Mode: sescoutv1.KubectlMode_KUBECTL_MODE_OFF}}
	if _, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()}); err != nil {
		t.Fatalf("orphan override: %v", err)
	}
	if _, kept := h.policy.written[len(h.policy.written)-1].Clusters["nowhere"]; kept {
		t.Fatal("orphan override written")
	}
	// A stale revision is refused before GC runs under stale values.
	collects := len(h.writer.collected)
	policy.Overrides = nil
	_, err = h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: "stale"})
	wantCode(t, err, codes.Aborted)
	if len(h.writer.collected) != collects {
		t.Fatal("GC ran for a stale revision")
	}
	policy.LeaseHours = 0
	_, err = h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()})
	wantCode(t, err, codes.InvalidArgument)
}

// A kubeconfig context may be away while an admin saves the lease length: its
// "off" must be there when it comes back, or the default would open kubectl
// to it. The stored provider stays too: the request does not carry one.
func TestKubeAccess_SetPolicyKeepsTheRulesOfAbsentClusters(t *testing.T) {
	h := newKubeHarness(t)
	h.policy.snapshot = visibility.ParseSnapshot("7", []byte(strings.Replace(kubePolicyDoc,
		`"blocked":{`, `"away":{"provider":"direct","mode":"off"},"rc-away":{"provider":"agent","mode":"groups","groups":["ops"]},"blocked":{`, 1)))
	admin := freshUser("admins")
	current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	policy := current.GetPolicy()
	policy.LeaseHours = 48
	delete(policy.Overrides, "blocked") // present: the request decides
	if _, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()}); err != nil {
		t.Fatal(err)
	}
	written := h.policy.written[0].Clusters
	if rule := written["away"]; rule.Provider != visibility.ProviderDirect || !rule.Rule.Off {
		t.Errorf("away = %+v", rule)
	}
	if rule := written["rc-away"]; rule.Provider != visibility.ProviderAgent || len(rule.Rule.Policy.Groups) != 1 {
		t.Errorf("rc-away = %+v", rule)
	}
	if _, kept := written["blocked"]; kept {
		t.Error("a present cluster's rule outlived its removal")
	}
}

// A rule stored for the other connection of an rc-* id does not apply. Sent out
// without its provider, a Get → Set round trip would write it back for this
// one and put it in force.
func TestKubeAccess_ARuleOfTheOtherConnectionStaysOutOfForce(t *testing.T) {
	h := newKubeHarness(t)
	h.policy.snapshot = visibility.ParseSnapshot("7", []byte(strings.Replace(kubePolicyDoc,
		`"blocked":{`, `"rc-1":{"provider":"direct","mode":"off"},"blocked":{`, 1)))
	admin := freshUser("admins")
	current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	policy := current.GetPolicy()
	if _, sent := policy.GetOverrides()["rc-1"]; sent {
		t.Fatal("a rule of the other connection was sent as this one's")
	}
	set := func() visibility.KubectlClusterRule {
		t.Helper()
		if _, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()}); err != nil {
			t.Fatal(err)
		}
		return h.policy.written[len(h.policy.written)-1].Clusters["rc-1"]
	}
	if rule := set(); rule.Provider != visibility.ProviderDirect || !rule.Rule.Off {
		t.Fatalf("round trip = %+v", rule)
	}
	policy.Overrides["rc-1"] = &sescoutv1.KubectlRule{Mode: sescoutv1.KubectlMode_KUBECTL_MODE_ADMIN_ONLY}
	if rule := set(); rule.Provider != visibility.ProviderAgent || rule.Rule.Off {
		t.Fatalf("a rule of its own = %+v", rule)
	}
}

func TestKubeAccess_PolicyCarriesTheContextPrefix(t *testing.T) {
	h := newKubeHarness(t)
	admin := freshUser("admins")
	current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if current.GetPolicy().GetContextPrefix() != visibility.DefaultKubectlContextPrefix {
		t.Fatalf("prefix = %q", current.GetPolicy().GetContextPrefix())
	}
	// Set replaces the policy: "" is stored as no prefix, not as the default.
	for _, prefix := range []string{"hub-", ""} {
		policy := current.GetPolicy()
		policy.ContextPrefix = prefix
		if _, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()}); err != nil {
			t.Fatalf("prefix %q: %v", prefix, err)
		}
		if written := h.policy.written[len(h.policy.written)-1]; written.ContextPrefix != prefix {
			t.Fatalf("written prefix = %q, want %q", written.ContextPrefix, prefix)
		}
	}
	policy := current.GetPolicy()
	policy.ContextPrefix = "My Hub"
	_, err = h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()})
	wantCode(t, err, codes.InvalidArgument)
}

// The lease renewal travels both ways; names are normalized,
// an entry needs a mode, and two spellings of one user must agree.
func TestKubeAccess_PolicyCarriesTheLeaseRenewal(t *testing.T) {
	h := newKubeHarness(t)
	admin := freshUser("admins")
	current, err := h.svc.GetKubectlPolicy(admin, &sescoutv1.GetKubectlPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if current.GetPolicy().GetLeaseRenewalDefault() != sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_SIGN_IN || len(current.GetPolicy().GetLeaseRenewalUsers()) != 0 {
		t.Fatalf("default renewal = %v %v", current.GetPolicy().GetLeaseRenewalDefault(), current.GetPolicy().GetLeaseRenewalUsers())
	}
	policy := current.GetPolicy()
	policy.LeaseRenewalDefault = sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_KUBECTL_USE
	policy.LeaseRenewalUsers = map[string]sescoutv1.LeaseRenewalMode{" Bob@Example.com ": sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_SIGN_IN}
	if _, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()}); err != nil {
		t.Fatal(err)
	}
	written := h.policy.written[len(h.policy.written)-1]
	if !written.RenewsOnKubectlUse("alice@example.com") || written.RenewsOnKubectlUse("bob@example.com") {
		t.Fatalf("written renewal = %+v", written.LeaseRenewal)
	}
	back := kubectlPolicyToProto(written)
	if back.GetLeaseRenewalDefault() != sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_KUBECTL_USE ||
		back.GetLeaseRenewalUsers()["bob@example.com"] != sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_SIGN_IN {
		t.Fatalf("GetKubectlPolicy renewal = %v %v", back.GetLeaseRenewalDefault(), back.GetLeaseRenewalUsers())
	}
	for name, users := range map[string]map[string]sescoutv1.LeaseRenewalMode{
		"entry without a mode": {"a@example.com": sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_UNSPECIFIED},
		"two spellings disagree": {
			"a@example.com": sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_SIGN_IN,
			"A@example.com": sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_KUBECTL_USE,
		},
	} {
		policy := current.GetPolicy()
		policy.LeaseRenewalUsers = users
		_, err := h.svc.SetKubectlPolicy(admin, &sescoutv1.SetKubectlPolicyRequest{Policy: policy, ExpectedRevision: current.GetRevision()})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
	}
}

func TestKubeAccess_ResetAllStampsLeaseResetBefore(t *testing.T) {
	h := newKubeHarness(t)
	if _, err := h.svc.ResetKubeLeases(freshUser("admins"), &sescoutv1.ResetKubeLeasesRequest{All: true}); err != nil {
		t.Fatal(err)
	}
	if len(h.policy.written) != 1 || !h.policy.written[0].LeaseResetBefore.Equal(kubeNow) {
		t.Fatalf("written = %+v", h.policy.written)
	}
	_, err := h.svc.ResetKubeLeases(freshUser("admins"), &sescoutv1.ResetKubeLeasesRequest{All: true, User: "bob"})
	wantCode(t, err, codes.InvalidArgument)
}

func TestKubeAccess_SessionHook(t *testing.T) {
	h := newKubeHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.svc.RunSessionHook(ctx)
	waitCalls := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			for _, call := range h.writer.called() {
				if call == want {
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("no %q in %v", want, h.writer.called())
	}

	// No tokens: nothing happens.
	h.svc.ObserveSession(freshUser("dev"))
	time.Sleep(50 * time.Millisecond)
	if calls := h.writer.called(); len(calls) != 0 {
		t.Fatalf("a user without tokens was touched: %v", calls)
	}

	// An expired lease and a fresh token: renewed.
	h.reader.set("alice@example.com",
		[]kubeaccess.Token{{ID: "0123456789abcdef0123", User: "alice@example.com"}},
		&kubeaccess.Grant{User: "alice@example.com"})
	h.svc.ObserveSession(freshUser("dev"))
	waitCalls("renew:alice@example.com")

	// A stale token never renews; it still records activity.
	h.writer.reset()
	stale := identity.ContextWithVerifiedIdentity(context.Background(), "alice@example.com", []string{"dev"}, kubeNow.Add(-time.Hour))
	h.svc.ObserveSession(stale)
	waitCalls("activity:alice@example.com")
	for _, call := range h.writer.called() {
		if strings.HasPrefix(call, "renew") {
			t.Fatalf("renewed from a stale ID token: %v", h.writer.called())
		}
	}
}
