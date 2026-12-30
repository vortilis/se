// kubeaccess_seats_test.go covers the wiring of kubectl access to the hub's seats
// and license where it runs: a token takes a seat of the one
// ledger and is refused without a free one before the API server is asked, the
// lease is capped without a license, though not while one may only be missing for a
// moment, the leader's keeper is built, and freeing a
// seat ends the kubectl lease through the hub admin's service.
package hub

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

func TestLeaseCap_WaitsWhenTheLicenseMayComeBack(t *testing.T) {
	type at struct {
		minute        int
		inForce, held bool
		want          int
	}
	const free = licensing.FreeLeaseHours
	for name, steps := range map[string][]at{
		"a hub that never had one":    {{0, false, false, free}, {5, false, false, free}},
		"a key being replaced":        {{0, true, true, 0}, {1, false, false, 0}, {2, true, true, 0}, {11, false, true, 0}},
		"a license that is gone":      {{0, true, true, 0}, {9, false, true, 0}, {10, false, true, free}, {60, false, false, free}},
		"unreadable when it starts":   {{0, false, true, 0}, {9, false, true, 0}, {10, false, true, free}},
		"back after it had been gone": {{0, true, true, 0}, {20, false, true, free}, {21, true, true, 0}, {22, false, true, 0}},
	} {
		var limit leaseCap
		start := time.Now()
		for _, step := range steps {
			if got := limit.hours(step.inForce, step.held, start.Add(time.Duration(step.minute)*time.Minute)); got != step.want {
				t.Errorf("%s, minute %d: %d h, want %d", name, step.minute, got, step.want)
			}
		}
	}
}

func TestWireKubeAccessHub_FollowsTheSeatsAndTheLicense(t *testing.T) {
	// The API server holds nothing and echoes every write.
	var (
		mu    sync.Mutex
		calls []string
	)
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost:
			_, _ = w.Write(body)
		case r.Method == http.MethodPatch:
			_, _ = io.WriteString(w, `{"apiVersion":"kubeaccess.vortilis.com/v1alpha1","kind":"KubeAccessGrant","metadata":{"name":"echo"}}`)
		case strings.HasSuffix(r.URL.Path, "/kubeaccesstokens"):
			_, _ = io.WriteString(w, `{"apiVersion":"kubeaccess.vortilis.com/v1alpha1","kind":"KubeAccessTokenList","items":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiServer.Close()
	called := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(calls, "\n")
	}

	log := quietLogger(t)
	guard := oidcconfig.ForAdminGroups("scout-admins")
	sessions := oidc.NewSessionRegistry(guard, nil, log)
	defer sessions.Stop()
	settings := kubeaccessconfig.Default()
	settings.Enabled = true
	hubAdmin := rpc.NewHubAdminService(guard, nil, log)
	seats := sessions.SeatRule(func() int { return 1 })
	hubAdmin.SetSeats(seats)
	document := visSecret(t) // leases of 30 days
	document.Data[visibility.DataKey] = []byte(`{"schemaVersion":1,"clusters":{},"kubectl":{"defaults":{"direct":{"mode":"all-authenticated"},` +
		`"agent":{"mode":"all-authenticated"}},"clusters":{},"leaseHours":720,"idleDays":30,"maxLifetimeDays":0}}`)
	policy, err := visibility.NewStore(newPolicyAPI(document), visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	sessions.SetAccessSource(policy)
	hubAdmin.SetAccess(policy, func(string) {})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go policy.Run(ctx)
	waitUntil(t, "the policy loads", func() bool { return policy.Snapshot().Loaded() })
	registrar := &recordingRegistrar{}

	runtime, err := wireKubeAccessHub(wiring{
		Wiring:       app.Wiring{Config: &config.Config{ProcessRole: config.ProcessRoleDefault}, Registrar: registrar, Log: log},
		inClusterEnv: inClusterEnv{InClusterConfig: &rest.Config{Host: apiServer.URL}, PodNamespace: "vorp"},
		OIDC:         guard, LeaseManager: &leadership.LeaseManager{}, Catalog: &catalog.Catalog{}, KubeAccess: settings,
		HubSession: rpc.NewHubSessionService(guard, sessions, seats.Limit), HubAdmin: hubAdmin, Seats: seats,
		UserGroupsWriteTimeout: time.Second,
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	if runtime == nil || runtime.leases == nil {
		t.Fatalf("runtime = %+v, want one with the lease keeper", runtime)
	}
	kubectl := registrar.kubeRegistered[0]
	as := func(user string, groups ...string) context.Context {
		return identity.ContextWithVerifiedToken(context.Background(), user, groups, time.Now(), "")
	}

	// Alice's browser holds the only seat: bob gets no token.
	if _, _, err := sessions.TouchOrRegisterWithSeatLimit("alice@example.com", guard.SessionTTL, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := kubectl.IssueKubeToken(as("bob@example.com"), &sescoutv1.IssueKubeTokenRequest{}); status.Code(err) != codes.ResourceExhausted ||
		!strings.Contains(err.Error(), "no available seats (1/1 active)") {
		t.Fatalf("bob's token without a seat: %v", err)
	}
	if got := called(); got != "" {
		t.Fatalf("the API server was asked without a seat:\n%s", got)
	}
	// Nor does the rule the lease writer asks give him a lease.
	if err := seats.MayRenew("bob@example.com"); err == nil {
		t.Fatal("bob's lease may be renewed")
	}

	root := as("root@example.com", "scout-admins")
	if _, err := hubAdmin.ReleaseSeat(root, &sescoutv1.ReleaseSeatRequest{Email: "alice@example.com"}); err != nil {
		t.Fatalf("ReleaseSeat: %v", err)
	}
	ended := regexp.MustCompile(`PATCH \S*/kubeaccessgrants/` + kubeaccess.GrantName("alice@example.com") + `/status \S*"leaseExpiresAt":null`)
	if got := called(); !ended.MatchString(got) {
		t.Fatalf("alice's lease was not ended:\n%s", got)
	}

	// The freed seat is root's: a token, under the lease of a hub without a license.
	issued := time.Now()
	if _, err := kubectl.IssueKubeToken(root, &sescoutv1.IssueKubeTokenRequest{}); err != nil {
		t.Fatalf("root's token: %v", err)
	}
	lease := regexp.MustCompile(`PATCH \S*/kubeaccessgrants/` + kubeaccess.GrantName("root@example.com") + `/status \S*"leaseExpiresAt":"([^"]+)"`).FindStringSubmatch(called())
	if lease == nil {
		t.Fatalf("root got no lease:\n%s", called())
	}
	until, err := time.Parse(time.RFC3339, lease[1])
	if want := licensing.FreeLeaseHours * time.Hour; err != nil || until.Sub(issued) > want+time.Minute || until.Sub(issued) < want-time.Minute {
		t.Fatalf("root's lease ends %s (%v), want %s from now", lease[1], err, want)
	}
}
