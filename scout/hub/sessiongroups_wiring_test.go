// sessiongroups_wiring_test.go pins how the closer of the sessions of users
// who lost a group is wired, not only what it does: the
// UserGroups runtime hands it an object's events and new policies, the
// guard's links built before Wire hand it the token's groups of a signed
// request (unary and stream) once Wire installed it, the hub runtime starts
// and stops its worker, and Wire builds it where the guard runs — over the
// pod's remote port-forwards on scout-pf, without UserGroups too.
package hub

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

// queued reports whether s has a sweep waiting.
func queued(s *sessionGroups) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending) > 0
}

func TestUserGroupsRuntime_HandsObjectsAndPoliciesToTheSessionsCloser(t *testing.T) {
	const alice = "alice@example.com"
	source, client := runUserGroupsSource(t)
	policy := runPolicyStore(t, nil, true)
	sessions := &podSessions{
		execs:        []session.SessionScope{scopeOf(alice, "dev", "ops")},
		portForwards: []session.SessionScope{scopeOf("bob@example.com", "dev")},
	}
	gate := oidc.NewStreamGate()
	groups := signInGroups{source: source, policy: policy}
	closer := newSessionGroups(gate, sessions, nil, &groups, quietLogger(t))
	r := newUserGroupsRuntime(groups, 5*time.Second, gate, closer, quietLogger(t))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	defer r.Stop()
	drain(closer)

	if _, err := client.Resource(usergroups.GVR).Namespace(visTestNamespace).Create(ctx, userGroupsObject(alice, "dev"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the object's event reaches the closer", func() bool { return queued(closer) })
	drain(closer)
	execs, _ := sessions.closed()
	wantClosed(t, "exec sessions", execs, alice+"[dev ops]")

	signIn := visibility.SignInPolicy{Default: visibility.SignInObjectRequired}
	if _, err := policy.SetSignIn(ctx, signIn, policy.Snapshot().Revision()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the new policy reaches the closer", func() bool { return queued(closer) })
	drain(closer)
	_, portForwards := sessions.closed()
	wantClosed(t, "port-forwards", portForwards, "bob@example.com[dev]")
}

// tokenIssuer signs ID tokens the guard of visOIDCConfig verifies.
type tokenIssuer struct {
	key *rsa.PrivateKey
	cfg *oidcconfig.Config
}

func newTokenIssuer(t *testing.T) *tokenIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write(jwks)
	}))
	t.Cleanup(server.Close)
	cfg := visOIDCConfig()
	cfg.JWKSURL = server.URL + "/jwks"
	return &tokenIssuer{key: key, cfg: cfg}
}

// context is an incoming request carrying a token for user with groups.
func (i *tokenIssuer) context(t *testing.T, user string, issued time.Time, groups ...string) context.Context {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": i.cfg.Issuer, "aud": i.cfg.Audience, "exp": time.Now().Add(time.Hour).Unix(), "iat": issued.Unix(),
		"email": user, "email_verified": true, "groups": groups,
	})
	token.Header["kid"] = "k1"
	raw, err := token.SignedString(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
}

type incomingStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *incomingStream) Context() context.Context { return s.ctx }

// The guard's links are built before Wire: a signed request reaches the
// closer Wire installs afterwards, on unary calls and on streams.
func TestGuardLinks_HandTheTokensGroupsToTheSessionsCloser(t *testing.T) {
	issuer := newTokenIssuer(t)
	parts, err := buildAuthParts(outsideCluster(app.PrepareDeps{Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t)}),
		oidcSettings{guard: issuer.cfg}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parts.release)
	links := parts.interceptors(nil)
	issued := time.Now().Add(-time.Minute).Truncate(time.Second)
	unary := func(user string) {
		t.Helper()
		if _, err := links.AuthUnary[0](issuer.context(t, user, issued, "dev"), nil, &grpc.UnaryServerInfo{FullMethod: watchMethod},
			func(context.Context, any) (any, error) { return nil, nil }); err != nil {
			t.Fatal(err)
		}
	}
	unary("early@example.com") // before Wire: nothing to tell

	closer := newSessionGroups(parts.streams, &podSessions{}, nil, nil, nil)
	parts.sessionGroups.Store(closer)
	unary("alice@example.com")
	stream := &incomingStream{ctx: issuer.context(t, "bob@example.com", issued, "ops")}
	if err := links.AuthStream[0](nil, stream, &grpc.StreamServerInfo{FullMethod: watchMethod},
		func(any, grpc.ServerStream) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{"alice@example.com": "dev", "bob@example.com": "ops"} {
		entry, ok := closer.tokens[user]
		if !ok || len(entry.groups) != 1 || entry.groups[0] != want || !entry.issued.Equal(issued) {
			t.Fatalf("%s: tracked %+v, want [%s] issued %v", user, entry, want, issued)
		}
	}
	if _, ok := closer.tokens["early@example.com"]; ok || len(closer.take()) != 2 {
		t.Fatal("want a sweep for each of the two users the guard let in after Wire, and none before")
	}
}

// The hub runtime starts the closer's worker and stops it.
func TestHubRuntime_RunsTheSessionsCloser(t *testing.T) {
	sessions := &podSessions{execs: []session.SessionScope{scopeOf("alice@example.com", "ops")}}
	closer := newSessionGroups(oidc.NewStreamGate(), sessions, nil, nil, quietLogger(t))
	r := &hubRuntime{auth: &authParts{log: quietLogger(t)}, sessionGroups: closer}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	closer.observeToken("alice@example.com", []string{"dev"}, time.Time{})
	waitUntil(t, "the worker closes the session", func() bool {
		execs, _ := sessions.closed()
		return len(execs) == 1
	})
	r.Stop()
	closer.observeToken("bob@example.com", []string{"dev"}, time.Time{})
	if queued(closer) {
		t.Fatal("the closer queued a sweep after the runtime stopped")
	}
}

// Wire builds the closer where the guard runs — over the pod's remote
// port-forwards on scout-pf, and with UserGroups off by the token's groups
// alone — and installs it for the guard's links; nothing without a guard.
func TestInstance_SessionsCloserWhereTheGuardRuns(t *testing.T) {
	sessions := session.NewSessionManager()
	t.Cleanup(func() { _ = sessions.Shutdown() })
	w := app.Wiring{Sessions: sessions, Log: quietLogger(t)}
	portForwards := &remotepf.Manager{}
	pf := &instance{auth: guardedParts(t), remotePF: portForwards}
	closer := pf.sessionGroups(w)
	if closer == nil || pf.auth.sessionGroups.Load() != closer || closer.groups != nil {
		t.Fatalf("scout-pf: closer %+v, want one installed, without UserGroups", closer)
	}
	if closers, ok := closer.closers.(sessionClosers); !ok || closers.portForwards != portForwards || closers.execs != sessions || closer.execs != sessions {
		t.Fatalf("closers = %+v, want the pod's sessions and remote port-forwards", closer.closers)
	}
	withSource := &instance{auth: guardedParts(t), userGroupsSource: syncedUserGroups(t)}
	if closer := withSource.sessionGroups(w); closer == nil || closer.groups == nil || closer.groups.source != withSource.userGroupsSource {
		t.Fatalf("UserGroups on: closer %+v, want the guard's UserGroups answer", closer)
	}
	if (&instance{auth: &authParts{}}).sessionGroups(w) != nil {
		t.Fatal("a closer without a guard")
	}
}
