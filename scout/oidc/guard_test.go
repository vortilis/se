// guard_test.go covers unary and stream OIDC admission and context propagation.
package oidc

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

const protectedMethod = "/scout.v1.ClusterService/ListClusters"

func TestOIDCUnary_ExactAllowListBypassesBeforeParsing(t *testing.T) {
	f := newVerifierFixture(t)
	assertUnauthenticated(t, callUnary(OIDCUnaryInterceptor(nil, nil, nil, nil), protectedMethod, context.Background()))
	// The whole list: behind any other method the core acts for a caller nobody
	// named, with the hub's own permissions.
	methods := []string{
		"/scout.v1.MetaService/SyncDiagnostics",
		"/scout.v1.SystemService/GetVersion",
		"/scout.v1.SessionService/AttachPortForward",
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
	}
	if listed := slices.Sorted(maps.Keys(oidcAllowList)); !slices.Equal(listed, slices.Sorted(slices.Values(methods))) {
		t.Fatalf("methods open without a sign-in = %q, want %q", listed, methods)
	}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			interceptor := OIDCUnaryInterceptor(f.config, nil, nil, nil)
			badCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "invalid"))
			assertUnaryCalled(t, interceptor, method, badCtx)
		})
	}
	interceptor := OIDCUnaryInterceptor(f.config, nil, nil, nil)
	assertUnauthenticated(t, callUnary(interceptor, "/scout.v1.SessionService/AttachPortForwardExtra", context.Background()))
	// The license service needs to know who asks.
	for _, method := range []string{"Activate", "Deactivate", "RequestFreeKey", "ImportLicense", "GetStatus"} {
		assertUnauthenticated(t, callUnary(interceptor, "/scout.v1.LicenseService/"+method, context.Background()))
	}
}

func TestOIDCUnary_NilVerifierAndAuthorizationMetadataFailClosed(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	valid := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", f.claims(time.Now()))
	nilVerifier := OIDCUnaryInterceptor(f.config, nil, nil, nil)
	validCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+valid))
	assertUnauthenticated(t, callUnary(nilVerifier, protectedMethod, validCtx))

	interceptor := OIDCUnaryInterceptor(f.config, v, nil, nil)
	for name, values := range map[string][]string{
		"missing":      nil,
		"empty":        {""},
		"raw JWT":      {valid},
		"wrong scheme": {"bearer " + valid},
		"duplicate":    {"Bearer " + valid, "Bearer " + valid},
		"comma joined": {"Bearer " + valid + ",Bearer " + valid},
		"extra spaces": {"Bearer  " + valid},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if values != nil {
				ctx = metadata.NewIncomingContext(ctx, metadata.MD{"authorization": values})
			}
			assertUnauthenticated(t, callUnary(interceptor, protectedMethod, ctx))
		})
	}
}

// forgedUserHeader and forgedGroupsHeader are the identity headers
// oauth2-proxy sets: a request may carry them forged, and the guard must
// trust only the verified token.
const (
	forgedUserHeader   = "x-auth-request-email"
	forgedGroupsHeader = "x-auth-request-groups"
)

func TestOIDCStream_ExactReflectionAndPortForwardBypassPreservesRawContext(t *testing.T) {
	f := newVerifierFixture(t)
	methods := []string{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
		"/scout.v1.SessionService/AttachPortForward",
	}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
				"authorization", "raw-pf-or-reflection-credential",
				forgedUserHeader, "forged@example.com",
				forgedGroupsHeader, "cluster-admins",
			))
			stream := &fakeServerStream{ctx: ctx}
			called := false
			err := OIDCStreamInterceptor(f.config, nil, nil, nil)(nil, stream, &grpc.StreamServerInfo{FullMethod: method}, func(_ any, got grpc.ServerStream) error {
				called = true
				md, ok := metadata.FromIncomingContext(got.Context())
				if !ok || len(md.Get("authorization")) != 1 || md.Get("authorization")[0] != "raw-pf-or-reflection-credential" {
					t.Fatalf("raw metadata changed: %#v", md)
				}
				if UserFromContext(got.Context()) != "" || len(GroupsFromContext(got.Context())) != 0 {
					t.Fatalf("forged bypass identity propagated: user=%q groups=%#v", UserFromContext(got.Context()), GroupsFromContext(got.Context()))
				}
				return nil
			})
			if err != nil || !called {
				t.Fatalf("called=%v err=%v", called, err)
			}
		})
	}
}

func TestOIDCUnary_PortForwardAndServiceNeighborsRemainProtected(t *testing.T) {
	f := newVerifierFixture(t)
	interceptor := OIDCUnaryInterceptor(f.config, nil, nil, nil)
	methods := []string{
		"/scout.v1.SessionService/CreatePortForward",
		"/scout.v1.SystemService/GetConfig",
		"/scout.v1.HubAdminService/ListGlobalVariables",
		"/scout.v1.HubAdminService/KickUser",
		"/scout.v1.HubSessionService/GetSession",
	}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			assertUnauthenticated(t, callUnary(interceptor, method, context.Background()))
		})
	}
}

func TestOIDCUnary_VerifiedClaimsReplaceForgedHeadersAndKeepAccessToken(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", f.claims(time.Now()))
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer "+raw,
		forgedUserHeader, "admin@forged.example",
		forgedGroupsHeader, "cluster-admins",
		f.config.AccessTokenHeader, "separate-access-token",
	))
	interceptor := OIDCUnaryInterceptor(f.config, v, nil, nil)
	var captured context.Context
	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod}, func(ctx context.Context, _ any) (any, error) {
		captured = ctx
		return "ok", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if UserFromContext(captured) != "user@example.com" || GroupsFromContext(captured)[0] != " Admin " {
		t.Fatalf("forged identity used: user=%q groups=%#v", UserFromContext(captured), GroupsFromContext(captured))
	}
	if AccessTokenFromContext(captured) != "separate-access-token" {
		t.Fatalf("access token = %q", AccessTokenFromContext(captured))
	}
}

func TestOIDCStream_VerifiesAtAdmissionAndPropagatesContext(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	now := time.Now()
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", f.claims(now))
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	stream := &fakeServerStream{ctx: ctx}
	interceptor := OIDCStreamInterceptor(f.config, v, nil, nil)
	var captured grpc.ServerStream
	err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: "/scout.v1.WatchService/WatchResources"}, func(_ any, stream grpc.ServerStream) error {
		captured = stream
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if UserFromContext(captured.Context()) != "user@example.com" {
		t.Fatalf("user = %q", UserFromContext(captured.Context()))
	}
	v.now = func() time.Time { return now.Add(2 * time.Hour) }
	if UserFromContext(captured.Context()) != "user@example.com" {
		t.Fatal("admitted stream identity changed after token expiry")
	}
}

// The access-review user and the groups-set informer user
// are reserved: a person by either name would share the bindings
// made for them.
func TestOIDC_ReservedVorPilotUsersArePermissionDenied(t *testing.T) {
	// Mixed case: the verifier lowercases the claim before the check.
	for _, email := range []string{"VorPilot:Namespace-Scope", "VorPilot:GroupSet"} {
		t.Run(email, func(t *testing.T) {
			f := newVerifierFixture(t)
			v := f.newVerifier(t)
			claims := f.claims(time.Now())
			claims["email"] = email
			raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))

			called := false
			_, err := OIDCUnaryInterceptor(f.config, v, nil, nil)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod}, func(context.Context, any) (any, error) {
				called = true
				return "ok", nil
			})
			if called {
				t.Fatal("handler reached with a reserved VorPilot user")
			}
			if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != reservedReviewUserMessage {
				t.Fatalf("code = %v, error = %v", status.Code(err), err)
			}
		})
	}
}

func TestOIDC_ReservedUserNameIsPermissionDenied(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	claims := f.claims(time.Now())
	// Mixed case: the verifier lowercases the claim before the check.
	claims["email"] = "System:ServiceAccount:kube-system:clusterrole-aggregation-controller"
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))

	assertDenied := func(t *testing.T, err error, called bool) {
		t.Helper()
		if called {
			t.Fatal("handler reached with a reserved user name")
		}
		if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != reservedUserNameMessage {
			t.Fatalf("code = %v, error = %v", status.Code(err), err)
		}
	}
	t.Run("unary", func(t *testing.T) {
		called := false
		_, err := OIDCUnaryInterceptor(f.config, v, nil, nil)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod}, func(context.Context, any) (any, error) {
			called = true
			return "ok", nil
		})
		assertDenied(t, err, called)
	})
	t.Run("stream", func(t *testing.T) {
		called := false
		err := OIDCStreamInterceptor(f.config, v, nil, nil)(nil, &fakeServerStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: protectedMethod}, func(any, grpc.ServerStream) error {
			called = true
			return nil
		})
		assertDenied(t, err, called)
	})
	t.Run("a name merely containing system: passes", func(t *testing.T) {
		claims["email"] = "ops-system:team@example.com"
		raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
		ok := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
		assertUnaryCalled(t, OIDCUnaryInterceptor(f.config, v, nil, nil), protectedMethod, ok)
	})
}

// HTTP/1.1 drops the spaces around a header value, so the cluster would see
// another name than the one checked here.
func TestOIDC_UserNameWithSpacesAroundItIsPermissionDenied(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	for _, email := range []string{" system:admin", "\tvorpilot:groupset", "user@example.com "} {
		claims := f.claims(time.Now())
		claims["email"] = email
		raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
		err := callUnary(OIDCUnaryInterceptor(f.config, v, nil, nil), protectedMethod, ctx)
		if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != spacedUserNameMessage {
			t.Errorf("%q: code = %v, error = %v", email, status.Code(err), err)
		}
	}
}

func TestOIDCStream_WithoutItsSettingsTheGuardLetsNobodyIn(t *testing.T) {
	f := newVerifierFixture(t)
	for name, cfg := range map[string]*oidcconfig.Config{"no config": nil, "no verifier": f.config} {
		err := OIDCStreamInterceptor(cfg, nil, nil, nil)(nil, &fakeServerStream{ctx: context.Background()}, &grpc.StreamServerInfo{FullMethod: protectedMethod},
			func(any, grpc.ServerStream) error { t.Errorf("%s: the handler ran", name); return nil })
		assertUnauthenticated(t, err)
	}
}

// Unauthenticated sends the browser to sign in again. That mends an invalid token
// only: with one whose claims do not fit, a live session at the provider brings
// the same token back in an endless loop, and a provider that is down gives none.
func TestOIDC_ARefusalAnotherSignInCannotMendDoesNotAskForOne(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	refusal := func(verifier *Verifier, change func(jwt.MapClaims)) error {
		claims := f.claims(time.Now())
		change(claims)
		raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
		return callUnary(OIDCUnaryInterceptor(f.config, verifier, nil, nil), protectedMethod, ctx)
	}
	for want, change := range map[string]func(jwt.MapClaims){
		"another client":                  func(c jwt.MapClaims) { c["aud"] = "someone-else" },
		`claim "email"`:                   func(c jwt.MapClaims) { delete(c, "email") },
		"email address is not verified":   func(c jwt.MapClaims) { c["email_verified"] = false },
		`"groups" is not a list of group`: func(c jwt.MapClaims) { c["groups"] = "secret-admins" },
	} {
		err := refusal(v, change)
		if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secret-admins") {
			t.Errorf("%s: %v", want, err)
		}
	}
	assertUnauthenticated(t, refusal(v, func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }))

	down := *f.config
	down.JWKSURL = "http://127.0.0.1:1/keys"
	unreachable, err := NewVerifier(t.Context(), &down)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unreachable.Close)
	if err := refusal(unreachable, func(jwt.MapClaims) {}); status.Code(err) != codes.Unavailable {
		t.Errorf("the provider does not answer: %v, want Unavailable", err)
	}
}

func callUnary(interceptor grpc.UnaryServerInterceptor, method string, ctx context.Context) error {
	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
		return "ok", nil
	})
	return err
}

func assertUnaryCalled(t *testing.T, interceptor grpc.UnaryServerInterceptor, method string, ctx context.Context) {
	t.Helper()
	called := false
	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
		called = true
		return "ok", nil
	})
	if err != nil || !called {
		t.Fatalf("called=%v err=%v", called, err)
	}
}

func assertUnauthenticated(t *testing.T, err error) {
	t.Helper()
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code = %v, error = %v", status.Code(err), err)
	}
}

type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context { return f.ctx }
