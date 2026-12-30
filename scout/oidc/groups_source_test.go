// groups_source_test.go covers the guard over a UserGroups source:
// the user's object's groups replace the token's in the
// context and are marked for GetSession, a user without an object keeps the
// token's, an invalid object or no object where the sign-in policy requires
// one is PermissionDenied and a source not synced yet Unavailable — none ever
// falls back to the token's groups — and the stream interceptor does the same;
// the hub hears only the token's groups of callers let in.
package oidc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/usergroups"
)

// fakeGroups answers GroupsOf for the fixture's user.
type fakeGroups struct {
	groups []string
	found  bool
	err    error
	asked  string
}

func (f *fakeGroups) GroupsOf(user string) ([]string, bool, error) {
	f.asked = user
	return f.groups, f.found, f.err
}

func signedContext(t *testing.T, f *verifierFixture) context.Context {
	t.Helper()
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", f.claims(time.Now()))
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
}

func TestOIDCGuard_TheObjectsGroupsReplaceTheTokens(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	source := &fakeGroups{groups: []string{"sre", "cluster-admins"}, found: true}
	var captured context.Context
	_, err := OIDCUnaryInterceptor(f.config, v, source, nil)(signedContext(t, f), nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod},
		func(ctx context.Context, _ any) (any, error) { captured = ctx; return "ok", nil })
	if err != nil {
		t.Fatal(err)
	}
	if source.asked != "user@example.com" {
		t.Fatalf("asked for %q, want the verified user", source.asked)
	}
	if got := strings.Join(GroupsFromContext(captured), ","); got != "sre,cluster-admins" || !GroupsFromObject(captured) {
		t.Fatalf("groups %q from object %t", got, GroupsFromObject(captured))
	}
	if !f.config.IsAdmin(captured) {
		t.Fatal("an admin group from the object does not make the user an admin")
	}
}

func TestOIDCGuard_NoObjectKeepsTheTokensGroups(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	for name, source := range map[string]GroupsSource{"no object": &fakeGroups{}, "no source": nil, "nil source": (*usergroups.Source)(nil)} {
		var captured context.Context
		_, err := OIDCUnaryInterceptor(f.config, v, source, nil)(signedContext(t, f), nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod},
			func(ctx context.Context, _ any) (any, error) { captured = ctx; return "ok", nil })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Join(GroupsFromContext(captured), ","); got != " Admin ,developers" || GroupsFromObject(captured) {
			t.Fatalf("%s: groups %q from object %t", name, got, GroupsFromObject(captured))
		}
	}
}

func TestOIDCGuard_InvalidOrUnsyncedRefusesWithoutFallingBack(t *testing.T) {
	cases := map[string]struct {
		err     error
		code    codes.Code
		message string
	}{
		"invalid":         {usergroups.ErrInvalid, codes.PermissionDenied, invalidUserGroupsMessage},
		"object required": {ErrUserGroupsRequired, codes.PermissionDenied, userGroupsRequiredMessage},
		"not synced":      {usergroups.ErrNotSynced, codes.Unavailable, userGroupsNotReadyMessage},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newVerifierFixture(t)
			v := f.newVerifier(t)
			source := &fakeGroups{err: tc.err}
			called := false
			_, err := OIDCUnaryInterceptor(f.config, v, source, nil)(signedContext(t, f), nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod},
				func(context.Context, any) (any, error) { called = true; return "ok", nil })
			if called || status.Code(err) != tc.code || status.Convert(err).Message() != tc.message {
				t.Fatalf("called %t, error %v", called, err)
			}
			stream := &fakeServerStream{ctx: signedContext(t, f)}
			err = OIDCStreamInterceptor(f.config, v, source, nil)(nil, stream, &grpc.StreamServerInfo{FullMethod: protectedMethod},
				func(any, grpc.ServerStream) error { called = true; return nil })
			if called || status.Code(err) != tc.code {
				t.Fatalf("stream: called %t, error %v", called, err)
			}
		})
	}
}

// The hub hears the token's groups of every caller let in
// with them, on unary calls and streams — never an object's, never a refused
// caller's.
func TestOIDCGuard_ObservesOnlyTheTokensGroupsItLetIn(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	issued := time.Now().Add(-time.Minute).Truncate(time.Second)
	issuedContext := func() context.Context {
		claims := f.claims(time.Now())
		claims["iat"] = issued.Unix()
		raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
		return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+raw))
	}
	var observed []string
	observe := ObserveTokenGroups(func(user string, groups []string, issuedAt time.Time) {
		if !issuedAt.Equal(issued) {
			t.Errorf("observed iat %v, want the token's %v", issuedAt, issued)
		}
		observed = append(observed, user+"="+strings.Join(groups, ","))
	})
	unary := func(source GroupsSource) error {
		_, err := OIDCUnaryInterceptor(f.config, v, source, nil, observe)(issuedContext(), nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod},
			func(context.Context, any) (any, error) { return "ok", nil })
		return err
	}
	if err := unary(&fakeGroups{}); err != nil {
		t.Fatal(err)
	}
	stream := &fakeServerStream{ctx: issuedContext()}
	if err := OIDCStreamInterceptor(f.config, v, nil, nil, observe)(nil, stream, &grpc.StreamServerInfo{FullMethod: protectedMethod},
		func(any, grpc.ServerStream) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := unary(&fakeGroups{groups: []string{"sre"}, found: true}); err != nil {
		t.Fatal(err)
	}
	if err := unary(&fakeGroups{err: usergroups.ErrInvalid}); err == nil {
		t.Fatal("an invalid object let in")
	}
	if _, err := OIDCUnaryInterceptor(f.config, v, nil, nil, observe)(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod},
		func(context.Context, any) (any, error) { return "ok", nil }); err == nil {
		t.Fatal("no token let in")
	}
	want := "user@example.com= Admin ,developers"
	if len(observed) != 2 || observed[0] != want || observed[1] != want {
		t.Fatalf("observed %q, want the unary call and the stream with the token's groups only", observed)
	}
	if _, err := OIDCUnaryInterceptor(f.config, v, nil, nil, nil, ObserveTokenGroups(nil))(signedContext(t, f), nil, &grpc.UnaryServerInfo{FullMethod: protectedMethod},
		func(context.Context, any) (any, error) { return "ok", nil }); err != nil {
		t.Fatalf("a nil option or observer: %v", err)
	}
}
