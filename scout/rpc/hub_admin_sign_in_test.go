// hub_admin_sign_in_test.go covers the sign-in methods of HubAdminService
// over a fake policy store: admins only; the answer carries
// the section, the revision, whether UserGroups are on and whether the caller
// has an object, an invalid section reading as the default; a write goes
// through with the expected revision and its names normalized, and is refused
// with UserGroups off, for a stale revision, for an invalid request, and when
// it would keep the calling admin out.
package rpc

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

type fakeSignInStore struct {
	snapshot *visibility.Snapshot
	written  []visibility.SignInPolicy
}

func (f *fakeSignInStore) Snapshot() *visibility.Snapshot { return f.snapshot }

func (f *fakeSignInStore) SetSignIn(_ context.Context, policy visibility.SignInPolicy, expected string) (string, error) {
	if expected != f.snapshot.Revision() {
		return "", visibility.ErrRevisionMismatch
	}
	f.written = append(f.written, policy)
	return "next", nil
}

const signInDocument = `{"schemaVersion":1,"clusters":{},"signIn":{"default":"object-required","users":{"admin@example.com":"any"}}}`

func newSignInService(t *testing.T, document string, groups *fakeUserGroups) (*HubAdminService, *fakeSignInStore) {
	t.Helper()
	store := &fakeSignInStore{snapshot: visibility.ParseSnapshot("7", []byte(document))}
	svc := NewHubAdminService(oidcconfig.ForAdminGroups("admins"), nil, newTestLogger(t))
	var reader UserGroupsReader
	if groups != nil {
		reader = groups
	}
	return svc.WithSignIn(store, reader), store
}

func newFakeUserGroups() *fakeUserGroups {
	return &fakeUserGroups{ug: map[string]*usergroups.UserGroups{}, errs: map[string]error{}}
}

func TestSignIn_GetIsForAdminsAndTellsTheState(t *testing.T) {
	groups := newFakeUserGroups()
	svc, _ := newSignInService(t, signInDocument, groups)
	user := identity.ContextWithIdentity(context.Background(), "bob@example.com", []string{"dev"})
	_, err := svc.GetUserGroupsSignIn(user, &sescoutv1.GetUserGroupsSignInRequest{})
	wantCode(t, err, codes.PermissionDenied)

	got, err := svc.GetUserGroupsSignIn(hubAdminCtx(), &sescoutv1.GetUserGroupsSignInRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !got.GetUserGroupsEnabled() || got.GetRevision() != "7" || got.GetCallerHasObject() ||
		got.GetSignIn().GetDefaultMode() != sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_OBJECT_REQUIRED ||
		got.GetSignIn().GetUsers()["admin@example.com"] != sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_ANY {
		t.Fatalf("got %+v", got)
	}
	groups.set("admin@example.com", &usergroups.UserGroups{User: "admin@example.com"}, nil)
	if got, _ := svc.GetUserGroupsSignIn(hubAdminCtx(), &sescoutv1.GetUserGroupsSignInRequest{}); !got.GetCallerHasObject() {
		t.Fatal("the caller's object is not reported")
	}

	invalid, _ := newSignInService(t, `{"schemaVersion":1,"clusters":{},"signIn":{"bogus":1}}`, nil)
	got, err = invalid.GetUserGroupsSignIn(hubAdminCtx(), &sescoutv1.GetUserGroupsSignInRequest{})
	if err != nil || got.GetUserGroupsEnabled() || got.GetSignIn().GetDefaultMode() != sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_ANY ||
		!strings.Contains(got.GetInvalidSection(), "bogus") {
		t.Fatalf("an invalid section with UserGroups off: %+v, %v", got, err)
	}
	if got, _ := svc.GetUserGroupsSignIn(hubAdminCtx(), &sescoutv1.GetUserGroupsSignInRequest{}); got.GetInvalidSection() != "" {
		t.Fatalf("a valid section reported invalid: %q", got.GetInvalidSection())
	}
	notLoaded := NewHubAdminService(oidcconfig.ForAdminGroups("admins"), nil, newTestLogger(t)).WithSignIn(&fakeSignInStore{}, nil)
	_, err = notLoaded.GetUserGroupsSignIn(hubAdminCtx(), &sescoutv1.GetUserGroupsSignInRequest{})
	wantCode(t, err, codes.Unavailable)
}

func TestSignIn_SetWritesAndRefuses(t *testing.T) {
	required := sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_OBJECT_REQUIRED
	anyMode := sescoutv1.UserGroupsSignInMode_USER_GROUPS_SIGN_IN_MODE_ANY
	keepsMeIn := &sescoutv1.UserGroupsSignIn{DefaultMode: required, Users: map[string]sescoutv1.UserGroupsSignInMode{" Admin@Example.com ": anyMode}}

	svc, store := newSignInService(t, signInDocument, newFakeUserGroups())
	got, err := svc.SetUserGroupsSignIn(hubAdminCtx(), &sescoutv1.SetUserGroupsSignInRequest{ExpectedRevision: "7", SignIn: keepsMeIn})
	if err != nil || got.GetRevision() != "next" {
		t.Fatalf("set = %+v, %v", got, err)
	}
	if written := store.written[0]; written.ModeFor("admin@example.com") != visibility.SignInAny || !written.RequiresObject("bob@example.com") {
		t.Fatalf("written %+v", written)
	}

	locksMeOut := &sescoutv1.UserGroupsSignIn{DefaultMode: required}
	cases := map[string]struct {
		svc  *HubAdminService
		req  *sescoutv1.SetUserGroupsSignInRequest
		code codes.Code
	}{
		"stale revision":        {svc, &sescoutv1.SetUserGroupsSignInRequest{ExpectedRevision: "6", SignIn: keepsMeIn}, codes.Aborted},
		"would lock me out":     {svc, &sescoutv1.SetUserGroupsSignInRequest{ExpectedRevision: "7", SignIn: locksMeOut}, codes.FailedPrecondition},
		"an entry without mode": {svc, &sescoutv1.SetUserGroupsSignInRequest{ExpectedRevision: "7", SignIn: &sescoutv1.UserGroupsSignIn{Users: map[string]sescoutv1.UserGroupsSignInMode{"x": 0}}}, codes.InvalidArgument},
	}
	off, _ := newSignInService(t, signInDocument, nil)
	cases["UserGroups off"] = struct {
		svc  *HubAdminService
		req  *sescoutv1.SetUserGroupsSignInRequest
		code codes.Code
	}{off, &sescoutv1.SetUserGroupsSignInRequest{ExpectedRevision: "7", SignIn: keepsMeIn}, codes.FailedPrecondition}
	for name, tc := range cases {
		_, err := tc.svc.SetUserGroupsSignIn(hubAdminCtx(), tc.req)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		wantCode(t, err, tc.code)
	}

	// With an object of their own the admin may require one of everybody.
	groups := newFakeUserGroups()
	groups.set("admin@example.com", &usergroups.UserGroups{User: "admin@example.com"}, nil)
	withObject, _ := newSignInService(t, signInDocument, groups)
	if _, err := withObject.SetUserGroupsSignIn(hubAdminCtx(), &sescoutv1.SetUserGroupsSignInRequest{ExpectedRevision: "7", SignIn: locksMeOut}); err != nil {
		t.Fatalf("an admin with an object: %v", err)
	}
	user := identity.ContextWithIdentity(context.Background(), "bob@example.com", []string{"dev"})
	_, err = withObject.SetUserGroupsSignIn(user, &sescoutv1.SetUserGroupsSignInRequest{ExpectedRevision: "7", SignIn: keepsMeIn})
	wantCode(t, err, codes.PermissionDenied)
}
