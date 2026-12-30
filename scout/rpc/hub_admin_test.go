// hub_admin_test.go covers HubAdminService over a fake policy store:
// a block, an unblock and a freed seat are written under the
// normalized names and only then closed; a write that failed closes nothing and
// says what to do; nobody blocks themselves; a stored record maps to
// BlockedUser field by field; a hub without a policy blocks nobody and says so;
// the settings answer is the one built at start; and every RPC refuses a
// non-admin and a hub without a guard before touching anything. The hub's
// assembly and the replicas are hub/hub_admin_test.go and hub/access_test.go.
package rpc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

// fakeHubAccess records in order what the service writes and closes.
type fakeHubAccess struct {
	snapshot *visibility.Snapshot
	calls    []string
	hold     time.Duration // of the last release
	err      error
}

func (f *fakeHubAccess) Snapshot() *visibility.Snapshot { return f.snapshot }

func (f *fakeHubAccess) Block(_ context.Context, user, by string, at time.Time) error {
	f.calls = append(f.calls, fmt.Sprintf("block %s by %s", user, by))
	if time.Since(at) > time.Minute {
		f.calls = append(f.calls, "at a wrong time")
	}
	return f.err
}

func (f *fakeHubAccess) Unblock(_ context.Context, user, by string) error {
	f.calls = append(f.calls, fmt.Sprintf("unblock %s by %s", user, by))
	return f.err
}

func (f *fakeHubAccess) Release(_ context.Context, user, by string, until time.Time) error {
	f.calls = append(f.calls, fmt.Sprintf("release %s by %s", user, by))
	f.hold = time.Until(until)
	return f.err
}

func (f *fakeHubAccess) close(user string) { f.calls = append(f.calls, "close "+user) }

// newAccessService is a hub's service over access and the leases it ends.
func newAccessService(t *testing.T, cfg *oidcconfig.Config, access *fakeHubAccess) *HubAdminService {
	t.Helper()
	svc := NewHubAdminService(cfg, &sescoutv1.ListGlobalVariablesResponse{}, newTestLogger(t))
	svc.SetAccess(access, access.close)
	return svc
}

func hubAdminCtx() context.Context {
	return identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
}

func TestHubAdminService_BlocksAreWrittenThenClosed(t *testing.T) {
	access := &fakeHubAccess{}
	svc := newAccessService(t, oidcconfig.ForAdminGroups("admins"), access)
	if _, err := svc.KickUser(hubAdminCtx(), &sescoutv1.KickUserRequest{Email: " Bob@example.com "}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UnblockUser(hubAdminCtx(), &sescoutv1.UnblockUserRequest{Email: " BOB@example.com"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"block bob@example.com by admin@example.com", "close bob@example.com",
		"unblock bob@example.com by admin@example.com", "close ",
	}
	if !slices.Equal(access.calls, want) {
		t.Fatalf("calls = %q, want %q", access.calls, want)
	}
}

func TestHubAdminService_NobodyBlocksThemselves(t *testing.T) {
	access := &fakeHubAccess{}
	svc := newAccessService(t, oidcconfig.ForAdminGroups("admins"), access)
	for _, email := range []string{"", "  ", " ADMIN@example.com"} {
		_, err := svc.KickUser(hubAdminCtx(), &sescoutv1.KickUserRequest{Email: email})
		wantCode(t, err, codes.InvalidArgument)
	}
	_, err := svc.UnblockUser(hubAdminCtx(), &sescoutv1.UnblockUserRequest{Email: " "})
	wantCode(t, err, codes.InvalidArgument)
	if len(access.calls) != 0 {
		t.Fatalf("calls = %q", access.calls)
	}
}

func TestHubAdminService_AWriteThatFailedClosesNothingAndSaysWhy(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code codes.Code
		text string
	}{
		"the administrator was blocked": {visibility.ErrCallerBlocked, codes.PermissionDenied, "blocked by admin"},
		"the name is too long":          {visibility.ErrInvalidAccessUser, codes.InvalidArgument, "characters"},
		"the section is unreadable":     {fmt.Errorf("%w: a list", visibility.ErrAccessUnreadable), codes.FailedPrecondition, "nothing was changed"},
		"the document is unreadable":    {fmt.Errorf("%w: bad JSON", visibility.ErrDocumentUnreadable), codes.FailedPrecondition, "unblocks every blocked user"},
		"the document is full":          {visibility.ErrDocumentTooLarge, codes.ResourceExhausted, "too large"},
		"the API server is away":        {errors.New("dial tcp 10.0.0.1:443: refused"), codes.Unavailable, "could not be saved"},
	} {
		t.Run(name, func(t *testing.T) {
			access, leases := &fakeHubAccess{err: tc.err}, &failingLeases{}
			svc := newAccessService(t, oidcconfig.ForAdminGroups("admins"), access)
			svc.SetKubectlLeases(leases)
			seats := &fakeSeats{seated: true}
			svc.SetSeats(seats)
			_, kick := svc.KickUser(hubAdminCtx(), &sescoutv1.KickUserRequest{Email: "bob@example.com"})
			_, unblock := svc.UnblockUser(hubAdminCtx(), &sescoutv1.UnblockUserRequest{Email: "bob@example.com"})
			_, release := svc.ReleaseSeat(hubAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: "bob@example.com"})
			for rpc, err := range map[string]error{"KickUser": kick, "UnblockUser": unblock, "ReleaseSeat": release} {
				if message := status.Convert(err).Message(); status.Code(err) != tc.code || !strings.Contains(message, tc.text) || strings.Contains(message, "10.0.0.1") {
					t.Errorf("%s = %v, want %s with %q", rpc, err, tc.code, tc.text)
				}
			}
			if slices.ContainsFunc(access.calls, func(call string) bool { return strings.HasPrefix(call, "close") }) || len(leases.ended)+len(seats.released) != 0 {
				t.Errorf("closed without a record: %q, leases %v, seats %v", access.calls, leases.ended, seats.released)
			}
		})
	}
}

func TestHubAdminService_ListBlockedUsersMapsEveryField(t *testing.T) {
	access := &fakeHubAccess{snapshot: visibility.ParseSnapshot("1", []byte(`{"schemaVersion":1,"access":{"blocked":{
		"bob@example.com":{"at":"2026-12-27T00:52:03Z","by":"root@example.com"},"alice@example.com":{}}}}`))}
	svc := newAccessService(t, oidcconfig.ForAdminGroups("admins"), access)
	resp, err := svc.ListBlockedUsers(hubAdminCtx(), &sescoutv1.ListBlockedUsersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	got := resp.GetUsers()
	if len(got) != 2 || got[0].GetEmail() != "alice@example.com" || got[0].GetBlockedAtUnix() != 0 || got[0].GetBlockedBy() != "" ||
		got[1].GetEmail() != "bob@example.com" || got[1].GetBlockedAtUnix() != time.Date(2026, 12, 27, 0, 52, 3, 0, time.UTC).Unix() ||
		got[1].GetBlockedBy() != "root@example.com" {
		t.Fatalf("blocked users = %v", got)
	}

	// Before the policy was read the list is not known, and not empty.
	access.snapshot = &visibility.Snapshot{}
	_, err = svc.ListBlockedUsers(hubAdminCtx(), &sescoutv1.ListBlockedUsersRequest{})
	wantCode(t, err, codes.Unavailable)

	// Nor is it when it cannot be read.
	for document, text := range map[string]string{
		`{"schemaVersion":1,"access":{"blocked":["bob@example.com"]}}`: "blocked users may get back in",
		`{`: "unblocks every blocked user",
	} {
		access.snapshot = visibility.ParseSnapshot("1", []byte(document))
		_, err = svc.ListBlockedUsers(hubAdminCtx(), &sescoutv1.ListBlockedUsersRequest{})
		wantCode(t, err, codes.FailedPrecondition)
		if !strings.Contains(status.Convert(err).Message(), text) {
			t.Errorf("%s: %v, want %q", document, err, text)
		}
	}
}

func TestHubAdminService_WithoutAPolicyNobodyIsBlocked(t *testing.T) {
	svc := NewHubAdminService(oidcconfig.ForAdminGroups("admins"), nil, nil)
	svc.SetSeats(&fakeSeats{})
	_, kick := svc.KickUser(hubAdminCtx(), &sescoutv1.KickUserRequest{Email: "bob@example.com"})
	_, unblock := svc.UnblockUser(hubAdminCtx(), &sescoutv1.UnblockUserRequest{Email: "bob@example.com"})
	_, release := svc.ReleaseSeat(hubAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: "bob@example.com"})
	for _, err := range []error{kick, unblock, release} {
		wantCode(t, err, codes.FailedPrecondition)
	}
	if resp, err := svc.ListBlockedUsers(hubAdminCtx(), &sescoutv1.ListBlockedUsersRequest{}); err != nil || len(resp.GetUsers()) != 0 {
		t.Fatalf("ListBlockedUsers = %v, %v", resp, err)
	}
}

func TestHubAdminService_GlobalVariablesAnswerBuiltAtStart(t *testing.T) {
	built := &sescoutv1.ListGlobalVariablesResponse{Replica: "scout-0", Variables: []*sescoutv1.GlobalVariable{{Name: "SCOUT_LOG_LEVEL"}}}
	resp, err := NewHubAdminService(oidcconfig.ForAdminGroups("admins"), built, nil).ListGlobalVariables(hubAdminCtx(), &sescoutv1.ListGlobalVariablesRequest{})
	if err != nil || resp != built {
		t.Fatalf("ListGlobalVariables = %v, %v; want the answer built at start", resp, err)
	}
	resp, err = NewHubAdminService(oidcconfig.ForAdminGroups("admins"), nil, nil).ListGlobalVariables(hubAdminCtx(), &sescoutv1.ListGlobalVariablesRequest{})
	if err != nil || resp == nil || len(resp.GetVariables()) != 0 {
		t.Fatalf("no answer built: ListGlobalVariables = %v, %v; want an empty answer", resp, err)
	}
}

func TestHubAdminService_RefusesBeforeTouchingAnything(t *testing.T) {
	user := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"dev"})
	for name, tc := range map[string]struct {
		cfg *oidcconfig.Config
		ctx context.Context
	}{
		"non-admin":   {oidcconfig.ForAdminGroups("admins"), user},
		"no identity": {oidcconfig.ForAdminGroups("admins"), context.Background()},
		"no guard":    {nil, hubAdminCtx()},
	} {
		t.Run(name, func(t *testing.T) {
			access := &fakeHubAccess{}
			svc := newAccessService(t, tc.cfg, access)
			_, kick := svc.KickUser(tc.ctx, &sescoutv1.KickUserRequest{Email: "bob@example.com"})
			_, unblock := svc.UnblockUser(tc.ctx, &sescoutv1.UnblockUserRequest{Email: "bob@example.com"})
			_, list := svc.ListBlockedUsers(tc.ctx, &sescoutv1.ListBlockedUsersRequest{})
			_, vars := svc.ListGlobalVariables(tc.ctx, &sescoutv1.ListGlobalVariablesRequest{})
			for rpc, err := range map[string]error{"KickUser": kick, "UnblockUser": unblock, "ListBlockedUsers": list, "ListGlobalVariables": vars} {
				if status.Code(err) != codes.PermissionDenied {
					t.Errorf("%s = %v, want PermissionDenied", rpc, err)
				}
			}
			if len(access.calls) != 0 {
				t.Fatalf("calls = %q", access.calls)
			}
		})
	}
}

func TestHubAdminService_TheHoldIsTheLedgers(t *testing.T) {
	access := &fakeHubAccess{}
	svc := newAccessService(t, oidcconfig.ForAdminGroups("admins"), access)
	svc.SetSeats(&fakeSeats{seated: true})
	if _, err := svc.ReleaseSeat(hubAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	if access.hold > oidc.ReleaseHold || access.hold < oidc.ReleaseHold-time.Minute {
		t.Errorf("hold = %s, want %s", access.hold, oidc.ReleaseHold)
	}
}
