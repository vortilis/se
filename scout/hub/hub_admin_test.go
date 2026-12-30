// hub_admin_test.go covers HubAdminService as the hub assembles it:
// registered on main
// Scout only, guard or not; every RPC PermissionDenied without the guard and
// to a non-admin; Kick / Unblock / ListBlocked over the policy document with
// the request validated (what they close is access_test.go); and the "Global
// variables" answer — the core's rows resolved against the given environment,
// the guard's and the sections' rows merged after their group, the sections'
// rows left out when they break the registry's rules.
package hub

import (
	"context"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/identity"
)

// registeredHubAdmin runs registerHubAdmin for a process of role and returns
// what it registered (nil when it registered nothing).
func registeredHubAdmin(t *testing.T, role config.ProcessRole, oidcCfg *oidcconfig.Config,
	env config.EnvSource, extra []adminvars.Row) sescoutv1.HubAdminServiceServer {
	t.Helper()
	cfg, err := config.LoadFrom(env)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProcessRole = role
	registrar := &recordingRegistrar{}
	if _, err := registerHubAdmin(app.Wiring{Config: cfg, Registrar: registrar, Log: quietLogger(t)}, oidcCfg, env, extra, hubAdminSignIn{}); err != nil {
		t.Fatal(err)
	}
	switch len(registrar.hubAdmin) {
	case 0:
		return nil
	case 1:
		return registrar.hubAdmin[0]
	default:
		t.Fatalf("hub admin registrations = %d, want at most one", len(registrar.hubAdmin))
		return nil
	}
}

var noEnv = config.EnvSource(func(string) (string, bool) { return "", false })

func TestRegisterHubAdmin_MainScoutOnlyGuardOrNot(t *testing.T) {
	if registeredHubAdmin(t, config.ProcessRoleDefault, oidcconfig.ForAdminGroups("admins"), noEnv, nil) == nil {
		t.Fatal("main Scout with the guard registered no hub admin service")
	}
	if registeredHubAdmin(t, pfconfig.Role, oidcconfig.ForAdminGroups("admins"), noEnv, nil) != nil {
		t.Fatal("scout-pf registered the hub admin service")
	}
	// Without the guard the service is still there and refuses everyone.
	svc := registeredHubAdmin(t, config.ProcessRoleDefault, nil, noEnv, nil)
	if svc == nil {
		t.Fatal("main Scout without the guard registered no hub admin service")
	}
	ctx := visAdminCtx()
	_, kick := svc.KickUser(ctx, &sescoutv1.KickUserRequest{Email: "bob@example.com"})
	_, unblock := svc.UnblockUser(ctx, &sescoutv1.UnblockUserRequest{Email: "bob@example.com"})
	_, list := svc.ListBlockedUsers(ctx, &sescoutv1.ListBlockedUsersRequest{})
	_, vars := svc.ListGlobalVariables(ctx, &sescoutv1.ListGlobalVariablesRequest{})
	for name, err := range map[string]error{"KickUser": kick, "UnblockUser": unblock, "ListBlockedUsers": list, "ListGlobalVariables": vars} {
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("no guard: %s = %v, want PermissionDenied", name, err)
		}
	}
}

// blockedEmails is who is blocked as an admin lists them.
func blockedEmails(t *testing.T, svc sescoutv1.HubAdminServiceServer) []string {
	t.Helper()
	resp, err := svc.ListBlockedUsers(visAdminCtx(), &sescoutv1.ListBlockedUsersRequest{})
	if err != nil {
		t.Fatalf("ListBlockedUsers: %v", err)
	}
	var out []string
	for _, u := range resp.GetUsers() {
		out = append(out, u.GetEmail())
	}
	return out
}

func TestHubAdmin_UserManagementForAdminsOnly(t *testing.T) {
	svc := newAccessReplica(t, newPolicyAPI(), true).admin

	for name, ctx := range map[string]context.Context{"non-admin": visUserCtx("dev"), "no identity": context.Background()} {
		if _, err := svc.KickUser(ctx, &sescoutv1.KickUserRequest{Email: "bob@example.com"}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s KickUser = %v, want PermissionDenied", name, err)
		}
		if _, err := svc.UnblockUser(ctx, &sescoutv1.UnblockUserRequest{Email: "bob@example.com"}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s UnblockUser = %v, want PermissionDenied", name, err)
		}
		if _, err := svc.ListBlockedUsers(ctx, &sescoutv1.ListBlockedUsersRequest{}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s ListBlockedUsers = %v, want PermissionDenied", name, err)
		}
	}
	if _, err := svc.KickUser(visAdminCtx(), &sescoutv1.KickUserRequest{Email: "  "}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("KickUser without an email = %v, want InvalidArgument", err)
	}
	if _, err := svc.UnblockUser(visAdminCtx(), &sescoutv1.UnblockUserRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("UnblockUser without an email = %v, want InvalidArgument", err)
	}
	if got := blockedEmails(t, svc); len(got) != 0 {
		t.Fatalf("blocked before any kick = %v", got)
	}

	if _, err := svc.KickUser(visAdminCtx(), &sescoutv1.KickUserRequest{Email: " bob@example.com "}); err != nil {
		t.Fatalf("admin KickUser: %v", err)
	}
	if got := blockedEmails(t, svc); len(got) != 1 || got[0] != "bob@example.com" {
		t.Fatalf("blocked after the kick = %v, want bob@example.com", got)
	}
	if _, err := svc.UnblockUser(visAdminCtx(), &sescoutv1.UnblockUserRequest{Email: "bob@example.com"}); err != nil {
		t.Fatalf("admin UnblockUser: %v", err)
	}
	if got := blockedEmails(t, svc); len(got) != 0 {
		t.Fatalf("blocked after the unblock = %v", got)
	}
}

func TestHubAdmin_GlobalVariablesAdminsOnly(t *testing.T) {
	env := config.EnvSource(func(key string) (string, bool) {
		if key == "SCOUT_LOG_LEVEL" {
			return "DEBUG", true
		}
		return "", false
	})
	svc := registeredHubAdmin(t, config.ProcessRoleDefault, oidcconfig.ForAdminGroups("admins"), env, nil)
	user := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"devops"})
	if _, err := svc.ListGlobalVariables(user, &sescoutv1.ListGlobalVariablesRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("a non-admin = %v, want PermissionDenied", err)
	}
	if _, err := svc.ListGlobalVariables(context.Background(), &sescoutv1.ListGlobalVariablesRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("no identity = %v, want PermissionDenied", err)
	}
	admin := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	resp, err := svc.ListGlobalVariables(admin, &sescoutv1.ListGlobalVariablesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetReplica() == "" {
		t.Error("no replica name")
	}
	var names []string
	for _, v := range resp.GetVariables() {
		names = append(names, v.GetName())
		if v.GetName() == "SCOUT_LOG_LEVEL" && (v.GetValue() != "DEBUG" || !v.GetInEnvironment()) {
			t.Errorf("SCOUT_LOG_LEVEL = %v, want DEBUG from the given environment", v)
		}
	}
	for _, want := range []string{"SCOUT_LOG_LEVEL", "SCOUT_ADMIN_GROUPS"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s missing from %v: the core's and the guard's rows are both served", want, names)
		}
	}
}

func TestHubAdmin_GlobalVariablesMergeTheSectionsOrLeaveThemOut(t *testing.T) {
	admin := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	names := func(extra []adminvars.Row) []string {
		svc := registeredHubAdmin(t, config.ProcessRoleDefault, oidcconfig.ForAdminGroups("admins"), noEnv, extra)
		resp, err := svc.ListGlobalVariables(admin, &sescoutv1.ListGlobalVariablesRequest{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, v := range resp.GetVariables() {
			out = append(out, v.GetName())
		}
		return out
	}
	core := names(nil)
	row := adminvars.Row{
		Var:   adminvars.Var{Name: "SCOUT_EXTENSION_MAX_SESSIONS", Group: adminvars.GroupSessions, Kind: adminvars.Int, Description: "Plain."},
		Value: "256", DefaultValue: "256",
	}
	merged := names([]adminvars.Row{row})
	if len(merged) != len(core)+1 || !slices.Contains(merged, row.Var.Name) {
		t.Fatalf("merged = %v, want the core's rows and %s", merged, row.Var.Name)
	}
	row.Var.Name = "SCOUT_EXTENSION_PUBLIC_ADDRESS"
	if refused := names([]adminvars.Row{row}); !slices.Equal(refused, core) {
		t.Fatalf("a row breaking the rules was shown: %v", refused)
	}
}
