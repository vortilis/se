// hub_session_test.go covers HubSessionService: the answer is the
// guard's (admin groups, groups hash, seat limit), the observer runs only after
// a successful answer, a blocked user is refused without it, and only
// administrators get the update check's lines.
package rpc

import (
	"context"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/updatecheck"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func hubSessionConfig() *oidcconfig.Config {
	return oidcconfig.ForAdminGroups("admins")
}

func TestHubSessionService_AnswersTheGuardsSession(t *testing.T) {
	svc := NewHubSessionService(hubSessionConfig(), nil, func() int { return 3 })
	observed := 0
	svc.SetSessionObserver(func(context.Context) { observed++ })

	ctx := identity.ContextWithIdentity(context.Background(), "root@example.com", []string{"admins"})
	resp, err := svc.GetSession(ctx, &sescoutv1.GetSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetUser() != "root@example.com" || !resp.GetIsAdmin() || resp.GetGroupsHash() == "" || resp.GetMaxSeats() != 3 {
		t.Fatalf("GetSession = %+v; want the admin, a groups hash and the seat limit", resp)
	}
	if observed != 1 {
		t.Fatalf("observer calls = %d, want 1", observed)
	}
}

func TestHubSessionService_AnnouncementsAreForAdministrators(t *testing.T) {
	svc := NewHubSessionService(hubSessionConfig(), nil, nil)
	svc.SetAnnouncements(func() []updatecheck.Announcement {
		return []updatecheck.Announcement{
			{ID: "a", Text: "first", Important: true, Link: &updatecheck.Link{Text: "More", URL: "https://vortilis.com/"}},
			{ID: "b", Text: "second"},
		}
	})
	for group, want := range map[string][]*sescoutv1.HubAnnouncement{
		"admins": {
			{Id: "a", Text: "first", Important: true, LinkText: "More", LinkUrl: "https://vortilis.com/"},
			{Id: "b", Text: "second"},
		},
		"dev": nil,
	} {
		ctx := identity.ContextWithIdentity(context.Background(), "someone@example.com", []string{group})
		resp, err := svc.GetSession(ctx, &sescoutv1.GetSessionRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.EqualFunc(resp.GetAnnouncements(), want, func(a, b *sescoutv1.HubAnnouncement) bool { return proto.Equal(a, b) }) {
			t.Errorf("%s: %v, want %v", group, resp.GetAnnouncements(), want)
		}
	}
}

func TestHubSessionService_BlockedUserIsRefusedUnobserved(t *testing.T) {
	cfg := hubSessionConfig()
	log, err := logpkg.New(logpkg.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	registry := oidc.NewSessionRegistry(cfg, nil, log)
	defer registry.Stop()
	registry.SetAccessSource(&fakeHubAccess{snapshot: visibility.ParseSnapshot("1",
		[]byte(`{"schemaVersion":1,"access":{"blocked":{"alice@example.com":{}}}}`))})

	svc := NewHubSessionService(cfg, registry, nil)
	observed := 0
	svc.SetSessionObserver(func(context.Context) { observed++ })
	ctx := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev"})
	if _, err := svc.GetSession(ctx, &sescoutv1.GetSessionRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("GetSession for a blocked user = %v, want PermissionDenied", err)
	}
	if observed != 0 {
		t.Fatalf("observer calls = %d after a refusal, want none", observed)
	}
}
