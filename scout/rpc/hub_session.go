// hub_session.go implements scout.v1.HubSessionService: the caller's session on
// a hub with an OIDC guard — who they are, their groups, whether they
// administer the hub and the seats of the license in force
// (oidc.HandleGetSession: introspection, blocked users, seat enforcement).
// The hub registers it only where the guard runs, on the main Scout; the
// leadership interceptor serves it on the leader, which holds the session
// registry.
//
// A successful answer is a sign of the user's activity: the session observer
// (kubectl access renews its grants by it) runs after it and never blocks or
// fails the answer. An administrator's management session is not: it holds no
// seat, so nothing is renewed by it.
//
// An administrator's answer also carries what the update check learned
// (updatecheck): the leader asks and the leader answers here.
package rpc

import (
	"context"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/updatecheck"
)

// HubSessionService serves scout.v1.HubSessionService.
type HubSessionService struct {
	sescoutv1.UnimplementedHubSessionServiceServer

	cfg      *oidcconfig.Config    // the guard's settings; nil answers Internal (HandleGetSession), never all-admin
	registry *oidc.SessionRegistry // the guard's session registry; nil-safe
	seats    func() int            // the seat limit of the license in force; 0 = unlimited
	observer func(ctx context.Context)
	lines    func() []updatecheck.Announcement // what the update check has for administrators; nil: nothing
}

// NewHubSessionService returns the service over the guard's settings cfg
// (required: without a guard there are no sessions and nothing to register),
// its session registry and the license's seat limit (nil = unlimited).
func NewHubSessionService(cfg *oidcconfig.Config, registry *oidc.SessionRegistry, seats func() int) *HubSessionService {
	if seats == nil {
		seats = func() int { return 0 }
	}
	return &HubSessionService{cfg: cfg, registry: registry, seats: seats}
}

// SetSessionObserver registers the callback run after every successful
// GetSession. It must not block. NOT synchronized: call before the server
// serves (in Wire).
func (s *HubSessionService) SetSessionObserver(observer func(ctx context.Context)) {
	s.observer = observer
}

// SetAnnouncements registers where the lines for administrators come from. NOT
// synchronized, like SetSessionObserver.
func (s *HubSessionService) SetAnnouncements(lines func() []updatecheck.Announcement) {
	s.lines = lines
}

// GetSession answers the caller's session.
func (s *HubSessionService) GetSession(ctx context.Context, _ *sescoutv1.GetSessionRequest) (*sescoutv1.GetSessionResponse, error) {
	response, err := oidc.HandleGetSession(ctx, s.cfg, s.registry, s.seats())
	if err == nil && response.GetIsAdmin() && s.lines != nil {
		response.Announcements = announcements(s.lines())
	}
	if err == nil && !response.GetManagement() && s.observer != nil {
		s.observer(ctx)
	}
	return response, err
}

func announcements(lines []updatecheck.Announcement) []*sescoutv1.HubAnnouncement {
	var out []*sescoutv1.HubAnnouncement
	for _, line := range lines {
		item := &sescoutv1.HubAnnouncement{Id: line.ID, Text: line.Text, Important: line.Important}
		if line.Link != nil {
			item.LinkText, item.LinkUrl = line.Link.Text, line.Link.URL
		}
		out = append(out, item)
	}
	return out
}
