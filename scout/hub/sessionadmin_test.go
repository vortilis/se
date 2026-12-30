// sessionadmin_test.go checks the registration of HubSessionService:
// nothing without the guard or outside the main Scout, and
// GetSession through the OIDC path with the license's seat limit. The user
// management is HubAdminService's (hub_admin_test.go); a full Wire is in
// auth_app_test.go.
package hub

import (
	"context"
	"testing"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

func TestRegisterHubSession_NothingWithoutTheGuardOrOffTheMainScout(t *testing.T) {
	registrar := &recordingRegistrar{}
	main := app.DefaultConfig()
	if svc, err := registerHubSession(app.Wiring{Config: main, Registrar: registrar}, nil, nil, nil); svc != nil || err != nil {
		t.Fatalf("without a guard = %v, %v; want nothing", svc, err)
	}
	pf := app.DefaultConfig()
	pf.ProcessRole = config.ProcessRole("port-forward")
	if svc, err := registerHubSession(app.Wiring{Config: pf, Registrar: registrar}, oidcconfig.Default(), nil, nil); svc != nil || err != nil {
		t.Fatalf("off the main Scout = %v, %v; want nothing", svc, err)
	}
	if len(registrar.hubSession) != 0 {
		t.Fatalf("registered %d times, want none", len(registrar.hubSession))
	}
}

func TestRegisterHubSession_AnswersThroughOIDC(t *testing.T) {
	registrar := &recordingRegistrar{}
	svc, err := registerHubSession(app.Wiring{Config: app.DefaultConfig(), Registrar: registrar}, oidcconfig.Default(), nil, func() int { return 7 })
	if err != nil || svc == nil || len(registrar.hubSession) != 1 {
		t.Fatalf("registerHubSession = %v, %v (registered %d); want the service, once", svc, err, len(registrar.hubSession))
	}
	observed := 0
	svc.SetSessionObserver(func(context.Context) { observed++ })
	resp, err := svc.GetSession(context.Background(), &sescoutv1.GetSessionRequest{})
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	// The OIDC path reports the seat limit and no admin for an anonymous caller;
	// an all-admin answer would mean the guard's path was bypassed.
	if resp.IsAdmin || resp.MaxSeats != 7 {
		t.Fatalf("GetSession = admin %v, seats %d; want false, 7", resp.IsAdmin, resp.MaxSeats)
	}
	if observed != 1 {
		t.Fatalf("observer calls = %d, want 1 after a successful answer", observed)
	}

	unlimited, err := registerHubSession(app.Wiring{Config: app.DefaultConfig(), Registrar: &recordingRegistrar{}}, oidcconfig.Default(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := unlimited.GetSession(context.Background(), &sescoutv1.GetSessionRequest{}); err != nil || resp.MaxSeats != 0 {
		t.Fatalf("no license: GetSession = %v, %v; want no seat limit", resp, err)
	}
}
