// app_test.go checks the seam between the core and this package on a real
// App: app.NewWithConfigAndExtension with the Server
// extension calls Prepare and Wire, the Server runtime replaces the core's absence
// of one and is stopped, then closed, on Shutdown, and the cluster visibility
// and kube access services end up registered on the App's gRPC server — on a
// Server Scout without the OIDC guard both answer FailedPrecondition. With
// enrollment, Wire registers
// the agent enrollment admin service on main Scout only. The catalog and the
// rc-* answer on real services: catalog_test.go
// (TestBuildRemoteClusterDeps_AttachesPerApplicability).
package hub

import (
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/service"
)

// seamExtension is the Server extension, recording what Wire was handed and what
// the App does with the runtime.
type seamExtension struct {
	Extension
	wirings []app.Wiring
	runtime *seamRuntime
}

func (e *seamExtension) Prepare(deps app.PrepareDeps) (app.Instance, error) {
	instance, err := e.Extension.Prepare(deps)
	if err != nil || instance == nil {
		return instance, err
	}
	return &seamInstance{Instance: instance, owner: e}, nil
}

type seamInstance struct {
	app.Instance
	owner *seamExtension
}

// Unwrap lets the license and port-forward find the real instance.
func (i *seamInstance) Unwrap() app.Instance { return i.Instance }

func (i *seamInstance) Wire(w app.Wiring) (app.Runtime, error) {
	i.owner.wirings = append(i.owner.wirings, w)
	runtime, err := i.Instance.Wire(w)
	if err != nil {
		return nil, err
	}
	i.owner.runtime = &seamRuntime{Runtime: runtime}
	return i.owner.runtime, nil
}

// seamRuntime records the App's lifecycle calls on the Server runtime.
type seamRuntime struct {
	app.Runtime
	calls []string
}

func (r *seamRuntime) Stop() {
	r.calls = append(r.calls, "stop")
	r.Runtime.Stop()
}

func (r *seamRuntime) Close() {
	r.calls = append(r.calls, "close")
	r.Runtime.Close()
}

type visibilityProbe struct {
	sescoutv1.UnimplementedClusterVisibilityServiceServer
}
type kubeAccessProbe struct {
	sescoutv1.UnimplementedKubeAccessServiceServer
}
type licenseProbe struct {
	sescoutv1.UnimplementedLicenseServiceServer
}
type hubAdminProbe struct {
	sescoutv1.UnimplementedHubAdminServiceServer
}

type helmSourcesProbe struct {
	sescoutv1.UnimplementedHubHelmSourcesServiceServer
}

// The Server extension also brings the license, which registers
// LicenseService: without it Activate, Import and the free key would answer
// Unimplemented on VorPilot Server.
func TestRealApp_RegistersTheSEServicesOnMainScout(t *testing.T) {
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.LicensingRequired = false // no OIDC guard: no policy Store, inert services
	log := quietLogger(t)
	cm, err := kubernetes.NewClusterManager(&cfg.Lifecycle.ClusterManager, log)
	if err != nil {
		t.Fatal(err)
	}
	ext := &seamExtension{}
	application, err := app.NewWithConfigAndExtension(cfg, cm, ext)
	if err != nil {
		t.Fatal(err)
	}
	shutdown := sync.OnceValue(application.Shutdown)
	t.Cleanup(func() { _ = shutdown() })
	if len(ext.wirings) != 1 {
		t.Fatalf("Wire calls = %d, want 1", len(ext.wirings))
	}
	registrar := ext.wirings[0].Registrar
	for desc, impl := range map[*grpc.ServiceDesc]any{
		&sescoutv1.ClusterVisibilityService_ServiceDesc: &visibilityProbe{},
		&sescoutv1.KubeAccessService_ServiceDesc:        &kubeAccessProbe{},
		&sescoutv1.LicenseService_ServiceDesc:           &licenseProbe{},
		// Registered on every main Scout, guard or not.
		&sescoutv1.HubAdminService_ServiceDesc: &hubAdminProbe{},
		// Like the rest of the Admins area: every main Scout.
		&sescoutv1.HubHelmSourcesService_ServiceDesc: &helmSourcesProbe{},
	} {
		if err := registrar.RegisterService(desc, impl); err == nil || !strings.Contains(err.Error(), "already registered") {
			t.Errorf("%s must already be registered by the Server extension and its license: %v", desc.ServiceName, err)
		}
	}
	// Without enrollment there is no agent admin surface: the slot is free.
	if err := registrar.RegisterService(&sescoutv1.AgentEnrollmentAdminService_ServiceDesc, &agentAdminProbe{}); err != nil {
		t.Errorf("the agent enrollment admin service must not be registered without enrollment: %v", err)
	}

	// Shutdown stops the runtime first (its Stop ends leader
	// election) and closes it after the gRPC server drained, once each.
	if err := shutdown(); err != nil {
		t.Fatal(err)
	}
	if got := ext.runtime.calls; len(got) != 2 || got[0] != "stop" || got[1] != "close" {
		t.Fatalf("runtime calls = %v, want [stop close]", got)
	}
}

type agentAdminProbe struct {
	sescoutv1.UnimplementedAgentEnrollmentAdminServiceServer
}

// TestWire_AgentAdminServiceOnMainScoutOnly: with enrollment, Wire
// registers the agent enrollment admin service — and the hub admin service
// — on main Scout and nowhere else (scout-pf only consumes the
// registry); the runtime's Stop and Close are idempotent and safe without
// Start.
func TestWire_AgentAdminServiceOnMainScoutOnly(t *testing.T) {
	log := quietLogger(t)
	for name, tc := range map[string]struct {
		role config.ProcessRole
		want int
	}{
		"main Scout": {config.ProcessRoleDefault, 1},
		"scout-pf":   {pfconfig.Role, 0},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := enrollmentConfig()
			cfg.ProcessRole = tc.role
			cm := newTestClusterManager(t, log, cfg)
			registrar := &recordingRegistrar{}
			sessions := session.NewSessionManager()
			t.Cleanup(sessions.Stop)
			exposed := map[string]string{}
			w := app.Wiring{
				Config: cfg, ClusterManager: cm, Registrar: registrar, Log: log, Sessions: sessions,
				ClusterService:   service.NewClusterService(cm, &cfg.Lifecycle.ClusterManager, time.Minute, nil, log),
				DiscoveryService: service.NewDiscoveryService(cm, &cfg.Topology, time.Minute, log),
				ExposeConfig:     func(key, value string) error { exposed[key] = value; return nil },
			}
			runtime, err := (&instance{
				auth: &authParts{log: log, oidcCfg: oidcconfig.Default()}, hub: testHub(), kubeAccess: defaultKubeAccess(),
				agents: testAgents(testEnrollment()), impersonation: impersonationconfig.Default(),
			}).Wire(w)
			if err != nil {
				t.Fatal(err)
			}
			// The UI's agent switch reaches the core's runtime config.
			if exposed["SCOUT_AGENT_ENROLLMENT_ENABLED"] != "true" {
				t.Fatalf("exposed runtime config = %v", exposed)
			}
			// The Admins area's service is main Scout's, like the agent admin
			// service.
			if len(registrar.hubAdmin) != tc.want || len(registrar.helmSources) != tc.want {
				t.Fatalf("hub admin / chart sources registrations = %d / %d, want %d", len(registrar.hubAdmin), len(registrar.helmSources), tc.want)
			}
			runtime.Stop()
			runtime.Stop()
			runtime.Close()
			runtime.Close()
			if registrar.agentAdmin != tc.want {
				t.Fatalf("agent admin registrations = %d, want %d", registrar.agentAdmin, tc.want)
			}
		})
	}
}
