// update_check_test.go covers what the update check is told about the license
// — above all that an air-gapped one, in force or not, keeps the hub from
// asking — and where there is no check at all.
package hub

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/updatecheck"
	"vortilis.com/vorpilot/internal/service"
)

func licenseHolding(data *licensing.LicenseData, state licensing.LicenseState) *licensingLicense {
	manager := licensing.NewLicenseManager("/nonexistent", licensing.ModeStandalone, licensing.EncryptionConfig{}, nil)
	if state != licensing.StateNoLicense {
		manager.ForceState(data, state)
	}
	return &licensingLicense{
		deps: licensingDeps{manager: manager, resolver: licensing.NewResolver(manager, licensing.ModeStandalone, nil)},
		cfg:  app.DefaultConfig(),
	}
}

func TestUpdateCheckAsksAboutTheLicense(t *testing.T) {
	online := &licensing.LicenseData{Plan: licensing.PlanServerStd, TTL: 3600, IssuedAt: time.Now()}
	airGapped := &licensing.LicenseData{Plan: licensing.PlanServerPro}
	for name, tc := range map[string]struct {
		license *licensingLicense
		want    updatecheck.License
	}{
		"none":              {licenseHolding(nil, licensing.StateNoLicense), updatecheck.License{}},
		"online":            {licenseHolding(online, licensing.StateActive), updatecheck.License{InForce: true}},
		"online, refused":   {licenseHolding(online, licensing.StateInvalid), updatecheck.License{}},
		"air-gapped":        {licenseHolding(airGapped, licensing.StateActive), updatecheck.License{InForce: true, NoRequests: true}},
		"air-gapped, ended": {licenseHolding(airGapped, licensing.StateInvalid), updatecheck.License{NoRequests: true}},
		"cannot be read":    {licenseHolding(nil, licensing.StateInvalid), updatecheck.License{NoRequests: true}},
	} {
		if got := tc.license.updateCheck(); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

// The chart's switch goes all the way: Prepare reads it, Wire follows it, and
// the leader hands what an earlier one was told to an administrator's session —
// or, with the check off, nothing. (The leader asks only minutes later: no
// request leaves the test.)
func TestUpdateCheckSwitchReachesTheSession(t *testing.T) {
	for value, want := range map[string]bool{"": true, "false": false} {
		t.Run("SCOUT_UPDATE_CHECK="+value, func(t *testing.T) {
			t.Setenv(updatecheck.EnvEnabled, value)
			log, cfg := quietLogger(t), enrollmentConfig()
			client := fake.NewClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: updatecheck.SecretName, Namespace: visTestNamespace},
				Data: map[string][]byte{"state": []byte(`{"askedAt":"` + time.Now().UTC().Format(time.RFC3339) + `","answered":true,` +
					`"answer":{"latest":"0.0.1","announcements":[{"id":"a","text":"A.","until":"2100-01-01"}]}}`)},
			})
			prepared, err := prepare(prepareDeps(t, cfg, visOIDCConfig(), client))
			if err != nil {
				t.Fatal(err)
			}
			defer prepared.Release()
			in := prepared.(*instance)
			in.store = nil // cluster visibility needs more of the core than this test has
			in.license = licenseHolding(nil, licensing.StateNoLicense)
			in.auth.leases = leadership.NewLeaseManager(client, visTestNamespace, "scout-0", leadership.LeaseConfig{
				LeaseDuration: 2 * time.Second, RenewDeadline: time.Second, RetryPeriod: 50 * time.Millisecond, DisablePodLabel: true,
			}, log)
			registrar := &recordingRegistrar{}
			cm := newTestClusterManager(t, log, cfg)
			runtime, err := in.Wire(app.Wiring{
				Config: cfg, ClusterManager: cm, Registrar: registrar, Log: log,
				ClusterService:   service.NewClusterService(cm, &cfg.Lifecycle.ClusterManager, time.Minute, nil, log),
				DiscoveryService: service.NewDiscoveryService(cm, &cfg.Topology, time.Minute, log),
				ExposeConfig:     func(string, string) error { return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()

			// Registered last, so it starts after the check has.
			leading := make(chan struct{})
			in.auth.leases.RunWhenLeader("test", func(context.Context) { close(leading) })
			ctx, cancel := context.WithCancel(t.Context())
			go in.auth.leases.Start(ctx)
			defer func() { cancel(); in.auth.leases.Stop() }()
			<-leading

			shown := func() bool {
				session, err := registrar.hubSession[0].GetSession(visAdminCtx(), &sescoutv1.GetSessionRequest{})
				if err != nil {
					t.Fatal(err)
				}
				return len(session.GetAnnouncements()) == 1
			}
			if want {
				waitUntil(t, "the stored announcement reaches the session", shown)
				return
			}
			for range 20 {
				if shown() {
					t.Fatal("an announcement with the check off")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestUpdateCheckIsWiredWhereItCanRun(t *testing.T) {
	client := fake.NewClientset()
	complete := func() wiring {
		w := wiring{
			LeaseManager: leadership.NewLeaseManager(client, "hub", "scout-0", leadership.LeaseConfig{}, quietLogger(t)),
			HubSession:   rpc.NewHubSessionService(visOIDCConfig(), nil, nil),
			License:      licenseHolding(nil, licensing.StateNoLicense),
		}
		w.Config, w.InCluster, w.PodNamespace = app.DefaultConfig(), client, "hub"
		return w
	}
	on := updatecheck.Config{Enabled: true}
	if newUpdateChecker(complete(), on, "http://unused") == nil {
		t.Fatal("no check on a main Scout with all it needs")
	}
	for name, change := range map[string]func(*wiring){
		"scout-pf":                func(w *wiring) { w.Config = &config.Config{ProcessRole: pfconfig.Role} },
		"outside a cluster":       func(w *wiring) { w.InCluster = nil },
		"without leader election": func(w *wiring) { w.LeaseManager = nil },
		"without the guard":       func(w *wiring) { w.HubSession = nil },
		"without licensing":       func(w *wiring) { w.License = &licensingLicense{} },
	} {
		w := complete()
		change(&w)
		if newUpdateChecker(w, on, "http://unused") != nil {
			t.Errorf("%s: a check was wired", name)
		}
	}
	if newUpdateChecker(complete(), updatecheck.Config{}, "http://unused") != nil {
		t.Error("turned off: a check was wired")
	}
}
