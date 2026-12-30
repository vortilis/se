// catalog_test.go verifies the cluster catalog wiring: the applicability table (a LeaseManager builds
// it; Desktop, CE and the consumer roles keep the ClusterManager path), the
// per-epoch RunWhenLeader consumer, the restart of a catalog whose source
// broke its contract, the registry client options and the hooks attached per
// applicability. Loading and validating the settings: hub_settings_test.go.
package hub

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/catalogconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const catalogWiringWait = 3 * time.Second

func quietCatalogLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: "/dev/null"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

// lazyRegistryClient never dials: grpc.NewClient connects on first RPC.
func lazyRegistryClient(t *testing.T) *registry.Client {
	t.Helper()
	client, err := registry.NewClient(testEnrollment(), registryClientOptions(catalogconfig.Default())...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestClusterCatalogApplies_Table(t *testing.T) {
	leaseManager := leadership.NewLeaseManager(k8sfake.NewSimpleClientset(), "default", "pod", leadership.LeaseConfig{}, quietCatalogLogger(t))
	tests := []struct {
		name   string
		mutate func(*config.Config)
		lm     *leadership.LeaseManager
		want   bool
	}{
		// With agent enrollment or without — the catalog carries the
		// visibility policy of kubeconfig clusters.
		{name: "Server", lm: leaseManager, want: true},
		{name: "no LeaseManager (Desktop / out-of-cluster)", lm: nil},
		{name: "embedded", lm: leaseManager, mutate: func(c *config.Config) { c.Embedded = true }},
		{name: "port-forward role", lm: leaseManager, mutate: func(c *config.Config) { c.ProcessRole = pfconfig.Role }},
		{name: "kube-proxy role", lm: leaseManager, mutate: func(c *config.Config) { c.ProcessRole = kubeaccessconfig.Role }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enrollmentConfig()
			if tc.mutate != nil {
				tc.mutate(cfg)
			}
			if got := clusterCatalogApplies(cfg, tc.lm); got != tc.want {
				t.Fatalf("clusterCatalogApplies = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBuildClusterCatalog_OnlyWithLeaseManager: every non-applicable
// deployment gets no catalog (the ClusterManager path), even with a registry
// client at hand; the applicable one gets a catalog that is registered with
// the LeaseManager but not running before leadership.
func TestBuildClusterCatalog_OnlyWithLeaseManager(t *testing.T) {
	log := quietCatalogLogger(t)
	cfg := enrollmentConfig()
	cm := newTestClusterManager(t, log, cfg)
	t.Cleanup(func() { _ = cm.Stop() })
	client := lazyRegistryClient(t)
	leaseManager := leadership.NewLeaseManager(k8sfake.NewSimpleClientset(), "default", "pod", leadership.LeaseConfig{}, log)
	settings := catalogconfig.Default()

	for name, build := range map[string]func() (*catalog.Catalog, error){
		"no LeaseManager": func() (*catalog.Catalog, error) {
			return buildClusterCatalog(cfg, settings, testEnrollment(), cm, client, nil, log)
		},
		"embedded": func() (*catalog.Catalog, error) {
			embedded := enrollmentConfig()
			embedded.Embedded = true
			return buildClusterCatalog(embedded, settings, testEnrollment(), cm, client, leaseManager, log)
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := build()
			if err != nil || got != nil {
				t.Fatalf("catalog=%v err=%v, want no catalog", got, err)
			}
		})
	}

	got, err := buildClusterCatalog(cfg, settings, testEnrollment(), cm, client, leaseManager, log)
	if err != nil || got == nil {
		t.Fatalf("catalog=%v err=%v, want a catalog", got, err)
	}
	if got.Running() {
		t.Fatal("the catalog must not run before leadership is acquired")
	}
}

// TestBuildClusterCatalog_WithoutEnrollmentHoldsKubeconfigOnly: a
// Server without agent enrollment gets a catalog of the kubeconfig source
// alone, which becomes fully ready without any registry.
func TestBuildClusterCatalog_WithoutEnrollmentHoldsKubeconfigOnly(t *testing.T) {
	log := quietCatalogLogger(t)
	cfg := enrollmentConfig()
	cm := newTestClusterManager(t, log, cfg)
	t.Cleanup(func() { _ = cm.Stop() })
	leaseManager := leadership.NewLeaseManager(k8sfake.NewSimpleClientset(), "default", "pod", leadership.LeaseConfig{}, log)

	got, err := buildClusterCatalog(cfg, catalogconfig.Default(), *agentconfig.DefaultAgentEnrollmentConfig(), cm, nil, leaseManager, log)
	if err != nil || got == nil {
		t.Fatalf("catalog=%v err=%v, want a kubeconfig-only catalog", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = got.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, allReady, err := got.AdminMembers()
		if err == nil && allReady {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("kubeconfig-only catalog never became ready: allReady=%v err=%v", allReady, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBuildClusterCatalog_InvalidSourceConfigRegistersNothing(t *testing.T) {
	log := quietCatalogLogger(t)
	cfg := enrollmentConfig()
	cm := newTestClusterManager(t, log, cfg)
	t.Cleanup(func() { _ = cm.Stop() })
	cfg.Lifecycle.ClusterManager.WatcherBufferSize = 0
	if _, err := buildClusterCatalog(cfg, catalogconfig.Default(), testEnrollment(), cm, lazyRegistryClient(t), leadership.NewLeaseManager(
		k8sfake.NewSimpleClientset(), "default", "pod", leadership.LeaseConfig{}, log), log); err == nil {
		t.Fatal("an invalid kubeconfig source buffer must fail construction")
	}
}

// --- per-epoch consumer ---

type recordingRunner struct {
	names []string
	fns   []func(context.Context)
}

func (r *recordingRunner) RunWhenLeader(name string, fn func(context.Context)) {
	r.names = append(r.names, name)
	r.fns = append(r.fns, fn)
}

// silentRegistrations opens streams that deliver nothing until cancelled.
type silentRegistrations struct{}

type silentStream struct{ ctx context.Context }

func (s silentStream) Recv() (*controlv1.WatchRegistrationsResponse, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

func (silentRegistrations) ListRegistrations(context.Context, uint32) ([]*controlv1.RemoteClusterRegistration, string, error) {
	return nil, "", errors.New("not used by the catalog source")
}

func (silentRegistrations) WatchRegistrations(ctx context.Context, _ string) (registry.RegistrationStream, error) {
	return silentStream{ctx: ctx}, nil
}

func waitCatalogRunning(t *testing.T, c *catalog.Catalog, want bool) {
	t.Helper()
	deadline := time.Now().Add(catalogWiringWait)
	for c.Running() != want {
		if time.Now().After(deadline) {
			t.Fatalf("catalog Running() never became %v", want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRegisterClusterCatalog_RunsForOneEpoch: the consumer serves the epoch
// ctx (a non-admin List answers from the kubeconfig source without waiting
// for the registry), and returns — ending the catalog — when the epoch ends.
func TestRegisterClusterCatalog_RunsForOneEpoch(t *testing.T) {
	log := quietCatalogLogger(t)
	cfg := enrollmentConfig()
	clusterCatalog, err := newClusterCatalog(cfg, catalogconfig.Default(), testEnrollment(), staticClusterManager{}, nil, nil, silentRegistrations{}, log)
	if err != nil {
		t.Fatal(err)
	}
	runner := &recordingRunner{}
	registerClusterCatalog(runner, clusterCatalog, time.Second, log)
	if len(runner.fns) != 1 || runner.names[0] != clusterCatalogConsumer {
		t.Fatalf("registered consumers = %v, want exactly %q", runner.names, clusterCatalogConsumer)
	}

	epoch, endEpoch := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.fns[0](epoch)
	}()
	waitCatalogRunning(t, clusterCatalog, true)
	list, err := clusterCatalog.List(context.Background(), catalog.AdminOnlyAgents(false))
	if err != nil || len(list.GetClusters()) != 1 || list.GetClusters()[0].GetContext() != "ctx-a" {
		t.Fatalf("list=%v err=%v, want the kubeconfig member", list, err)
	}

	endEpoch()
	select {
	case <-done:
	case <-time.After(catalogWiringWait):
		t.Fatal("the consumer did not return at the end of the epoch")
	}
	if clusterCatalog.Running() {
		t.Fatal("the catalog must stop with the epoch")
	}
}

// brokenOnceSource stops while the epoch is live on its first run (a contract
// violation) and behaves afterwards.
type brokenOnceSource struct{ runs atomic.Int32 }

func (s *brokenOnceSource) Descriptor() catalog.SourceDescriptor {
	return catalog.SourceDescriptor{Name: "broken-once", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}
}

func (s *brokenOnceSource) Run(ctx context.Context, sink catalog.Sink) error {
	if s.runs.Add(1) == 1 {
		return errors.New("source broke its contract")
	}
	if err := sink.Replace(nil); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestRunClusterCatalogEpoch_RestartsAfterSourceFailure(t *testing.T) {
	log := quietCatalogLogger(t)
	source := &brokenOnceSource{}
	clusterCatalog, err := catalog.New(catalog.Options{ReadyTimeout: time.Second, DeltaBufferSize: 8, Logger: log}, source)
	if err != nil {
		t.Fatal(err)
	}
	epoch, endEpoch := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runClusterCatalogEpoch(epoch, clusterCatalog, 10*time.Millisecond, log)
	}()
	// Running() is briefly true during the failing first run too, so wait for
	// the restarted run explicitly.
	deadline := time.Now().Add(catalogWiringWait)
	for source.runs.Load() < 2 || !clusterCatalog.Running() {
		if time.Now().After(deadline) {
			t.Fatalf("catalog not restarted: source runs = %d", source.runs.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := source.runs.Load(); got != 2 {
		t.Fatalf("source runs = %d, want 2 (one failure, one restart)", got)
	}
	endEpoch()
	select {
	case <-done:
	case <-time.After(catalogWiringWait):
		t.Fatal("runClusterCatalogEpoch did not return at the end of the epoch")
	}
}

// TestRegistryClientOptions_ReachTheClient: the config values are really
// handed to registry.NewClient (out-of-range values that bypassed config
// validation are rejected by the client), and keepalive is optional.
func TestRegistryClientOptions_ReachTheClient(t *testing.T) {
	settings := catalogconfig.Default()
	if got := len(registryClientOptions(settings)); got != 1 {
		t.Fatalf("default options = %d, want the receive limit only (keepalive disabled)", got)
	}
	settings.RegistryClientKeepaliveTime = 5 * time.Minute
	if got := len(registryClientOptions(settings)); got != 2 {
		t.Fatalf("keepalive options = %d, want receive limit + keepalive", got)
	}
	if _, err := registry.NewClient(testEnrollment(), registryClientOptions(settings)...); err != nil {
		t.Fatalf("valid keepalive options rejected: %v", err)
	}

	for name, mutate := range map[string]func(*catalogconfig.Config){
		"receive limit": func(c *catalogconfig.Config) { c.RegistryClientMaxReceiveMessageBytes = 1 },
		"keepalive":     func(c *catalogconfig.Config) { c.RegistryClientKeepaliveTime = time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			bad := catalogconfig.Default()
			mutate(bad)
			if _, err := registry.NewClient(testEnrollment(), registryClientOptions(bad)...); err == nil {
				t.Fatal("an out-of-range option must reach and fail registry.NewClient")
			}
		})
	}
}

// discoveryProbeStream is a WatchKubernetesApiDiscovery stream double that
// ends the call after the first message (the core's own cache streams forever).
type discoveryProbeStream struct {
	grpc.ServerStream
	ctx    context.Context
	cancel context.CancelFunc
	sent   atomic.Int32
}

func (s *discoveryProbeStream) Context() context.Context { return s.ctx }

func (s *discoveryProbeStream) Send(*pbv1.ApiDiscoverySnapshot) error {
	s.sent.Add(1)
	s.cancel()
	return nil
}

// watchDiscoveryCode opens WatchKubernetesApiDiscovery(id) and reports its
// status code plus whether the core's own cache sent a snapshot.
func watchDiscoveryCode(t *testing.T, svc *service.DiscoveryService, id string) (codes.Code, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), catalogWiringWait)
	defer cancel()
	stream := &discoveryProbeStream{ctx: ctx, cancel: cancel}
	err := svc.WatchKubernetesApiDiscovery(&pbv1.WatchApiDiscoveryRequest{ClusterId: id}, stream)
	return status.Code(err), stream.sent.Load() > 0
}

// TestBuildRemoteClusterDeps_AttachesPerApplicability drives the hooks on the
// core's services: without enrollment and without a LeaseManager nothing is
// attached (NotFound for rc-*, the ClusterManager list, the core's discovery);
// enrollment without a LeaseManager attaches only the rc-* answer; a
// LeaseManager attaches the catalog to ClusterService and DiscoveryService,
// which answer Unavailable until leadership starts it — with enrollment or
// without (the kubeconfig-only catalog of a hub without agents).
func TestBuildRemoteClusterDeps_AttachesPerApplicability(t *testing.T) {
	log := quietCatalogLogger(t)
	leaseManager := leadership.NewLeaseManager(k8sfake.NewSimpleClientset(), "default", "pod", leadership.LeaseConfig{}, log)
	tests := []struct {
		name          string
		enrollment    bool
		lm            *leadership.LeaseManager
		wantCatalog   bool
		wantProbe     codes.Code
		wantList      codes.Code
		wantDiscovery codes.Code // OK = the core's own cache served the stream
	}{
		{name: "no enrollment", wantProbe: codes.NotFound, wantList: codes.OK, wantDiscovery: codes.OK},
		{name: "no enrollment with LeaseManager", lm: leaseManager, wantCatalog: true,
			wantProbe: codes.NotFound, wantList: codes.Unavailable, wantDiscovery: codes.Unavailable},
		{name: "enrollment without LeaseManager", enrollment: true, wantProbe: codes.OK, wantList: codes.OK, wantDiscovery: codes.OK},
		{name: "enrollment with LeaseManager", enrollment: true, lm: leaseManager, wantCatalog: true,
			wantProbe: codes.OK, wantList: codes.Unavailable, wantDiscovery: codes.Unavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enrollmentConfig()
			enrollment := *agentconfig.DefaultAgentEnrollmentConfig()
			if tc.enrollment {
				enrollment = testEnrollment()
			}
			cm := newTestClusterManager(t, log, cfg)
			t.Cleanup(func() { _ = cm.Stop() })
			clusterService := service.NewClusterService(cm, &cfg.Lifecycle.ClusterManager, time.Minute, nil, log)
			discoveryService := service.NewDiscoveryService(cm, &cfg.Topology, time.Minute, log)

			deps, err := buildRemoteClusterDeps(cfg, enrollment, catalogconfig.Default(), oidcconfig.Default(), impersonationconfig.DefaultGroupPrefix, cm, clusterService, discoveryService, tc.lm, false, log)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(deps.close)
			if (deps.catalog != nil) != tc.wantCatalog || (deps.provider != nil) != tc.enrollment {
				t.Fatalf("catalog=%v provider=%v, want catalog=%v provider=%v",
					deps.catalog != nil, deps.provider != nil, tc.wantCatalog, tc.enrollment)
			}
			// The core classifies agent keys only through the provider installed
			// on its ClusterManager: with enrollment it must be there.
			if got := cm.IsRemoteCluster("rc-3f2b9c1e"); got != tc.enrollment {
				t.Fatalf("ClusterManager.IsRemoteCluster(rc-*) = %v, want %v (provider installed on the manager)", got, tc.enrollment)
			}
			_, err = clusterService.ProbeCluster(context.Background(), &pbv1.ProbeClusterRequest{ClusterName: "rc-3f2b9c1e"})
			if status.Code(err) != tc.wantProbe {
				t.Fatalf("ProbeCluster(rc-*) code = %s, want %s", status.Code(err), tc.wantProbe)
			}
			_, err = clusterService.ListClusters(context.Background(), &pbv1.ListClustersRequest{})
			if status.Code(err) != tc.wantList {
				t.Fatalf("ListClusters code = %s, want %s", status.Code(err), tc.wantList)
			}
			code, served := watchDiscoveryCode(t, discoveryService, "rc-3f2b9c1e")
			if code != tc.wantDiscovery || served != (tc.wantDiscovery == codes.OK) {
				t.Fatalf("WatchKubernetesApiDiscovery(rc-*) code = %s, served by the core = %v, want %s", code, served, tc.wantDiscovery)
			}
		})
	}
}

// TestNewClusterCatalog_DiscoveryOptionsFromConfig: the populator options come
// from the catalog config and are validated when a cache backend is given.
func TestNewClusterCatalog_DiscoveryOptionsFromConfig(t *testing.T) {
	log := quietCatalogLogger(t)
	cfg := enrollmentConfig()
	cm := newTestClusterManager(t, log, cfg)
	t.Cleanup(func() { _ = cm.Stop() })
	settings := catalogconfig.Default()
	if _, err := newClusterCatalog(cfg, settings, testEnrollment(), cm, cm, catalog.ConfigHealthClients{Configs: cm}, silentRegistrations{}, log); err != nil {
		t.Fatalf("default discovery and health options rejected: %v", err)
	}
	settings.DiscoveryParallelism = 0
	if _, err := newClusterCatalog(cfg, settings, testEnrollment(), cm, cm, nil, silentRegistrations{}, log); err == nil {
		t.Fatal("an invalid discovery parallelism must fail construction")
	}
	if _, err := newClusterCatalog(cfg, settings, testEnrollment(), cm, nil, nil, silentRegistrations{}, log); err != nil {
		t.Fatalf("without a cache backend the populator is disabled and not validated: %v", err)
	}
}

// TestNewClusterCatalog_HealthOptionsFromConfig: the health monitor's options
// come from the catalog config and are validated when a probe backend is given.
func TestNewClusterCatalog_HealthOptionsFromConfig(t *testing.T) {
	log := quietCatalogLogger(t)
	cfg := enrollmentConfig()
	cm := newTestClusterManager(t, log, cfg)
	t.Cleanup(func() { _ = cm.Stop() })
	settings := catalogconfig.Default()
	settings.HealthParallelism = 0
	if _, err := newClusterCatalog(cfg, settings, testEnrollment(), cm, nil, catalog.ConfigHealthClients{Configs: cm}, silentRegistrations{}, log); err == nil {
		t.Fatal("an invalid health parallelism must fail construction")
	}
	if _, err := newClusterCatalog(cfg, settings, testEnrollment(), cm, nil, nil, silentRegistrations{}, log); err != nil {
		t.Fatalf("without a probe backend the monitor is disabled and not validated: %v", err)
	}
}

// The catalog viewer choice:
// AdminOnlyAgents unless the visibility policy applies, then the policy viewer.
func TestCatalogVisibility_PolicyOnlyWhenEnabled(t *testing.T) {
	cat, err := newClusterCatalog(enrollmentConfig(), catalogconfig.Default(), testEnrollment(), staticClusterManager{}, nil, nil,
		silentRegistrations{}, quietCatalogLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	oidcCfg := oidcconfig.ForAdminGroups("admins")
	agent := catalog.Member{Key: "rc-3f2b9c1e", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE}
	user := identity.ContextWithIdentity(context.Background(), "dev@example.com", []string{"dev"})

	if err := catalogVisibility(cat, oidcCfg, false)(user).Check(agent); !errors.Is(err, clusteraccess.ErrNotVisible) {
		t.Fatalf("without the policy (AdminOnlyAgents): %v, want not visible", err)
	}
	if err := catalogVisibility(cat, oidcCfg, true)(user).Check(agent); !errors.Is(err, clusteraccess.ErrVisibilityNotLoaded) {
		t.Fatalf("policy viewer before any snapshot: %v, want not loaded", err)
	}
	cat.SetPolicy(visibility.ParseSnapshot("1", []byte(
		`{"schemaVersion":1,"clusters":{"rc-3f2b9c1e":{"provider":"agent","mode":"groups","groups":["dev"]}}}`)))
	if err := catalogVisibility(cat, oidcCfg, true)(user).Check(agent); err != nil {
		t.Fatalf("policy viewer, agent shared with dev: %v, want visible", err)
	}
}
