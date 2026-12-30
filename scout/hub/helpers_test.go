// helpers_test.go holds the shared helpers of the hub tests: a quiet logger, a
// licensed config and agent settings that
// pass enrollment validation, the hub settings of an empty environment, a
// ClusterManager, a recording gRPC registrar and
// a catalog over one static kubeconfig cluster that is never started (a
// follower).
package hub

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/catalogconfig"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibilityconfig"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func quietLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: "/dev/null"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

// enrollmentConfig is a licensed standalone config, the one agent enrollment
// runs in (testEnrollment).
func enrollmentConfig() *config.Config {
	cfg := app.DefaultConfig()
	cfg.Lifecycle.ClusterManager.WatcherBufferSize = 100
	cfg.LicensingRequired = true
	return cfg
}

// testEnrollment is agent enrollment on, passing validation for the default
// role (registry consumer endpoints set, nothing behind them).
func testEnrollment() agentconfig.AgentEnrollmentConfig {
	enrollment := *agentconfig.DefaultAgentEnrollmentConfig()
	enrollment.Enabled = true
	enrollment.RegistryAddress = "127.0.0.1:1"
	enrollment.RegistryServerName = "gateway.test"
	enrollment.RegistryCAFile = "/nonexistent/ca.crt"
	enrollment.RegistryClientCertFile = "/nonexistent/tls.crt"
	enrollment.RegistryClientKeyFile = "/nonexistent/tls.key"
	return enrollment
}

// testAgents is the agents' settings an instance holds, with enrollment as
// given (testEnrollment, or the defaults: off).
func testAgents(enrollment agentconfig.AgentEnrollmentConfig) *agentSettings {
	return &agentSettings{settings: agentconfig.Settings{
		Enrollment: enrollment, Gateway: *agentconfig.DefaultGatewayConfig(), Discovery: agentconfig.DefaultDiscoveryConfig(),
	}}
}

// testHub is the hub settings of an empty environment, the ones Prepare loads
// for an instance by default.
func testHub() *hubSettings {
	return &hubSettings{
		catalog: *catalogconfig.Default(), visibility: *visibilityconfig.Default(), leadership: *leaderconfig.Default(),
	}
}

func newTestClusterManager(t *testing.T, log *logpkg.Logger, cfg *config.Config) *kubernetes.ClusterManager {
	t.Helper()
	cm, err := kubernetes.NewClusterManager(&cfg.Lifecycle.ClusterManager, log)
	if err != nil {
		t.Fatalf("create cluster manager: %v", err)
	}
	t.Cleanup(func() { _ = cm.Stop() })
	return cm
}

// staticClusterManager is a kubeconfig source with one cluster.
type staticClusterManager struct{}

func (staticClusterManager) ListClusters() []*kubernetes.Cluster {
	return []*kubernetes.Cluster{{Name: "a", Context: "ctx-a"}}
}
func (staticClusterManager) GetCurrentCluster() string             { return "ctx-a" }
func (staticClusterManager) GetValidationState() (bool, time.Time) { return false, time.Time{} }
func (staticClusterManager) RegisterOverflowWatcher(chan<- *pbv1.ClusterUpdate, chan<- struct{}) func() {
	return func() {}
}

// newTestCatalog builds a catalog over staticClusterManager, never started.
func newTestCatalog(t *testing.T, cfg *config.Config, log *logpkg.Logger) *catalog.Catalog {
	t.Helper()
	source, err := catalog.NewKubeconfigSource(staticClusterManager{}, cfg.Lifecycle.ClusterManager.WatcherBufferSize, log)
	if err != nil {
		t.Fatal(err)
	}
	settings := catalogconfig.Default()
	cat, err := catalog.New(catalog.Options{
		ReadyTimeout: settings.ReadyTimeout, DeltaBufferSize: settings.DeltaBufferSize, Logger: log,
		Discovery: catalog.DiscoveryOptions{
			Parallelism: settings.DiscoveryParallelism, RetryMin: settings.DiscoveryRetryMin, RetryMax: settings.DiscoveryRetryMax,
		},
		Health: catalog.HealthOptions{
			Interval: settings.HealthInterval, RetryInterval: settings.HealthRetryInterval,
			DegradedAfter: settings.HealthDegradedAfter, UnhealthyAfter: settings.HealthUnhealthyAfter,
			Freshness: settings.HealthFreshness, ProbeTimeout: settings.HealthProbeTimeout,
			Parallelism: settings.HealthParallelism, ManualMinInterval: settings.HealthManualMinInterval,
		},
	}, source)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// recordingRegistrar is app.Registrar recording what was registered: the
// cluster visibility, kube access, hub admin and chart sources services, the agent admin
// service's count. The license service is the license's and is
// ignored; any other service, or an impl that is not the service's, is an
// error.
type recordingRegistrar struct {
	agentAdmin     int
	registered     []sescoutv1.ClusterVisibilityServiceServer
	kubeRegistered []sescoutv1.KubeAccessServiceServer
	hubAdmin       []sescoutv1.HubAdminServiceServer
	hubSession     []sescoutv1.HubSessionServiceServer
	helmSources    []sescoutv1.HubHelmSourcesServiceServer
}

var _ app.Registrar = (*recordingRegistrar)(nil)

func (r *recordingRegistrar) RegisterService(desc *grpc.ServiceDesc, impl any) error {
	switch svc := impl.(type) {
	case sescoutv1.ClusterVisibilityServiceServer:
		if desc.ServiceName == sescoutv1.ClusterVisibilityService_ServiceDesc.ServiceName {
			r.registered = append(r.registered, svc)
			return nil
		}
	case sescoutv1.KubeAccessServiceServer:
		if desc.ServiceName == sescoutv1.KubeAccessService_ServiceDesc.ServiceName {
			r.kubeRegistered = append(r.kubeRegistered, svc)
			return nil
		}
	case sescoutv1.HubAdminServiceServer:
		if desc.ServiceName == sescoutv1.HubAdminService_ServiceDesc.ServiceName {
			r.hubAdmin = append(r.hubAdmin, svc)
			return nil
		}
	case sescoutv1.HubSessionServiceServer:
		if desc.ServiceName == sescoutv1.HubSessionService_ServiceDesc.ServiceName {
			r.hubSession = append(r.hubSession, svc)
			return nil
		}
	case sescoutv1.HubHelmSourcesServiceServer:
		if desc.ServiceName == sescoutv1.HubHelmSourcesService_ServiceDesc.ServiceName {
			r.helmSources = append(r.helmSources, svc)
			return nil
		}
	case sescoutv1.AgentEnrollmentAdminServiceServer:
		if desc.ServiceName == sescoutv1.AgentEnrollmentAdminService_ServiceDesc.ServiceName {
			r.agentAdmin++
			return nil
		}
	case sescoutv1.LicenseServiceServer:
		if desc.ServiceName == sescoutv1.LicenseService_ServiceDesc.ServiceName {
			return nil
		}
	}
	return fmt.Errorf("unexpected registration of %s with %T", desc.ServiceName, impl)
}
