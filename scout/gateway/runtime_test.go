// runtime_test.go verifies bounded gateway cleanup lifecycle behavior.
package gateway

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func TestRunWithContext_RejectsEnrollmentOutsideTheServerBeforeKubernetesSetup(t *testing.T) {
	gatewayConfig := agentconfig.DefaultGatewayConfig()
	gatewayConfig.RegistryNamespace = "vorp-agent-registry"
	enrollmentConfig := agentconfig.DefaultAgentEnrollmentConfig()
	enrollmentConfig.Enabled = true
	cfg := &config.Config{ProcessRole: agentconfig.ProcessRoleTunnelGateway}
	agents := &agentconfig.Settings{Gateway: *gatewayConfig, Enrollment: *enrollmentConfig}
	err := RunWithContext(context.Background(), cfg, agents)
	if err == nil || !strings.Contains(err.Error(), "SCOUT_LICENSING_REQUIRED") {
		t.Fatalf("gateway error = %v", err)
	}
}

func TestRunWithContext_RefusesAnotherRoleOrNoAgentSettings(t *testing.T) {
	agents := agentconfig.DefaultSettings()
	if err := RunWithContext(context.Background(), &config.Config{ProcessRole: config.ProcessRoleDefault}, agents); err == nil {
		t.Fatal("the main Scout's role ran the gateway")
	}
	if err := RunWithContext(context.Background(), &config.Config{ProcessRole: agentconfig.ProcessRoleTunnelGateway}, nil); err == nil {
		t.Fatal("the gateway ran without agent settings")
	}
}

type tokenCleanerStub struct {
	mu    sync.Mutex
	calls int
	pages []int64
}

func (c *tokenCleanerStub) CleanupExpiredEnrollmentTokens(_ context.Context, pageSize int64) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.pages = append(c.pages, pageSize)
	return 0, nil
}

func TestRunEnrollmentTokenCleanup_ImmediatePeriodicAndBoundedStop(t *testing.T) {
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "json", Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.TokenCleanupInterval = 10 * time.Millisecond
	cfg.TokenCleanupPageSize = 7
	cleaner := &tokenCleanerStub{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runEnrollmentTokenCleanup(ctx, cleaner, cfg, logger) }()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		cleaner.mu.Lock()
		calls := cleaner.calls
		cleaner.mu.Unlock()
		if calls >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("token cleanup did not stop")
	}
	cleaner.mu.Lock()
	defer cleaner.mu.Unlock()
	if cleaner.calls < 2 {
		t.Fatalf("cleanup calls = %d", cleaner.calls)
	}
	for _, page := range cleaner.pages {
		if page != 7 {
			t.Fatalf("cleanup page size = %d", page)
		}
	}
}
