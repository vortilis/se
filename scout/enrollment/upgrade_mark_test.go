// upgrade_mark_test.go pins how WatchLifecycle keeps the "agent upgrade
// required" mark: an agent without the tunnel protocol
// marks its registration unless this replica holds a tunnel of the current
// protocol for the cluster (a rollout); a tunnel admitted while the mark was
// being written clears it again; an agent with the protocol clears it; and a
// mark already in the wanted state costs no write.
package enrollment

import (
	"context"
	"os"
	"slices"
	"sync"
	"testing"

	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type fakeMarks struct {
	mu     sync.Mutex
	writes []bool
	// afterWrite runs after each write (a tunnel admitted meanwhile).
	afterWrite func()
}

func (f *fakeMarks) SetAgentUpgradeRequired(_ context.Context, _ string, required bool) (bool, error) {
	f.mu.Lock()
	f.writes = append(f.writes, required)
	f.mu.Unlock()
	if f.afterWrite != nil {
		f.afterWrite()
	}
	return true, nil
}

type fakeLiveTunnels struct {
	mu   sync.Mutex
	held bool
}

func (f *fakeLiveTunnels) HasCluster(string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held
}

func (f *fakeLiveTunnels) set(held bool) {
	f.mu.Lock()
	f.held = held
	f.mu.Unlock()
}

func TestObserveTunnelProtocol(t *testing.T) {
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: os.DevNull})
	if err != nil {
		t.Fatal(err)
	}
	const (
		old     = agentv1.TunnelProtocolVersion_TUNNEL_PROTOCOL_VERSION_UNSPECIFIED
		current = agentv1.TunnelProtocolVersion_TUNNEL_PROTOCOL_VERSION_1
	)
	for _, tt := range []struct {
		name          string
		protocol      agentv1.TunnelProtocolVersion
		marked        bool
		tunnelHere    bool
		tunnelArrives bool
		want          []bool
	}{
		{name: "old agent marks", protocol: old, want: []bool{true}},
		{name: "old agent already marked", protocol: old, marked: true},
		{name: "old agent beside a new one (rollout)", protocol: old, tunnelHere: true},
		{name: "a tunnel admitted during the write clears it", protocol: old, tunnelArrives: true, want: []bool{true, false}},
		{name: "new agent clears", protocol: current, marked: true, want: []bool{false}},
		{name: "new agent, nothing to clear", protocol: current},
	} {
		t.Run(tt.name, func(t *testing.T) {
			live := &fakeLiveTunnels{held: tt.tunnelHere}
			marks := &fakeMarks{}
			if tt.tunnelArrives {
				marks.afterWrite = func() { live.set(true) }
			}
			service := &Service{logger: logger}
			service.EnableAgentUpgradeMarks(marks, live)
			service.observeTunnelProtocol(context.Background(), registry.Registration{ClusterID: "rc-1", AgentUpgradeRequired: tt.marked}, tt.protocol)
			if !slices.Equal(marks.writes, tt.want) {
				t.Fatalf("writes = %v, want %v", marks.writes, tt.want)
			}
		})
	}
	// Without the tunnel the mark is left alone.
	(&Service{logger: logger}).observeTunnelProtocol(context.Background(), registry.Registration{ClusterID: "rc-1"}, old)
}
