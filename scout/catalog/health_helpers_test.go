// health_helpers_test.go holds the fakes of the agent-cluster health tests:
// a scriptable HealthClients whose probes can be gated and
// counted, a running catalog with a direct and an agent source, and a
// goroutine-leak check for tests that end an epoch.
package catalog

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// verifyNoLeaks fails the test if goroutines started during it outlive it.
// Call it first: cleanups run last-registered-first, so it runs after the
// catalog's own stop.
func verifyNoLeaks(t *testing.T) {
	t.Helper()
	ignore := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, ignore) })
}

const (
	healthAgentA = "rc-aaaaaaaa-0000-0000-0000-000000000001"
	healthAgentB = "rc-bbbbbbbb-0000-0000-0000-000000000002"
	healthAgentC = "rc-cccccccc-0000-0000-0000-000000000003"
)

// fakeHealthClients scripts NewAgentHealthClient and Probe per key. A probe
// takes its outcome when it starts, so a test can change the script while a
// gated check is in flight without changing what that check reports.
type fakeHealthClients struct {
	mu          sync.Mutex
	buildErr    map[string]error
	outcome     map[string]AgentHealthObservation
	gate        chan struct{} // non-nil: probes wait for it (or their ctx)
	builds      map[string]int
	probes      map[string]int
	reviews     map[string]int // probes that ran the impersonation reviews
	inFlight    map[string]int
	maxInFlight int // across all keys
	maxPerKey   int
	open        int // built and not yet closed
	started     chan string
}

func newFakeHealthClients() *fakeHealthClients {
	return &fakeHealthClients{
		buildErr: map[string]error{}, outcome: map[string]AgentHealthObservation{},
		builds: map[string]int{}, probes: map[string]int{}, reviews: map[string]int{}, inFlight: map[string]int{},
		started: make(chan string, 256),
	}
}

func (f *fakeHealthClients) NewAgentHealthClient(_ context.Context, key string) (AgentHealthClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.builds[key]++
	if err := f.buildErr[key]; err != nil {
		return nil, err
	}
	f.open++
	return &fakeHealthClient{owner: f, key: key}, nil
}

func (f *fakeHealthClients) set(update func(*fakeHealthClients)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	update(f)
}

func (f *fakeHealthClients) count(counter map[string]int, key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return counter[key]
}

// probesOf returns key's probes and how many of them ran the reviews, read
// together.
func (f *fakeHealthClients) probesOf(key string) (probes, reviews int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.probes[key], f.reviews[key]
}

func (f *fakeHealthClients) snapshot() (maxInFlight, maxPerKey, open int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxInFlight, f.maxPerKey, f.open
}

type fakeHealthClient struct {
	owner  *fakeHealthClients
	key    string
	closed bool
}

func (c *fakeHealthClient) Probe(ctx context.Context, reviews bool) AgentHealthObservation {
	f := c.owner
	f.mu.Lock()
	f.probes[c.key]++
	if reviews {
		f.reviews[c.key]++
	}
	f.inFlight[c.key]++
	total := 0
	for _, n := range f.inFlight {
		total += n
	}
	f.maxInFlight = max(f.maxInFlight, total)
	f.maxPerKey = max(f.maxPerKey, f.inFlight[c.key])
	gate, outcome := f.gate, f.outcome[c.key]
	f.mu.Unlock()
	select {
	case f.started <- c.key:
	default: // nobody counts starts beyond the buffer
	}
	defer func() {
		f.mu.Lock()
		f.inFlight[c.key]--
		f.mu.Unlock()
	}()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return AgentHealthObservation{Step: AgentHealthStepReadyz, Err: ctx.Err()}
		}
	}
	return outcome
}

func (c *fakeHealthClient) Close() {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.owner.open--
	}
}

var errAPINotReady = errors.New("readyz check failed")

func apiNotReady() AgentHealthObservation {
	return AgentHealthObservation{Step: AgentHealthStepReadyz, Status: 500, Err: errAPINotReady}
}

// healthOptions are short timers for the runner tests.
func healthOptions(t *testing.T, clients HealthClients) Options {
	opts := testOptions(t)
	opts.Health = HealthOptions{
		Clients: clients, Interval: 40 * time.Millisecond, RetryInterval: 10 * time.Millisecond,
		DegradedAfter: 2, UnhealthyAfter: 150 * time.Millisecond, Freshness: 300 * time.Millisecond,
		ProbeTimeout: time.Second, Parallelism: 4, ManualMinInterval: 30 * time.Millisecond,
	}
	return opts
}

// healthCatalog is a running catalog with a direct and an agent source.
type healthCatalog struct {
	*runningCatalog
	clients *fakeHealthClients
	agents  Sink
}

func startHealthCatalog(t *testing.T, opts Options, agents ...Entry) *healthCatalog {
	t.Helper()
	clients, _ := opts.Health.Clients.(*fakeHealthClients)
	directSource := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "prod")})
	agentSource := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, append([]Entry{}, agents...))
	rc := startCatalog(t, opts, directSource, agentSource)
	directSource.sink(t)
	return &healthCatalog{runningCatalog: rc, clients: clients, agents: agentSource.sink(t)}
}

func (h *healthCatalog) upsert(t *testing.T, id, name string, phase pbv1.ClusterPhase) {
	t.Helper()
	require.NoError(t, h.agents.Upsert(agent(t, id, name, phase), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
}

func (h *healthCatalog) record(t *testing.T, key string) *pbv1.ClusterInfo {
	t.Helper()
	info, err := h.Get(context.Background(), admin, key)
	require.NoError(t, err)
	return info
}

// waitStatus waits until key's published status (and reason, when given) is want.
func (h *healthCatalog) waitStatus(t *testing.T, key string, want pbv1.ClusterStatus, reason ...pbv1.ClusterStatusReason) *pbv1.ClusterInfo {
	t.Helper()
	var info *pbv1.ClusterInfo
	require.Eventually(t, func() bool {
		info = h.record(t, key)
		return info.GetStatus() == want && (len(reason) == 0 || info.GetReason() == reason[0])
	}, testWait, time.Millisecond, "%s never reached %s %v", key, want, reason)
	return info
}
