// runtime_shutdown_test.go pins the tunnel gateway's staged stop:
// on SIGTERM the tunnel stops taking agents and dials, the Scout and
// agent identity listeners stop gracefully in the background, the drain
// window passes while the registry listener, the background work and the
// session coordinator keep running (a revoke still cuts), and only then does
// everything stop — the tunnel listeners gracefully once their streams ended
// (cut at the shutdown bound otherwise), the coordinator last. A failure
// skips the window.
package gateway

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// stopLog records the stop steps in order.
type stopLog struct {
	mu     sync.Mutex
	events []string
}

func (l *stopLog) add(event string) {
	l.mu.Lock()
	l.events = append(l.events, event)
	l.mu.Unlock()
}

func (l *stopLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.events...)
}

func (l *stopLog) index(event string) int { return slices.Index(l.snapshot(), event) }

// fakeListener serves until stopped; a graceful stop waits for a hard one
// when hold is set (established streams that do not end on their own) or
// until end is called (its streams end — the tunnel's do once its
// connections are closed).
func fakeListener(log *stopLog, name string, hold bool) (listener *servedListener, end func()) {
	stopped := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(stopped) }) }
	return &servedListener{
		name:  name,
		serve: func() error { <-stopped; return nil },
		graceful: func() {
			log.add(name + " graceful")
			if !hold {
				stop()
			}
			<-stopped
		},
		stop: func() {
			log.add(name + " stop")
			stop()
		},
	}, stop
}

type fakeTunnel struct {
	log     *stopLog
	waiting func() // runs inside WaitDrained
	closed  func() // runs inside CloseConnections: the tunnel streams end
}

func (f *fakeTunnel) BeginDrain() { f.log.add("drain begins") }
func (f *fakeTunnel) WaitDrained(context.Context) {
	f.log.add("drain window")
	if f.waiting != nil {
		f.waiting()
	}
}
func (f *fakeTunnel) CloseConnections() {
	f.log.add("agent connections closed")
	if f.closed != nil {
		f.closed()
	}
}

// gatewayTestParts returns the parts and endTunnelStreams, which ends the
// streams of both tunnel listeners.
func gatewayTestParts(log *stopLog, coordinatorRunning, backgroundRunning *bool, mu *sync.Mutex) (parts gatewayParts, endTunnelStreams func()) {
	registry, _ := fakeListener(log, "registry", false)
	enrollment, _ := fakeListener(log, "enrollment", true)
	agents, endAgents := fakeListener(log, "agents", true)
	scout, endScout := fakeListener(log, "scout", true)
	return gatewayParts{
		registry:           registry,
		enrollment:         enrollment,
		tunnelAgents:       agents,
		tunnelScout:        scout,
		registryShutdown:   time.Second,
		enrollmentShutdown: time.Second,
		coordinator: func(ctx context.Context) error {
			mu.Lock()
			*coordinatorRunning = true
			mu.Unlock()
			<-ctx.Done()
			mu.Lock()
			*coordinatorRunning = false
			mu.Unlock()
			log.add("coordinator stopped")
			return ctx.Err()
		},
		background: []func(context.Context) error{func(ctx context.Context) error {
			mu.Lock()
			*backgroundRunning = true
			mu.Unlock()
			<-ctx.Done()
			mu.Lock()
			*backgroundRunning = false
			mu.Unlock()
			log.add("background stopped")
			return ctx.Err()
		}},
	}, func() { endAgents(); endScout() }
}

func TestRunGateway_DrainsInStagesOnSIGTERM(t *testing.T) {
	log := &stopLog{}
	var mu sync.Mutex
	var coordinatorRunning, backgroundRunning, aliveDuringWindow bool
	parts, endTunnelStreams := gatewayTestParts(log, &coordinatorRunning, &backgroundRunning, &mu)
	parts.tunnel = &fakeTunnel{log: log, closed: endTunnelStreams, waiting: func() {
		// The window: graceful stops are under way, nothing is stopped yet.
		deadline := time.Now().Add(time.Second)
		for log.index("scout graceful") < 0 || log.index("enrollment graceful") < 0 {
			if time.Now().After(deadline) {
				return
			}
			time.Sleep(time.Millisecond)
		}
		mu.Lock()
		aliveDuringWindow = coordinatorRunning && backgroundRunning
		mu.Unlock()
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, parts) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runGateway did not stop")
	}
	if !aliveDuringWindow {
		t.Fatal("the coordinator or the background work stopped before the drain window")
	}
	events := log.snapshot()
	order := []string{"drain begins", "drain window", "agent connections closed", "agents graceful", "enrollment stop", "background stopped", "coordinator stopped"}
	last := -1
	for _, event := range order {
		index := slices.Index(events, event)
		if index <= last {
			t.Fatalf("stop order %v, want %v in this order", events, order)
		}
		last = index
	}
	// Both graceful stops run in the background from the window's start (the
	// fake window waits for them to begin).
	if log.index("scout graceful") > log.index("agent connections closed") || log.index("enrollment graceful") > log.index("agent connections closed") {
		t.Fatalf("the Scout and identity listeners must stop gracefully during the window: %v", events)
	}
	// The window's streams ended with a status: the tunnel listeners finish
	// gracefully, so it reaches the peers, instead of being cut.
	if log.index("agents stop") >= 0 || log.index("scout stop") >= 0 {
		t.Fatalf("a tunnel listener was cut although its streams had ended: %v", events)
	}
	if registry := log.index("registry graceful"); registry < log.index("agent connections closed") || registry > log.index("background stopped") {
		t.Fatalf("the registry listener must stop after the window, before the background work: %v", events)
	}
	if log.index("registry stop") >= 0 {
		t.Fatalf("the registry listener was cut although it stopped gracefully: %v", events)
	}
}

// A stopping replica leaves readiness before anything stops: it is no longer
// counted and announced to agents while its listeners drain (health.go).
func TestRunGateway_LeavesReadinessBeforeTheListenersStop(t *testing.T) {
	log := &stopLog{}
	var mu sync.Mutex
	var coordinatorRunning, backgroundRunning bool
	parts, endTunnelStreams := gatewayTestParts(log, &coordinatorRunning, &backgroundRunning, &mu)
	parts.tunnel = &fakeTunnel{log: log, closed: endTunnelStreams}
	state := newReadiness()
	state.setReady()
	parts.beforeStop = func() {
		state.setNotReady("stopping")
		log.add("not ready")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runGateway(ctx, parts) }()
	time.Sleep(20 * time.Millisecond)
	if ready, _ := state.state(); !ready {
		t.Fatal("a serving replica left readiness")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runGateway = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runGateway did not stop")
	}
	notReady := log.index("not ready")
	if notReady < 0 || notReady > log.index("drain begins") || notReady > log.index("scout graceful") {
		t.Fatalf("stop order %v: readiness must go first", log.snapshot())
	}
}

// Tunnel streams that outlast the closed connections are cut at the shutdown
// bound, so the Pod still stops within its grace period.
func TestRunGateway_CutsTunnelListenersAtTheShutdownBound(t *testing.T) {
	log := &stopLog{}
	var mu sync.Mutex
	var coordinatorRunning, backgroundRunning bool
	parts, _ := gatewayTestParts(log, &coordinatorRunning, &backgroundRunning, &mu)
	parts.tunnel = &fakeTunnel{log: log} // the streams never end on their own
	parts.registryShutdown = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if err := runGateway(ctx, parts); err != nil {
		t.Fatalf("runGateway = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("runGateway took %s; the bound is %s", elapsed, parts.registryShutdown)
	}
	if log.index("agents stop") < 0 || log.index("scout stop") < 0 {
		t.Fatalf("tunnel listeners whose streams outlasted the bound were not cut: %v", log.snapshot())
	}
}

func TestRunGateway_AFailureSkipsTheDrainWindow(t *testing.T) {
	log := &stopLog{}
	var mu sync.Mutex
	var coordinatorRunning, backgroundRunning bool
	parts, _ := gatewayTestParts(log, &coordinatorRunning, &backgroundRunning, &mu)
	parts.tunnel = &fakeTunnel{log: log}
	broken := errors.New("registry listener failed")
	parts.registry.serve = func() error { return broken }
	if err := runGateway(context.Background(), parts); !errors.Is(err, broken) {
		t.Fatalf("runGateway = %v", err)
	}
	if log.index("drain window") >= 0 {
		t.Fatalf("a failure waited out the drain window: %v", log.snapshot())
	}
	if log.index("coordinator stopped") < 0 || log.index("agents stop") < 0 {
		t.Fatalf("a failure left parts running: %v", log.snapshot())
	}
}

func TestRunGateway_WithoutTheTunnelStopsWithinBounds(t *testing.T) {
	log := &stopLog{}
	var mu sync.Mutex
	var coordinatorRunning, backgroundRunning bool
	parts, _ := gatewayTestParts(log, &coordinatorRunning, &backgroundRunning, &mu)
	parts.tunnelAgents, parts.tunnelScout = nil, nil
	parts.enrollmentShutdown = 20 * time.Millisecond // its streams never end on their own
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runGateway(ctx, parts); err != nil {
		t.Fatalf("runGateway = %v", err)
	}
	if log.index("enrollment stop") < 0 {
		t.Fatalf("the bounded graceful stop did not cut the identity listener: %v", log.snapshot())
	}
}
