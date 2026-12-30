// crd_gate.go holds a hub component at its start until the cluster's CRDs of
// the objects it writes fit this version (hubcrds), then latches: the
// component serves, and later checks only log. Waiting, the component is not
// ready — Scout opens no gRPC port, the kube-proxy answers 503 on /readyz —
// so a rollout onto CRDs older than the new hub stops at the first new Pod
// while the old ones serve on, instead of writing fields the API server
// would silently drop.
package hub

import (
	"context"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/hubcrds"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// crdGate is nil-safe: a nil gate has nothing to wait for.
type crdGate struct {
	client  dynamic.Interface
	schemas []hubcrds.Schema
	log     *logpkg.Logger
	passed  atomic.Bool
}

// newCRDGate returns nil when there is nothing to check.
func newCRDGate(config *rest.Config, schemas []hubcrds.Schema, logger *logpkg.Logger) (*crdGate, error) {
	if len(schemas) == 0 || config == nil {
		return nil, nil
	}
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	return &crdGate{client: client, schemas: schemas, log: logger}, nil
}

// Passed reports whether the CRDs fitted once.
func (g *crdGate) Passed() bool { return g == nil || g.passed.Load() }

// Run waits for the CRDs, latches, then monitors them until ctx ends. For a
// component whose readiness reads Passed (the kube-proxy).
func (g *crdGate) Run(ctx context.Context) {
	if g == nil {
		return
	}
	if hubcrds.WaitCompatible(ctx, g.client, g.schemas, hubcrds.Retry, g.log) != nil {
		return
	}
	g.passed.Store(true)
	hubcrds.Monitor(ctx, g.client, g.schemas, hubcrds.MonitorInterval, g.log)
}

// What WaitAtStart uses of the process; tests replace them.
var (
	notifyStopSignals = func(signals chan<- os.Signal) { signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM) }
	stopSignals       = signal.Stop
	exitProcess       = os.Exit
)

// WaitAtStart blocks until the CRDs fit, latches, and monitors them in the
// background; for Scout, whose gRPC port opens after the extension's Start.
// A SIGINT or SIGTERM while waiting ends the process here: nothing has
// started, the Pod was never ready, and returning would start every part of
// the hub on CRDs just found unfit (the core holds the signal too, but reads
// it only once its gRPC port is open).
func (g *crdGate) WaitAtStart(ctx context.Context) {
	if g == nil {
		return
	}
	signals := make(chan os.Signal, 1)
	notifyStopSignals(signals)
	defer stopSignals(signals)
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- hubcrds.WaitCompatible(waitCtx, g.client, g.schemas, hubcrds.Retry, g.log) }()
	select {
	case err := <-done:
		if err != nil {
			return // ctx ended: the process is stopping anyway
		}
	case received := <-signals:
		cancel()
		fields := map[string]any{"signal": received.String()}
		if waited := <-done; waited != nil {
			fields["wait"] = waited.Error()
		}
		g.log.TypedWithFields(logpkg.LogTypeSystem, fields).
			Info("Stopping before serving: the hub's CRDs never fitted this version")
		exitProcess(0)
		return
	}
	g.passed.Store(true)
	go hubcrds.Monitor(ctx, g.client, g.schemas, hubcrds.MonitorInterval, g.log)
}
