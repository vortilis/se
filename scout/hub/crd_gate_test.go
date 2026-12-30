// crd_gate_test.go verifies the CRD gate: it latches once the CRDs fit, holds
// while they do not, and a stop signal while Scout waits ends the process
// instead of starting the hub on CRDs found unfit.
package hub

import (
	"context"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"vortilis.com/vorpilot/internal/enterprise/hubcrds"
)

var gateSchema = hubcrds.Schema{Name: "kubeaccesstokens.kubeaccess.vortilis.com", Revision: 2, Paths: []string{"spec"}}

func gateClient(revision string) *dynamicfake.FakeDynamicClient {
	crd := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": gateSchema.Name, "annotations": map[string]any{hubcrds.RevisionAnnotation: revision}},
	}}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}: "CustomResourceDefinitionList",
		}, crd)
}

func TestCRDGate_NilPassesAndFittingCRDsLatch(t *testing.T) {
	var none *crdGate
	if !none.Passed() {
		t.Fatal("a nil gate holds")
	}
	none.WaitAtStart(context.Background())
	none.Run(context.Background())

	gate := &crdGate{client: gateClient("2"), schemas: []hubcrds.Schema{gateSchema}, log: quietLogger(t)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gate.WaitAtStart(ctx)
	if !gate.Passed() {
		t.Fatal("fitting CRDs did not latch the gate")
	}
}

// The kube-proxy's readiness holds while the CRDs are older than it.
func TestCRDGate_RunHoldsOnOlderCRDs(t *testing.T) {
	gate := &crdGate{client: gateClient("1"), schemas: []hubcrds.Schema{gateSchema}, log: quietLogger(t)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); gate.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	if gate.Passed() {
		t.Fatal("older CRDs latched the gate")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run ignored the cancellation")
	}
}

// A stop signal while Scout waits ends the process: returning would start
// every part of the hub on the CRDs just found unfit.
func TestCRDGate_StopSignalWhileWaitingExits(t *testing.T) {
	var delivered chan<- os.Signal
	notify, stop, exit := notifyStopSignals, stopSignals, exitProcess
	t.Cleanup(func() { notifyStopSignals, stopSignals, exitProcess = notify, stop, exit })
	ready := make(chan struct{})
	notifyStopSignals = func(signals chan<- os.Signal) { delivered = signals; close(ready) }
	stopSignals = func(chan<- os.Signal) {}
	var exitCode atomic.Int32
	exitCode.Store(-1)
	exitProcess = func(code int) { exitCode.Store(int32(code)) }

	gate := &crdGate{client: gateClient("1"), schemas: []hubcrds.Schema{gateSchema}, log: quietLogger(t)}
	done := make(chan struct{})
	go func() { defer close(done); gate.WaitAtStart(context.Background()) }()
	<-ready
	delivered <- syscall.SIGTERM
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the wait ignored SIGTERM")
	}
	if exitCode.Load() != 0 {
		t.Fatalf("exit code = %d, want the process ended with 0", exitCode.Load())
	}
	if gate.Passed() {
		t.Fatal("the gate latched without fitting CRDs")
	}
}
