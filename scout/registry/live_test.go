// live_test.go verifies bounded and concurrency-safe replica-local state.
package registry

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestLiveRegistry_BoundsAndRelease(t *testing.T) {
	registry, err := NewLiveRegistry(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	attach := func(clusterID, instanceID string) (*LiveConnectionHandle, error) {
		return registry.Attach(clusterID, instanceID, now)
	}
	a, err := attach("cluster-a", "instance-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := attach("cluster-a", "instance-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attach("cluster-a", "instance-c"); !errors.Is(err, ErrLiveInstanceLimit) {
		t.Fatalf("third instance error = %v", err)
	}
	if _, err := attach("cluster-b", "instance-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := attach("cluster-c", "instance-a"); !errors.Is(err, ErrLiveClusterLimit) {
		t.Fatalf("third cluster error = %v", err)
	}
	a.Close()
	b.Close()
	snapshot := registry.Snapshot()
	if len(snapshot) != 1 || snapshot[0].ClusterID != "cluster-b" {
		t.Fatalf("snapshot after release = %#v", snapshot)
	}
}

func TestLiveRegistry_ConcurrentAttachCountsOneInstance(t *testing.T) {
	registry, err := NewLiveRegistry(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	handles := make(chan *LiveConnectionHandle, 64)
	var workers sync.WaitGroup
	for range 64 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			handle, attachErr := registry.Attach("cluster-a", "instance-a", now)
			if attachErr != nil {
				t.Errorf("Attach() failed: %v", attachErr)
				return
			}
			handles <- handle
		}()
	}
	workers.Wait()
	close(handles)
	snapshot := registry.Snapshot()
	if len(snapshot) != 1 || len(snapshot[0].Connections) != 1 {
		t.Fatalf("snapshot = %#v", snapshot)
	}
	for handle := range handles {
		handle.Close()
	}
	if registry.HasCluster("cluster-a") {
		t.Fatal("the record outlived its handles")
	}
}

func TestLiveRegistry_ExactHandleCannotRemoveReplacement(t *testing.T) {
	registry, err := NewLiveRegistry(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	first, err := registry.Attach("cluster-a", "instance-a", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, err := registry.Attach("cluster-a", "instance-a", time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	if snapshot := registry.Snapshot(); len(snapshot) != 1 || len(snapshot[0].Connections) != 1 {
		t.Fatalf("late first close removed replacement: %#v", snapshot)
	}
	second.Close()
	if snapshot := registry.Snapshot(); len(snapshot) != 0 {
		t.Fatalf("exact replacement close left live state: %#v", snapshot)
	}
}

// While a renewal hands a connection over, the current and the outgoing
// connection of one instance are both attached: either may close first
// without removing the other's record. A handle of a record that
// already went away cannot touch a newer one.
func TestLiveRegistry_CountsTheConnectionsOfAnInstance(t *testing.T) {
	registry, err := NewLiveRegistry(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	outgoing, err := registry.Attach("cluster-a", "instance-a", started)
	if err != nil {
		t.Fatal(err)
	}
	current, err := registry.Attach("cluster-a", "instance-a", started.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := registry.Snapshot()
	if len(snapshot) != 1 || len(snapshot[0].Connections) != 1 || !snapshot[0].Connections[0].ConnectedAt.Equal(started) {
		t.Fatalf("two connections of one instance = %#v", snapshot)
	}
	outgoing.Close()
	outgoing.Close() // idempotent
	if !registry.HasCluster("cluster-a") {
		t.Fatal("the outgoing connection's close removed the current one's record")
	}
	current.Close()
	if registry.HasCluster("cluster-a") {
		t.Fatal("the record outlived its last connection")
	}
	fresh, err := registry.Attach("cluster-a", "instance-a", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	current.Close() // a late close of the previous record
	if !registry.HasCluster("cluster-a") {
		t.Fatal("a late close of an older record removed the newer one")
	}
	fresh.Close()
}
