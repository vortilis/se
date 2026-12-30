// invariant_test.go pins the invariant of the extension point under
// concurrency: an ID the session manager holds as external has a record here
// (live or finalizing), and a live record is published — while registrations,
// user closes, closing by cluster, the reaper and finally Shutdown race.
package remotepf

import (
	"context"
	"sync"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
)

// checkInvariant reads both registries in one Manager.mu section (lock order
// Manager.mu → sm.mu), where no finalization can move a record.
func (m *Manager) checkInvariant(t *testing.T) {
	t.Helper()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.sessions.ListAll() {
		id := s.ID()
		if m.sessions.IsExternal(id) && m.records[id] == nil && m.finalizing[id] == nil {
			t.Errorf("external %s has no record", id)
		}
	}
	for id := range m.records {
		if !m.sessions.IsExternal(id) {
			t.Errorf("live record %s is not published", id)
		}
	}
}

func TestManager_ExternalImpliesRecordUnderConcurrency(t *testing.T) {
	sessions, manager := newTestManager(t, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sessions.Start(ctx, &config.SessionsConfig{
		PfIdleTTL: 20 * time.Millisecond, PfAutoCloseEnabled: true, ReaperInterval: 5 * time.Millisecond,
	}, testLogger(t))
	defer sessions.Stop()

	stop := make(chan struct{})
	var workers sync.WaitGroup
	for w := range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				cluster := []string{"a", "b"}[(w+i)%2]
				pfs := newRemoteSession(t, cluster)
				if err := manager.register(pfs, Registration{NormalizedOwner: "alice@example.test"}); err != nil {
					continue
				}
				if i%3 == 0 {
					manager.Finalize(pfs.ID(), session.FinalizeReasonUserClose)
				}
			}
		}()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(3 * time.Millisecond):
				_ = sessions.CloseSessionsForCluster("a")
			}
		}
	}()
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		manager.checkInvariant(t)
		time.Sleep(time.Millisecond)
	}
	close(stop)
	workers.Wait()
	manager.checkInvariant(t)

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := manager.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	manager.checkInvariant(t)
	for _, s := range sessions.ListAll() {
		if sessions.IsExternal(s.ID()) {
			t.Fatalf("external %s survived Shutdown", s.ID())
		}
	}
}
