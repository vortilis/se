// helpers_test.go holds the doubles this package's tests share: a fake
// multiplexed session (fakeTarget) and Kubernetes connection (testTunnel) for
// the attachment, and real session-manager-backed fixtures for Manager. The
// gRPC stream and HTTP stream doubles live in attachment_test.go.
package remotepf

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/streaming/pkg/httpstream"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// testLogger constructs a quiet logger for unit tests.
func testLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	l, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: "stdout", Component: "remotepf-test"})
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	return l
}

// fakeTarget is the multiplexed session of an attachment under test: it
// opens connections through open and counts them like the session does.
type fakeTarget struct {
	id   string
	open func(context.Context, uint64) (tunnelConn, error)

	mu        sync.Mutex
	localPort int32
	active    atomic.Int32
	total     atomic.Int64
}

var _ target = (*fakeTarget)(nil)

func newFakeTarget(id string) *fakeTarget { return &fakeTarget{id: id} }

func (f *fakeTarget) ID() string { return f.id }

func (f *fakeTarget) SetRemoteLocalPort(port int32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.localPort = port
	return nil
}

func (f *fakeTarget) LocalPort() int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.localPort
}

func (f *fakeTarget) OpenConnection(ctx context.Context, connectionID uint64, _ time.Duration) (tunnelConn, error) {
	if f.open == nil {
		return nil, io.ErrUnexpectedEOF
	}
	return f.open(ctx, connectionID)
}

func (f *fakeTarget) MarkConnectionStarted() { f.active.Add(1); f.total.Add(1) }
func (f *fakeTarget) MarkConnectionEnded()   { f.active.Add(-1) }
func (f *fakeTarget) Logger() *logpkg.Logger { return nil }

// ConnectionStats mirrors session.PortForwardSession.ConnectionStats.
func (f *fakeTarget) ConnectionStats() (int32, int64) { return f.active.Load(), f.total.Load() }

// testTunnel is a Kubernetes connection over test streams with the session's
// close semantics: abort the transport, then reset the streams asynchronously.
type testTunnel struct {
	transport httpstream.Connection
	errStream httpstream.Stream
	data      httpstream.Stream
	closeOnce sync.Once
}

var _ tunnelConn = (*testTunnel)(nil)

func (t *testTunnel) Write(p []byte) (int, error) { return t.data.Write(p) }
func (t *testTunnel) Read(p []byte) (int, error)  { return t.data.Read(p) }
func (t *testTunnel) CloseWrite() error           { return t.data.Close() }
func (t *testTunnel) ErrorStream() io.Reader      { return t.errStream }
func (t *testTunnel) Close() {
	t.closeOnce.Do(func() {
		if t.transport != nil {
			_ = t.transport.Close()
		}
		streams := []httpstream.Stream{t.data, t.errStream}
		go func() {
			for _, stream := range streams {
				if stream != nil {
					_ = stream.Reset()
				}
			}
		}()
	})
}

// newTestTunnel is a tunnel over data with an empty error stream.
func newTestTunnel(data httpstream.Stream) *testTunnel {
	return &testTunnel{transport: newTestHTTPConnection(), errStream: newTestHTTPStream(0), data: data}
}

// newTestManager is a remote port-forward manager installed on a fresh
// session manager.
func newTestManager(t *testing.T, runtime *pfconfig.Config, cache PolicyCache, authority PortForwardAuthority) (*session.SessionManager, *Manager) {
	t.Helper()
	if runtime == nil {
		runtime = pfconfig.Default()
	}
	sessions := session.NewSessionManager()
	manager, err := New(sessions, "pf", *runtime, cache, authority)
	if err != nil {
		t.Fatal(err)
	}
	return sessions, manager
}

// newRemoteSession builds an unstarted remote session to a pod of cluster on
// an unreachable API server; tests that open connections use a fakeTarget.
func newRemoteSession(t *testing.T, cluster string) *session.PortForwardSession {
	t.Helper()
	pfs, err := session.NewPortForwardSession(context.Background(), &session.PortForwardConfig{
		ClusterName: cluster, Namespace: "default", PodName: "pod", PodPort: 80, Mode: session.ModeRemote,
		Clientset: fake.NewClientset(), RestConfig: &rest.Config{Host: "https://kubernetes.invalid"}, Logger: testLogger(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	return pfs
}

// registerRemote publishes a remote session of owner (no lease) and returns it.
func registerRemote(t *testing.T, manager *Manager, cluster, owner string) *session.PortForwardSession {
	t.Helper()
	pfs := newRemoteSession(t, cluster)
	if err := manager.register(pfs, Registration{NormalizedOwner: owner}); err != nil {
		t.Fatal(err)
	}
	return pfs
}

// testRecord returns the live record of id (test access under the manager's lock).
func (m *Manager) testRecord(id string) *record {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.records[id]
}

// finalizingRecord reports whether id is still in the finalizing map.
func (m *Manager) finalizingRecord(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.finalizing[id] != nil
}
