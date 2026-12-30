// tcpopt_test.go checks that the options reach the socket, and that a
// connection without a socket is left alone.
package tcpopt

import (
	"net"
	"runtime"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func TestSetUserTimeout_ReachesTheSocket(t *testing.T) {
	_, server := tcpPair(t)
	if err := SetUserTimeout(server, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	if !userTimeoutSupported {
		t.Skipf("TCP_USER_TIMEOUT is Linux only (running on %s)", runtime.GOOS)
	}
	raw, _ := rawConn(server)
	got, err := userTimeout(raw)
	if err != nil || got != 20*time.Second {
		t.Fatalf("TCP_USER_TIMEOUT = %s, %v; want 20s", got, err)
	}
}

func TestSetNotSentLowat_ReachesTheSocket(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("TCP_NOTSENT_LOWAT is not set on %s", runtime.GOOS)
	}
	client, _ := tcpPair(t)
	if err := SetNotSentLowat(client, 128*1024); err != nil {
		t.Fatal(err)
	}
	raw, _ := rawConn(client)
	got, err := notSentLowat(raw)
	if err != nil || got != 128*1024 {
		t.Fatalf("TCP_NOTSENT_LOWAT = %d, %v; want 131072", got, err)
	}
}

func TestOptions_IgnoreConnectionsWithoutSocket(t *testing.T) {
	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	if err := SetUserTimeout(left, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := SetNotSentLowat(left, 1024); err != nil {
		t.Fatal(err)
	}
}
