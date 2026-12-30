//go:build linux

// listener_linux_test.go checks that an accepted socket carries the options
// grpc-go cannot set through the wrapper.
package netlimit

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestListener_SetsSocketOptionsOnAccept(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := NewListener(base, 1, Options{UserTimeout: 20 * time.Second, NotSentLowat: 128 * 1024})
	t.Cleanup(func() { _ = listener.Close() })
	client, err := net.Dial("tcp", base.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accepted.Close() })
	raw, err := accepted.(*limitedConnection).Conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var userTimeout, lowat int
	var getErr error
	if err = raw.Control(func(fd uintptr) {
		if userTimeout, getErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT); getErr != nil {
			return
		}
		lowat, getErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
	}); err != nil || getErr != nil {
		t.Fatal(err, getErr)
	}
	if userTimeout != 20000 || lowat != 128*1024 {
		t.Fatalf("TCP_USER_TIMEOUT = %dms, TCP_NOTSENT_LOWAT = %d; want 20000ms and 131072", userTimeout, lowat)
	}
}
