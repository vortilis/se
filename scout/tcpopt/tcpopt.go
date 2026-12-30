// Package tcpopt sets the TCP socket options the agent tunnel relies on, on
// any connection that exposes its socket (syscall.Conn, as *net.TCPConn
// does). A connection without a socket, or an option the platform lacks, is
// left as it is: the options tune behavior, they are not a security bound.
package tcpopt

import (
	"net"
	"syscall"
	"time"
)

// SetUserTimeout sets TCP_USER_TIMEOUT: unacknowledged data older than
// timeout fails the connection instead of waiting out the kernel's
// retransmissions (about 15 minutes). grpc-go sets it from the keepalive
// timeout only on a *net.TCPConn, which a listener wrapper hides.
// Linux only; elsewhere a no-op. Zero leaves the socket as is.
func SetUserTimeout(conn net.Conn, timeout time.Duration) error {
	if timeout <= 0 {
		return nil
	}
	raw, ok := rawConn(conn)
	if !ok {
		return nil
	}
	return setUserTimeout(raw, timeout)
}

// SetNotSentLowat sets TCP_NOTSENT_LOWAT: the socket reports itself writable
// only while less than bytes are queued unsent, so a writer keeps its data in
// HTTP/2 flow control instead of a deep kernel send buffer, and a small frame
// (a dial, a ping) does not wait behind megabytes of queued bulk data. Linux
// and macOS; elsewhere a no-op. Zero leaves the socket as is.
func SetNotSentLowat(conn net.Conn, bytes int) error {
	if bytes <= 0 {
		return nil
	}
	raw, ok := rawConn(conn)
	if !ok {
		return nil
	}
	return setNotSentLowat(raw, bytes)
}

func rawConn(conn net.Conn) (syscall.RawConn, bool) {
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return nil, false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return nil, false
	}
	return raw, true
}

// control runs set on the socket and returns the first error of either.
func control(raw syscall.RawConn, set func(fd uintptr) error) error {
	var setErr error
	if err := raw.Control(func(fd uintptr) { setErr = set(fd) }); err != nil {
		return err
	}
	return setErr
}
