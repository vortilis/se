// Package netlimit bounds the TCP connections a listener holds at once. The
// private PF authority, registry and agent identity listeners use it, and so
// do the agent tunnel listeners, which a hub may expose straight through a
// cloud LoadBalancer with no proxy limiting connections in front.
//
// The listener is adapted from LimitListener in golang.org/x/net/netutil,
// Copyright 2013 The Go Authors, under the BSD license in NOTICE.
package netlimit

import (
	"net"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/tcpopt"
)

// Options tune every accepted socket.
type Options struct {
	// UserTimeout is set as TCP_USER_TIMEOUT on every accepted connection;
	// pass the gRPC server's keepalive timeout. grpc-go sets it itself only
	// on a *net.TCPConn, which this wrapper hides from it. Zero
	// leaves the socket as is.
	UserTimeout time.Duration
	// NotSentLowat is set as TCP_NOTSENT_LOWAT; zero leaves the socket as is.
	NotSentLowat int
}

type listener struct {
	net.Listener
	options   Options
	permits   chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// NewListener wraps base so that at most limit accepted connections are open
// at once. Accept waits for a slot — the next connection stays in the kernel
// backlog until an accepted one closes — and returns net.ErrClosed once the
// listener is closed. limit must be positive.
func NewListener(base net.Listener, limit int, options Options) net.Listener {
	return &listener{Listener: base, options: options, permits: make(chan struct{}, limit), done: make(chan struct{})}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case l.permits <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	connection, err := l.Listener.Accept()
	if err != nil {
		<-l.permits
		return nil, err
	}
	// Best effort, like grpc-go's own: a socket that refuses an option still
	// serves, only with the kernel defaults.
	_ = tcpopt.SetUserTimeout(connection, l.options.UserTimeout)
	_ = tcpopt.SetNotSentLowat(connection, l.options.NotSentLowat)
	return &limitedConnection{Conn: connection, release: func() { <-l.permits }}, nil
}

func (l *listener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConnection struct {
	net.Conn
	releaseOnce sync.Once
	release     func()
}

func (c *limitedConnection) Close() error {
	err := c.Conn.Close()
	c.releaseOnce.Do(c.release)
	return err
}
