//go:build linux

// tcpopt_linux.go sets both options through setsockopt.
package tcpopt

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func setUserTimeout(raw syscall.RawConn, timeout time.Duration) error {
	return control(raw, func(fd uintptr) error {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(timeout/time.Millisecond)) //nolint:gosec // fd fits an int
	})
}

func setNotSentLowat(raw syscall.RawConn, bytes int) error {
	return control(raw, func(fd uintptr) error {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, bytes) //nolint:gosec // fd fits an int
	})
}
