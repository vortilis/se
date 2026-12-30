//go:build darwin

// tcpopt_darwin.go: macOS has TCP_NOTSENT_LOWAT but no TCP_USER_TIMEOUT
// (development machines only; the tunnel runs on Linux).
package tcpopt

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func setUserTimeout(syscall.RawConn, time.Duration) error { return nil }

func setNotSentLowat(raw syscall.RawConn, bytes int) error {
	return control(raw, func(fd uintptr) error {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, bytes) //nolint:gosec // fd fits an int
	})
}
