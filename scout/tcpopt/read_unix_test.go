//go:build linux || darwin

// read_unix_test.go reads the options back from a socket.
package tcpopt

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func readOption(raw syscall.RawConn, option int) (int, error) {
	var value int
	err := control(raw, func(fd uintptr) error {
		var getErr error
		value, getErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, option) //nolint:gosec // fd fits an int
		return getErr
	})
	return value, err
}

func notSentLowat(raw syscall.RawConn) (int, error) {
	return readOption(raw, unix.TCP_NOTSENT_LOWAT)
}
