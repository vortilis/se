//go:build linux

// read_linux_test.go reads TCP_USER_TIMEOUT back.
package tcpopt

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const userTimeoutSupported = true

func userTimeout(raw syscall.RawConn) (time.Duration, error) {
	value, err := readOption(raw, unix.TCP_USER_TIMEOUT)
	return time.Duration(value) * time.Millisecond, err
}
