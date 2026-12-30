//go:build darwin

// read_darwin_test.go: macOS has no TCP_USER_TIMEOUT.
package tcpopt

import (
	"syscall"
	"time"
)

const userTimeoutSupported = false

func userTimeout(syscall.RawConn) (time.Duration, error) { return 0, nil }
