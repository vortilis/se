//go:build !linux && !darwin

// read_other_test.go: no options to read on other platforms.
package tcpopt

import (
	"syscall"
	"time"
)

const userTimeoutSupported = false

func userTimeout(syscall.RawConn) (time.Duration, error) { return 0, nil }

func notSentLowat(syscall.RawConn) (int, error) { return 0, nil }
