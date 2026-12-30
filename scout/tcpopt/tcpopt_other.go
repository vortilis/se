//go:build !linux && !darwin

// tcpopt_other.go: neither option on other platforms.
package tcpopt

import (
	"syscall"
	"time"
)

func setUserTimeout(syscall.RawConn, time.Duration) error { return nil }

func setNotSentLowat(syscall.RawConn, int) error { return nil }
