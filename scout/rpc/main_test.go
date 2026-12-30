// main_test.go holds the shared helpers of the rpc tests (the core's service
// package keeps its own).
package rpc

import (
	"testing"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// newTestLogger returns a quiet logger closed with the test.
func newTestLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelWarn, Format: "text", Output: "stdout"})
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}
