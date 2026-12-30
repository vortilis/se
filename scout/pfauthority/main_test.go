// main_test.go verifies focused authority tests leave no owned goroutines behind.
package pfauthority

import (
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
