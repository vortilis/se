// main_test.go verifies the visibility tests leave no goroutine behind: Run
// must return on cancel and subscriptions own no goroutines.
package visibility

import (
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
