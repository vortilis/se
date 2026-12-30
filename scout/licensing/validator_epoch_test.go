// validator_epoch_test.go — the validator under leader election: RunWhenLeader
// calls its consumer once per leadership epoch and never calls Stop, so the consumer is
// RunEpoch (Start, then Stop). Two epochs in a row must neither panic on a second close of
// the done channel nor skip the second epoch's startup check.
package licensing

import (
	"context"
	"testing"
	"time"
)

func TestValidator_RunEpochTwice(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	provider := &mockOnlineProvider{}
	v, _ := newTestValidator(t, data, provider, 7)

	for epoch := 1; epoch <= 2; epoch++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan any, 1)
		go func() {
			defer func() { done <- recover() }()
			v.RunEpoch(ctx)
		}()
		waitForValidations(t, provider.getValidateCalled, epoch, 2*time.Second)
		cancel()
		select {
		case r := <-done:
			if r != nil {
				t.Fatalf("epoch %d panicked: %v", epoch, r)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("epoch %d did not end", epoch)
		}
	}
}
