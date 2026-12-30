// metrics_test.go verifies the data plane's metric: without a registerer
// nothing is registered and attachments observe nothing; with one the
// histogram carries the namespace, a second registration is refused, and every
// attachment claimed afterwards observes into it.
package remotepf

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func TestManager_RegisterMetrics(t *testing.T) {
	_, manager := newTestManager(t, pfconfig.Default(), nil, nil)
	if err := manager.RegisterMetrics(nil, "scout"); err != nil || manager.writerSend != nil {
		t.Fatalf("nil registerer: err %v, observer %v", err, manager.writerSend)
	}

	registry := prometheus.NewRegistry()
	if err := manager.RegisterMetrics(registry, "scout"); err != nil {
		t.Fatal(err)
	}
	if err := manager.RegisterMetrics(registry, "scout"); err == nil {
		t.Fatal("a second registration of the same histogram must fail")
	}

	pfs := registerRemote(t, manager, "rc-agent", "alice@example.test")
	attachment, err := manager.Claim(context.Background(), pfs.ID())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { <-manager.Finalize(pfs.ID(), session.FinalizeReasonShutdown).Done })
	if attachment.writerSend == nil {
		t.Fatal("a claimed attachment does not observe the writer histogram")
	}
	attachment.writerSend.Observe(0.01)

	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(families) != 1 || families[0].GetName() != "scout_pf_writer_send_seconds" {
		t.Fatalf("gathered %v", families)
	}
	if count := families[0].GetMetric()[0].GetHistogram().GetSampleCount(); count != 1 {
		t.Fatalf("samples = %d, want 1", count)
	}
}
