// metrics.go is the remote port-forward data plane's own metric:
//
//   - <namespace>_pf_writer_send_seconds — Histogram, one writer Send to the
//     helper. A blocked Send stops every connection of that session from
//     reading its tunnel, so the tail of this histogram is the helper's or the
//     network's slowness, never one slow reader's (per-connection windows).
//
// Registered on the process's metrics registry (app.PortForwardDeps.Metrics)
// while the runtime is built, before any helper attaches; with application
// metrics off nothing is registered and the writer observes nothing.
package remotepf

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// writerSendBuckets cover a healthy Send (milliseconds) up to the default
// writer stall timeout's range (a minute).
var writerSendBuckets = []float64{0.001, 0.005, 0.025, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60}

// RegisterMetrics registers the data plane's metrics under namespace on
// registerer; a nil registerer registers nothing. Call once, before sessions
// are served: attachments take the histogram when they are claimed.
func (m *Manager) RegisterMetrics(registerer prometheus.Registerer, namespace string) error {
	if registerer == nil {
		return nil
	}
	histogram := prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Name:      "pf_writer_send_seconds",
		Help:      "Duration of one remote port-forward writer Send to the helper, in seconds.",
		Buckets:   writerSendBuckets,
	})
	if err := registerer.Register(histogram); err != nil {
		return fmt.Errorf("register remote port-forward metrics: %w", err)
	}
	m.writerSend = histogram
	return nil
}
