// authority_report_test.go tests when scout-pf writes about the port-forward
// authority: at the first failure, at another reason, once a minute, and when it
// works again.
package hub

import (
	"errors"
	"testing"
	"time"
)

func TestAuthorityReport_WritesChangesAndRemindsOnceAMinute(t *testing.T) {
	now := time.Unix(1000, 0)
	report := newAuthorityReport("the policy feed", nil)
	report.now = func() time.Time { return now }
	certificate, refused := errors.New("certificate signed by unknown authority"), errors.New("connection refused")
	for i, step := range []struct {
		after             time.Duration
		err               error
		failed, recovered bool
	}{
		{0, nil, false, false}, // nothing was wrong
		{0, certificate, true, false},
		{time.Second, certificate, false, false},
		{time.Second, refused, true, false},
		{authorityReportEvery, refused, true, false},
		{time.Second, nil, false, true},
		{time.Second, nil, false, false},
		{time.Second, refused, true, false}, // a new failure, whatever was written before
	} {
		now = now.Add(step.after)
		if failed, recovered := report.due(step.err); failed != step.failed || recovered != step.recovered {
			t.Fatalf("step %d (%v): failed %v, recovered %v; want %v, %v", i, step.err, failed, recovered, step.failed, step.recovered)
		}
	}
}
