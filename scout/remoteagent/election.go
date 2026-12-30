// election.go decides which replica of an agent installation runs the
// credential writer (writer.go). With a writer Lease configured, replicas
// elect through the chart-owned Lease; a writer that keeps failing releases it
// and sits out one election so another replica can take over. Without a Lease
// name (an older chart that renders one Recreate replica) the process is the
// only writer, as before elections existed. A watchdog turns a missing,
// forbidden, or abandoned Lease, which the runtime cannot create or fix, into
// typed errors instead of raw client-go retries.
package remoteagent

import (
	"context"
	"sync"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// writerSitOut is how many of the other candidates' retry periods a writer
// that stepped down waits before campaigning again.
const writerSitOut = 5

// runWriterElection runs until ctx ends. It returns only after every writer
// tenure and the watchdog it started have stopped.
func (r *runtime) runWriterElection(ctx context.Context) {
	if r.cfg.WriterLeaseName == "" {
		r.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"reason": "no writer Lease configured",
		}).Info("Remote-agent runs as the only credential writer")
		r.writerFor(nil).run(ctx)
		return
	}
	var watchdog sync.WaitGroup
	watchdog.Add(1)
	go func() {
		defer watchdog.Done()
		r.watchWriterLease(ctx)
	}()
	defer watchdog.Wait()
	for ctx.Err() == nil {
		r.runOneElection(ctx)
		if ctx.Err() != nil {
			return
		}
		// Sit out long enough for another candidate, which retries every
		// RetryPeriod, to acquire the released Lease first: five of its tries
		// (10s by default), not longer — with a single replica this is how
		// long nothing is published once the hub is back.
		sitOut := writerSitOut * r.cfg.WriterRetryPeriod
		r.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
			"lease":   r.cfg.WriterLeaseName,
			"sit_out": sitOut.String(),
		}).Warn("Remote-agent released the writer Lease")
		timer := time.NewTimer(sitOut)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// runOneElection campaigns until ctx ends or the writer steps down. Cancelling
// the elector releases the Lease (ReleaseOnCancel). A fresh LeaseManager per
// round keeps no state from the previous tenure.
func (r *runtime) runOneElection(ctx context.Context) {
	stepDown := make(chan struct{}, 1)
	lease := leadership.NewLeaseManager(r.kube, r.namespace, r.cfg.PodName, leadership.LeaseConfig{
		LeaseDuration: r.cfg.WriterLeaseDuration, RenewDeadline: r.cfg.WriterRenewDeadline, RetryPeriod: r.cfg.WriterRetryPeriod,
		LeaseName: r.cfg.WriterLeaseName, DisablePodLabel: true,
	}, r.logger)
	lease.RunWhenLeader("remote-agent-credential-writer", r.writerFor(func() { wake(stepDown) }).run)
	// Waiting on our own channel rather than LeaseManager.Stop keeps shutdown
	// independent of when the Start goroutine gets scheduled.
	electionCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		lease.Start(electionCtx)
	}()
	select {
	case <-ctx.Done():
	case <-stepDown:
	}
	cancel()
	<-done
}

// watchWriterLease reports, at most once per interval, a Lease no replica can
// hold or keep: the runtime has only get/update on the chart-owned object.
func (r *runtime) watchWriterLease(ctx context.Context) {
	ticker := time.NewTicker(4 * r.cfg.WriterLeaseDuration)
	defer ticker.Stop()
	observer := &writerLeaseObserver{leaseDuration: r.cfg.WriterLeaseDuration}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		getCtx, cancel := context.WithTimeout(ctx, r.cfg.RPCTimeout)
		lease, err := r.kube.CoordinationV1().Leases(r.namespace).Get(getCtx, r.cfg.WriterLeaseName, metav1.GetOptions{})
		cancel()
		if ctx.Err() != nil {
			return
		}
		if problem := observer.problem(lease, err, r.now()); problem != "" {
			r.logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{
				"lease": r.cfg.WriterLeaseName, "problem": problem,
			}).Error("Remote-agent has no credential writer: access publication and certificate renewal are stopped")
		}
	}
}

// writerLeaseObserver judges the Lease by when this replica last saw its
// record change, as client-go does, never by comparing the holder's RenewTime
// with the local clock: node clock skew would read as an abandoned Lease, and
// a release (empty holder) during a normal handover is followed by a new
// holder within one retry period.
type writerLeaseObserver struct {
	leaseDuration time.Duration
	seen          bool
	holder        string
	renewTime     time.Time
	changedAt     time.Time
}

// problem returns "" while some replica keeps the Lease moving. A missing or
// forbidden Lease needs the owning Helm release to be upgraded.
func (o *writerLeaseObserver) problem(lease *coordinationv1.Lease, err error, now time.Time) string {
	switch {
	case apierrors.IsNotFound(err):
		return "writer Lease is missing; upgrade the owning vorp-agent release to recreate it"
	case apierrors.IsForbidden(err):
		return "writer Lease is forbidden to the agent ServiceAccount; upgrade the owning vorp-agent release"
	case err != nil:
		return ""
	}
	holder := ""
	if lease.Spec.HolderIdentity != nil {
		holder = *lease.Spec.HolderIdentity
	}
	var renewTime time.Time
	if lease.Spec.RenewTime != nil {
		renewTime = lease.Spec.RenewTime.Time
	}
	if !o.seen || holder != o.holder || !renewTime.Equal(o.renewTime) {
		o.seen, o.holder, o.renewTime, o.changedAt = true, holder, renewTime, now
		return ""
	}
	if now.Sub(o.changedAt) <= 3*o.leaseDuration {
		return ""
	}
	if holder == "" {
		return "no replica holds the writer Lease"
	}
	return "the writer Lease holder stopped renewing it"
}
