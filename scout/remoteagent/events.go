// events.go reports the identity states an administrator of the spoke must see
// without reading logs: the agent's certificate expired, it was renewed after
// expiry, or the hub refused that renewal and the agent needs recovery; and
// that the hub is older than the agent's tunnel protocol (the hub is upgraded
// first, then the agents). They become Kubernetes Events on the agent's own
// Pod, so `kubectl describe pod` and `kubectl get events` show them.
// Best-effort: a failed write is logged at debug level and never affects the
// writer. Each state is reported once per process, not on every retry of an
// outage that may last weeks.
package remoteagent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	eventReasonCertificateExpired = "AgentCertificateExpired"
	eventReasonRenewedAfterExpiry = "AgentCertificateRenewedAfterExpiry"
	eventReasonRecoveryRequired   = "AgentRecoveryRequired"
	eventReasonTunnelUnsupported  = "AgentTunnelProtocolUnsupported"
)

// identityEvents is shared by the tenures of one process, so a Lease handover
// does not repeat what was already reported. A nil value reports nothing.
// Writes are synchronous on the writer's path, each bounded by timeout (the
// agent's RPC timeout); they happen only on state transitions.
type identityEvents struct {
	kube      kubernetes.Interface
	namespace string
	podName   string
	now       func() time.Time
	timeout   time.Duration
	logger    *logpkg.Logger

	mu sync.Mutex
	// expired: CertificateExpires of the identity already reported expired.
	expired time.Time
	// refusal: the gateway's reason already reported as needing recovery.
	refusal string
	// tunnelUnsupportedReported: the hub's lack of the tunnel protocol was
	// reported; a welcome clears it.
	tunnelUnsupportedReported bool
}

// newIdentityEvents keeps the warning lines even without a Pod name (an older
// chart): only the Events need an object to attach to.
func newIdentityEvents(kube kubernetes.Interface, namespace, podName string, now func() time.Time, timeout time.Duration, logger *logpkg.Logger) *identityEvents {
	return &identityEvents{kube: kube, namespace: namespace, podName: podName, now: now, timeout: timeout, logger: logger}
}

// certificateExpired reports an identity whose certificate expired, once.
func (e *identityEvents) certificateExpired(ctx context.Context, current identity) {
	if e == nil {
		return
	}
	e.mu.Lock()
	report := !current.CertificateExpires.Equal(e.expired)
	e.expired = current.CertificateExpires
	e.mu.Unlock()
	if report {
		// No promise here: the hub may have the renewal after expiry off, be
		// older, or refuse; that answer comes as AgentRecoveryRequired.
		e.emit(ctx, corev1.EventTypeWarning, eventReasonCertificateExpired, fmt.Sprintf(
			"The agent certificate expired at %s. The agent asks the hub to renew it whenever it reaches the hub.",
			current.CertificateExpires.UTC().Format(time.RFC3339)))
	}
}

// renewedAfterExpiry reports a successful renewal after expiry and clears the
// remembered states, so a later expiry or refusal is reported again.
func (e *identityEvents) renewedAfterExpiry(ctx context.Context, previous identity) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.expired, e.refusal = time.Time{}, ""
	e.mu.Unlock()
	e.emit(ctx, corev1.EventTypeNormal, eventReasonRenewedAfterExpiry, fmt.Sprintf(
		"The agent certificate, expired for %s, was renewed; the agent reconnects to the hub.",
		e.now().Sub(previous.CertificateExpires).Truncate(time.Second)))
}

// recoveryRequired reports the hub's refusal of the renewal after expiry, once
// per reason, as a warning line and an Event.
func (e *identityEvents) recoveryRequired(ctx context.Context, cause error) {
	if e == nil {
		return
	}
	reason := grpcDescription(cause)
	if reason == "" {
		reason = grpcStatus(cause)
	}
	e.mu.Lock()
	report := reason != e.refusal
	e.refusal = reason
	e.mu.Unlock()
	if !report {
		return
	}
	e.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"grpc_status": grpcStatus(cause), "reason": reason,
	}).Warn("Remote-agent identity needs recovery: the hub refused to renew the expired certificate")
	e.emit(ctx, corev1.EventTypeWarning, eventReasonRecoveryRequired, fmt.Sprintf(
		"The hub refused to renew the expired agent certificate: %s. Unless the hub's reason says the agent renews later on its own, recover it from the hub (Admins area → Cluster agents; revoke it first if Recover is not offered).", reason))
}

// tunnelUnsupported reports, once until a gateway welcomes the agent, that the
// hub does not know the agent's tunnel protocol: it runs an older version, and
// the agent stays unreachable — and its rollout unready — until the hub is
// upgraded.
func (e *identityEvents) tunnelUnsupported(ctx context.Context) {
	if e == nil {
		return
	}
	e.mu.Lock()
	report := !e.tunnelUnsupportedReported
	e.tunnelUnsupportedReported = true
	e.mu.Unlock()
	if !report {
		return
	}
	e.logger.TypedWarn(logpkg.LogTypeSystem, "The hub does not support this agent's tunnel protocol: upgrade the hub first, then the agents")
	e.emit(ctx, corev1.EventTypeWarning, eventReasonTunnelUnsupported,
		"The hub does not support this agent's tunnel protocol: it runs an older version. Upgrade the hub first, then the agents; until then the cluster is unreachable from the hub.")
}

// tunnelSupported clears the report above once a gateway welcomed the agent.
func (e *identityEvents) tunnelSupported() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.tunnelUnsupportedReported = false
	e.mu.Unlock()
}

func (e *identityEvents) emit(ctx context.Context, eventType, reason, message string) {
	if e.kube == nil || e.podName == "" || e.namespace == "" {
		return
	}
	at := e.now()
	now := metav1.NewTime(at)
	event := &corev1.Event{
		// Named like client-go's event recorder names them: object, then time.
		ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s.%x", e.podName, at.UnixNano()), Namespace: e.namespace},
		InvolvedObject: corev1.ObjectReference{
			APIVersion: "v1", Kind: "Pod", Name: e.podName, Namespace: e.namespace,
		},
		Type: eventType, Reason: reason, Message: message,
		FirstTimestamp: now, LastTimestamp: now, Count: 1,
		Source: corev1.EventSource{Component: "vorp-agent"},
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.timeout)
	defer cancel()
	if _, err := e.kube.CoreV1().Events(e.namespace).Create(writeCtx, event, metav1.CreateOptions{}); err != nil && !errors.Is(err, context.Canceled) {
		e.logger.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
			"reason": reason, "error": err.Error(),
		}).Debug("Remote-agent could not record an identity Event")
	}
}
