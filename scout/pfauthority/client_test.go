// client_test.go verifies the authority client: the projected workload token
// is read again for every call, and a reconcile of more sessions than one
// message takes goes in batches that the service answers as one.
package pfauthority

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func TestRotatingTokenCredentials_RereadsProjectedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	credentials := rotatingTokenCredentials{path: path}
	first, err := credentials.GetRequestMetadata(context.Background())
	if err != nil || first["authorization"] != "Bearer first" {
		t.Fatalf("first metadata = %v, %v", first, err)
	}
	if err := os.WriteFile(path, []byte("second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := credentials.GetRequestMetadata(context.Background())
	if err != nil || second["authorization"] != "Bearer second" {
		t.Fatalf("second metadata = %v, %v", second, err)
	}
}

type batchingAuthorityClient struct {
	controlv1.PortForwardAuthorityServiceClient
	testingT       *testing.T
	reconcileCalls int
	touchCalls     int
}

func (c *batchingAuthorityClient) ReconcilePortForwards(_ context.Context, req *controlv1.ReconcilePortForwardsRequest, _ ...grpc.CallOption) (*controlv1.ReconcilePortForwardsResponse, error) {
	if len(req.GetActiveSessions()) > controlBatchSessionLimit {
		c.testingT.Fatalf("reconcile batch size = %d", len(req.GetActiveSessions()))
	}
	c.reconcileCalls++
	response := &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 7, DeploymentAllowed: true}
	for _, active := range req.GetActiveSessions() {
		response.Sessions = append(response.Sessions, &controlv1.ReconcilePortForwardDecision{SessionId: active.GetSessionId(), Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW})
	}
	return response, nil
}

func (c *batchingAuthorityClient) TouchPortForwards(_ context.Context, req *controlv1.TouchPortForwardsRequest, _ ...grpc.CallOption) (*controlv1.TouchPortForwardsResponse, error) {
	if len(req.GetLeases()) > controlBatchSessionLimit {
		c.testingT.Fatalf("touch batch size = %d", len(req.GetLeases()))
	}
	c.touchCalls++
	response := &controlv1.TouchPortForwardsResponse{AuthorityEpoch: "epoch", Sequence: 7}
	for _, lease := range req.GetLeases() {
		response.Leases = append(response.Leases, &controlv1.PortForwardLeaseStatus{SessionId: lease.GetSessionId(), LeaseId: lease.GetLeaseId(), Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW})
	}
	return response, nil
}

func TestClient_ControlBatchesCoverMaximumSupportedSessions(t *testing.T) {
	const maxSupportedSessions = 65536
	transport := &batchingAuthorityClient{testingT: t}
	client := &Client{client: transport, rpcTimeout: time.Second}
	reconcileRequest := &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch", ActiveSessions: make([]*controlv1.ActivePortForward, 0, maxSupportedSessions)}
	touchRequest := &controlv1.TouchPortForwardsRequest{PfInstanceId: "pf", AuthorityEpoch: "epoch", Leases: make([]*controlv1.PortForwardLeaseTouch, 0, maxSupportedSessions)}
	for i := 0; i < maxSupportedSessions; i++ {
		sessionID := strconv.Itoa(i)
		reconcileRequest.ActiveSessions = append(reconcileRequest.ActiveSessions, &controlv1.ActivePortForward{SessionId: sessionID})
		touchRequest.Leases = append(touchRequest.Leases, &controlv1.PortForwardLeaseTouch{SessionId: sessionID, LeaseId: "lease"})
	}
	reconciled, err := client.ReconcilePortForwards(context.Background(), reconcileRequest)
	if err != nil || len(reconciled.GetSessions()) != maxSupportedSessions {
		t.Fatalf("reconcile result sessions=%d err=%v", len(reconciled.GetSessions()), err)
	}
	touched, err := client.TouchPortForwards(context.Background(), touchRequest)
	if err != nil || len(touched.GetLeases()) != maxSupportedSessions {
		t.Fatalf("touch result leases=%d err=%v", len(touched.GetLeases()), err)
	}
	wantCalls := maxSupportedSessions / controlBatchSessionLimit
	if transport.reconcileCalls != wantCalls || transport.touchCalls != wantCalls {
		t.Fatalf("batch calls reconcile=%d touch=%d want=%d", transport.reconcileCalls, transport.touchCalls, wantCalls)
	}
}

type serviceBatchAuthorityClient struct {
	controlv1.PortForwardAuthorityServiceClient
	service       *Service
	ctx           context.Context
	calls         int
	failCall      int
	heartbeatCall int
	afterCall     func(int)
}

func (c *serviceBatchAuthorityClient) ReconcilePortForwards(_ context.Context, req *controlv1.ReconcilePortForwardsRequest, _ ...grpc.CallOption) (*controlv1.ReconcilePortForwardsResponse, error) {
	c.calls++
	if c.failCall == c.calls {
		return nil, fmt.Errorf("injected batch failure")
	}
	response, err := c.service.ReconcilePortForwards(c.ctx, req)
	if err == nil && c.heartbeatCall == c.calls {
		c.service.publishHeartbeat()
	}
	if err == nil && c.afterCall != nil {
		c.afterCall(c.calls)
	}
	return response, err
}

func TestClient_ReconcileBatchesExposePolicyProgressForStreamCatchup(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	service := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch")
	active := admitBatchSessions(t, service, ctx, controlBatchSessionLimit+1)
	transport := &serviceBatchAuthorityClient{service: service, ctx: ctx, afterCall: func(call int) {
		if call == 1 {
			policy.setDeployment(false)
		}
	}}
	client := &Client{client: transport, rpcTimeout: time.Second}
	response, err := client.ReconcilePortForwards(context.Background(), &controlv1.ReconcilePortForwardsRequest{
		PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch", ActiveSessions: active,
	})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetDeploymentAllowed() || response.GetSnapshotSequence() != 2 || len(response.GetSessions()) != len(active) {
		t.Fatalf("progressed response allowed=%v sequence=%d sessions=%d", response.GetDeploymentAllowed(), response.GetSnapshotSequence(), len(response.GetSessions()))
	}
	if response.GetSessions()[0].GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW || response.GetSessions()[len(response.GetSessions())-1].GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY {
		t.Fatalf("batch decisions did not preserve explicit progression: first=%v last=%v", response.GetSessions()[0].GetDecision(), response.GetSessions()[len(response.GetSessions())-1].GetDecision())
	}
}

func admitBatchSessions(t *testing.T, service *Service, ctx context.Context, count int) []*controlv1.ActivePortForward {
	t.Helper()
	active := make([]*controlv1.ActivePortForward, 0, count)
	for i := 0; i < count; i++ {
		id := strconv.Itoa(i)
		admitted, err := service.AdmitPortForward(ctx, admitRequest("pf", "request-"+id, "owner-"+id+"@example.com", "session-"+id))
		if err != nil || admitted.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
			t.Fatalf("admit %d = %#v, %v", i, admitted, err)
		}
		active = append(active, &controlv1.ActivePortForward{
			SessionId: "session-" + id, LeaseId: admitted.GetLease().GetLeaseId(),
			NormalizedOwner: "owner-" + id + "@example.com", OwnerGeneration: admitted.GetLease().GetOwnerGeneration(),
		})
	}
	return active
}

func TestClient_ReconcileBatchesTolerateHeartbeatProgressWithRealService(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	service := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch")
	active := admitBatchSessions(t, service, ctx, controlBatchSessionLimit+1)
	transport := &serviceBatchAuthorityClient{service: service, ctx: ctx, heartbeatCall: 1}
	client := &Client{client: transport, rpcTimeout: time.Second}
	response, err := client.ReconcilePortForwards(context.Background(), &controlv1.ReconcilePortForwardsRequest{
		PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch", ActiveSessions: active,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(response.GetSessions()) != len(active) || response.GetSnapshotSequence() != 2 {
		t.Fatalf("reconcile sessions=%d sequence=%d", len(response.GetSessions()), response.GetSnapshotSequence())
	}
	for i, decision := range response.GetSessions() {
		if decision.GetLeaseId() != active[i].GetLeaseId() {
			t.Fatalf("session %d lease replaced across heartbeat: got %q want %q", i, decision.GetLeaseId(), active[i].GetLeaseId())
		}
	}
}

func TestClient_PartialReconcileRetryReusesRealServiceLeases(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	service := newTestService(t, policy, time.Minute)
	oldCtx := authorityContext("old-epoch")
	active := admitBatchSessions(t, service, oldCtx, controlBatchSessionLimit+1)
	transport := &serviceBatchAuthorityClient{service: service, ctx: authorityContext("new-epoch"), failCall: 2}
	client := &Client{client: transport, rpcTimeout: time.Second}
	request := &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch", ActiveSessions: active}
	_, err := client.ReconcilePortForwards(context.Background(), request)
	var partial *PartialReconcileError
	if !errors.As(err, &partial) || partial.CompletedBatches != 1 {
		t.Fatalf("partial reconcile error = %#v", err)
	}
	firstLeases := make(map[string]string, controlBatchSessionLimit)
	service.mu.Lock()
	for _, item := range active[:controlBatchSessionLimit] {
		lease := service.findSessionLeaseLocked("pf", item.GetSessionId())
		if lease == nil {
			service.mu.Unlock()
			t.Fatalf("partial batch lost session %s", item.GetSessionId())
		}
		firstLeases[item.GetSessionId()] = lease.id
	}
	service.mu.Unlock()

	transport.calls = 0
	transport.failCall = 0
	response, err := client.ReconcilePortForwards(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.GetSessions()) != len(active) {
		t.Fatalf("retry decisions=%d want=%d", len(response.GetSessions()), len(active))
	}
	for _, decision := range response.GetSessions()[:controlBatchSessionLimit] {
		if decision.GetLeaseId() != firstLeases[decision.GetSessionId()] {
			t.Fatalf("retry replaced partial lease for %s: got %q want %q", decision.GetSessionId(), decision.GetLeaseId(), firstLeases[decision.GetSessionId()])
		}
	}
}
