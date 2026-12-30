// identity_test.go verifies whom the gateway's two tunnel listeners take: on
// Scout's port the registry client alone — whoever gets in there reaches the
// API of every cluster with an agent; on the agents' port an identity that is
// current, for as long as its certificate is.
package agenttunnel_test

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel/agenttunneltest"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

func TestTunnel_ScoutsPortTakesOnlyTheRegistryClient(t *testing.T) {
	h := newHarness(t)
	// Scout gets as far as "no agent is connected"; nobody else does.
	if _, err := h.scoutDial(context.Background(), time.Second); tunnelwire.ReasonOf(err) != tunnelwire.ReasonNoAgent {
		t.Fatalf("Scout's dial = %v, want no agent", err)
	}
	another := h.GatewayCA.Issue("spiffe://vortilis.com/scout/another-client", "",
		time.Now().Add(-time.Minute), time.Now().Add(time.Hour), x509.ExtKeyUsageClientAuth)
	for name, cert := range map[string]agenttunneltest.Issued{
		"no certificate":               {},
		"an agent's certificate":       h.agentCert,
		"another client of Scout's CA": another,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := h.scoutDialAs(ctx, cert, time.Second)
		cancel()
		if status.Code(err) != codes.Unavailable || tunnelwire.ReasonOf(err) != "" {
			t.Errorf("%s: %v, want the connection refused", name, err)
		}
	}
}

func TestTunnel_AdmitsOnlyACurrentIdentity(t *testing.T) {
	h := newHarness(t)
	refused := func(why string) {
		t.Helper()
		if _, err := h.dialAgent(h.agentCert, "instance-1"); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("%s: %v, want Unauthenticated", why, err)
		}
	}
	h.Store.SetRouteHost("r-2.vorp-agent.svc.cluster.local")
	refused("a certificate of the cluster's former address")
	h.Store.SetRouteHost(agenttunneltest.RouteHost)

	h.Store.SetExpiry(time.Now().Add(-time.Second))
	refused("an expired identity")
	h.Store.SetExpiry(time.Now().Add(time.Hour))

	if _, err := h.dialAgent(h.agentCert, "instance-1"); err != nil {
		t.Fatalf("the current identity: %v", err)
	}
}

// TLS looks at the certificate once: the gateway ends the tunnel itself.
func TestTunnel_EndsWithItsCertificate(t *testing.T) {
	h := newHarness(t)
	agent, err := h.dialAgent(h.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(3*time.Second)), "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() {
		for {
			if _, err := agent.control.Recv(); err != nil {
				ended <- err
				return
			}
		}
	}()
	select {
	case err := <-ended:
		if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "certificate expired") {
			t.Fatalf("the tunnel ended with %v, want the expired certificate", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the tunnel outlived its certificate")
	}
}
