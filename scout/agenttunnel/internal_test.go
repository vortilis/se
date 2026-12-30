// internal_test.go pins the gateway's pure decisions: which connection a dial
// takes (current and fit first, the outgoing one as the fallback, never one
// whose agent stops; the fewest streams; budgets), why a dial is refused when
// none fits, and the replica count from DNS, which keeps its last value when a
// lookup fails or comes back empty.
package agenttunnel

import (
	"context"
	"errors"
	"testing"
	"time"

	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

func tableConn(table *connTable, cluster string, outgoing bool) *agentConn {
	ctx, cancel := context.WithCancelCause(context.Background())
	session := &registry.AgentSession{}
	conn := &agentConn{transport: &transport{}, clusterID: cluster, session: session, ctx: ctx, cancel: cancel}
	if outgoing {
		conn.retiring = agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_RENEWAL
	}
	if err := table.add(conn); err != nil {
		panic(err)
	}
	return conn
}

func TestConnTable_ReserveOrder(t *testing.T) {
	table := newConnTable(2, 10, time.Now)
	outgoing := tableConn(table, "rc", true)
	busy := tableConn(table, "rc", false)
	idle := tableConn(table, "rc", false)
	busy.streams = 1
	table.streams = 1
	if conn, _ := table.reserve("rc", nil); conn != idle {
		t.Fatal("the current connection with the fewest streams was not chosen")
	}
	if conn, _ := table.reserve("rc", nil); conn != busy && conn != idle {
		t.Fatal("a current connection with room was passed over")
	}
	// Both current connections at their budget: the outgoing one is next.
	busy.streams, idle.streams = 2, 2
	if conn, _ := table.reserve("rc", nil); conn != outgoing {
		t.Fatal("the outgoing connection is not the fallback")
	}
	outgoing.streams = 2
	if conn, reason := table.reserve("rc", nil); conn != nil || reason != tunnelwire.ReasonStreamLimit {
		t.Fatalf("every connection at its budget = %v, %s", conn, reason)
	}
}

func TestConnTable_RefusalReasons(t *testing.T) {
	table := newConnTable(4, 2, time.Now)
	if _, reason := table.reserve("rc", nil); reason != tunnelwire.ReasonNoAgent {
		t.Fatalf("no connection = %s", reason)
	}
	stopping := tableConn(table, "rc", false)
	table.setRetiring(stopping, agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_SHUTDOWN)
	if _, reason := table.reserve("rc", nil); reason != tunnelwire.ReasonNoAgent {
		t.Fatalf("only a stopping agent = %s", reason)
	}
	// A shutdown notice is final: a later renewal notice does not undo it.
	table.setRetiring(stopping, agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_RENEWAL)
	if !stopping.shuttingDownLocked() {
		t.Fatal("a renewal notice undid the shutdown")
	}
	unfit := tableConn(table, "rc", false)
	table.markUnfit(unfit)
	if _, reason := table.reserve("rc", nil); reason != tunnelwire.ReasonAgentTimeout {
		t.Fatalf("only an unfit connection = %s", reason)
	}
	if recovered := table.acknowledge(unfit, "late"); !recovered {
		t.Fatal("a late ack did not restore fitness")
	}
	if conn, _ := table.reserve("rc", nil); conn != unfit {
		t.Fatal("the recovered connection takes no dial")
	}
	if conn, _ := table.reserve("rc", nil); conn == nil {
		t.Fatal("a second stream within both budgets was refused")
	}
	if _, reason := table.reserve("rc", nil); reason != tunnelwire.ReasonStreamLimit {
		t.Fatalf("the replica budget = %s", reason)
	}
	table.release(unfit)
	if conn, _ := table.reserve("rc", nil); conn == nil {
		t.Fatal("a released stream was not given back")
	}
}

func TestConnTable_IdleSignal(t *testing.T) {
	table := newConnTable(4, 4, time.Now)
	conn := tableConn(table, "rc", false)
	if _, reason := table.reserve("rc", nil); reason != "" {
		t.Fatal(reason)
	}
	active, idle := table.idleSignal()
	if active != 1 {
		t.Fatalf("active = %d", active)
	}
	table.release(conn)
	select {
	case <-idle:
	default:
		t.Fatal("the idle signal did not fire when the last stream ended")
	}
}

func TestReplicaCount_KeepsTheLastAnswer(t *testing.T) {
	changes := 0
	count := newReplicaCount("headless.test:50055", func() { changes++ })
	answers := [][]string{{"10.0.0.1", "10.0.0.2", "10.0.0.2"}, nil, {"10.0.0.1", "10.0.0.2", "10.0.0.3"}}
	failures := []error{nil, errors.New("dns down"), nil}
	call := 0
	count.lookup = func(context.Context, string) ([]string, error) {
		defer func() { call++ }()
		return answers[call], failures[call]
	}
	if count.current() != 1 {
		t.Fatalf("initial count = %d", count.current())
	}
	count.refresh(context.Background())
	if count.current() != 2 || changes != 1 {
		t.Fatalf("after two unique addresses = %d (%d changes)", count.current(), changes)
	}
	count.refresh(context.Background())
	if count.current() != 2 || changes != 1 {
		t.Fatalf("a failed lookup changed the count to %d", count.current())
	}
	count.refresh(context.Background())
	if count.current() != 3 || changes != 2 {
		t.Fatalf("after a scale-up = %d (%d changes)", count.current(), changes)
	}
	if one := newReplicaCount("", nil); one.current() != 1 {
		t.Fatal("without a headless Service the count is not one")
	}
}
