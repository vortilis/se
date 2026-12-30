// client_reason_test.go verifies the gateway status text the agent logs next
// to the code: the removed-installation refusal reaches the spoke
// log verbatim, long or multi-line texts stay one bounded line, and errors
// that are not gRPC statuses log no reason.
package remoteagent

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGRPCReason(t *testing.T) {
	removed := status.Error(codes.FailedPrecondition, "this agent installation was removed; reinstall the agent")
	if got := grpcReason(removed); got != "this agent installation was removed; reinstall the agent" {
		t.Fatalf("removed-installation reason = %q", got)
	}

	multiLine := status.Error(codes.Internal, "first\nsecond"+string(rune(0x2028))+"third")
	if got := grpcReason(multiLine); got != "first second third" {
		t.Fatalf("line breaks kept: %q", got)
	}

	long := grpcReason(status.Error(codes.Internal, strings.Repeat("é", maxLoggedReasonRunes+50)))
	if utf8.RuneCountInString(long) != maxLoggedReasonRunes+1 || !strings.HasSuffix(long, "…") || !utf8.ValidString(long) {
		t.Fatalf("long reason: %d runes", utf8.RuneCountInString(long))
	}

	if got := grpcReason(errors.New("dial tcp: refused")); got != "" {
		t.Fatalf("plain error reason = %q", got)
	}
	if got := grpcReason(nil); got != "" {
		t.Fatalf("nil reason = %q", got)
	}
}
