// contract_test.go locks the descriptor semantics the data plane depends on
// (wire v2, the sole bidi method) and the authority proto the hub's control
// plane speaks, declared and generated in this repository.
package remotepf

import (
	"context"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func TestGeneratedPackages_ConsumerImportsCompile(t *testing.T) {
	var _ scoutv1.SessionServiceClient
	var _ controlv1.PortForwardAuthorityServiceClient
	var _ PortForwardAuthority = (*FakeAuthorityClient)(nil)
}

func TestFakeAuthorityClient_ReleaseWithoutCallbackIsIdempotent(t *testing.T) {
	client := &FakeAuthorityClient{}
	response, err := client.ReleasePortForward(context.Background(), &controlv1.ReleasePortForwardRequest{})
	if err != nil || response == nil {
		t.Fatalf("nil release callback response=%#v err=%v", response, err)
	}
}

func TestSessionDescriptor_WireV2AndSoleBidiMethod(t *testing.T) {
	service := scoutv1.File_scout_v1_session_proto.Services().ByName("SessionService")
	if service == nil {
		t.Fatal("SessionService descriptor not found")
	}

	var bidi []protoreflect.Name
	for i := 0; i < service.Methods().Len(); i++ {
		method := service.Methods().Get(i)
		if method.IsStreamingClient() && method.IsStreamingServer() {
			bidi = append(bidi, method.Name())
		}
	}
	if len(bidi) != 1 || bidi[0] != "AttachPortForward" {
		t.Fatalf("bidirectional methods = %v, want [AttachPortForward]", bidi)
	}

	// Helpers built before wire v2 send 1; vorpf's snapshot pins both numbers.
	if got := scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V1.Number(); got != 1 {
		t.Fatalf("wire protocol v1 number = %d, want 1", got)
	}
	if got := WireProtocol.Number(); got != 2 {
		t.Fatalf("spoken wire protocol number = %d, want 2", got)
	}
	helloFields := map[protoreflect.Message]map[protoreflect.Name]protoreflect.FieldNumber{
		(&scoutv1.PortForwardClientHello{}).ProtoReflect(): {"protocol_version": 1, "local_port": 2, "connection_window_bytes": 3},
		(&scoutv1.PortForwardServerHello{}).ProtoReflect(): {"accepted_version": 1, "connection_window_bytes": 5},
		(&scoutv1.PortForwardWindow{}).ProtoReflect():      {"consumed_bytes": 1},
	}
	for message, fields := range helloFields {
		for fieldName, fieldNumber := range fields {
			field := message.Descriptor().Fields().ByName(fieldName)
			if field == nil || field.Number() != fieldNumber {
				t.Fatalf("%s.%s = %v, want field %d", message.Descriptor().Name(), fieldName, field, fieldNumber)
			}
		}
	}

	envelope := (&scoutv1.PortForwardData{}).ProtoReflect().Descriptor()
	assertFieldNumbers(t, "PortForwardData", envelope, map[protoreflect.Name]protoreflect.FieldNumber{
		"client_hello": 10, "server_hello": 11, "frame": 12, "terminal_error": 13,
		"payload": 1, "error": 2, "reconnected": 3, "closed": 4,
	})
	frame := (&scoutv1.PortForwardFrame{}).ProtoReflect().Descriptor()
	assertFieldNumbers(t, "PortForwardFrame", frame, map[protoreflect.Name]protoreflect.FieldNumber{
		"open": 10, "data": 11, "half_close": 12, "close": 13, "error": 14, "window": 15,
	})
}

func assertFieldNumbers(t *testing.T, message string, descriptor protoreflect.MessageDescriptor, want map[protoreflect.Name]protoreflect.FieldNumber) {
	t.Helper()
	for fieldName, fieldNumber := range want {
		field := descriptor.Fields().ByName(fieldName)
		if field == nil {
			t.Fatalf("%s.%s descriptor not found", message, fieldName)
		}
		if field.Number() != fieldNumber {
			t.Fatalf("%s.%s number = %d, want %d", message, fieldName, field.Number(), fieldNumber)
		}
	}
}

func TestAuthorityDescriptor_InternalNamespaceImportableGoPath(t *testing.T) {
	file := controlv1.File_scout_control_v1_portforward_authority_proto
	if got := string(file.Package()); got != "scout.internal.v1" {
		t.Fatalf("protobuf package = %q, want scout.internal.v1", got)
	}
	options, ok := file.Options().(*descriptorpb.FileOptions)
	if !ok {
		t.Fatalf("file options type = %T, want *descriptorpb.FileOptions", file.Options())
	}
	if got := options.GetGoPackage(); got != "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1;controlv1" {
		t.Fatalf("go_package = %q", got)
	}
	if got := file.Path(); got != "scout/control/v1/portforward_authority.proto" {
		t.Fatalf("descriptor path = %q", got)
	}

	service := file.Services().ByName("PortForwardAuthorityService")
	if service == nil {
		t.Fatal("PortForwardAuthorityService descriptor not found")
	}
	want := map[protoreflect.Name]bool{
		"AdmitPortForward":       false,
		"ReconcilePortForwards":  false,
		"TouchPortForwards":      false,
		"ReleasePortForward":     false,
		"WatchPortForwardPolicy": true,
	}
	if service.Methods().Len() != len(want) {
		t.Fatalf("authority method count = %d, want %d", service.Methods().Len(), len(want))
	}
	for i := 0; i < service.Methods().Len(); i++ {
		method := service.Methods().Get(i)
		serverStreaming, exists := want[method.Name()]
		if !exists {
			t.Fatalf("unexpected authority method %s", method.Name())
		}
		if method.IsStreamingClient() || method.IsStreamingServer() != serverStreaming {
			t.Fatalf("method %s streaming flags client=%v server=%v", method.Name(), method.IsStreamingClient(), method.IsStreamingServer())
		}
	}

	reconcileDecision := (&controlv1.ReconcilePortForwardDecision{}).ProtoReflect().Descriptor()
	leaseID := reconcileDecision.Fields().ByName("lease_id")
	if leaseID == nil {
		t.Fatal("ReconcilePortForwardDecision.lease_id descriptor not found")
	}
	if leaseID.Number() != 6 {
		t.Fatalf("ReconcilePortForwardDecision.lease_id number = %d, want 6", leaseID.Number())
	}
	if leaseID.Kind() != protoreflect.StringKind {
		t.Fatalf("ReconcilePortForwardDecision.lease_id kind = %s, want string", leaseID.Kind())
	}
}
