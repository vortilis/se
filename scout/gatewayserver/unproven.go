// unproven.go bounds what peers without a client certificate take from the agent
// port. The port faces the network, and until the registry has read its token or
// its key such a peer has proven nothing. Every one of its calls reads the
// Kubernetes API through the client that admits, renews and publishes for all
// agents, and a message it announces and never sends stays in memory. So these
// peers share a small part of the port: when it is taken, a new agent waits and
// tries again, and the agents that have a certificate notice nothing.
package gatewayserver

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	// maxStreamsPerConnection bounds the open calls of one connection. An agent
	// has its lifecycle watch and at most a renewal and a publication beside it.
	maxStreamsPerConnection = 8
	// maxUnprovenConnections bounds the open connections without a client
	// certificate at one replica. With maxStreamsPerConnection and the message
	// limit it bounds the memory of messages that were announced and never sent.
	maxUnprovenConnections = 64
	// maxUnprovenCalls bounds the calls of such peers that are answered at once,
	// and with them the places they take in the queue to the Kubernetes API.
	maxUnprovenCalls = 32
	// unprovenCallTimeout ends a call whose caller set no deadline. An agent
	// waits 10 seconds by default.
	unprovenCallTimeout = 15 * time.Second
)

var errTooManyUnprovenConnections = errors.New("too many agent connections without a client certificate")

// hasClientCertificate reports whether the peer of ctx presented a certificate.
// The listener verifies one that is presented, so it is signed by the agent CA.
func hasClientCertificate(ctx context.Context) bool {
	connection, ok := peer.FromContext(ctx)
	return ok && presentedCertificate(connection.AuthInfo)
}

func presentedCertificate(info credentials.AuthInfo) bool {
	tlsInfo, ok := info.(credentials.TLSInfo)
	return ok && len(tlsInfo.State.PeerCertificates) > 0
}

// boundUnprovenCalls answers at most limit calls of peers without a client
// certificate at once, each for at most timeout. An agent repeats a call that is
// refused with ResourceExhausted.
func boundUnprovenCalls(limit int, timeout time.Duration) grpc.UnaryServerInterceptor {
	slots := make(chan struct{}, limit)
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if hasClientCertificate(ctx) {
			return handler(ctx, req)
		}
		select {
		case slots <- struct{}{}:
		default:
			return nil, status.Error(codes.ResourceExhausted, "too many agents enroll at the same time; try again")
		}
		defer func() { <-slots }()
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return handler(ctx, req)
	}
}

// refuseUnprovenStreams refuses a stream before its request is read: only an
// agent with an identity has one to open.
func refuseUnprovenStreams(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if !hasClientCertificate(stream.Context()) {
		return status.Error(codes.Unauthenticated, "agent certificate is not current")
	}
	return handler(srv, stream)
}
