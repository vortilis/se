// attach.go owns the authenticated wire-v2 helper attachment lifecycle.
package remoteportforward

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

// AttachPortForward attaches the vorpf helper to an existing remote session:
// helper → AttachPortForward stream → Scout → Kubernetes port-forward, one
// independent transport per helper connection.
//
// Authentication: the session's capability (a JWT naming the session) in the
// "authorization" metadata. Capability validation happens before record
// lookup; the owner comes only from the manager's record, never from helper
// metadata.
//
// The stream lives until either side closes it; a graceful disconnect is not
// an error.
//
// Error codes:
//   - Unauthenticated: missing/invalid/expired capability
//   - NotFound: session not found
//   - InvalidArgument: session is not a port-forward
//   - FailedPrecondition: session not remote / not active, or already claimed;
//     a second claim of an attached session also ends that session
//   - Unavailable / PermissionDenied: the authority is stale / denies
//   - Aborted: the attachment ended with an error
func (s *Service) AttachPortForward(stream pbv1.SessionService_AttachPortForwardServer) error {
	ctx := stream.Context()
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing metadata")
	}
	tokens := md.Get("authorization")
	if len(tokens) == 0 {
		return status.Error(codes.Unauthenticated, "missing authorization token")
	}
	sessionID, err := s.tokens.ValidatePortForwardToken(tokens[0])
	if err != nil {
		return status.Errorf(codes.Unauthenticated, "invalid token: %v", err)
	}

	sess, err := s.sessions.Find(sessionID)
	if err != nil {
		return status.Errorf(codes.NotFound, "session not found: %s", sessionID)
	}
	if err := checkAttachable(sess); err != nil {
		return err
	}

	attachment, err := s.manager.Claim(ctx, sessionID)
	if err != nil {
		if errors.Is(err, remotepf.ErrAuthorityStale) || errors.Is(err, remotepf.ErrPolicyDenied) {
			if errors.Is(err, remotepf.ErrPolicyDenied) {
				s.manager.Finalize(sessionID, remotepf.FinalizeReasonAuthorityDeny)
			}
			return s.mapAuthorityError(err)
		}
		// The capability works once, and vorpf presents it once: a second holder
		// means that the link leaked, and which of the two is the owner nobody here
		// can tell. The tunnel closes for both, and the owner makes a new one. The
		// price: until the capability expires, whoever has the link can end the
		// session — less than carrying its traffic, which the link allowed anyway.
		if errors.Is(err, remotepf.ErrAlreadyAttached) {
			s.logger.Warnf("Port-forward session %s: its link was presented again while a helper is attached; closing the session", sessionID)
			s.manager.Finalize(sessionID, remotepf.FinalizeReasonLinkReused)
		}
		return status.Errorf(codes.FailedPrecondition, "failed to claim port-forward helper: %v", err)
	}
	// Defer order is load-bearing: finalize first makes the handler return;
	// phase-two observation starts last and never delays this RPC return.
	defer s.manager.ObserveAttachmentReturn(attachment)
	defer s.manager.Finalize(sessionID, remotepf.FinalizeReasonHelperDisconnect)

	if err := attachment.Serve(stream); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			return nil
		}
		return status.Errorf(codes.Aborted, "port-forward attachment ended: %v", err)
	}
	return nil
}

// checkAttachable is the state half of Attach's refusals, in their order: not
// a port-forward (InvalidArgument), then not remote or not active
// (FailedPrecondition).
func checkAttachable(sess session.Session) error {
	pfs, ok := sess.(*session.PortForwardSession)
	if !ok {
		return status.Error(codes.InvalidArgument, "session is not a port-forward session")
	}
	if pfs.Mode() != session.ModeRemote {
		return status.Errorf(codes.FailedPrecondition, "session is not in remote mode (current: %s)", pfs.Mode())
	}
	if !pfs.IsActive() {
		return status.Error(codes.FailedPrecondition, "session is not active")
	}
	return nil
}
