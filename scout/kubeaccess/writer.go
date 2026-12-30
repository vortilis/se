// writer.go is the hub side of kubectl access: issuing and revoking tokens,
// renewing and resetting a user's lease, recording UI activity, and the
// leader's garbage collection. Only the hub's ServiceAccount may create these
// objects; the kube-proxy reads them, patches token status and deletes a token
// its holder revokes (Store.DeleteToken).
//
// Every lease written here is first asked of the hub's rules (LeaseRules), under
// the per-user mutex ResetLease takes too: a reset after the seat was freed can
// not be undone by a renewal that asked before it. LeaseKeeper renews live leases
// only and needs no mutex: ending one changes the resourceVersion it writes at.
//
// Per-user work (issue, renew, reset, GC of the user's grant) is serialized by a
// per-user mutex and counts tokens with a live List, not the cache, so the limit of
// tokens per user holds and GC never removes the grant of a token being
// issued on this replica. Across a leader change the mutex does not help: GC
// re-reads the grant under the lock and deletes it only at the
// resourceVersion it judged empty, after the empty-grant grace; and a renewal
// that finds no grant for a user who still has tokens creates it again.
package kubeaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Writer errors the service maps to gRPC codes.
var (
	// ErrTokenLimit reaches the user as is (Settings, the approve page): issue
	// wraps it with the limit, for Issue and IssueWithSecretHash alike.
	ErrTokenLimit    = errors.New("you already have the maximum number of kubectl tokens")
	ErrTokenNotFound = errors.New("kubectl token not found")
	ErrInvalidLabel  = errors.New("kubectl token label is too long")
	// ErrInvalidTokenRequest: an id or secret hash not in the form tokens use.
	ErrInvalidTokenRequest = errors.New("the kubectl token request is malformed")
	// ErrTokenExists: the id is taken — this request was approved already.
	ErrTokenExists = errors.New("this kubectl token request was approved already")
	// ErrTokenTaken: the id was approved by another user.
	ErrTokenTaken = errors.New("this kubectl token request was approved by another user")
	// ErrNoLeaseToExtend: the user has no unexpired tokens, so no lease to
	// extend; expired ones stay in the admin's list until GC.
	ErrNoLeaseToExtend = errors.New("the user has no kubectl tokens that still work")
)

// WriterOptions parameterize a Writer.
type WriterOptions struct {
	Namespace        string
	MaxTokensPerUser int
	// EmptyGrantGrace is how long a grant without tokens survives GC.
	EmptyGrantGrace time.Duration
	// Rules decide whether a lease may be written (leases.go).
	Rules  LeaseRules
	Logger *logpkg.Logger
}

// Writer mutates tokens and grants. Safe for concurrent use.
type Writer struct {
	opts   WriterOptions
	tokens dynamic.ResourceInterface
	grants dynamic.ResourceInterface
	// userGroups is written only in its status, by the leader's applier
	// (usergroups_apply.go).
	userGroups dynamic.ResourceInterface
	locks      userLocks
	now        func() time.Time
}

// NewWriter builds a writer over the hub namespace.
func NewWriter(client dynamic.Interface, opts WriterOptions) (*Writer, error) {
	if client == nil || opts.Namespace == "" || opts.MaxTokensPerUser <= 0 || opts.EmptyGrantGrace <= 0 {
		return nil, fmt.Errorf("kube access writer needs a client, a namespace, a token limit and an empty-grant grace")
	}
	return &Writer{
		opts:       opts,
		tokens:     client.Resource(TokenGVR).Namespace(opts.Namespace),
		grants:     client.Resource(GrantGVR).Namespace(opts.Namespace),
		userGroups: client.Resource(usergroups.GVR).Namespace(opts.Namespace),
		locks:      userLocks{held: map[string]*userLock{}},
		now:        time.Now,
	}, nil
}

// Identity is the verified caller a token is issued for or a lease renewed
// with: the user and the groups of a fresh ID token, and their session hash.
type Identity struct {
	User       string
	Groups     []string
	GroupsHash string
}

// Issue creates a token for identity under the current policy: it ensures and
// renews the user's grant first (so the new token works at once even after an
// expired lease), then creates the token. The secret is returned once and
// never stored.
func (w *Writer) Issue(ctx context.Context, identity Identity, label string, settings visibility.KubectlSettings) (string, Token, error) {
	raw, id, hash, err := NewToken()
	if err != nil {
		return "", Token{}, err
	}
	token, err := w.issue(ctx, identity, id, hash, label, settings)
	if err != nil {
		return "", Token{}, err
	}
	return raw, token, nil
}

// IssueWithSecretHash issues a token whose secret the client generated: only its
// id and hex SHA-256 come in (the one-command setup, approved in the browser);
// the secret itself comes with kubectl's requests, as with any token. An id
// already taken is ErrTokenExists: approving the same request twice must not
// succeed twice.
func (w *Writer) IssueWithSecretHash(ctx context.Context, identity Identity, id, secretHash, label string, settings visibility.KubectlSettings) (Token, error) {
	if !ValidID(id) || !validSecretHash(secretHash) {
		return Token{}, ErrInvalidTokenRequest
	}
	// A repeated approval answers before the limit and the grant renewal: the
	// request is done, and whose it is matters — someone who saw the link may
	// have approved it as themselves.
	existing, err := w.tokens.Get(ctx, tokenNamePrefix+id, metav1.GetOptions{})
	switch {
	case err == nil:
		return Token{}, takenBy(existing, identity.User)
	case !apierrors.IsNotFound(err):
		return Token{}, fmt.Errorf("read kubectl token: %w", err)
	}
	return w.issue(ctx, identity, id, secretHash, label, settings)
}

// takenBy says whose approval holds an id: user's own (ErrTokenExists) or
// somebody else's (ErrTokenTaken).
func takenBy(existing *unstructured.Unstructured, user string) error {
	if token, err := tokenFromObject(existing); err == nil && token.User == user {
		return ErrTokenExists
	}
	return ErrTokenTaken
}

// validSecretHash is 64 lowercase hex digits, the form HashSecret writes.
func validSecretHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	for _, c := range hash {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (w *Writer) issue(ctx context.Context, identity Identity, id, hash, label string, settings visibility.KubectlSettings) (Token, error) {
	if len(label) > MaxLabelLength {
		return Token{}, ErrInvalidLabel
	}
	unlock := w.locks.lock(identity.User)
	defer unlock()

	now := w.now().UTC()
	live, err := w.liveTokens(ctx, identity.User)
	if err != nil {
		return Token{}, err
	}
	if unexpired(live, settings, now) >= w.opts.MaxTokensPerUser {
		return Token{}, fmt.Errorf("%w (%d)", ErrTokenLimit, w.opts.MaxTokensPerUser)
	}
	if err := w.opts.Rules.mayRenew(identity.User); err != nil {
		return Token{}, err
	}
	if err := w.ensureGrant(ctx, identity.User); err != nil {
		return Token{}, err
	}
	if err := w.patchGrantStatus(ctx, identity.User, renewalStatus(identity, settings, now)); err != nil {
		return Token{}, err
	}

	var expiresAt time.Time
	if lifetime := settings.MaxLifetime(); lifetime > 0 {
		expiresAt = now.Add(lifetime)
	}
	created, err := w.tokens.Create(ctx, newTokenObject(w.opts.Namespace, id, identity.User, hash, label, expiresAt), metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		// Approved between the check in IssueWithSecretHash and here: users
		// have locks of their own, so it may have been another one.
		existing, err := w.tokens.Get(ctx, TokenName(id), metav1.GetOptions{})
		if err != nil {
			return Token{}, fmt.Errorf("read kubectl token: %w", err)
		}
		return Token{}, takenBy(existing, identity.User)
	}
	if err != nil {
		return Token{}, fmt.Errorf("create kubectl token: %w", err)
	}
	token, err := tokenFromObject(created)
	if err != nil {
		return Token{}, err
	}
	w.logInfo("kubectl access: issued token %s for %s", id, identity.User)
	return token, nil
}

// unexpired counts the tokens within their absolute lifetime at now.
func unexpired(tokens []Token, settings visibility.KubectlSettings, now time.Time) int {
	count := 0
	for _, token := range tokens {
		if deadline := absoluteDeadline(token, settings); deadline.IsZero() || now.Before(deadline) {
			count++
		}
	}
	return count
}

// Renew renews the grant of identity's user with its fresh groups and reports
// whether a lease was written. A user without tokens has nothing to renew, also
// while their grant is still there (it outlives the last token by the grace of
// GC): "renewed" would promise a kubectl that works. A user with tokens but no
// grant (GC of a previous leader removed it while a token was being issued)
// gets the grant back, so the tokens work again. The error of the rules
// (LeaseRules.MayRenew) is returned as it is.
func (w *Writer) Renew(ctx context.Context, identity Identity, settings visibility.KubectlSettings) (bool, error) {
	unlock := w.locks.lock(identity.User)
	defer unlock()
	if err := w.opts.Rules.mayRenew(identity.User); err != nil {
		return false, err
	}
	now := w.now().UTC()
	tokens, err := w.liveTokens(ctx, identity.User)
	if err != nil || unexpired(tokens, settings, now) == 0 {
		return false, err
	}
	status := renewalStatus(identity, settings, now)
	err = w.patchGrantStatus(ctx, identity.User, status)
	if apierrors.IsNotFound(err) {
		if err := w.ensureGrant(ctx, identity.User); err != nil {
			return false, err
		}
		err = w.patchGrantStatus(ctx, identity.User, status)
	}
	if err != nil {
		return false, err
	}
	w.logRenewed(identity.User, now.Add(settings.Lease()))
	return true, nil
}

// logRenewed says until when user's kubectl tokens work now: without it a
// lease that ran out could not be told from one never renewed.
func (w *Writer) logRenewed(user string, until time.Time) {
	w.logInfo("kubectl access: renewed the lease of %s until %s", user, until.Format(time.RFC3339))
}

// RecordActivity stamps UI activity on user's existing grant.
func (w *Writer) RecordActivity(ctx context.Context, user string) error {
	err := w.patchGrantStatus(ctx, user, map[string]any{"lastActivityAt": formatTime(w.now())})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err == nil && w.opts.Logger != nil {
		w.opts.Logger.TypedDebugf(logpkg.LogTypeAuth, "kubectl access: recorded UI activity of %s", user)
	}
	return err
}

// ResetLease ends user's lease now: kubectl answers "renew" until the user
// opens the UI or the renewal page.
func (w *Writer) ResetLease(ctx context.Context, user string) error {
	unlock := w.locks.lock(user)
	defer unlock()
	err := w.patchGrantStatus(ctx, user, map[string]any{"renewedAt": nil, "leaseExpiresAt": nil})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// Extend gives user's lease the policy's full length from now, keeping the
// group snapshot it has: the admin who extends vouches for those groups (a
// renewal takes fresh ones from a sign-in instead). It returns the new end.
// A user without tokens, or with expired ones only, has no lease to extend
// (ErrNoLeaseToExtend).
func (w *Writer) Extend(ctx context.Context, user string, settings visibility.KubectlSettings) (time.Time, error) {
	unlock := w.locks.lock(user)
	defer unlock()
	now := w.now().UTC()
	tokens, err := w.liveTokens(ctx, user)
	if err != nil {
		return time.Time{}, err
	}
	if unexpired(tokens, settings, now) == 0 {
		return time.Time{}, ErrNoLeaseToExtend
	}
	if err := w.opts.Rules.mayRenew(user); err != nil {
		return time.Time{}, err
	}
	until := now.Add(settings.Lease())
	err = w.patchGrantStatus(ctx, user, map[string]any{"renewedAt": formatTime(now), "leaseExpiresAt": formatTime(until)})
	if apierrors.IsNotFound(err) {
		return time.Time{}, ErrNoLeaseToExtend
	}
	if err != nil {
		return time.Time{}, err
	}
	return until, nil
}

// Revoke deletes token id. A non-empty owner must match the token's user (a
// user revoking their own token); an admin passes "".
func (w *Writer) Revoke(ctx context.Context, id, owner string) error {
	if !ValidID(id) {
		return ErrTokenNotFound
	}
	if owner != "" {
		obj, err := w.tokens.Get(ctx, TokenName(id), metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return ErrTokenNotFound
		}
		if err != nil {
			return fmt.Errorf("read kubectl token: %w", err)
		}
		if token, convErr := tokenFromObject(obj); convErr != nil || token.User != owner {
			return ErrTokenNotFound
		}
	}
	if err := w.tokens.Delete(ctx, TokenName(id), metav1.DeleteOptions{}); err != nil {
		if apierrors.IsNotFound(err) {
			return ErrTokenNotFound
		}
		return fmt.Errorf("delete kubectl token: %w", err)
	}
	w.logInfo("kubectl access: revoked token %s", id)
	return nil
}

// RevokeUser deletes every token of user and reports how many.
func (w *Writer) RevokeUser(ctx context.Context, user string) (int, error) {
	unlock := w.locks.lock(user)
	defer unlock()
	tokens, err := w.liveTokens(ctx, user)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, token := range tokens {
		err := w.tokens.Delete(ctx, TokenName(token.ID), metav1.DeleteOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			return removed, fmt.Errorf("delete kubectl token %s: %w", token.ID, err)
		}
		removed++
	}
	w.logInfo("kubectl access: revoked %d tokens of %s", removed, user)
	return removed, nil
}

// Collect is the leader's GC: it deletes tokens past their absolute lifetime
// or idle expiry under settings (lease expiry is not a reason — the user
// renews), then grants that have had no tokens for longer than the grace. It
// runs before a policy write that loosens an expiry, so a loosened policy
// cannot revive a token that was already dead.
func (w *Writer) Collect(ctx context.Context, settings visibility.KubectlSettings) (tokensRemoved, grantsRemoved int, err error) {
	now := w.now().UTC()
	grants, err := w.listGrants(ctx)
	if err != nil {
		return 0, 0, err
	}
	if tokensRemoved, err = w.collectTokens(ctx, grants, settings, now); err != nil {
		return tokensRemoved, 0, err
	}
	for _, grant := range grants {
		removed, err := w.collectGrant(ctx, grant, now)
		if err != nil {
			return tokensRemoved, grantsRemoved, err
		}
		if removed {
			grantsRemoved++
		}
	}
	if tokensRemoved > 0 || grantsRemoved > 0 {
		w.logInfo("kubectl access: GC removed %d tokens and %d grants", tokensRemoved, grantsRemoved)
	}
	return tokensRemoved, grantsRemoved, nil
}

// collectTokens deletes every token past its absolute lifetime or idle expiry.
func (w *Writer) collectTokens(ctx context.Context, grants []Grant, settings visibility.KubectlSettings, now time.Time) (int, error) {
	tokens, err := w.listTokens(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, err
	}
	grantByUser := make(map[string]*Grant, len(grants))
	for i := range grants {
		grantByUser[grants[i].User] = &grants[i]
	}
	lastUsed := map[string]time.Time{}
	for _, token := range tokens {
		if token.LastUsedAt.After(lastUsed[token.User]) {
			lastUsed[token.User] = token.LastUsedAt
		}
	}
	removed := 0
	for _, token := range tokens {
		verdict := Evaluate(token, grantByUser[token.User], lastUsed[token.User], settings, now)
		if verdict.Reason != ReasonExpired && verdict.Reason != ReasonIdle {
			continue
		}
		if err := w.tokens.Delete(ctx, TokenName(token.ID), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return removed, fmt.Errorf("delete kubectl token %s: %w", token.ID, err)
		}
		removed++
	}
	return removed, nil
}

// collectGrant deletes grant when its user has no token (live List, under the
// user's lock) and it has been idle longer than the grace. The grant is read
// again under the lock and deleted only at that resourceVersion: an issue or
// renewal that touched it meanwhile — on this or a previous leader — keeps it.
func (w *Writer) collectGrant(ctx context.Context, grant Grant, now time.Time) (bool, error) {
	if now.Sub(grantAge(grant)) < w.opts.EmptyGrantGrace {
		return false, nil
	}
	unlock := w.locks.lock(grant.User)
	defer unlock()
	obj, err := w.grants.Get(ctx, GrantName(grant.User), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read kubectl grant: %w", err)
	}
	fresh, err := grantFromObject(obj)
	if err != nil || now.Sub(grantAge(fresh)) < w.opts.EmptyGrantGrace {
		return false, nil
	}
	tokens, err := w.liveTokens(ctx, grant.User)
	if err != nil || len(tokens) > 0 {
		return false, err
	}
	resourceVersion := obj.GetResourceVersion()
	err = w.grants.Delete(ctx, GrantName(grant.User), metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &resourceVersion}})
	switch {
	case err == nil:
		return true, nil
	case apierrors.IsNotFound(err), apierrors.IsConflict(err):
		return false, nil
	default:
		return false, fmt.Errorf("delete kubectl grant: %w", err)
	}
}

// grantAge is the last time a grant was created, renewed or saw activity.
func grantAge(grant Grant) time.Time {
	age := grant.CreatedAt
	for _, at := range []time.Time{grant.RenewedAt, grant.LastActivityAt} {
		if at.After(age) {
			age = at
		}
	}
	return age
}

// renewalStatus is the grant status of a renewal: the fresh groups, the
// lease end under the current lease length, and activity now. It drops the
// marks of an applied UserGroups object: these groups were not
// written at the object's resourceVersion, so the leader applies the object
// again (usergroups_apply.go) and a renewal racing an application never
// leaves stale groups marked as applied. disabled is never touched here.
func renewalStatus(identity Identity, settings visibility.KubectlSettings, now time.Time) map[string]any {
	groups := make([]any, len(identity.Groups))
	for i, group := range identity.Groups {
		groups[i] = group
	}
	return map[string]any{
		"groups":               groups,
		"groupsHash":           identity.GroupsHash,
		"renewedAt":            formatTime(now),
		"leaseExpiresAt":       formatTime(now.Add(settings.Lease())),
		"lastActivityAt":       formatTime(now),
		"userGroupsUID":        nil,
		"userGroupsGeneration": nil,
	}
}

func (w *Writer) ensureGrant(ctx context.Context, user string) error {
	_, err := w.grants.Get(ctx, GrantName(user), metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("read kubectl grant: %w", err)
	}
	if _, err := w.grants.Create(ctx, newGrantObject(w.opts.Namespace, user), metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create kubectl grant: %w", err)
	}
	return nil
}

// patchGrantStatus merge-patches the grant's status subresource; a nil value
// removes the field.
func (w *Writer) patchGrantStatus(ctx context.Context, user string, status map[string]any) error {
	patch, err := json.Marshal(map[string]any{"status": status})
	if err != nil {
		return err
	}
	_, err = w.grants.Patch(ctx, GrantName(user), types.MergePatchType, patch, metav1.PatchOptions{}, "status")
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("update kubectl grant: %w", err)
	}
	return err
}

// liveTokens lists user's tokens from the API, not the cache.
func (w *Writer) liveTokens(ctx context.Context, user string) ([]Token, error) {
	tokens, err := w.listTokens(ctx, metav1.ListOptions{LabelSelector: UserLabel + "=" + UserKey(user)})
	if err != nil {
		return nil, err
	}
	own := tokens[:0]
	for _, token := range tokens {
		if token.User == user {
			own = append(own, token)
		}
	}
	return own, nil
}

func (w *Writer) listTokens(ctx context.Context, options metav1.ListOptions) ([]Token, error) {
	list, err := w.tokens.List(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("list kubectl tokens: %w", err)
	}
	tokens := make([]Token, 0, len(list.Items))
	for i := range list.Items {
		if token, err := tokenFromObject(&list.Items[i]); err == nil {
			tokens = append(tokens, token)
		}
	}
	return tokens, nil
}

func (w *Writer) listGrants(ctx context.Context) ([]Grant, error) {
	list, err := w.grants.List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list kubectl grants: %w", err)
	}
	grants := make([]Grant, 0, len(list.Items))
	for i := range list.Items {
		if grant, err := grantFromObject(&list.Items[i]); err == nil {
			grants = append(grants, grant)
		}
	}
	return grants, nil
}

func (w *Writer) logInfo(format string, args ...any) {
	if w.opts.Logger != nil {
		w.opts.Logger.TypedInfof(logpkg.LogTypeAuth, format, args...)
	}
}

// userLocks is a per-user mutex whose entries live only while held.
type userLocks struct {
	mu   sync.Mutex
	held map[string]*userLock
}

type userLock struct {
	sync.Mutex
	refs int
}

func (l *userLocks) lock(user string) func() {
	l.mu.Lock()
	entry := l.held[user]
	if entry == nil {
		entry = &userLock{}
		l.held[user] = entry
	}
	entry.refs++
	l.mu.Unlock()
	entry.Lock()
	return func() {
		entry.Unlock()
		l.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(l.held, user)
		}
		l.mu.Unlock()
	}
}
