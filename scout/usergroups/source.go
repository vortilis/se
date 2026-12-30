// source.go is the read side of UserGroups: an informer over the objects in
// the hub namespace, run by every hub replica and scout-pf when
// SCOUT_USER_GROUPS_ENABLED is on (the chart grants their ServiceAccounts the
// read only then).
//
// A missing object proves nothing until the cache holds a full list, so
// lookups before that are ErrNotSynced; the hub waits for the sync before it
// serves (hub/usergroups.go). An object under the user's name that does not
// convert is ErrInvalid: it never applies, and the user's groups must not
// fall back to the identity provider's either (fail closed). So is an object
// meant for the user that the lookup by name misses — one under another name,
// or whose spec.user differs from the user's name in case only: the job's
// mistake must not leave the user with the identity provider's groups.
//
// Listeners are told of every event of an object, with its name and
// spec.user: the leader's applier (which also writes the status), the status
// writer, and the hub, which rechecks the open streams of the user the
// object names and of the user its name belongs to against what the source
// says now (hub/usergroups.go) — an event is a hint, the cache the answer, so
// a change undone before the listener runs closes only the streams opened in
// between.
package usergroups

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

// Errors of a lookup.
var (
	// ErrNotSynced: the cache has no full list yet.
	ErrNotSynced = errors.New("the UserGroups cache is not synced yet")
	// ErrInvalid: an object under the user's name exists but is refused.
	ErrInvalid = errors.New("the user's UserGroups object is invalid")
)

// Source reads UserGroups objects. Safe for concurrent use; a nil Source is
// UserGroups turned off: no user has an object.
type Source struct {
	namespace string
	factory   dynamicinformer.DynamicSharedInformerFactory
	informer  cache.SharedIndexInformer

	mu        sync.Mutex
	listeners []func(name, user string)
}

// userIndex indexes the objects by spec.user in lower case: how a lookup
// finds an object meant for a user but not under the user's name.
const userIndex = "user"

// NewSource builds the informer over namespace; Run starts it.
func NewSource(client dynamic.Interface, namespace string) (*Source, error) {
	if client == nil || namespace == "" {
		return nil, fmt.Errorf("the UserGroups source needs a client and a namespace")
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, namespace, nil)
	s := &Source{namespace: namespace, factory: factory, informer: factory.ForResource(GVR).Informer()}
	if err := s.informer.AddIndexers(cache.Indexers{userIndex: indexUser}); err != nil {
		return nil, fmt.Errorf("index user groups: %w", err)
	}
	if _, err := s.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: s.changed,
		UpdateFunc: func(old, obj any) {
			s.changed(obj)
			// spec.user is immutable; a different one is told of too.
			if userOf(objectOf(old)) != userOf(objectOf(obj)) {
				s.changed(old)
			}
		},
		DeleteFunc: s.changed,
	}); err != nil {
		return nil, fmt.Errorf("watch user groups: %w", err)
	}
	return s, nil
}

// indexUser is userIndex's key of an object.
func indexUser(obj any) ([]string, error) {
	if user := userOf(objectOf(obj)); user != "" {
		return []string{strings.ToLower(user)}, nil
	}
	return nil, nil
}

// userOf is an object's spec.user, "" for none.
func userOf(object *unstructured.Unstructured) string {
	if object == nil {
		return ""
	}
	user, _, _ := unstructured.NestedString(object.Object, "spec", "user")
	return user
}

// AddListener registers fn for every event of an object (its name and
// spec.user, which may be empty); call before Run. Calls come from the
// informer goroutine and must not block.
func (s *Source) AddListener(fn func(name, user string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, fn)
}

// Run starts the informer and blocks until ctx ends.
func (s *Source) Run(ctx context.Context) {
	if s == nil {
		return
	}
	s.factory.Start(ctx.Done())
	<-ctx.Done()
	s.factory.Shutdown()
}

// HasSynced reports whether the cache holds a full list; true for a nil
// Source (nothing to wait for).
func (s *Source) HasSynced() bool { return s == nil || s.informer.HasSynced() }

// WaitForSync waits until the cache holds a full list, ctx ends or limit
// passes, and reports whether it synced.
func (s *Source) WaitForSync(ctx context.Context, limit time.Duration) bool {
	if s == nil {
		return true
	}
	waitCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return cache.WaitForCacheSync(waitCtx.Done(), s.informer.HasSynced)
}

// Of is user's object from the cache: nil when the Source is nil or the user
// has none; ErrInvalid (wrapped, naming the object and why) or ErrNotSynced
// as the package says.
func (s *Source) Of(user string) (*UserGroups, error) {
	if s == nil {
		return nil, nil
	}
	if !s.informer.HasSynced() {
		return nil, ErrNotSynced
	}
	if obj := s.Object(Name(user)); obj != nil {
		ug, invalid := FromObject(obj)
		if invalid == "" && ug.User != user {
			invalid = fmt.Sprintf("it is the object of %q", ug.User)
		}
		if invalid != "" {
			return nil, fmt.Errorf("%w: %s: %s", ErrInvalid, ug.Name, invalid)
		}
		return &ug, nil
	}
	// Not under the user's name: an object meant for the user all the same is
	// the job's mistake, not "no object".
	matches, err := s.informer.GetIndexer().ByIndex(userIndex, strings.ToLower(user))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	for _, match := range matches {
		if object := objectOf(match); object != nil {
			return nil, fmt.Errorf("%w: %s: it names %q, and the object of %q must be named %s",
				ErrInvalid, object.GetName(), userOf(object), user, Name(user))
		}
	}
	return nil, nil
}

// GroupsOf is the guard's question: the groups of user's object and true, or
// (nil, false) when the user has none, or Of's errors.
func (s *Source) GroupsOf(user string) ([]string, bool, error) {
	ug, err := s.Of(user)
	if err != nil || ug == nil {
		return nil, false, err
	}
	return append([]string{}, ug.Groups...), true, nil
}

// Object is the object named name from the cache, nil when absent.
func (s *Source) Object(name string) *unstructured.Unstructured {
	if s == nil {
		return nil
	}
	obj, exists, err := s.informer.GetIndexer().GetByKey(s.namespace + "/" + name)
	if err != nil || !exists {
		return nil
	}
	object, _ := obj.(*unstructured.Unstructured)
	return object
}

// Names lists the names of every cached object.
func (s *Source) Names() []string {
	if s == nil {
		return nil
	}
	objects := s.informer.GetIndexer().List()
	names := make([]string, 0, len(objects))
	for _, obj := range objects {
		if object, ok := obj.(*unstructured.Unstructured); ok {
			names = append(names, object.GetName())
		}
	}
	return names
}

// changed tells the listeners about an event.
func (s *Source) changed(obj any) {
	object := objectOf(obj)
	if object == nil {
		return
	}
	user := userOf(object)
	s.mu.Lock()
	listeners := s.listeners
	s.mu.Unlock()
	for _, fn := range listeners {
		fn(object.GetName(), user)
	}
}

// objectOf unwraps an informer object, including a delete tombstone.
func objectOf(obj any) *unstructured.Unstructured {
	switch value := obj.(type) {
	case *unstructured.Unstructured:
		return value
	case cache.DeletedFinalStateUnknown:
		object, _ := value.Obj.(*unstructured.Unstructured)
		return object
	default:
		return nil
	}
}
