// status.go writes the objects' status where kubectl access is off:
// the groups then apply to the hub alone, and the leader
// still has to say whether each object is in force — Applied — or refused —
// Invalid, with why. With kubectl access on, its applier writes the status
// instead (kubeaccess/usergroups_apply.go), adding Waiting for a user without
// kubectl tokens.
//
// Level-triggered like the applier: every object event and a periodic pass
// queue the object, and a status that already says what the object is gets
// no write.
package usergroups

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// StatusWriter writes the objects' status on the leader. Run it with
// RunWhenLeader.
type StatusWriter struct {
	client  dynamic.ResourceInterface
	source  *Source
	resync  time.Duration // the full pass
	timeout time.Duration // one write
	log     *logpkg.Logger
	now     func() time.Time

	mu    sync.Mutex
	queue workqueue.TypedRateLimitingInterface[string] // set while Run works
}

// NewStatusWriter registers with source; call before it runs.
func NewStatusWriter(client dynamic.Interface, source *Source, resync, timeout time.Duration, log *logpkg.Logger) (*StatusWriter, error) {
	if client == nil || source == nil || resync <= 0 || timeout <= 0 {
		return nil, errors.New("the UserGroups status writer needs a client, a source, a resync period and a timeout")
	}
	w := &StatusWriter{client: client.Resource(GVR).Namespace(source.namespace), source: source, resync: resync, timeout: timeout, log: log, now: time.Now}
	source.AddListener(func(name, _ string) { w.add(name) })
	return w, nil
}

// add queues name while Run works; a no-op otherwise (not the leader).
func (w *StatusWriter) add(name string) {
	w.mu.Lock()
	queue := w.queue
	w.mu.Unlock()
	if queue != nil {
		queue.Add(name)
	}
}

// Run writes until ctx ends.
func (w *StatusWriter) Run(ctx context.Context) {
	if !cache.WaitForCacheSync(ctx.Done(), w.source.HasSynced) {
		return
	}
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	w.mu.Lock()
	w.queue = queue
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.queue = nil
		w.mu.Unlock()
		queue.ShutDown()
	}()
	go func() {
		ticker := time.NewTicker(w.resync)
		defer ticker.Stop()
		for {
			for _, name := range w.source.Names() {
				queue.Add(name)
			}
			select {
			case <-ctx.Done():
				queue.ShutDown()
				return
			case <-ticker.C:
			}
		}
	}()
	for w.processNext(ctx, queue) {
	}
}

func (w *StatusWriter) processNext(ctx context.Context, queue workqueue.TypedRateLimitingInterface[string]) bool {
	name, quit := queue.Get()
	if quit {
		return false
	}
	defer queue.Done(name)
	callCtx, cancel := context.WithTimeout(ctx, w.timeout)
	err := w.write(callCtx, name)
	cancel()
	if err == nil {
		queue.Forget(name)
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	if !apierrors.IsConflict(err) && w.log != nil {
		w.log.TypedWarnf(logpkg.LogTypeAuth, "UserGroups: writing the status of %s failed, retrying: %v", name, err)
	}
	queue.AddRateLimited(name)
	return true
}

// write brings name's status to what the object is.
func (w *StatusWriter) write(ctx context.Context, name string) error {
	obj := w.source.Object(name)
	if obj == nil {
		return nil
	}
	ug, invalid := FromObject(obj)
	state, message := StateApplied, ""
	if invalid != "" {
		state, message = StateInvalid, invalid
	}
	if ug.ObservedGeneration == ug.Generation && ug.State == state && ug.Message == message {
		return nil
	}
	status := map[string]any{"observedGeneration": ug.Generation, "state": state, "message": nil}
	if message != "" {
		status["message"] = message
	} else {
		status["appliedAt"] = w.now().UTC().Format(time.RFC3339)
	}
	patch, err := json.Marshal(map[string]any{"status": status})
	if err != nil {
		return err
	}
	if _, err := w.client.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}, "status"); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("patch the status: %w", err)
	}
	if state == StateInvalid && w.log != nil {
		w.log.TypedWarnf(logpkg.LogTypeAuth, "UserGroups %s is refused: %s", name, message)
	}
	return nil
}
