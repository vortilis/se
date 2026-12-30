// check.go reads a CRD and decides whether this hub may write its objects: its
// schema revision is at least the one this hub needs, or — without the
// annotation — its storage schema holds every property path this hub knows.
// WaitCompatible holds a component at its start until that is true, and
// Monitor keeps checking afterwards, logging only: a component that once
// served keeps serving, so one edit of a shared CRD never takes every hub of
// the cluster down at once.
package hubcrds

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// RevisionAnnotation holds a CRD's schema revision.
const RevisionAnnotation = "vortilis.com/schema-revision"

// Retry is how often a waiting component checks again; MonitorInterval how
// often a serving one does.
const (
	Retry           = 30 * time.Second
	MonitorInterval = 5 * time.Minute
)

var crdResource = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}

// IncompatibleError says a CRD is missing or older than this hub.
type IncompatibleError struct {
	Name     string
	Required int
	// Found is the CRD's revision; -1 without the annotation.
	Found   int
	Missing []string
	Absent  bool
}

func (e *IncompatibleError) Error() string {
	switch {
	case e.Absent:
		return fmt.Sprintf("CRD %s is not installed: install it with the hub chart or with vorpilot-crds", e.Name)
	case e.Found >= 0:
		return fmt.Sprintf("CRD %s is at schema revision %d, this hub needs %d: upgrade the release that owns it first (vorpilot-crds, or the hub that installed it)",
			e.Name, e.Found, e.Required)
	default:
		shown := e.Missing
		if len(shown) > 5 {
			shown = shown[:5]
		}
		return fmt.Sprintf("CRD %s has no schema revision and lacks %d field(s) this hub writes (%s): upgrade the release that owns it, or install vorpilot-crds with --take-ownership",
			e.Name, len(e.Missing), strings.Join(shown, ", "))
	}
}

// Check returns nil when this hub may write objects of s's CRD, an
// *IncompatibleError when it may not, and any other error when the API could
// not tell.
func Check(ctx context.Context, client dynamic.Interface, s Schema) error {
	crd, err := client.Resource(crdResource).Get(ctx, s.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return &IncompatibleError{Name: s.Name, Required: s.Revision, Found: -1, Absent: true}
	}
	if err != nil {
		return fmt.Errorf("read CRD %s: %w", s.Name, err)
	}
	if text, ok := crd.GetAnnotations()[RevisionAnnotation]; ok {
		// A malformed value proves nothing: the schema decides.
		if revision, err := strconv.Atoi(strings.TrimSpace(text)); err == nil {
			if revision < s.Revision {
				return &IncompatibleError{Name: s.Name, Required: s.Revision, Found: revision}
			}
			return nil
		}
	}
	present := storagePaths(crd)
	var missing []string
	for _, path := range s.Paths {
		if !present[path] {
			missing = append(missing, path)
		}
	}
	if len(missing) > 0 {
		return &IncompatibleError{Name: s.Name, Required: s.Revision, Found: -1, Missing: missing}
	}
	return nil
}

// CheckAll checks every schema in order and returns the first failure.
func CheckAll(ctx context.Context, client dynamic.Interface, schemas []Schema) error {
	for _, s := range schemas {
		if err := Check(ctx, client, s); err != nil {
			return err
		}
	}
	return nil
}

// storagePaths lists the property paths of the CRD's storage version, in the
// notation of Schema.Paths. A CRD without one yields none.
func storagePaths(crd *unstructured.Unstructured) map[string]bool {
	paths := map[string]bool{}
	versions, _, _ := unstructured.NestedSlice(crd.Object, "spec", "versions")
	for _, item := range versions {
		version, ok := item.(map[string]any)
		if !ok || version["storage"] != true {
			continue
		}
		root, _, _ := unstructured.NestedMap(version, "schema", "openAPIV3Schema")
		walkSchema(root, "", paths)
	}
	return paths
}

func walkSchema(node map[string]any, path string, paths map[string]bool) {
	if node == nil {
		return
	}
	if properties, ok := node["properties"].(map[string]any); ok {
		names := make([]string, 0, len(properties))
		for name := range properties {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			child := name
			if path != "" {
				child = path + "." + name
			}
			paths[child] = true
			next, _ := properties[name].(map[string]any)
			walkSchema(next, child, paths)
		}
	}
	if items, ok := node["items"].(map[string]any); ok {
		paths[path+"[]"] = true
		walkSchema(items, path+"[]", paths)
	}
	if values, ok := node["additionalProperties"].(map[string]any); ok {
		paths[path+"{}"] = true
		walkSchema(values, path+"{}", paths)
	}
}

// WaitCompatible checks the schemas until all pass, logging every failing
// round, and returns nil then; it returns ctx's error once ctx ends.
func WaitCompatible(ctx context.Context, client dynamic.Interface, schemas []Schema, retry time.Duration, logger *logpkg.Logger) error {
	for {
		err := CheckAll(ctx, client, schemas)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"error": err.Error(), "retry": retry.String()}).
			Error("The hub's CRDs are not ready for this version: not serving yet")
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Monitor checks the schemas every interval until ctx ends and logs a
// failure. It never stops what serves: a component past WaitCompatible keeps
// its readiness (see the file comment).
func Monitor(ctx context.Context, client dynamic.Interface, schemas []Schema, interval time.Duration, logger *logpkg.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := CheckAll(ctx, client, schemas); err != nil && ctx.Err() == nil {
				logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"error": err.Error()}).
					Error("The hub's CRDs changed under a running hub: what it writes may be lost until they are upgraded")
			}
		}
	}
}
