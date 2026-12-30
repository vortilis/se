// registry_owner.go keeps one hub per registry namespace. The registry holds
// durable agent state (registrations, enrollment tokens, credential Secrets)
// and nothing in it names a hub: a second hub's gateway on the same namespace
// would list the first hub's agents, accept its tokens and, reconciling access
// credentials against its own agent CA, tombstone the first hub's. So the
// first gateway to start records its hub on the namespace, and any other
// gateway refuses to serve it.
//
// A namespace without the record may already be in use by a gateway that
// predates it: its RoleBinding to the scout-tunnel-gateway ServiceAccount of
// another namespace gives it away, unless that ServiceAccount is gone (the
// hub's namespace was deleted without helm uninstall, which leaves the
// binding behind in the registry namespace).
package registry

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// RegistryOwnerConfigMap records the hub that serves a registry namespace.
	// It carries no Helm or Argo CD tracking labels: no release renders it,
	// and a GitOps prune must not take it.
	RegistryOwnerConfigMap = "vorpilot-registry-owner"
	registryOwnerHubKey    = "hub-namespace"
	// tunnelGatewayServiceAccount is the gateway's ServiceAccount in every hub
	// namespace; the chart binds it to the registry namespace's Role.
	tunnelGatewayServiceAccount = "scout-tunnel-gateway"
	registryOwnerListPage       = 200
)

// ForeignRegistryError says the registry namespace belongs to another hub.
// Object names what showed it, so an operator can tell a live hub from a
// leftover.
type ForeignRegistryError struct {
	RegistryNamespace string
	OwnerNamespace    string
	Object            string
}

func (e *ForeignRegistryError) Error() string {
	// What lets this hub take the registry over on purpose depends on what
	// showed the other hub: its record, or its gateway's binding.
	takeOver := fmt.Sprintf("delete ConfigMap %s/%s", e.RegistryNamespace, RegistryOwnerConfigMap)
	if strings.HasPrefix(e.Object, "RoleBinding ") {
		takeOver = fmt.Sprintf("uninstall the hub in namespace %s, or delete %s", e.OwnerNamespace, e.Object)
	}
	return fmt.Sprintf(
		"registry namespace %s belongs to the hub in namespace %s (%s): set agents.registry.namespace to a namespace of this hub's own, or, when this hub takes the registry over on purpose, %s",
		e.RegistryNamespace, e.OwnerNamespace, e.Object, takeOver,
	)
}

// StaleBinding is a registry RoleBinding of a hub whose ServiceAccount is
// gone; ClaimRegistryNamespace reports it and claims the namespace anyway.
type StaleBinding struct {
	Name             string
	ServiceNamespace string
}

// ClaimRegistryNamespace returns nil when registryNamespace is hubNamespace's
// registry, recording that on first use; a *ForeignRegistryError when it is
// another hub's; any other error when the API could not tell (retry). stale
// receives the leftover bindings it ignored; it may be nil. Safe to call from
// every replica at once: the record is created once, and a replica that
// loses the race reads the winner's.
func ClaimRegistryNamespace(
	ctx context.Context,
	kube kubernetes.Interface,
	registryNamespace, hubNamespace string,
	stale func(StaleBinding),
) error {
	if kube == nil || strings.TrimSpace(registryNamespace) == "" {
		return fmt.Errorf("a Kubernetes client and the registry namespace are required")
	}
	if strings.TrimSpace(hubNamespace) == "" {
		return fmt.Errorf("POD_NAMESPACE is required: the registry namespace records the hub that serves it")
	}
	configMaps := kube.CoreV1().ConfigMaps(registryNamespace)
	owner, err := configMaps.Get(ctx, RegistryOwnerConfigMap, metav1.GetOptions{})
	if err == nil {
		return checkRegistryOwner(owner, registryNamespace, hubNamespace)
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("read the registry owner: %w", err)
	}
	if err := findForeignBinding(ctx, kube, registryNamespace, hubNamespace, stale); err != nil {
		return err
	}
	record := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      RegistryOwnerConfigMap,
			Namespace: registryNamespace,
			Labels:    map[string]string{managedByLabel: managedByValue},
		},
		Data: map[string]string{registryOwnerHubKey: hubNamespace},
	}
	if _, err := configMaps.Create(ctx, record, metav1.CreateOptions{}); err == nil {
		return nil
	} else if !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("record the registry owner: %w", err)
	}
	// Another replica, of this hub or another one, recorded first.
	owner, err = configMaps.Get(ctx, RegistryOwnerConfigMap, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read the registry owner: %w", err)
	}
	return checkRegistryOwner(owner, registryNamespace, hubNamespace)
}

func checkRegistryOwner(owner *corev1.ConfigMap, registryNamespace, hubNamespace string) error {
	recorded := owner.Data[registryOwnerHubKey]
	if recorded == hubNamespace {
		return nil
	}
	if recorded == "" {
		recorded = "(none recorded)"
	}
	return &ForeignRegistryError{
		RegistryNamespace: registryNamespace,
		OwnerNamespace:    recorded,
		Object:            "ConfigMap " + registryNamespace + "/" + RegistryOwnerConfigMap,
	}
}

// findForeignBinding looks for another hub's gateway bound to the registry
// namespace whose ServiceAccount still exists.
func findForeignBinding(
	ctx context.Context,
	kube kubernetes.Interface,
	registryNamespace, hubNamespace string,
	stale func(StaleBinding),
) error {
	bindings := kube.RbacV1().RoleBindings(registryNamespace)
	var continueToken string
	for {
		page, err := bindings.List(ctx, metav1.ListOptions{Limit: registryOwnerListPage, Continue: continueToken})
		if err != nil {
			return fmt.Errorf("list the registry namespace's RoleBindings: %w", err)
		}
		for i := range page.Items {
			binding := &page.Items[i]
			for _, subject := range binding.Subjects {
				if subject.Kind != "ServiceAccount" || subject.Name != tunnelGatewayServiceAccount ||
					subject.Namespace == "" || subject.Namespace == hubNamespace {
					continue
				}
				live, err := serviceAccountExists(ctx, kube, subject.Namespace)
				if err != nil {
					return err
				}
				if live {
					return &ForeignRegistryError{
						RegistryNamespace: registryNamespace,
						OwnerNamespace:    subject.Namespace,
						Object:            "RoleBinding " + registryNamespace + "/" + binding.Name,
					}
				}
				if stale != nil {
					stale(StaleBinding{Name: binding.Name, ServiceNamespace: subject.Namespace})
				}
			}
		}
		continueToken = page.Continue
		if continueToken == "" {
			return nil
		}
	}
}

func serviceAccountExists(ctx context.Context, kube kubernetes.Interface, namespace string) (bool, error) {
	_, err := kube.CoreV1().ServiceAccounts(namespace).Get(ctx, tunnelGatewayServiceAccount, metav1.GetOptions{})
	switch {
	case err == nil:
		return true, nil
	case apierrors.IsNotFound(err):
		return false, nil
	default:
		return false, fmt.Errorf("read ServiceAccount %s/%s: %w", namespace, tunnelGatewayServiceAccount, err)
	}
}
