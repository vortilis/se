// registry_owner_test.go verifies that a registry namespace serves one hub:
// the record is claimed once, another hub is refused, and a leftover binding
// of a removed hub does not block.
package registry

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	ownerTestRegistry = "vorp-agent-registry"
	ownerTestHub      = "hub-a"
	ownerTestOther    = "hub-b"
)

// IsForeignRegistry reports whether err says another hub owns the registry.
func IsForeignRegistry(err error) bool {
	var foreign *ForeignRegistryError
	return errors.As(err, &foreign)
}

func ownerRecord(hub string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: RegistryOwnerConfigMap, Namespace: ownerTestRegistry},
		Data:       map[string]string{registryOwnerHubKey: hub},
	}
}

func gatewayBinding(name, hub string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ownerTestRegistry},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: tunnelGatewayServiceAccount, Namespace: hub}},
	}
}

func gatewayServiceAccount(hub string) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: tunnelGatewayServiceAccount, Namespace: hub}}
}

func recordedOwner(t *testing.T, kube *fake.Clientset) string {
	t.Helper()
	record, err := kube.CoreV1().ConfigMaps(ownerTestRegistry).Get(context.Background(), RegistryOwnerConfigMap, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("owner record: %v", err)
	}
	if _, tracked := record.Labels["app.kubernetes.io/instance"]; tracked {
		t.Fatal("the owner record carries a GitOps tracking label")
	}
	return record.Data[registryOwnerHubKey]
}

// An existing single hub upgraded to this version: no record yet, only its
// own binding. It claims the namespace.
func TestClaimRegistryNamespace_FirstStartClaims(t *testing.T) {
	kube := fake.NewClientset(gatewayBinding("own", ownerTestHub), gatewayServiceAccount(ownerTestHub))
	if err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, nil); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if owner := recordedOwner(t, kube); owner != ownerTestHub {
		t.Fatalf("recorded owner = %q", owner)
	}
	// A restart reads its own record.
	if err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, nil); err != nil {
		t.Fatalf("second claim: %v", err)
	}
}

func TestClaimRegistryNamespace_RefusesRecordedOtherHub(t *testing.T) {
	kube := fake.NewClientset(ownerRecord(ownerTestOther))
	err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, nil)
	if !IsForeignRegistry(err) || !strings.Contains(err.Error(), ownerTestOther) || !strings.Contains(err.Error(), "ConfigMap") {
		t.Fatalf("error = %v", err)
	}
}

// A hub from before the record, still installed, shares the namespace: the
// newcomer must not claim it.
func TestClaimRegistryNamespace_RefusesLiveForeignBinding(t *testing.T) {
	kube := fake.NewClientset(gatewayBinding("theirs", ownerTestOther), gatewayServiceAccount(ownerTestOther))
	err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, nil)
	if !IsForeignRegistry(err) || !strings.Contains(err.Error(), "RoleBinding "+ownerTestRegistry+"/theirs") {
		t.Fatalf("error = %v", err)
	}
	// No record to delete here: the advice names the binding.
	if strings.Contains(err.Error(), "delete ConfigMap") || !strings.Contains(err.Error(), "uninstall the hub in namespace "+ownerTestOther) {
		t.Fatalf("advice = %v", err)
	}
	if _, err := kube.CoreV1().ConfigMaps(ownerTestRegistry).Get(context.Background(), RegistryOwnerConfigMap, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a refused gateway recorded itself: %v", err)
	}
}

// The binding of a hub whose namespace was deleted without helm uninstall
// stays behind; it must not block the hub that remains.
func TestClaimRegistryNamespace_IgnoresStaleBinding(t *testing.T) {
	kube := fake.NewClientset(gatewayBinding("gone", ownerTestOther), gatewayBinding("own", ownerTestHub))
	var reported []StaleBinding
	err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, func(binding StaleBinding) {
		reported = append(reported, binding)
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(reported) != 1 || reported[0].Name != "gone" || reported[0].ServiceNamespace != ownerTestOther {
		t.Fatalf("stale bindings = %#v", reported)
	}
	if owner := recordedOwner(t, kube); owner != ownerTestHub {
		t.Fatalf("recorded owner = %q", owner)
	}
}

// raceCreate makes the record appear between the gateway's read and its
// create, as when another replica starts at the same moment.
func raceCreate(kube *fake.Clientset, winner string) {
	kube.PrependReactor("create", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		if err := kube.Tracker().Add(ownerRecord(winner)); err != nil {
			return true, nil, err
		}
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "configmaps"}, RegistryOwnerConfigMap)
	})
}

func TestClaimRegistryNamespace_RaceWithOwnReplica(t *testing.T) {
	kube := fake.NewClientset()
	raceCreate(kube, ownerTestHub)
	if err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, nil); err != nil {
		t.Fatalf("claim: %v", err)
	}
}

func TestClaimRegistryNamespace_RaceWithOtherHub(t *testing.T) {
	kube := fake.NewClientset()
	raceCreate(kube, ownerTestOther)
	if err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, nil); !IsForeignRegistry(err) {
		t.Fatalf("error = %v", err)
	}
}

func TestClaimRegistryNamespace_RequiresHubNamespace(t *testing.T) {
	err := ClaimRegistryNamespace(context.Background(), fake.NewClientset(), ownerTestRegistry, "", nil)
	if err == nil || IsForeignRegistry(err) || !strings.Contains(err.Error(), "POD_NAMESPACE") {
		t.Fatalf("error = %v", err)
	}
}

// An API failure is not a verdict: the caller retries.
func TestClaimRegistryNamespace_APIErrorIsNotForeign(t *testing.T) {
	kube := fake.NewClientset(gatewayBinding("theirs", ownerTestOther))
	kube.PrependReactor("get", "serviceaccounts", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "serviceaccounts"}, tunnelGatewayServiceAccount, nil)
	})
	err := ClaimRegistryNamespace(context.Background(), kube, ownerTestRegistry, ownerTestHub, nil)
	if err == nil || IsForeignRegistry(err) {
		t.Fatalf("error = %v", err)
	}
}
