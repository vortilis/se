// main_test.go keeps the hub's tests off the machine they run on: an App under
// test reads the default kubeconfig and looks whether it runs in a cluster, and
// would find the developer's clusters or the CI's own.
package hub

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	code, err := runIsolated(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolate the hub's tests:", err)
		code = 1
	}
	os.Exit(code)
}

func runIsolated(m *testing.M) (int, error) {
	dir, err := os.MkdirTemp("", "hub-test")
	if err != nil {
		return 1, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	kubeconfig := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		return 1, err
	}
	if err := os.Setenv("KUBECONFIG", kubeconfig); err != nil {
		return 1, err
	}
	for _, name := range []string{"KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT", "POD_NAMESPACE", "POD_NAME"} {
		if err := os.Unsetenv(name); err != nil {
			return 1, err
		}
	}
	return m.Run(), nil
}
