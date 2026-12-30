// registry_identity_test.go verifies the registry listener's handshake: a
// certificate of the right CA is not enough, it must carry the one allowed URI.
// An organization's own CA issues many client certificates.
package gatewayserver

import (
	"crypto/tls"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
)

func TestRegistryServerTLSConfig_TakesOnlyTheAllowedClient(t *testing.T) {
	directory := t.TempDir()
	cfg := *agentconfig.DefaultGatewayConfig()
	cfg.TLSCertFile = filepath.Join(directory, "tls.crt")
	cfg.TLSKeyFile = filepath.Join(directory, "tls.key")
	cfg.ClientCAFile = filepath.Join(directory, "ca.crt")
	pki := newRegistryTestPKI(t, "registry") // its client carries .../scout/registry-client
	writeRegistryTestServerMaterial(t, cfg.TLSCertFile, cfg.TLSKeyFile, cfg.ClientCAFile, pki)

	for name, tc := range map[string]struct {
		allowedURI  string
		certificate bool
		refusal     string // empty: taken
	}{
		"the allowed client":           {"spiffe://vortilis.com/scout/registry-client", true, ""},
		"another client of the CA":     {"spiffe://vortilis.com/scout/another-client", true, "registry client"},
		"a client with no certificate": {"spiffe://vortilis.com/scout/registry-client", false, "didn't provide a certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			allowed := cfg
			allowed.AllowedClientURI = tc.allowedURI
			server, err := registryServerTLSConfig(allowed)
			if err != nil {
				t.Fatal(err)
			}
			listener, err := tls.Listen("tcp", "127.0.0.1:0", server)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			handshake := make(chan error, 1)
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					handshake <- err
					return
				}
				defer func() { _ = connection.Close() }()
				_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
				handshake <- connection.(*tls.Conn).Handshake()
			}()

			client := pki.clientConfig()
			if !tc.certificate {
				client.Certificates = nil
			}
			// In TLS 1.3 the client may be done before the server refuses it:
			// the server's answer is what counts.
			if connection, err := tls.Dial("tcp", listener.Addr().String(), client); err == nil {
				defer func() { _ = connection.Close() }()
			}
			err = <-handshake
			switch {
			case tc.refusal == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.refusal != "" && (err == nil || !strings.Contains(err.Error(), tc.refusal)):
				t.Fatalf("handshake = %v, want a refusal with %q", err, tc.refusal)
			}
		})
	}
}
