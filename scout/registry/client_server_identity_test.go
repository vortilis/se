// client_server_identity_test.go verifies whom the registry client trusts.
// Its TLS config turns the standard verification off and verifies the server
// itself, with the CA file as it is now: nothing else stands between Scout and
// a server that hands out addresses, CAs and tokens of clusters.
package registry

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func TestReloadingClientTLSConfig_TrustsOnlyTheRegistrysCertificate(t *testing.T) {
	own, stranger := newRegistryTestPKI(t), newRegistryTestPKI(t)
	clientAsServer := own.serverTLS.Clone()
	// Its CA and its name are right; it is a client's certificate all the same.
	clientPair, err := tls.LoadX509KeyPair(own.clientCertFile, own.clientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	clientAsServer.Certificates = []tls.Certificate{clientPair}

	for name, tc := range map[string]struct {
		server     *tls.Config
		serverName string
		refusal    string // empty: trusted
	}{
		"the registry":                        {own.serverTLS, registryTestServerName, ""},
		"a server of another CA":              {stranger.serverTLS, registryTestServerName, "unknown authority"},
		"a server of the CA under other name": {own.serverTLS, "other.test", "not other.test"},
		"a client certificate of the CA":      {clientAsServer, registryTestServerName, "incompatible key usage"},
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := tls.Listen("tcp", "127.0.0.1:0", tc.server)
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan struct{})
			go func() {
				defer close(served)
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
				_ = connection.(*tls.Conn).Handshake()
				_ = connection.Close()
			}()
			defer func() {
				_ = listener.Close()
				<-served
			}()

			client := ReloadingClientTLSConfig(own.clientCertFile, own.clientKeyFile, own.caFile, tc.serverName)
			connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), client)
			if err == nil {
				_ = connection.Close()
			}
			switch {
			case tc.refusal == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.refusal != "" && (err == nil || !strings.Contains(err.Error(), tc.refusal)):
				t.Fatalf("handshake = %v, want a refusal with %q", err, tc.refusal)
			}
		})
	}
}
