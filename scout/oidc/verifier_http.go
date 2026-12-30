// verifier_http.go owns bounded discovery and JWKS HTTP request lifecycles.
package oidc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

var (
	errVerifierClosed   = errors.New("OIDC verifier is closed")
	errResponseTooLarge = errors.New("OIDC response exceeds configured limit")
)

// verifierTransport owns every discovery and JWKS request made by a Verifier.
// A request remains active until its response body is closed or reaches EOF.
type verifierTransport struct {
	base             *http.Transport
	timeout          time.Duration
	maxResponseBytes int64

	lifetimeCtx    context.Context
	cancelLifetime context.CancelFunc

	mu     sync.Mutex
	closed bool
	bodies map[*managedResponseBody]struct{}
	wg     sync.WaitGroup
}

func newVerifierTransport(timeout time.Duration, maxResponseBytes int) (*verifierTransport, error) {
	base := http.DefaultTransport.(*http.Transport).Clone()
	rootCAs, err := verifierRootCAs()
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{RootCAs: rootCAs}
	if base.TLSClientConfig != nil {
		tlsConfig = base.TLSClientConfig.Clone()
		tlsConfig.RootCAs = rootCAs
	}
	base.TLSClientConfig = tlsConfig
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	return &verifierTransport{
		base:             base,
		timeout:          timeout,
		maxResponseBytes: int64(maxResponseBytes),
		lifetimeCtx:      lifetimeCtx,
		cancelLifetime:   cancelLifetime,
		bodies:           make(map[*managedResponseBody]struct{}),
	}, nil
}

func verifierRootCAs() (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, errors.New("load OIDC system certificate roots")
	}
	certificateFile := os.Getenv("SSL_CERT_FILE")
	if certificateFile == "" {
		return roots, nil
	}
	certificates, err := os.ReadFile(certificateFile)
	if err != nil || !roots.AppendCertsFromPEM(certificates) {
		return nil, errors.New("load OIDC SSL_CERT_FILE certificate roots")
	}
	return roots, nil
}

func (t *verifierTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	requestCtx, cancelRequest := context.WithTimeout(request.Context(), t.timeout)
	stopLifetime := context.AfterFunc(t.lifetimeCtx, cancelRequest)

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		stopLifetime()
		cancelRequest()
		return nil, errVerifierClosed
	}
	t.wg.Add(1)
	t.mu.Unlock()

	response, err := t.base.RoundTrip(request.Clone(requestCtx))
	if err != nil {
		stopLifetime()
		cancelRequest()
		t.wg.Done()
		return nil, err
	}

	body := &managedResponseBody{
		source:          response.Body,
		remaining:       t.maxResponseBytes,
		cancelRequest:   cancelRequest,
		stopLifetime:    stopLifetime,
		removeFromOwner: t.removeBody,
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = body.Close()
		return nil, errVerifierClosed
	}
	t.bodies[body] = struct{}{}
	t.mu.Unlock()
	stopRequest := context.AfterFunc(requestCtx, func() { _ = body.Close() })
	body.setStopRequest(stopRequest)

	response.Body = body
	return response, nil
}

func (t *verifierTransport) removeBody(body *managedResponseBody) {
	t.mu.Lock()
	delete(t.bodies, body)
	t.mu.Unlock()
	t.wg.Done()
}

func (t *verifierTransport) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	t.cancelLifetime()
	bodies := make([]*managedResponseBody, 0, len(t.bodies))
	for body := range t.bodies {
		bodies = append(bodies, body)
	}
	t.mu.Unlock()

	for _, body := range bodies {
		_ = body.Close()
	}
	t.base.CloseIdleConnections()
	t.wg.Wait()
}

type managedResponseBody struct {
	source    io.ReadCloser
	remaining int64

	cancelRequest   context.CancelFunc
	stopLifetime    func() bool
	removeFromOwner func(*managedResponseBody)

	mu          sync.Mutex
	stopRequest func() bool
	closed      bool
}

func (b *managedResponseBody) setStopRequest(stop func() bool) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		stop()
		return
	}
	b.stopRequest = stop
	b.mu.Unlock()
}

func (b *managedResponseBody) Read(destination []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	remaining := b.remaining
	b.mu.Unlock()

	if remaining == 0 {
		var probe [1]byte
		read, err := b.source.Read(probe[:])
		if read > 0 {
			_ = b.Close()
			return 0, errResponseTooLarge
		}
		if errors.Is(err, io.EOF) {
			_ = b.Close()
		}
		return 0, err
	}

	if int64(len(destination)) > remaining {
		destination = destination[:remaining]
	}
	read, err := b.source.Read(destination)
	b.mu.Lock()
	b.remaining -= int64(read)
	b.mu.Unlock()
	if err != nil {
		_ = b.Close()
	}
	return read, err
}

func (b *managedResponseBody) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	stopRequest := b.stopRequest
	b.mu.Unlock()

	if stopRequest != nil {
		stopRequest()
	}
	b.stopLifetime()
	b.cancelRequest()
	err := b.source.Close()
	b.removeFromOwner(b)
	return err
}
