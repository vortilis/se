// introspect_test.go tests the RFC 7662 token introspection client.
package oidc

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIntrospectionClientNilForEmptyURL(t *testing.T) {
	client := NewIntrospectionClient("", 5*time.Second, nil)
	if client != nil {
		t.Fatal("expected nil client for empty URL")
	}
}

func TestIntrospectActiveToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active": true}`))
	}))
	defer srv.Close()

	client := NewIntrospectionClient(srv.URL, 5*time.Second, nil)
	result, err := client.Introspect(context.Background(), "test-token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Active {
		t.Fatal("expected active=true")
	}
}

func TestIntrospectInactiveToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active": false}`))
	}))
	defer srv.Close()

	client := NewIntrospectionClient(srv.URL, 5*time.Second, nil)
	result, err := client.Introspect(context.Background(), "expired-token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Active {
		t.Fatal("expected active=false")
	}
}

func TestIntrospectServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := NewIntrospectionClient(srv.URL, 5*time.Second, nil)
	_, err := client.Introspect(context.Background(), "test-token")
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestIntrospectMalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`not json`))
	}))
	defer srv.Close()

	client := NewIntrospectionClient(srv.URL, 5*time.Second, nil)
	_, err := client.Introspect(context.Background(), "test-token")
	if err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestIntrospectRequestFormat(t *testing.T) {
	var capturedMethod string
	var capturedContentType string
	var capturedBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedContentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		capturedBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active": true}`))
	}))
	defer srv.Close()

	client := NewIntrospectionClient(srv.URL, 5*time.Second, nil)
	_, err := client.Introspect(context.Background(), "my-access-token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if capturedMethod != http.MethodPost {
		t.Errorf("expected POST, got %s", capturedMethod)
	}
	if capturedContentType != "application/x-www-form-urlencoded" {
		t.Errorf("expected application/x-www-form-urlencoded, got %s", capturedContentType)
	}
	if capturedBody != "token=my-access-token" {
		t.Errorf("expected body 'token=my-access-token', got %q", capturedBody)
	}
}

func TestIntrospectNon2xxStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		// Write valid JSON body -- should NOT be parsed because status is non-2xx
		_, _ = w.Write([]byte(`{"active": true}`))
	}))
	defer srv.Close()

	client := NewIntrospectionClient(srv.URL, 5*time.Second, nil)
	_, err := client.Introspect(context.Background(), "test-token")
	if err == nil {
		t.Fatal("expected error for 403 response")
	}
}

func TestIntrospectContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Slow response to ensure context cancellation hits
		time.Sleep(5 * time.Second)
		_, _ = w.Write([]byte(`{"active": true}`))
	}))
	defer srv.Close()

	client := NewIntrospectionClient(srv.URL, 10*time.Second, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	_, err := client.Introspect(ctx, "test-token")
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
}
