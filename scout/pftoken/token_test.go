// token_test.go covers port-forward capability tokens: issue, validate,
// expiry, a foreign key and malformed input.
package pftoken

import (
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestNewTokenManager tests TokenManager creation
func TestNewTokenManager(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	if tm == nil {
		t.Fatal("TokenManager is nil")
	}

	if len(tm.secret) != 32 {
		t.Errorf("Expected secret length 32, got %d", len(tm.secret))
	}
}

// TestNewTokenManager_DifferentSecrets tests that each TokenManager has unique secret
func TestNewTokenManager_DifferentSecrets(t *testing.T) {
	tm1, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager 1: %v", err)
	}

	tm2, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager 2: %v", err)
	}

	// Secrets should be different
	if string(tm1.secret) == string(tm2.secret) {
		t.Error("Expected different secrets for different TokenManagers")
	}
}

// TestGeneratePortForwardToken tests token generation
func TestGeneratePortForwardToken(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	sessionID := "test-session-123"
	ttl := 5 * time.Minute

	token, err := tm.GeneratePortForwardToken(sessionID, ttl)
	if err != nil {
		t.Fatalf("GeneratePortForwardToken failed: %v", err)
	}

	if token == "" {
		t.Fatal("Generated token is empty")
	}

	// Token should have 3 parts (header.payload.signature)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Errorf("Expected token with 3 parts, got %d", len(parts))
	}
}

// TestGeneratePortForwardToken_EmptySessionID tests validation of empty session_id
func TestGeneratePortForwardToken_EmptySessionID(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	_, err = tm.GeneratePortForwardToken("", 5*time.Minute)
	if err == nil {
		t.Error("Expected error for empty session_id, got nil")
	}

	if !strings.Contains(err.Error(), "session_id cannot be empty") {
		t.Errorf("Expected error about empty session_id, got: %v", err)
	}
}

// TestGeneratePortForwardToken_InvalidTTL tests validation of invalid TTL
func TestGeneratePortForwardToken_InvalidTTL(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	testCases := []struct {
		name string
		ttl  time.Duration
	}{
		{"zero ttl", 0},
		{"negative ttl", -5 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tm.GeneratePortForwardToken("session-123", tc.ttl)
			if err == nil {
				t.Errorf("Expected error for %s, got nil", tc.name)
			}

			if !strings.Contains(err.Error(), "ttl must be positive") {
				t.Errorf("Expected error about TTL, got: %v", err)
			}
		})
	}
}

// TestValidatePortForwardToken tests successful token validation
func TestValidatePortForwardToken(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	sessionID := "test-session-456"
	ttl := 5 * time.Minute

	// Generate token
	token, err := tm.GeneratePortForwardToken(sessionID, ttl)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// Validate token
	extractedSessionID, err := tm.ValidatePortForwardToken(token)
	if err != nil {
		t.Fatalf("ValidatePortForwardToken failed: %v", err)
	}

	if extractedSessionID != sessionID {
		t.Errorf("Expected session_id %s, got %s", sessionID, extractedSessionID)
	}
}

// TestValidatePortForwardToken_EmptyToken tests validation of empty token
func TestValidatePortForwardToken_EmptyToken(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	_, err = tm.ValidatePortForwardToken("")
	if err == nil {
		t.Error("Expected error for empty token, got nil")
	}

	if !strings.Contains(err.Error(), "token cannot be empty") {
		t.Errorf("Expected error about empty token, got: %v", err)
	}
}

// TestValidatePortForwardToken_InvalidToken tests validation of malformed token
func TestValidatePortForwardToken_InvalidToken(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	invalidTokens := []string{
		"invalid-token",
		"not.a.token",
		"invalid.token.here",
	}

	for _, invalidToken := range invalidTokens {
		_, err := tm.ValidatePortForwardToken(invalidToken)
		if err == nil {
			t.Errorf("Expected error for invalid token %s, got nil", invalidToken)
		}
	}
}

// TestValidatePortForwardToken_ExpiredToken tests validation of expired token
func TestValidatePortForwardToken_ExpiredToken(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	sessionID := "test-session-expired"
	ttl := 1 * time.Millisecond // Very short TTL

	// Generate token
	token, err := tm.GeneratePortForwardToken(sessionID, ttl)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// Wait for token to expire
	time.Sleep(10 * time.Millisecond)

	// Validate expired token
	_, err = tm.ValidatePortForwardToken(token)
	if err == nil {
		t.Error("Expected error for expired token, got nil")
	}

	// Should contain "expired" in error message
	if !strings.Contains(err.Error(), "expired") && !strings.Contains(err.Error(), "invalid") {
		t.Errorf("Expected error about expired token, got: %v", err)
	}
}

// TestValidatePortForwardToken_WrongSecret tests token validation with different secret
func TestValidatePortForwardToken_WrongSecret(t *testing.T) {
	tm1, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager 1: %v", err)
	}

	tm2, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager 2: %v", err)
	}

	sessionID := "test-session-789"
	ttl := 5 * time.Minute

	// Generate token with tm1
	token, err := tm1.GeneratePortForwardToken(sessionID, ttl)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// Try to validate with tm2 (different secret)
	_, err = tm2.ValidatePortForwardToken(token)
	if err == nil {
		t.Error("Expected error for token with wrong secret, got nil")
	}
}

// TestValidatePortForwardToken_MissingSessionID tests token without session_id claim
func TestValidatePortForwardToken_MissingSessionID(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	// Create token without session_id claim
	claims := jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(tm.secret)
	if err != nil {
		t.Fatalf("Failed to sign token: %v", err)
	}

	// Validate token (should fail because of missing session_id)
	_, err = tm.ValidatePortForwardToken(tokenString)
	if err == nil {
		t.Error("Expected error for token without session_id, got nil")
	}
}

// TestGenerateAndValidateMultipleTokens tests generating and validating multiple tokens
func TestGenerateAndValidateMultipleTokens(t *testing.T) {
	tm, err := NewTokenManager()
	if err != nil {
		t.Fatalf("Failed to create TokenManager: %v", err)
	}

	sessions := []string{"session-1", "session-2", "session-3"}
	tokens := make(map[string]string)

	// Generate tokens
	for _, sessionID := range sessions {
		token, err := tm.GeneratePortForwardToken(sessionID, 5*time.Minute)
		if err != nil {
			t.Fatalf("Failed to generate token for %s: %v", sessionID, err)
		}
		tokens[sessionID] = token
	}

	// Validate tokens
	for sessionID, token := range tokens {
		extractedSessionID, err := tm.ValidatePortForwardToken(token)
		if err != nil {
			t.Errorf("Failed to validate token for %s: %v", sessionID, err)
		}

		if extractedSessionID != sessionID {
			t.Errorf("Expected session_id %s, got %s", sessionID, extractedSessionID)
		}
	}
}

// BenchmarkGeneratePortForwardToken benchmarks token generation
func BenchmarkGeneratePortForwardToken(b *testing.B) {
	tm, err := NewTokenManager()
	if err != nil {
		b.Fatalf("Failed to create TokenManager: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = tm.GeneratePortForwardToken("session-123", 5*time.Minute)
	}
}

// BenchmarkValidatePortForwardToken benchmarks token validation
func BenchmarkValidatePortForwardToken(b *testing.B) {
	tm, err := NewTokenManager()
	if err != nil {
		b.Fatalf("Failed to create TokenManager: %v", err)
	}

	token, err := tm.GeneratePortForwardToken("session-123", 5*time.Minute)
	if err != nil {
		b.Fatalf("Failed to generate token: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = tm.ValidatePortForwardToken(token)
	}
}
