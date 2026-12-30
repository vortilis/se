// Package pftoken manages the JWT tokens of port-forward sessions.
//
// TokenManager issues them (GeneratePortForwardToken, with a session_id claim)
// and checks them (ValidatePortForwardToken, which returns the session_id):
//   - the 256-bit secret is random, made with the TokenManager, so a restart of
//     Scout invalidates every token;
//   - a token serves only the initial handshake of AttachPortForward;
//   - the usual TTL is 5 minutes, enough to start the helper.
//
// Usage:
//
//	// Create a TokenManager (when Scout starts)
//	tm, err := pftoken.NewTokenManager()
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Issue a token for a session
//	token, err := tm.GeneratePortForwardToken("session-abc-123", 5*time.Minute)
//	if err != nil {
//	    return err
//	}
//
//	// Check a token and read its session_id
//	sessionID, err := tm.ValidatePortForwardToken(token)
//	if err != nil {
//	    return err // invalid or expired token
//	}
package pftoken

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TokenManager manages JWT tokens for port-forward sessions
type TokenManager struct {
	secret []byte // Random 256-bit secret, generated on Scout startup
}

// NewTokenManager creates a new TokenManager with random secret
// Secret is generated using crypto/rand (cryptographically secure)
// Returns error if random generation fails
func NewTokenManager() (*TokenManager, error) {
	secret := make([]byte, 32) // 256-bit secret
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("failed to generate random secret: %w", err)
	}

	return &TokenManager{
		secret: secret,
	}, nil
}

// PortForwardClaims contains JWT claims for port-forward token
type PortForwardClaims struct {
	SessionID string `json:"session_id"` // Port-forward session ID
	jwt.RegisteredClaims
}

// GeneratePortForwardToken generates JWT token for port-forward session
//
// Parameters:
//   - sessionID: unique port-forward session identifier
//   - ttl: token time-to-live duration (typically 5 minutes)
//
// Returns:
//   - token string (to be sent to client)
//   - error if token generation fails
//
// Token contains:
//   - session_id claim (which session the token is for)
//   - exp claim (expiration time)
//   - iat claim (issued at time)
//
// Example:
//
//	token, err := tm.GeneratePortForwardToken("abc-123", 5*time.Minute)
func (tm *TokenManager) GeneratePortForwardToken(sessionID string, ttl time.Duration) (string, error) {
	if sessionID == "" {
		return "", fmt.Errorf("session_id cannot be empty")
	}

	if ttl <= 0 {
		return "", fmt.Errorf("ttl must be positive")
	}

	now := time.Now()
	expiresAt := now.Add(ttl)

	// Create claims
	claims := PortForwardClaims{
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}

	// Create token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// Sign token with secret
	tokenString, err := token.SignedString(tm.secret)
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}

	return tokenString, nil
}

// ValidatePortForwardToken validates JWT token and extracts session_id
//
// Parameters:
//   - tokenString: JWT token string to validate
//
// Returns:
//   - sessionID: extracted from token claims
//   - error if token is invalid, expired, or malformed
//
// Validation checks:
//   - Token signature (HMAC-SHA256)
//   - Token expiration (exp claim)
//   - Token structure (must contain session_id)
//
// Example:
//
//	sessionID, err := tm.ValidatePortForwardToken(tokenString)
//	if err != nil {
//	    return fmt.Errorf("invalid token: %w", err)
//	}
func (tm *TokenManager) ValidatePortForwardToken(tokenString string) (string, error) {
	if tokenString == "" {
		return "", fmt.Errorf("token cannot be empty")
	}

	// Parse token
	token, err := jwt.ParseWithClaims(tokenString, &PortForwardClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Verify signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return tm.secret, nil
	})

	if err != nil {
		return "", fmt.Errorf("failed to parse token: %w", err)
	}

	// Extract claims
	claims, ok := token.Claims.(*PortForwardClaims)
	if !ok || !token.Valid {
		return "", fmt.Errorf("invalid token claims")
	}

	// Verify session_id is present
	if claims.SessionID == "" {
		return "", fmt.Errorf("token missing session_id claim")
	}

	return claims.SessionID, nil
}
