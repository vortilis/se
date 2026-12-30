// access_log.go is the hub's part of the core's access log:
// user_hash, a keyed hash of the caller, and the calls left out.
//
// user_hash is HMAC-SHA256 of the lower-cased user id under the installation's
// key, cut to 16 hex digits: stable for one user on every replica and across
// restarts, but no dictionary of e-mail addresses reverses it without the key.
// The key is the file SCOUT_ACCESS_LOG_HASH_KEY_FILE names (the chart mounts
// its Secret there, the same on every replica). Without it the lines carry no
// user_hash, and the hub says so at start.
//
// GetSession is left out: the UI calls it every minute for every open tab.
package hub

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"

	"vortilis.com/vorpilot/internal/config"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/server"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// accessLogKeyFileEnv names the file of the user_hash key.
const accessLogKeyFileEnv = "SCOUT_ACCESS_LOG_HASH_KEY_FILE"

// userHashHexDigits is how much of the HMAC the log keeps: 64 bits, enough to
// tell the users of an installation apart.
const userHashHexDigits = 16

// minAccessLogKeyBytes refuses a key too short to be secret.
const minAccessLogKeyBytes = 16

// getSessionMethod is the per-minute session check of every open tab.
var getSessionMethod = "/" + sescoutv1.HubSessionService_ServiceDesc.ServiceName + "/GetSession"

// accessLogPart is the hub's AccessLog: the hasher when the key file reads,
// and GetSession left out.
func accessLogPart(log *logpkg.Logger) server.AccessLog {
	part := server.AccessLog{Skip: func(method string) bool { return method == getSessionMethod }}
	// The core reads the same variable; with the log off a missing key is no
	// news (a malformed value fails the core's config load first).
	if on, err := config.ProcessEnv().Bool("SCOUT_ACCESS_LOG", true); err == nil && !on {
		return part
	}
	path := config.ProcessEnv().String(accessLogKeyFileEnv, "")
	if path == "" {
		log.TypedWarnf(logpkg.LogTypeSystem, "%s is not set: access log lines carry no user_hash", accessLogKeyFileEnv)
		return part
	}
	key, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(key))) < minAccessLogKeyBytes {
		log.TypedWarnf(logpkg.LogTypeSystem, "%s %q has no usable key: access log lines carry no user_hash", accessLogKeyFileEnv, path)
		return part
	}
	part.Hash = userHasher([]byte(strings.TrimSpace(string(key))))
	return part
}

// userHasher returns user_hash under key.
func userHasher(key []byte) func(user string) string {
	return func(user string) string {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(strings.ToLower(user)))
		return hex.EncodeToString(mac.Sum(nil))[:userHashHexDigits]
	}
}
