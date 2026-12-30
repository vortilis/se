// Package enrollment implements gateway-owned agent bootstrap authorization,
// CSR validation, and certificate issuance.
package enrollment

import (
	"crypto/sha256"
	"encoding/hex"
)

const clusterFingerprintPrefix = "k8suid:v1:"

// ClusterFingerprint derives the exact cluster hint from the kube-system
// Namespace UID. The installation identity remains the authorization proof.
func ClusterFingerprint(namespaceUID string) string {
	digest := sha256.Sum256([]byte("vorp-agent-cluster-fingerprint:v1\x00" + namespaceUID))
	return clusterFingerprintPrefix + hex.EncodeToString(digest[:])
}

func validClusterFingerprint(value string) bool {
	if len(value) != len(clusterFingerprintPrefix)+sha256.Size*2 || value[:len(clusterFingerprintPrefix)] != clusterFingerprintPrefix {
		return false
	}
	for _, character := range value[len(clusterFingerprintPrefix):] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}
