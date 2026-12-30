// signals.go names what a hub's identity is made of and the version of the scheme.
//
// It is a contract with the licensing platform: the name feeds the hash AND travels on the
// wire, so a rename or a new signal means a new FPVersion and the same change there.
package fingerprint

// FPVersion is the version of the whole identity scheme: the signal, what goes into
// its value, and the hash. 2 (up to 0.17.1) was the cluster's UID alone,
// 3 is the UID and the hub's namespace under SHA-256. A certificate whose vector carries
// a DIFFERENT version means "re-enrollment needed", never "another hub" — bumping this
// must not invalidate installed licenses on its own (see licensing/manager.go); the
// platform then asks for a new activation.
const FPVersion = 3

// FPVersionPrev is the schema version a BRIDGE build reproduces alongside the
// current one. Bump it together with FPVersion, always exactly one behind.
//
// ⚠️ Its present value names version 2, which cannot be reproduced. That is harmless only
// because prevScheme() returns nil today. The constant becomes meaningful at the next
// bump (3 → 4).
const FPVersionPrev = FPVersion - 1

// SigClusterUID is the only signal of a hub's vector: the cluster's UID and the hub's
// namespace (provider.go).
const SigClusterUID = "cluster_uid"
