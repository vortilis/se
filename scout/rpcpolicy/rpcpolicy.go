// Package rpcpolicy holds the gRPC method sets that more than one layer of the
// extension must agree on, as a leaf package with no dependencies: the hub's
// session enforcement and the license interceptor both read the always-allowed
// set, and neither may import the other.
package rpcpolicy

// alwaysAllowed are the methods that pass without a license and without
// session enforcement: diagnostics and the license state. The methods that
// change the license are not here: a blocked administrator must not reach them.
// NOTE: this is intentionally a DIFFERENT set from the allow
// list of the OIDC guard.
var alwaysAllowed = map[string]bool{
	"/scout.v1.MetaService/SyncDiagnostics": true,
	"/scout.v1.SystemService/GetVersion":    true,
	"/scout.v1.SystemService/GetConfig":     true,
	"/scout.v1.LicenseService/GetStatus":    true,
}

// IsAlwaysAllowed reports whether a full gRPC method path is always allowed
// (diagnostics + license state).
func IsAlwaysAllowed(method string) bool { return alwaysAllowed[method] }
