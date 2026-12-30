//go:build !vorpilot_staging

// Package buildtier holds VorPilot Server's compile-time tier; the open core has
// none. A build is production unless it asks for staging with the
// `vorpilot_staging` tag (tier_staging.go): whoever builds the hub from its code
// gets the hub that is released.
package buildtier

// Tier identifies the compile-time tier ("production" | "staging").
const Tier = "production"
