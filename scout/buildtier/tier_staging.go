//go:build vorpilot_staging

// tier_staging.go selects the staging tier when VorPilot Server is built with
// `-tags vorpilot_staging`. The default is tier_production.go.
package buildtier

// Tier identifies the compile-time tier ("production" | "staging").
const Tier = "staging"
