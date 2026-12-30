/**
 * buildEnv.ts — the build tier of VorPilot Server's frontend.
 *
 * The open core has no tiers. A build is production unless VITE_BUILD_ENV is
 * "staging", the same default as the Go side's `vorpilot_staging` tag: whoever
 * builds the hub from its code gets the hub that is released. Vite exposes VITE_*
 * variables as import.meta.env at build time without any define in the core's config.
 */
export type BuildEnv = 'staging' | 'production'

export function buildEnv(): BuildEnv {
  return import.meta.env.VITE_BUILD_ENV === 'staging' ? 'staging' : 'production'
}

/**
 * The tier by name, for the release checks: they search the built files for it, as no
 * link of the UI tells the tiers apart. The License panel carries it as an attribute, which keeps it in
 * the build.
 */
export function buildTierMark(): string {
  return buildEnv() === 'production' ? 'vorpilot-tier:production' : 'vorpilot-tier:staging'
}
