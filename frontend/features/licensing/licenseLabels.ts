// licenseLabels.ts — Pure label/class mappings for license UI.
//
// Extracted from LicenseSettings component for independent testability.
// Used by LicenseSettings and other licensing UI.

import type { LicenseState } from '@/enterprise/stores/licenseStore'

/** The kind of license, by the plan's code */
export const PLAN_LABELS: Record<string, string> = {
  'server-std': 'License key',
  'server-pro': 'Air-gapped license',
  'server-beta': 'Free key',      // for a fixed term
  none: 'Free',
}

/** Human-readable state labels */
export const STATE_LABELS: Record<LicenseState, string> = {
  free: 'No license',
  active: 'Active',
  'expiring-soon': 'Expiring soon',
  expired: 'Expired',
  'no-license': 'No license',
  unknown: 'Unknown',
}

/** Tailwind classes for state display */
export const STATE_CLASSES: Record<LicenseState, string> = {
  free: 'text-muted-foreground',
  active: 'text-status-success font-medium',
  'expiring-soon': 'text-status-warning font-medium',
  expired: 'text-destructive font-medium',
  'no-license': 'text-muted-foreground',
  unknown: 'text-muted-foreground',
}
