/**
 * seatUtils.ts -- Pure utility functions for seat limit UI.
 *
 * Extracted from LicenseSettings component for testability.
 * Follows getPodCountColorClass pattern in the core's lib/metricBarUtils.ts
 * but with licensing-domain thresholds and tokens.
 */
import { timeText } from '@/enterprise/lib/dates'

/** The time of day a freed seat's hold ends at. */
export function holdEndText(untilUnix: number): string {
  return timeText(untilUnix * 1000)
}

/** How long until then: "in 4 minutes"; empty once it is over. */
export function holdLeftText(untilUnix: number, now = Date.now()): string {
  const minutes = Math.ceil((untilUnix * 1000 - now) / 60_000)
  if (minutes <= 0) return ''
  return minutes === 1 ? 'in 1 minute' : `in ${minutes} minutes`
}

/**
 * Seat count color class based on current/max ratio.
 *
 * Thresholds (licensing domain):
 *   ratio >= 1.0  -> text-destructive    (at/over limit)
 *   ratio >= 0.8  -> text-status-warning  (near limit)
 *   ratio < 0.8   -> text-foreground      (normal)
 *   max === 0     -> text-muted-foreground (unlimited/CE)
 *
 * Compare: getPodCountColorClass uses 0.95 error / 0.8 warning
 * with text-status-error (infrastructure domain).
 */
export function getSeatCountClass(current: number, max: number): string {
  if (max === 0) return 'text-muted-foreground'
  const ratio = current / max
  if (ratio >= 1) return 'text-destructive'
  if (ratio >= 0.8) return 'text-status-warning'
  return 'text-foreground'
}
