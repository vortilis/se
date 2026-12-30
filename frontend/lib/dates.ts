/**
 * dates.ts — moments as the hub's pages write them: in English like the rest of the
 * interface, whatever the browser's language, in the reader's time zone. What is no
 * moment is shown as it came.
 */

type Moment = Date | number | string

function written(moment: Moment, options: Intl.DateTimeFormatOptions): string {
  const date = new Date(moment)
  return Number.isNaN(date.getTime()) ? String(moment) : date.toLocaleString('en-US', options)
}

/** In a sentence or a row of details: December 30, 2026 at 2:15 PM. */
export function dateTimeText(moment: Moment): string {
  return written(moment, { dateStyle: 'long', timeStyle: 'short' })
}

/** In a table: Dec 30, 2026, 2:15 PM. */
export function shortDateTimeText(moment: Moment): string {
  return written(moment, { dateStyle: 'medium', timeStyle: 'short' })
}

/** Of today, in a sentence: 2:15 PM. */
export function timeText(moment: Moment): string {
  return written(moment, { timeStyle: 'short' })
}

/** A day that is a day in UTC, as the last one of a license or the first one of its terms:
 *  February 28, 2028. In most of the world the 29th has begun when that day ends. */
export function utcDayText(moment: Moment): string {
  return written(moment, { dateStyle: 'long', timeZone: 'UTC' })
}
