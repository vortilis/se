/**
 * dates.test.ts — the hub's pages write a moment in English, in the reader's zone, and leave
 * alone what is no moment.
 */
import { describe, expect, it } from 'vitest'
import { dateTimeText, shortDateTimeText, timeText, utcDayText } from '../dates'

// Built from the parts of the reader's own zone, so the test holds in any.
const moment = new Date(2026, 11, 30, 14, 15)
/** The space before PM is a narrow one in newer versions of Node.js and of the browsers. */
const plain = (text: string) => text.replace(/\s/g, ' ')

describe('dates', () => {
  it('writes a moment out in a sentence and short in a table', () => {
    expect(plain(dateTimeText(moment))).toBe('December 30, 2026 at 2:15 PM')
    expect(plain(shortDateTimeText(moment))).toBe('Dec 30, 2026, 2:15 PM')
    expect(plain(timeText(moment))).toBe('2:15 PM')
  })

  it('writes a day of UTC as that day, whatever the reader\'s zone', () => {
    for (const time of ['2028-02-28T23:59:59.999Z', '2028-02-28T00:00:00Z', '2028-02-28']) {
      expect(utcDayText(time)).toBe('February 28, 2028')
    }
  })

  it('takes milliseconds and an ISO text too', () => {
    expect(dateTimeText(moment.getTime())).toBe(dateTimeText(moment))
    expect(dateTimeText(moment.toISOString())).toBe(dateTimeText(moment))
  })

  it('shows what is no moment as it came', () => {
    expect(dateTimeText('not-a-date')).toBe('not-a-date')
    expect(shortDateTimeText('')).toBe('')
    expect(utcDayText('not-a-date')).toBe('not-a-date')
  })
})
