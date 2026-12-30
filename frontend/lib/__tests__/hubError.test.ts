/**
 * hubError.test.ts — the hub's words reach the person; the browser's, the proxy's and
 * Connect's in their place are one sentence: the hub did not answer.
 */
import { describe, expect, test } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import { NO_ANSWER_TEXT, hubErrorText, hubWords } from '../hubError'

describe('hubErrorText', () => {
  test.each([
    ['this hub already has a license in force', Code.FailedPrecondition, 'This hub already has a license in force'],
    // Unavailable is the hub's code too: its reasons are told from the proxy's by their words.
    ['the visibility policy is not loaded yet', Code.Unavailable, 'The visibility policy is not loaded yet'],
    ['kubectl access is turned off for you', Code.FailedPrecondition, 'kubectl access is turned off for you'],
    ['ttl_seconds exceeds the configured maximum', Code.InvalidArgument, 'ttl_seconds exceeds the configured maximum'],
    ['blocked by admin', Code.PermissionDenied, 'An administrator has blocked your access.'],
  ])('shows the hub\'s own words: %s', (words, code, shown) => {
    expect(hubErrorText(new ConnectError(words, code))).toBe(shown)
  })

  // What Connect makes of a fetch that failed: the browser's words and their cause.
  test.each(['Failed to fetch', 'Load failed', 'NetworkError when attempting to fetch resource.'])(
    'a broken connection is no answer, whatever the browser calls it: %s', (words) => {
      expect(hubErrorText(ConnectError.from(new TypeError(words)))).toBe(NO_ANSWER_TEXT)
    })

  test.each([
    ['upstream connect error or disconnect/reset before headers. reset reason: connection failure, transport failure reason: delayed connect error: Connection refused', Code.Unavailable],
    ['upstream request timeout', Code.DeadlineExceeded],
    ['no healthy upstream', Code.Unavailable],
    ['stream timeout', Code.DeadlineExceeded],
    ['HTTP 502', Code.Unavailable],
    ['missing trailer', Code.Internal],
    ['the operation timed out.', Code.DeadlineExceeded],
    ['context deadline exceeded', Code.DeadlineExceeded],
    ['', Code.Unknown],
  ])('an answer in the hub\'s place is no answer: %s', (words, code) => {
    expect(hubErrorText(new ConnectError(words, code))).toBe(NO_ANSWER_TEXT)
    expect(hubWords(new ConnectError(words, code))).toBeNull()
  })

  test('an error of this app\'s own keeps its message', () => {
    expect(hubErrorText(new Error('Agents are not available on this hub.'))).toBe('Agents are not available on this hub.')
    expect(hubErrorText('odd')).toBe('odd')
  })
})
