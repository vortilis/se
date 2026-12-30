/**
 * MarkdownLite.test.ts — renders a hard-wrapped Markdown text end-to-end:
 * Markdown formats (heading/bold/list), hard-wrapped lines leak no raw markers
 * or ragged mid-sentence breaks, and only safe link schemes become links.
 */
import { describe, test, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import MarkdownLite from '../MarkdownLite.vue'

// Hard-wrapped at about 80 columns, as the texts in the repository are.
const NOTES = [
  '### The key',
  '',
  '- **A key is for one hub of your organization.** It raises the number of people',
  '  who can use the hub at the same time — to the number it carries. One person',
  '  counts once, whatever they use. A key never turns into anything you pay for.',
].join('\n')

describe('MarkdownLite render', () => {
  test('renders structural Markdown, not raw markers', () => {
    const w = mount(MarkdownLite, { props: { source: NOTES } })

    // Heading rendered as an element (not literal "###").
    const heading = w.find('h3, h4')
    expect(heading.exists()).toBe(true)
    expect(heading.text()).toBe('The key')

    // Bullet rendered as a real list item with a bold lead.
    expect(w.find('ul li').exists()).toBe(true)
    expect(w.find('strong').text()).toBe('A key is for one hub of your organization.')

    // No raw Markdown markers survive into the text.
    const text = w.text()
    expect(text).not.toContain('###')
    expect(text).not.toContain('**')
    expect(text).not.toMatch(/(^|\s)- /) // no leading "- " bullet marker

    // Hard-wrapped lines are soft-joined — the sentence is contiguous.
    expect(text).toContain('It raises the number of people who can use the hub at the same time — to the number it carries.')
    expect(text).toContain('A key never turns into anything you pay for.')
  })

  test('empty source renders nothing', () => {
    const w = mount(MarkdownLite, { props: { source: '' } })
    expect(w.text()).toBe('')
  })

  test('links only emit for safe schemes', () => {
    const w = mount(MarkdownLite, {
      props: { source: 'ok [site](https://example.com) bad [x](javascript:alert(1))' },
    })
    const links = w.findAll('a')
    expect(links).toHaveLength(1)
    expect(links[0].attributes('href')).toBe('https://example.com')
    expect(links[0].attributes('rel')).toBe('noopener noreferrer')
    // The unsafe one stays as literal text.
    expect(w.text()).toContain('javascript:alert(1)')
  })
})
