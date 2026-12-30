/**
 * licenseKeyTerms.test.ts — the terms parse (version and date from the frontmatter, which
 * never leaks into the body), say what the hub does, and use only what MarkdownLite
 * (components/MarkdownLite.vue) can render.
 */

import { describe, it, expect } from 'vitest'
import { licenseKeyTerms, parseLegalDocument } from '../licenseKeyTerms'

/** The text as one line: a phrase may be wrapped anywhere. */
const text = licenseKeyTerms.body.replace(/\s+/g, ' ')

describe('License Key Terms', () => {
  it('reports the version and effective date from the frontmatter', () => {
    expect(licenseKeyTerms.version).toBe('3.0')
    expect(licenseKeyTerms.effectiveDate).toMatch(/^\d{4}-\d{2}-\d{2}$/)
  })

  it('strips the frontmatter block from the body', () => {
    expect(licenseKeyTerms.body.startsWith('---')).toBe(false)
    expect(licenseKeyTerms.body).not.toContain('effectiveDate:')
  })

  it('reads a document without frontmatter as all body', () => {
    expect(parseLegalDocument('# Title\n\ntext')).toEqual({ version: '', effectiveDate: '', body: '# Title\n\ntext' })
  })

  it('leaves the software to its own license and names all that a hub sends', () => {
    expect(text).toContain('They add to the Elastic License 2.0 and change nothing in it')
    for (const sent of ['**The update check:**', '**When you get a key in the hub:**', '**License checks:**', "**The hub's version**"]) {
      expect(text).toContain(sent)
    }
  })

  it('uses no markdown MarkdownLite cannot render', () => {
    // Ordered lists would collapse into a mashed paragraph and tables would print as
    // pipes, so the document avoids both — section numbers live inside the headings.
    const lines = licenseKeyTerms.body.split('\n')
    expect(lines.filter((l) => /^\s*\d+\.\s/.test(l))).toEqual([])
    expect(lines.filter((l) => /^\s*\|/.test(l))).toEqual([])
  })

  it('has no relative links, which the renderer would print as plain text', () => {
    const hrefs = [...licenseKeyTerms.body.matchAll(/\]\(([^)]+)\)/g)].map((m) => m[1])
    expect(hrefs.length).toBeGreaterThan(0)
    for (const href of hrefs) {
      expect(href).toMatch(/^(https?:\/\/|mailto:)/)
    }
  })
})
