/**
 * licenseKeyTerms.ts — the License Key Terms, as the Admins area's License tab shows them.
 * They are for those who take a license key; the software itself is under the license in
 * the repository's LICENSE.
 *
 * ONE source for two surfaces: `legal/license-key-terms.md` is read here and published on
 * the site, so the terms in the product are the published ones.
 *
 * The version and the effective date live in the document's frontmatter, not in code, so
 * they cannot drift from the text they name.
 *
 * `?raw` rather than a fetch: a hub may have no route to the site.
 *
 * ⚠️ The body is rendered by components/MarkdownLite.vue, which knows headings, `-` lists,
 * bold, italic, code and links — no ordered lists, no tables, and adjacent paragraph lines
 * are joined with a space. Section numbers therefore live INSIDE headings ("## 5. …"), and
 * links must be absolute: relative hrefs are rendered as literal text by design.
 */

import raw from '@/enterprise/legal/license-key-terms.md?raw'

export interface LegalDocument {
  /** Version of the text, e.g. "3.0". Frontmatter is the single source. */
  version: string
  /** ISO date the version took effect, e.g. "2026-08-31". Display only. */
  effectiveDate: string
  /** Markdown body with the frontmatter block removed. */
  body: string
}

/**
 * Split a leading `---` frontmatter block off the document.
 *
 * MarkdownLite has never heard of frontmatter and would print `---` and `version: "3.0"`
 * as part of the text. Deliberately minimal: this parses the handful of `key: value`
 * lines we control, not YAML.
 */
export function parseLegalDocument(source: string): LegalDocument {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(source)
  if (!match) return { version: '', effectiveDate: '', body: source.trim() }

  const fields: Record<string, string> = {}
  for (const line of match[1].split('\n')) {
    const kv = /^([A-Za-z][\w-]*)\s*:\s*(.*)$/.exec(line.trim())
    if (kv) fields[kv[1]] = kv[2].trim().replace(/^["']|["']$/g, '')
  }

  return {
    version: fields.version ?? '',
    effectiveDate: fields.effectiveDate ?? '',
    body: source.slice(match[0].length).trim(),
  }
}

export const licenseKeyTerms: LegalDocument = parseLegalDocument(raw)
