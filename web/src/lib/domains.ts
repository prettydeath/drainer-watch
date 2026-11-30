// Phishing domains (backend domains.py): display and export helpers. A domain is never rendered as a link.
import type { DomainRow } from './types'

/** example.com -> example[.]com: shown as text so nobody opens the site by accident */
export const defang = (d: string) => d.replace(/\./g, '[.]')

/** only urlscan.io result pages are linked; anything else in data.json is ignored */
export const urlscanHref = (u: string | null | undefined) => (u && /^https:\/\/urlscan\.io\/result\/[0-9a-f-]{36}\/$/.test(u) ? u : null)

const cell = (v: unknown) => {
  const s = v == null ? '' : String(v)
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s
}
export const DOMAIN_CSV_HEAD = ['domain', 'first_seen', 'sources', 'ip', 'asn', 'asn_name', 'country', 'page_title', 'urlscan_result', 'linked_cases']

/** raw domains (analysts feed them to blocklists); one row per listed domain */
export function domainsCSV(rows: DomainRow[]): string {
  const lines = rows.map(r => [
    r.domain, r.first_seen, r.sources.join('; '), r.urlscan?.ip, r.urlscan?.asn, r.urlscan?.asnname, r.urlscan?.country, r.urlscan?.title,
    urlscanHref(r.urlscan?.result_url), r.linked.map(l => l.chain + ':' + l.address).join('; '),
  ].map(cell).join(','))
  return [DOMAIN_CSV_HEAD.join(','), ...lines].join('\r\n') + '\r\n'
}

export const SOURCE_NAME: Record<string, string> = { scamsniffer: 'ScamSniffer', metamask: 'MetaMask' }
