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
/** display only: the registry name ends ", US"; the country is shown next to it, so drop the repeat */
export const asName = (name: string | null | undefined, cc: string | null | undefined) =>
  name ? (cc && name.endsWith(', ' + cc) ? name.slice(0, -(cc.length + 2)) : name) : null

export const DOMAIN_CSV_HEAD = ['domain', 'first_seen', 'sources', 'ip', 'asn', 'asn_name', 'country', 'page_title', 'urlscan_result', 'linked_cases',
  'dns_status', 'resolved_ips', 'past_ips', 'dns_asn', 'dns_asn_name', 'dns_cc', 'cname']

/** raw domains (analysts feed them to blocklists); one row per listed domain */
export function domainsCSV(rows: DomainRow[]): string {
  const uniq = (xs: (string | null | undefined)[]) => [...new Set(xs.filter(Boolean))].join('; ')
  const lines = rows.map(r => {
    const cur = (r.dns?.ips || []).filter(i => !i.past)
    return [
      r.domain, r.first_seen, r.sources.join('; '), r.urlscan?.ip, r.urlscan?.asn, r.urlscan?.asnname, r.urlscan?.country, r.urlscan?.title,
      urlscanHref(r.urlscan?.result_url), r.linked.map(l => l.chain + ':' + l.address).join('; '),
      r.dns?.status, cur.map(i => i.ip).join('; '), (r.dns?.ips || []).filter(i => i.past).map(i => i.ip).join('; '),
      uniq(cur.map(i => (i.asn && /^\d+$/.test(i.asn) ? 'AS' + i.asn : i.asn))), uniq(cur.map(i => i.asname)), uniq(cur.map(i => i.cc)), r.dns?.cname,
    ].map(cell).join(',')
  })
  return [DOMAIN_CSV_HEAD.join(','), ...lines].join('\r\n') + '\r\n'
}

export const SOURCE_NAME: Record<string, string> = { scamsniffer: 'ScamSniffer', metamask: 'MetaMask' }
