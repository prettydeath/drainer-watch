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
  'dns_status', 'resolved_ips', 'past_ips', 'dns_asn', 'dns_asn_name', 'dns_cc', 'cname', 'wayback_snapshot']

/** raw domains (analysts feed them to blocklists); one row per listed domain */
export function domainsCSV(rows: DomainRow[]): string {
  const uniq = (xs: (string | null | undefined)[]) => [...new Set(xs.filter(Boolean))].join('; ')
  const lines = rows.map(r => {
    const cur = (r.dns?.ips || []).filter(i => !i.past)
    return [
      r.domain, r.first_seen, r.sources.join('; '), r.urlscan?.ip, r.urlscan?.asn, r.urlscan?.asnname, r.urlscan?.country, r.urlscan?.title,
      urlscanHref(r.urlscan?.result_url), r.linked.map(l => l.chain + ':' + l.address).join('; '),
      r.dns?.status, cur.map(i => i.ip).join('; '), (r.dns?.ips || []).filter(i => i.past).map(i => i.ip).join('; '),
      uniq(cur.map(i => (i.asn && /^\d+$/.test(i.asn) ? 'AS' + i.asn : i.asn))), uniq(cur.map(i => i.asname)), uniq(cur.map(i => i.cc)), r.dns?.cname, r.archive?.snapshot_url,
    ].map(cell).join(',')
  })
  return [DOMAIN_CSV_HEAD.join(','), ...lines].join('\r\n') + '\r\n'
}

export const SOURCE_NAME: Record<string, string> = { scamsniffer: 'ScamSniffer', metamask: 'MetaMask' }

/** What a user typed or pasted -> the bare lower-case host: `https://Www.X[.]com/path?a=1` and `x(.)com` both become `x.com`. */
export function normalizeQuery(q: string): string {
  let s = q.trim().toLowerCase().replace(/\[\.\]|\(\.\)|\[dot\]/g, '.').replace(/^hxxps?:\/\//, '')
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#\s]/, 1)[0].replace(/^[^@]*@/, '').replace(/:\d+$/, '').replace(/^www\./, '')
  return s
}

const num = (a: string | null | undefined) => (a || '').replace(/^as/i, '')

/** Client-side search over the published rows: domain, IP (current or past), ASN, AS name, page title, shared platform. */
export function matchesQuery(r: DomainRow, query: string): boolean {
  const raw = query.trim().toLowerCase().replace(/\[\.\]|\(\.\)/g, '.')
  if (!raw) return true
  const host = /\s/.test(raw) ? '' : normalizeQuery(query)           // a phrase is a page-title search, not a host
  if (host && r.domain.includes(host)) return true
  if (r.domain.includes(raw)) return true
  const asn = /^(?:as)?(\d{1,10})$/i.exec(raw)
  const ips = [...(r.dns?.ips || []), ...(r.urlscan?.ip ? [{ ip: r.urlscan.ip, asn: r.urlscan.asn, asname: r.urlscan.asnname }] : [])]
  for (const i of ips) {
    if (i.ip.toLowerCase().includes(raw)) return true
    if (asn && num(i.asn) === asn[1]) return true
    if (i.asname && i.asname.toLowerCase().includes(raw)) return true
  }
  if (asn && num(r.urlscan?.asn) === asn[1]) return true
  if (r.urlscan?.asnname?.toLowerCase().includes(raw)) return true
  if (r.urlscan?.title?.toLowerCase().includes(raw)) return true
  if (r.shared_platform?.toLowerCase().includes(raw)) return true
  return false
}

export interface IndexHit { domain: string; first_seen: string; sources: string[] }
/** Substring search of the domain column in domains-index.txt (`domain<TAB>first_seen<TAB>sources`, sorted). `total` counts every match. */
export function searchIndex(text: string, needle: string, max = 100): { hits: IndexHit[]; total: number } {
  const n = needle.toLowerCase()
  const hits: IndexHit[] = []
  let total = 0
  if (n.length < 1 || /[\t\n]/.test(n)) return { hits, total }
  let pos = 0
  for (;;) {
    const at = text.indexOf(n, pos)
    if (at < 0) break
    const start = text.lastIndexOf('\n', at) + 1
    let end = text.indexOf('\n', at)
    if (end < 0) end = text.length
    const tab = text.indexOf('\t', start)
    if (tab < 0 || at + n.length <= tab) {                    // inside the domain column, not in the date or the source names
      total++
      if (hits.length < max) {
        const f = text.slice(start, end).split('\t')
        hits.push({ domain: f[0], first_seen: f[1] || '', sources: (f[2] || '').split(',').filter(Boolean) })
      }
    }
    pos = end + 1
  }
  return { hits, total }
}
