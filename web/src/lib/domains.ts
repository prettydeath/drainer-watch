// Phishing domains (backend domains.py): display and export helpers. A domain is never rendered as a link.
import { getLang } from '@/i18n/core'
import type { ClusterName, DomainRow } from './types'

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
  'dns_status', 'resolved_ips', 'past_ips', 'dns_asn', 'dns_asn_name', 'dns_cc', 'cname', 'wayback_snapshot', 'found_by_us', 'cluster', 'alive']

/** source bit of the kit pivot (backend pivot.py): not a blocklist */
export const PIVOT_SOURCE = 'urlscan_pivot'
/** our own finds (kit pivot, OTX passive-DNS pivot, our research seeds, PhishDestroy same-actor pivot, registrant groups): not lists */
export const OUR_SOURCES = [PIVOT_SOURCE, 'otx_pdns', 'research', 'pd_similar', 'registrant']
export const isOurSource = (s: string) => OUR_SOURCES.includes(s)
/** found by us: reached through one of our pivots and in no list */
export const foundByUs = (r: { sources: string[] }) => r.sources.length > 0 && r.sources.every(isOurSource)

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
      foundByUs(r) ? 1 : 0, r.cluster, r.alive == null ? '' : r.alive ? 1 : 0,
    ].map(cell).join(',')
  })
  return [DOMAIN_CSV_HEAD.join(','), ...lines].join('\r\n') + '\r\n'
}

export const SOURCE_NAME: Record<string, string> = { scamsniffer: 'ScamSniffer', metamask: 'MetaMask', urlscan_pivot: 'urlscan pivot',
  otx: 'OTX', threatfox: 'ThreatFox', chainabuse: 'Chainabuse', otx_pdns: 'OTX passive DNS', phishdestroy: 'PhishDestroy',
  phishdestroy_crypto: 'PhishDestroy (crypto list)', pd_similar: 'PhishDestroy similar', registrant: 'PhishDestroy registrant groups' }

/** a kit / projectId cluster id as typed: k_ or p_ + up to 10 hex */
export const CLUSTER_RE = /^[kp]_[0-9a-f]{1,10}$/

/** theme names of the backend taxonomy (clnames.py), en -> uk: translates the English label of a cluster that only the index file knows */
export const CLUSTER_THEMES: [string, string][] = [['Fake_airdrop/refund', 'Фейкові_airdrop/refund'], ['Fake_votes', 'Фейкові_голосування'],
  ['Fake_allocations', 'Фейкові_алокації'], ['Fake_listings', 'Фейкові_лістинги'], ['Fake_presales', 'Фейкові_пресейли'],
  ['Fake_NFT_mints', 'Фейкові_NFT_мінти'], ['Fake_staking/yield', 'Фейковий_стейкінг'], ['Fake_exchanges/swaps', 'Фейкові_обмінники'],
  ['Fake_wallet_checks', 'Фейкові_перевірки_гаманця'], ['Phishing_kit', 'Фішинговий_набір']]

/** the label of a cluster in the current language: data.json label, else the English index label (translated), else the bare id */
export function clusterText(id: string, label?: ClusterName | null, enLabel?: string): string {
  const lang = getLang()
  if (label) return label[lang] || label.en
  if (enLabel) {
    if (lang === 'en') return enLabel
    const th = CLUSTER_THEMES.find(([en]) => enLabel.startsWith(en + '_'))
    return th ? th[1] + enLabel.slice(th[0].length) : enLabel
  }
  return id
}

/** What a user typed or pasted -> the bare lower-case host: `https://Www.X[.]com/path?a=1` and `x(.)com` both become `x.com`. */
export function normalizeQuery(q: string): string {
  let s = q.trim().toLowerCase().replace(/\[\.\]|\(\.\)|\[dot\]/g, '.').replace(/^hxxps?:\/\//, '')
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#\s]/, 1)[0].replace(/^[^@]*@/, '').replace(/:\d+$/, '').replace(/^www\./, '')
  return s
}

const num = (a: string | null | undefined) => (a || '').replace(/^as/i, '')

/** a kit-file sha256 or WalletConnect projectId as typed: 8 to 64 hex characters (a prefix is enough) */
export const HEX_QUERY_RE = /^[0-9a-f]{8,64}$/
/** first 12 hex of a sha256 then an ellipsis: `0121eeca54c7…` */
export const shortHash = (h: string) => (h.length > 12 ? h.slice(0, 12) + '…' : h)

/** Client-side search over the published rows: domain, IP (current or past), ASN, AS name, page title, shared platform,
 *  cluster id (prefix), kit-file sha256 or projectId (prefix of 8+ hex). */
export function matchesQuery(r: DomainRow, query: string): boolean {
  const raw = query.trim().toLowerCase().replace(/\[\.\]|\(\.\)/g, '.')
  if (!raw) return true
  if (CLUSTER_RE.test(raw)) return !!r.cluster && r.cluster.startsWith(raw)
  const cl = r.campaign_label                                         // the campaign / brand line of the row, either language
  if (cl && raw.length >= 3 && (cl.en.toLowerCase().includes(raw) || cl.uk.toLowerCase().includes(raw))) return true
  if (r.cluster) {                                                    // the readable label (either language) or the hash10 of the id
    const lb = r.cluster_label
    if (raw.length >= 3 && lb && (lb.en.toLowerCase().includes(raw) || lb.uk.toLowerCase().includes(raw))) return true
    if (/^[0-9a-f]{6,10}$/.test(raw) && r.cluster.slice(2).startsWith(raw)) return true
  }
  if (HEX_QUERY_RE.test(raw) && (r.kit_hashes?.some(h => h.startsWith(raw)) || r.project_ids?.some(p => p.startsWith(raw)))) return true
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

export interface IndexHit {
  domain: string; first_seen: string; sources: string[]
  /** the columns below are empty / null when the index file has the old three-column format */
  listed: boolean | null; dns: string; ips: string[]; asn: string; archive: string; cluster: string; pivot: boolean
  /** English cluster label from the index (empty in older files) */
  clusterName: string
  /** 12-char sha256 prefixes of its kit files and its projectIds (empty in index files without these columns) */
  kits: string[]; pids: string[]
}
export const INDEX_COLUMNS_V1 = ['domain', 'first_seen', 'sources']
const IP_RE = /^(?:[0-9]{1,3}(?:\.[0-9]{0,3}){1,3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})$/
/** an IPv4 / IPv6 address or a prefix of one (searched as typed: an IPv6 `::1` is not a port) */
export const looksLikeIp = (q: string) => /[.:]/.test(q) && /\d/.test(q) && IP_RE.test(q)

/** Search domains-index.txt (one sorted line per domain, tab-separated; `columns` from domains_total.index.columns, default
 *  `domain, first_seen, sources`). A hit is a substring of the domain, or - with the newer columns - an IP substring of the
 *  current IPs, the exact ASN (`13335` / `AS13335`), a cluster id (prefix), a kit-file sha256 (8+ hex prefix, or the full hash:
 *  the file keeps 12-char prefixes) or a projectId (8+ hex prefix). `total` counts every matching line. */
export function searchIndex(text: string, needle: string, max = 100, columns: string[] = INDEX_COLUMNS_V1): { hits: IndexHit[]; total: number } {
  const hits: IndexHit[] = []
  let total = 0
  let n = needle.trim().toLowerCase()
  if (n.length < 1 || /[\t\n]/.test(n)) return { hits, total }
  const col = (name: string) => columns.indexOf(name)
  const ci = { first: col('first_seen'), src: col('sources'), listed: col('listed'), dns: col('dns'), ips: col('ips'), asn: col('asn'),
    archive: col('archive'), cluster: col('cluster'), pivot: col('pivot'), kits: col('kits'), pids: col('pids'), cname: col('cluster_name') }
  const asnQ = ci.asn >= 0 ? /^(?:as)?(\d{1,10})$/.exec(n) : null
  const ipQ = ci.ips >= 0 && looksLikeIp(n)
  const clusterQ = ci.cluster >= 0 && CLUSTER_RE.test(n)
  const hexQ = (ci.kits >= 0 || ci.pids >= 0) && HEX_QUERY_RE.test(n)
  const labelQ = ci.cname >= 0 && !clusterQ && /[_/]/.test(n)                      // part of a cluster label: case-insensitive, `_` never occurs in a domain
  const labelRe = labelQ ? new RegExp(n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi') : null
  if (asnQ) n = asnQ[1]                                        // the line holds the bare number
  const probe = hexQ && n.length > 12 ? n.slice(0, 12) : n     // the kits column holds 12-char prefixes
  const get = (f: string[], i: number) => (i >= 0 ? f[i] || '' : '')
  const kitHit = (k: string) => (n.length <= 12 ? k.startsWith(n) : n.startsWith(k))
  let pos = 0
  for (;;) {
    let at: number
    if (labelRe) { labelRe.lastIndex = pos; const m = labelRe.exec(text); at = m ? m.index : -1 } else at = text.indexOf(probe, pos)
    if (at < 0) break
    const start = text.lastIndexOf('\n', at) + 1
    let end = text.indexOf('\n', at)
    if (end < 0) end = text.length
    const tab = text.indexOf('\t', start)
    const inDomain = (tab < 0 || at + probe.length <= tab) && !asnQ && !clusterQ &&
      (probe === n || text.slice(start, tab < 0 ? end : tab).includes(n))
    let ok = inDomain || (asnQ && text.slice(start, tab < 0 ? end : tab).includes(n))
    let f: string[] | null = null
    if (!ok && (asnQ || ipQ || clusterQ || hexQ || labelQ)) {
      f = text.slice(start, end).split('\t')
      ok = (!!asnQ && get(f, ci.asn) === n) || (ipQ && get(f, ci.ips).split(',').some(ip => ip.includes(n))) ||
        (clusterQ && get(f, ci.cluster).startsWith(n)) || (labelQ && get(f, ci.cname).toLowerCase().includes(n)) ||
        (hexQ && n.length <= 10 && get(f, ci.cluster).slice(2).startsWith(n)) ||
        (hexQ && (get(f, ci.kits).split(',').some(k => !!k && kitHit(k)) || get(f, ci.pids).split(',').some(p => !!p && p.startsWith(n))))
    }
    if (ok) {
      total++
      if (hits.length < max) {
        f = f || text.slice(start, end).split('\t')
        const listed = get(f, ci.listed)
        hits.push({ domain: f[0], first_seen: get(f, ci.first), sources: get(f, ci.src).split(',').filter(Boolean),
          listed: listed === '' ? null : listed === '1', dns: get(f, ci.dns), ips: get(f, ci.ips).split(',').filter(Boolean),
          asn: get(f, ci.asn), archive: get(f, ci.archive), cluster: get(f, ci.cluster), clusterName: get(f, ci.cname), pivot: get(f, ci.pivot) === '1',
          kits: get(f, ci.kits).split(',').filter(Boolean), pids: get(f, ci.pids).split(',').filter(Boolean) })
      }
    }
    pos = end + 1
  }
  return { hits, total }
}
