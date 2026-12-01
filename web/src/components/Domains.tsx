import { useDeferredValue, useEffect, useMemo, useState } from 'react'
import { SOURCE_NAME, asName, defang, domainsCSV, matchesQuery, normalizeQuery, searchIndex, urlscanHref } from '@/lib/domains'
import { ago, fmtDay, fmtInt, fmtStamp, mid, plural } from '@/lib/format'
import type { Case, Model } from '@/lib/model'
import type { DomainArchive, DomainRow } from '@/lib/types'
import { TIER_NAME, chainShort } from '@/lib/vocab'
import { copyText, download } from './shared'

const PAGE = 25
const MIN_INDEX_QUERY = 3
const INDEX_SHOWN = 100

/** The full domain list is fetched once per page load (15 MB of text, gzip on the wire) and only when the user asks for it. */
const indexCache = new Map<string, Promise<string>>()
export const resetIndexCache = () => indexCache.clear()
function fetchIndex(url: string): Promise<string> {
  let p = indexCache.get(url)
  if (!p) {
    p = fetch(url).then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.text() })
    p.catch(() => indexCache.delete(url))
    indexCache.set(url, p)
  }
  return p
}
type IndexState = { state: 'idle' | 'loading' | 'error' | 'ready'; text?: string; error?: string }

export function CopyText({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button type="button" className="iconbtn" aria-label={label} onClick={e => { e.stopPropagation(); copyText(text); setCopied(true); setTimeout(() => setCopied(false), 1200) }}>
      {copied ? 'copied' : 'copy'}
    </button>
  )
}

/** Wayback Machine capture. The snapshot address is text with a copy button, never a link: an archived drainer page replays its scripts. */
export function ArchiveNote({ a }: { a: DomainArchive | null | undefined }) {
  if (!a) return null
  if ((a.status === 'archived' || a.status === 'exists') && a.snapshot_url)
    return (
      <span className="sub dom-archive" data-archive={a.status}>
        archived{a.snapshot_ts ? ' ' + fmtDay(a.snapshot_ts) : ''}{a.status === 'exists' ? ' (already captured)' : ''}{' '}
        <span className="sr-only" data-archive-url>{defang(a.snapshot_url)}</span>
        <CopyText text={a.snapshot_url} label="Copy the Wayback snapshot address" />
      </span>
    )
  if (a.status === 'pending') return <span className="sub muted" data-archive="pending">archive pending</span>
  if (a.status === 'error') return <span className="sub muted" data-archive="error">archive failed</span>
  return null
}

/** A domain as text (defanged), never a link; the button copies the real name. */
export function DomainName({ domain }: { domain: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <span className="addr dom-name">
      <span className="mono" title="Shown defanged; copy gives the real name">{defang(domain)}</span>{' '}
      <button type="button" className="iconbtn" aria-label={'Copy the domain ' + domain} onClick={e => { e.stopPropagation(); copyText(domain); setCopied(true); setTimeout(() => setCopied(false), 1200) }}>
        {copied ? 'copied' : 'copy'}
      </button>
    </span>
  )
}

export function UrlscanLink({ url }: { url: string | null | undefined }) {
  const href = urlscanHref(url)
  return href ? <a className="txlink" href={href} target="_blank" rel="noopener noreferrer">urlscan ↗</a> : <span className="muted">no scan</span>
}

const SHOWN_IPS = 4
/** Team Cymru gives a bare number, urlscan 'AS13335': always show 'AS…' */
const asLabel = (a: string | null | undefined) => (a ? (/^\d+$/.test(a) ? 'AS' + a : a) : a)
const where = (asn: string | null | undefined, ...p: (string | null | undefined)[]) => [asLabel(asn), ...p].filter(Boolean).join(' · ')

/** "Resolves to" cell: current IPs with ASN, DNS failures, past IPs, the shared-host caveat and what urlscan saw. */
export function ResolvesTo({ r }: { r: DomainRow }) {
  const d = r.dns
  const u = r.urlscan
  const cur = (d?.ips || []).filter(i => !i.past)
  const past = (d?.ips || []).filter(i => i.past)
  const usIp = u?.ip || null
  const extra = u ? where(u.asn, asName(u.asnname, u.country), u.country) : ''
  const urlscanLine = u && usIp && !(d?.status === 'ok' && cur.some(i => i.ip === usIp))
    ? <span className="sub">urlscan saw <span className="mono small">{usIp}</span>{extra ? ' · ' + extra : ''}</span> : null
  return (
    <>
      {!d ? (u ? <><span className="mono small">{u.ip || 'no IP'}</span><span className="sub">{where(u.asn, asName(u.asnname, u.country), u.country)}</span></> : <span className="muted">not resolved yet</span>) : null}
      {d?.status === 'nxdomain' ? <span className="muted">NXDOMAIN</span> : null}
      {d?.status === 'noanswer' ? <span className="muted">no A record</span> : null}
      {d?.status === 'error' ? <span className="muted">lookup failed</span> : null}
      {d?.status === 'ok' ? cur.slice(0, SHOWN_IPS).map(i => (
        <div key={i.ip} className="dnsip"><span className="mono small">{i.ip}</span><span className="sub">{where(i.asn, asName(i.asname, i.cc), i.cc) || 'no ASN'}</span></div>
      )) : null}
      {cur.length > SHOWN_IPS ? <span className="sub">+{cur.length - SHOWN_IPS} more</span> : null}
      {d?.cname ? <span className="sub" title="CNAME target">via <span className="mono">{defang(d.cname)}</span></span> : null}
      {r.shared_host ? <span className="sub" data-shared-host>shared host ({r.shared_platform}): the address is the platform's, not the operator's</span> : null}
      {past.length ? <span className="sub" data-past-ips>before: {past.slice(0, 3).map(i => i.ip).join(', ')}{past.length > 3 ? ` +${past.length - 3}` : ''}</span> : null}
      {d ? urlscanLine : null}
    </>
  )
}

/** Domains tab: newest domains from the public blocklists (data.json `domains`). Not a rating input. */
export function DrainerDomains({ model, onOpen, initialQuery = '' }: { model: Model; onOpen: (c: Case) => void; initialQuery?: string }) {
  const rows = model.data.domains
  const t = model.data.domains_total
  const [n, setN] = useState(PAGE)
  const [linkedOnly, setLinkedOnly] = useState(false)
  const [q, setQ] = useState(initialQuery)
  const [idx, setIdx] = useState<IndexState>({ state: 'idle' })
  useEffect(() => { setQ(initialQuery); setN(PAGE) }, [initialQuery])
  const dq = useDeferredValue(q)                               // typing stays instant; the filter runs a beat later
  const shown = useMemo(() => (rows || []).filter(r => (!linkedOnly || r.linked.length) && matchesQuery(r, dq)), [rows, linkedOnly, dq])
  const needle = useMemo(() => (/\s/.test(dq.trim()) ? '' : normalizeQuery(dq)), [dq])
  const index = t?.index
  const wantIndex = !!index && needle.length >= MIN_INDEX_QUERY
  const indexUrl = index ? index.file + '?v=' + encodeURIComponent(index.generated_at) : ''
  const found = useMemo(() => (idx.state === 'ready' && wantIndex && idx.text != null ? searchIndex(idx.text, needle, INDEX_SHOWN) : null), [idx, wantIndex, needle])
  const loadIndex = () => {
    setIdx({ state: 'loading' })
    fetchIndex(indexUrl).then(text => setIdx({ state: 'ready', text }), e => setIdx({ state: 'error', error: String(e?.message || e) }))
  }
  useEffect(() => {                                            // keep the search in the address bar so it can be shared
    const id = setTimeout(() => {
      const want = q.trim() ? '#domains?q=' + encodeURIComponent(q.trim()) : '#domains'
      if (location.hash !== want && (location.hash.startsWith('#domains') || !location.hash)) history.replaceState(null, '', location.pathname + location.search + want)
    }, 400)
    return () => clearTimeout(id)
  }, [q])
  const head = <div className="sect-h"><h2>Drainer domains</h2><p>Phishing sites that public blocklists added recently, with the addresses they resolve to. Context only: a domain never changes an address rating.</p></div>
  if (!rows || !t)
    return <section className="sect" id="domains">{head}<div className="card card-pad margin"><p className="empty">No domain data yet: this data.json predates the domain layer.</p></div></section>
  const csv = () => download('drainer-domains-' + model.data.generated_at.slice(0, 10) + '.csv', domainsCSV(shown))
  return (
    <section className="sect" id="domains">
      {head}
      <div className="card card-pad frz">
        <p className="frz-lead">
          <b className="num" data-dom-24h>{fmtInt(t.new_24h)}</b> new in the last 24 hours, <b className="num" data-dom-7d>{fmtInt(t.new_7d)}</b> in the last 7 days.
          {' '}{fmtInt(t.listed)} domains are listed in total; {t.linked ? <><b className="num">{fmtInt(t.linked)}</b> showed an address we already track.</> : 'none has been tied to a tracked address yet.'}
        </p>
        {t.top_asn?.length ? (
          <p className="frz-lead small" data-top-asn>Most new domains resolve to: {t.top_asn.map(a => `${asLabel(a.asn)} ${asName(a.asname, a.cc) || ''} (${a.n})`.replace('  ', ' ')).join(', ')}.</p>
        ) : null}
        {t.shared_hosts?.length ? (
          <p className="frz-lead small" data-shared-hosts>On free shared hosting: {t.shared_hosts.map(h => `${h.platform} (${h.n})`).join(', ')}; their addresses belong to the platform and are left out of the line above.</p>
        ) : null}
        <div className="filters an-filters" role="group" aria-label="Filter domains">
          <input className="search dom-search" type="search" value={q} onChange={e => { setQ(e.target.value); setN(PAGE) }} aria-label="Search domains"
            placeholder="Domain, URL, IP, ASN, page title" autoComplete="off" spellCheck={false} />
          <button className="chipf" aria-pressed={linkedOnly} onClick={() => { setLinkedOnly(x => !x); setN(PAGE) }}>Tied to a tracked address</button>
          <span className="muted small" data-dom-count>{fmtInt(shown.length)} of {fmtInt(rows.length)}</span>
          <button className="btn csv" onClick={csv} disabled={!shown.length}>Export CSV</button>
        </div>
        {shown.length ? (
          <div className="rank-wrap">
            <table className="ledger rank">
              <thead><tr><th>Domain</th><th>First seen</th><th>Listed by</th><th>Resolves to</th><th>Linked address</th><th>Scan</th></tr></thead>
              <tbody>
                {shown.slice(0, n).map(r => {
                  const u = r.urlscan
                  return (
                    <tr key={r.domain} data-domain-row={r.domain}>
                      <td className="who" data-l="Domain"><DomainName domain={r.domain} />{u?.title ? <span className="sub" title={u.title}>{u.title.length > 60 ? u.title.slice(0, 59) + '…' : u.title}</span> : null}</td>
                      <td data-l="First seen"><span title={fmtStamp(r.first_seen)}>{ago(r.first_seen, model.now)}</span><span className="sub">{fmtDay(r.first_seen)}</span></td>
                      <td data-l="Listed by">{r.sources.map(s => SOURCE_NAME[s] || s).join(', ')}</td>
                      <td data-l="Resolves to" className="wrapc"><ResolvesTo r={r} /></td>
                      <td data-l="Linked address" className="wrapc">
                        {r.linked.length ? r.linked.map(l => {
                          const c = model.byKey.get(l.chain + ':' + l.address)
                          const label = <>{TIER_NAME[l.tier]} <span className="mono">{mid(l.address, 6, 4)}</span> <span className="muted small">{chainShort(l.chain)}{l.via === 'contract' ? '' : ', ' + l.via + ' wallet'}</span></>
                          return c ? <button key={l.chain + l.address} className="linkbtn small domchip" onClick={() => onOpen(c)}>{label}</button> : <span key={l.chain + l.address} className="small domchip">{label}</span>
                        }) : <span className="muted">none</span>}
                      </td>
                      <td data-l="Scan" className="wrapc"><UrlscanLink url={u?.result_url} /><ArchiveNote a={r.archive} /></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
            {shown.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + 25)}>Show {Math.min(25, shown.length - n)} more of {shown.length - n}</button> : null}
          </div>
        ) : <p className="empty" data-dom-empty>{q.trim() || linkedOnly
          ? (q.trim() ? 'No published domain matches' : 'No listed domain is tied to a tracked address yet') + (index && q.trim() ? '. The full list of every listed domain can be searched below.' : '.')
          : 'No new domain since the blocklists were first read.'}</p>}
        {index && q.trim() ? (
          <div className="dom-index" data-dom-index>
            {!wantIndex ? <p className="muted small">Type at least {MIN_INDEX_QUERY} characters of a domain to search all {fmtInt(index.count)} listed domains, not only the newest {rows.length}.</p>
              : idx.state === 'idle' ? <button className="btn" onClick={loadIndex}>Search all {fmtInt(index.count)} listed domains</button>
              : idx.state === 'loading' ? <p className="muted small" role="status">Loading the full domain list (about 15 MB of text, once per visit)…</p>
              : idx.state === 'error' ? <p className="muted small" role="alert">The full list could not be loaded ({idx.error}). <button className="linkbtn small" onClick={loadIndex}>Try again</button></p>
              : found ? (
                <div data-index-results>
                  <p className="small"><b className="num">{fmtInt(found.total)}</b> listed {found.total === 1 ? 'domain contains' : 'domains contain'} <span className="mono">{defang(needle)}</span>{found.total > INDEX_SHOWN ? '; the first ' + INDEX_SHOWN + ' are shown' : ''}. Read from the full list generated {fmtStamp(index.generated_at)}.</p>
                  {found.hits.length ? (
                    <div className="rank-wrap">
                      <table className="ledger rank">
                        <thead><tr><th>Domain</th><th>First seen</th><th>Listed by</th></tr></thead>
                        <tbody>
                          {found.hits.map(h => (
                            <tr key={h.domain} data-index-row={h.domain}>
                              <td className="who" data-l="Domain"><DomainName domain={h.domain} /></td>
                              <td data-l="First seen">{h.first_seen ? <><span title={fmtStamp(h.first_seen)}>{ago(h.first_seen, model.now)}</span><span className="sub">{fmtDay(h.first_seen)}</span></> : <span className="muted">already listed when we first read the blocklists</span>}</td>
                              <td data-l="Listed by">{h.sources.map(x => SOURCE_NAME[x] || x).join(', ')}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : null}
                </div>
              ) : null}
          </div>
        ) : null}
        <p className="note-row"><span>{rows.length ? <>Only the {plural(rows.length, 'newest domain')} are published. </> : null}{fmtInt(t.baseline)} older entries were already listed when we first read the blocklists and are not shown, so first seen means first seen in a blocklist, not when the site was registered. A domain is tied to an address only when that address appears on the page urlscan saw; many kits load it from a server instead, so most rows have no link. Domains and IPs are shown as plain text, domains defanged, never as links. Listed domains that still resolve are also saved at the Wayback Machine{t.archived ? ` (${fmtInt(t.archived)} have a capture so far)` : ''}: archive.org fetches the page, we never do. A snapshot address is text to copy, not a link, because an archived drainer page replays its scripts in your browser and could still ask to connect a wallet. IPs come from public DNS (Cloudflare and Google DNS-over-HTTPS) and ASNs from Team Cymru; the sites themselves are never contacted. A Cloudflare address means the real host is hidden behind its proxy, and a shared-host domain (pages.dev, github.io and the like) resolves to the platform, not the operator.</span></p>
      </div>
    </section>
  )
}
