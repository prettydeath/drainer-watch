import { useDeferredValue, useEffect, useMemo, useState } from 'react'
import { SOURCE_NAME, asName, defang, domainsCSV, matchesQuery, normalizeQuery, searchIndex, urlscanHref } from '@/lib/domains'
import { ago, fmtDay, fmtInt, fmtStamp, mid, pl } from '@/lib/format'
import { t } from '@/i18n/core'
import { tr } from '@/i18n/react'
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
      {copied ? t('sh.copied') : t('sh.copy')}
    </button>
  )
}

/** Wayback Machine capture. The snapshot address is text with a copy button, never a link: an archived drainer page replays its scripts. */
export function ArchiveNote({ a }: { a: DomainArchive | null | undefined }) {
  if (!a) return null
  if ((a.status === 'archived' || a.status === 'exists') && a.snapshot_url)
    return (
      <span className="sub dom-archive" data-archive={a.status}>
        {t('dm.archived')}{a.snapshot_ts ? ' ' + fmtDay(a.snapshot_ts) : ''}{a.status === 'exists' ? t('dm.already') : ''}{' '}
        <span className="sr-only" data-archive-url>{defang(a.snapshot_url)}</span>
        <CopyText text={a.snapshot_url} label={t('dm.copyWayback')} />
      </span>
    )
  if (a.status === 'pending') return <span className="sub muted" data-archive="pending">{t('dm.archivePending')}</span>
  if (a.status === 'error') return <span className="sub muted" data-archive="error">{t('dm.archiveFailed')}</span>
  return null
}

/** A domain as text (defanged), never a link; the button copies the real name. */
export function DomainName({ domain }: { domain: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <span className="addr dom-name">
      <span className="mono" title={t('dm.defangTitle')}>{defang(domain)}</span>{' '}
      <button type="button" className="iconbtn" aria-label={t('dm.copyDomain', { d: domain })} onClick={e => { e.stopPropagation(); copyText(domain); setCopied(true); setTimeout(() => setCopied(false), 1200) }}>
        {copied ? t('sh.copied') : t('sh.copy')}
      </button>
    </span>
  )
}

export function UrlscanLink({ url }: { url: string | null | undefined }) {
  const href = urlscanHref(url)
  return href ? <a className="txlink" href={href} target="_blank" rel="noopener noreferrer">urlscan ↗</a> : <span className="muted">{t('dm.noScan')}</span>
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
    ? <span className="sub">{tr('dm.urlscanSaw', { ip: <span className="mono small">{usIp}</span> })}{extra ? ' · ' + extra : ''}</span> : null
  return (
    <>
      {!d ? (u ? <><span className="mono small">{u.ip || t('dm.noIp')}</span><span className="sub">{where(u.asn, asName(u.asnname, u.country), u.country)}</span></> : <span className="muted">{t('dm.notResolved')}</span>) : null}
      {d?.status === 'nxdomain' ? <span className="muted">NXDOMAIN</span> : null}
      {d?.status === 'noanswer' ? <span className="muted">{t('dm.noA')}</span> : null}
      {d?.status === 'error' ? <span className="muted">{t('dm.lookupFailed')}</span> : null}
      {d?.status === 'ok' ? cur.slice(0, SHOWN_IPS).map(i => (
        <div key={i.ip} className="dnsip"><span className="mono small">{i.ip}</span><span className="sub">{where(i.asn, asName(i.asname, i.cc), i.cc) || t('dm.noAsn')}</span></div>
      )) : null}
      {cur.length > SHOWN_IPS ? <span className="sub">{t('dm.moreIps', { n: cur.length - SHOWN_IPS })}</span> : null}
      {d?.cname ? <span className="sub" title={t('dm.cnameTitle')}>{tr('dm.via', { c: <span className="mono">{defang(d.cname)}</span> })}</span> : null}
      {r.shared_host ? <span className="sub" data-shared-host>{t('dm.shared', { p: r.shared_platform })}</span> : null}
      {past.length ? <span className="sub" data-past-ips>{t('dm.before', { ips: past.slice(0, 3).map(i => i.ip).join(', ') + (past.length > 3 ? ` +${past.length - 3}` : '') })}</span> : null}
      {d ? urlscanLine : null}
    </>
  )
}

/** Domains tab: newest domains from the public blocklists (data.json `domains`). Not a rating input. */
export function DrainerDomains({ model, onOpen, initialQuery = '' }: { model: Model; onOpen: (c: Case) => void; initialQuery?: string }) {
  const rows = model.data.domains
  const dt = model.data.domains_total
  const [n, setN] = useState(PAGE)
  const [linkedOnly, setLinkedOnly] = useState(false)
  const [q, setQ] = useState(initialQuery)
  const [idx, setIdx] = useState<IndexState>({ state: 'idle' })
  useEffect(() => { setQ(initialQuery); setN(PAGE) }, [initialQuery])
  const dq = useDeferredValue(q)                               // typing stays instant; the filter runs a beat later
  const shown = useMemo(() => (rows || []).filter(r => (!linkedOnly || r.linked.length) && matchesQuery(r, dq)), [rows, linkedOnly, dq])
  const needle = useMemo(() => (/\s/.test(dq.trim()) ? '' : normalizeQuery(dq)), [dq])
  const index = dt?.index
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
  const head = <div className="sect-h"><h2>{t('dm.h')}</h2><p>{t('dm.p')}</p></div>
  if (!rows || !dt)
    return <section className="sect" id="domains">{head}<div className="card card-pad margin"><p className="empty">{t('dm.noData')}</p></div></section>
  const csv = () => download('drainer-domains-' + model.data.generated_at.slice(0, 10) + '.csv', domainsCSV(shown))
  return (
    <section className="sect" id="domains">
      {head}
      <div className="card card-pad frz">
        <p className="frz-lead">
          {tr('dm.lead', { n24: <b className="num" data-dom-24h>{fmtInt(dt.new_24h)}</b>, n7: <b className="num" data-dom-7d>{fmtInt(dt.new_7d)}</b> })}
          {' '}{t('dm.listed', { n: dt.listed })}{dt.linked ? tr('dm.linked', { n: <b className="num">{fmtInt(dt.linked)}</b> }) : t('dm.noneLinked')}
        </p>
        {dt.top_asn?.length ? (
          <p className="frz-lead small" data-top-asn>{t('dm.topAsn', { list: dt.top_asn.map(a => `${asLabel(a.asn)} ${asName(a.asname, a.cc) || ''} (${a.n})`.replace('  ', ' ')).join(', ') })}</p>
        ) : null}
        {dt.shared_hosts?.length ? (
          <p className="frz-lead small" data-shared-hosts>{t('dm.sharedHosts', { list: dt.shared_hosts.map(h => `${h.platform} (${h.n})`).join(', ') })}</p>
        ) : null}
        <div className="filters an-filters" role="group" aria-label={t('dm.filterAria')}>
          <input className="search dom-search" type="search" value={q} onChange={e => { setQ(e.target.value); setN(PAGE) }} aria-label={t('dm.searchAria')}
            placeholder={t('dm.searchPh')} autoComplete="off" spellCheck={false} />
          <button className="chipf" aria-pressed={linkedOnly} onClick={() => { setLinkedOnly(x => !x); setN(PAGE) }}>{t('dm.linkedOnly')}</button>
          <span className="muted small" data-dom-count>{t('dm.count', { k: shown.length, n: rows.length })}</span>
          <button className="btn csv" onClick={csv} disabled={!shown.length}>{t('dm.csv')}</button>
        </div>
        {shown.length ? (
          <div className="rank-wrap">
            <table className="ledger rank">
              <thead><tr><th>{t('dm.thDomain')}</th><th>{t('dm.thFirst')}</th><th>{t('dm.thListed')}</th><th>{t('dm.thResolves')}</th><th>{t('dm.thLinked')}</th><th>{t('dm.thScan')}</th></tr></thead>
              <tbody>
                {shown.slice(0, n).map(r => {
                  const u = r.urlscan
                  return (
                    <tr key={r.domain} data-domain-row={r.domain}>
                      <td className="who" data-l={t('dm.thDomain')}><DomainName domain={r.domain} />{u?.title ? <span className="sub" title={u.title}>{u.title.length > 60 ? u.title.slice(0, 59) + '…' : u.title}</span> : null}</td>
                      <td data-l={t('dm.thFirst')}><span title={fmtStamp(r.first_seen)}>{ago(r.first_seen, model.now)}</span><span className="sub">{fmtDay(r.first_seen)}</span></td>
                      <td data-l={t('dm.thListed')}>{r.sources.map(s => SOURCE_NAME[s] || s).join(', ')}</td>
                      <td data-l={t('dm.thResolves')} className="wrapc"><ResolvesTo r={r} /></td>
                      <td data-l={t('dm.thLinked')} className="wrapc">
                        {r.linked.length ? r.linked.map(l => {
                          const c = model.byKey.get(l.chain + ':' + l.address)
                          const label = <>{TIER_NAME[l.tier]} <span className="mono">{mid(l.address, 6, 4)}</span> <span className="muted small">{chainShort(l.chain)}{l.via === 'contract' ? '' : t('dm.viaWallet', { via: t(('dm.via.' + l.via) as 'dm.via.payout') })}</span></>
                          return c ? <button key={l.chain + l.address} className="linkbtn small domchip" onClick={() => onOpen(c)}>{label}</button> : <span key={l.chain + l.address} className="small domchip">{label}</span>
                        }) : <span className="muted">{t('dm.none')}</span>}
                      </td>
                      <td data-l={t('dm.thScan')} className="wrapc"><UrlscanLink url={u?.result_url} /><ArchiveNote a={r.archive} /></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
            {shown.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + 25)}>{t('dm.moreOf', { k: Math.min(25, shown.length - n), m: shown.length - n })}</button> : null}
          </div>
        ) : <p className="empty" data-dom-empty>{q.trim() || linkedOnly
          ? (q.trim() ? t('dm.noMatch') : t('dm.noLinked')) + (index && q.trim() ? t('dm.searchBelow') : '.')
          : t('dm.noNew')}</p>}
        {index && q.trim() ? (
          <div className="dom-index" data-dom-index>
            {!wantIndex ? <p className="muted small">{t('dm.typeMore', { min: MIN_INDEX_QUERY, n: index.count, k: rows.length })}</p>
              : idx.state === 'idle' ? <button className="btn" onClick={loadIndex}>{t('dm.searchAll', { n: index.count })}</button>
              : idx.state === 'loading' ? <p className="muted small" role="status">{t('dm.loadingIndex')}</p>
              : idx.state === 'error' ? <p className="muted small" role="alert">{t('dm.indexError', { e: idx.error })} <button className="linkbtn small" onClick={loadIndex}>{t('dm.tryAgain')}</button></p>
              : found ? (
                <div data-index-results>
                  <p className="small">{tr('dm.found', { count: found.total, n: <b className="num">{fmtInt(found.total)}</b>, needle: <span className="mono">{defang(needle)}</span>, first: found.total > INDEX_SHOWN ? t('dm.firstShown', { k: INDEX_SHOWN }) : '', when: fmtStamp(index.generated_at) })}</p>
                  {found.hits.length ? (
                    <div className="rank-wrap">
                      <table className="ledger rank">
                        <thead><tr><th>{t('dm.thDomain')}</th><th>{t('dm.thFirst')}</th><th>{t('dm.thListed')}</th></tr></thead>
                        <tbody>
                          {found.hits.map(h => (
                            <tr key={h.domain} data-index-row={h.domain}>
                              <td className="who" data-l={t('dm.thDomain')}><DomainName domain={h.domain} /></td>
                              <td data-l={t('dm.thFirst')}>{h.first_seen ? <><span title={fmtStamp(h.first_seen)}>{ago(h.first_seen, model.now)}</span><span className="sub">{fmtDay(h.first_seen)}</span></> : <span className="muted">{t('dm.alreadyListed')}</span>}</td>
                              <td data-l={t('dm.thListed')}>{h.sources.map(x => SOURCE_NAME[x] || x).join(', ')}</td>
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
        <p className="note-row"><span>{rows.length ? t('dm.onlyNewest', { domains: pl('n.newestDomain', rows.length) }) : null}{t('dm.note', { n: dt.baseline, archived: dt.archived ? t('dm.archivedN', { n: dt.archived }) : '' })}</span></p>
      </div>
    </section>
  )
}
