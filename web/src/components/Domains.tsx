import { useDeferredValue, useEffect, useMemo, useState } from 'react'
import { SOURCE_NAME, asName, clusterText, defang, domainsCSV, foundByUs, isOurSource, looksLikeIp, matchesQuery, normalizeQuery, searchIndex, shortHash, urlscanHref } from '@/lib/domains'
import { ago, fmtDay, fmtDec, fmtInt, fmtStamp, mid, pl } from '@/lib/format'
import { t } from '@/i18n/core'
import type { Key } from '@/i18n/en'
import { tr } from '@/i18n/react'
import type { Case, Model } from '@/lib/model'
import type { ClusterName, DomainArchive, DomainCluster, DomainRow, KitFile, PdFacts as PdFactsT, ProjectIdInfo, SourceStatus } from '@/lib/types'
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
  if (a.status === 'blocked') return <span className="sub muted" data-archive="blocked">{t('dm.archiveBlocked')}</span>
  return null
}

/** source names for display; the kit pivot is not a blocklist */
const sourceLabel = (s: string) => (isOurSource(s) ? t('dm.foundBadge') : SOURCE_NAME[s] || s)

/** "found by us" badge and how the kit pivot reached the domain (the seed domain defanged, never a link) */
export function PivotNote({ r }: { r: DomainRow }) {
  const ours = foundByUs(r)
  const p = r.pivot
  const seed = p?.seed_domain && p.seed_domain !== r.domain ? p.seed_domain : null      // the seed's own row: no "same as itself"
  const how = p ? (p.via === 'project_id'
    ? (seed ? t('dm.sameProject', { d: defang(seed) }) : t('dm.sameProjectAny'))
    : p.via === 'brand_favicon' ? t('dm.viaBrandFav') : p.via === 'brand_title' ? t('dm.viaBrandTitle')
    : p.via === 'otx_pdns' ? (seed ? t('dm.samePdns', { d: defang(seed) }) : t('dm.samePdnsAny'))
    : p.via === 'registrant' ? t('dm.sameRegistrant', { d: seed ? defang(seed) : '', n: fmtInt(Number(p.value_short) || 0) })
    : p.via === 'pd_similar' ? t('dm.samePd', { d: seed ? defang(seed) : '', by: p.value_short.split(',').map(x => (x === 'favicon' ? t('dm.by.favicon') : x === 'kit' ? t('dm.by.kit') : t('dm.by.ip'))).join(' + ') })
    : (seed ? t('dm.sameKit', { d: defang(seed) }) : t('dm.sameKitAny'))) : ''
  if (!ours && !p && !r.campaign_label) return null
  return (
    <>
      {ours || p ? (
        <span className="sub dom-pivot" data-pivot={p?.via || 'source'} title={ours ? t('dm.foundTitle') : undefined}>
          {how ? <span className="dom-pivot-how">{how}</span> : null}
        </span>
      ) : null}
      {r.campaign_label ? <span className="sub dom-campaign" data-campaign={r.campaign} data-confidence={r.confidence} title={r.confidence ? t('dm.confTitle', { c: r.confidence }) : r.campaign}>{clusterText('', r.campaign_label)}{r.confidence === 'likely' ? ` (${t('dm.confLikely')})` : ''}</span> : null}
    </>
  )
}

/** RDAP hold: the registrar / registry pulled the domain. Good evidence it was abusive, so the row is not dimmed. Also the registration date. */
export function SuspendedBadge({ r }: { r: DomainRow }) {
  if (r.state !== 'suspended' && !r.registered) return null
  return (
    <span className="sub dom-reg">
      {r.state === 'suspended' ? <span className="badge-susp" data-state="suspended" title={t('dm.suspendedTitle', { s: (r.registrar_status || []).join(', ') || '-' })}>{t('dm.suspended')}</span> : null}
      {r.registered ? <span className="dom-regdate" data-registered={r.registered}>{t('dm.registered', { d: r.registered })}</span> : null}
    </span>
  )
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

const SHOWN_IPS = 2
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
  const urlscanLine = u && usIp && !r.shared_host && !(d?.status === 'ok' && cur.some(i => i.ip === usIp))
    ? <span className="sub">{tr('dm.urlscanSaw', { ip: <span className="mono small">{usIp}</span> })}{extra ? ' · ' + extra : ''}</span> : null
  return (
    <>
      {!d ? (u ? <><span className="mono small">{u.ip || t('dm.noIp')}</span><span className="sub">{where(u.asn, asName(u.asnname, u.country), u.country)}</span></> : <span className="muted">{t('dm.notResolved')}</span>) : null}
      {d?.status === 'nxdomain' ? <span className="muted">NXDOMAIN</span> : null}
      {d?.status === 'noanswer' ? <span className="muted">{t('dm.noA')}</span> : null}
      {d?.status === 'error' ? <span className="muted">{t('dm.lookupFailed')}</span> : null}
      {d?.status === 'ok' ? <span className="mono small dnsips" title={cur.map(i => i.ip).join(', ')}>{cur.slice(0, SHOWN_IPS).map(i => i.ip).join(', ')}{cur.length > SHOWN_IPS ? ' ' + t('dm.moreIps', { n: cur.length - SHOWN_IPS }) : ''}</span> : null}
      {d?.status === 'ok' ? <span className="sub">{[...new Set(cur.map(i => where(i.asn, asName(i.asname, i.cc), i.cc)).filter(Boolean))].join('; ') || t('dm.noAsn')}</span> : null}
      {d?.cname ? <span className="sub" title={t('dm.cnameTitle')}>{tr('dm.via', { c: <span className="mono">{defang(d.cname)}</span> })}</span> : null}
      {r.shared_host ? <span className="sub" data-shared-host title={t('dm.shared', { p: r.shared_platform })}>{t('dm.sharedShort', { p: r.shared_platform })}</span> : null}
      {past.length ? <span className="sub" data-past-ips>{t('dm.before', { ips: past.slice(0, 3).map(i => i.ip).join(', ') + (past.length > 3 ? ` +${past.length - 3}` : '') })}</span> : null}
      {d ? urlscanLine : null}
    </>
  )
}

/** A cluster shown by its readable label (current language); the raw id stays in the tooltip and is what the click filters by. */
function ClusterBtn({ id, label, enLabel, onShow, className }: { id: string; label?: ClusterName | null; enLabel?: string; onShow: (id: string) => void; className?: string }) {
  const text = clusterText(id, label, enLabel)
  return <button type="button" className={'linkbtn mono small dom-clbtn' + (className ? ' ' + className : '')} title={id} onClick={() => onShow(id)} aria-label={t('dm.clShow', { id: text })}>{text}</button>
}

/** Where the new domains are hosted: one collapsed block (networks by ASN, then free platforms), scrolls when long. */
export function HostingDetails({ asns, platforms, onAsn }: { asns: { asn: string; asname: string | null; cc: string | null; n: number }[]
  platforms: { platform: string; n: number }[]; onAsn: (asn: string) => void }) {
  return (
    <details className="dom-hosting" data-dom-hosting>
      <summary>{t('dm.hostSummary', { n: fmtInt(asns.length), p: fmtInt(platforms.length) })}</summary>
      <div className="dom-hosting-body">
        <table className="dom-hosting-tbl">
          {asns.length ? (
            <tbody data-top-asn>
              <tr><th colSpan={2} scope="colgroup">{t('dm.hostLine')}</th></tr>
              {asns.map(a => (
                <tr key={a.asn}>
                  <td className="wrapc">{/^\d+$/.test(a.asn) ? <button type="button" className="linkbtn small" onClick={() => onAsn(a.asn)} aria-label={t('dm.hostShow', { asn: asLabel(a.asn) || '' })}>{asLabel(a.asn)}</button> : a.asn}
                    {asName(a.asname, a.cc) ? ' ' + asName(a.asname, a.cc) : ''}</td>
                  <td className="num">{fmtInt(a.n)}</td>
                </tr>
              ))}
            </tbody>
          ) : null}
          {platforms.length ? (
            <tbody data-shared-hosts>
              <tr><th colSpan={2} scope="colgroup" title={t('dm.sharedTitle')}>{t('dm.sharedLine')}</th></tr>
              {platforms.map(h => <tr key={h.platform}><td className="wrapc">{h.platform}</td><td className="num">{fmtInt(h.n)}</td></tr>)}
            </tbody>
          ) : null}
        </table>
      </div>
    </details>
  )
}

/** Kit / projectId clusters (domains_total.clusters, top 20). Picking one puts its id into the search box. Domains are text, never links. */
export function Clusters({ clusters, onShow, now }: { clusters: DomainCluster[]; onShow: (id: string) => void; now: number }) {
  return (
    <div className="dom-clusters" data-dom-clusters>
      <h3 className="dom-cl-h">{t('dm.clH')}</h3>
      <p className="muted small">{t('dm.clP')}</p>
      <div className="rank-wrap">
        <table className="ledger rank">
          <thead><tr><th>{t('dm.clThId')}</th><th>{t('dm.clThDomains')}</th><th>{t('dm.clThKits')}</th><th>{t('dm.clThPids')}</th><th>{t('dm.clThSample')}</th><th>{t('dm.clThLast')}</th></tr></thead>
          <tbody>
            {clusters.map(c => (
              <tr key={c.id} data-cluster-row={c.id}>
                <td data-l={t('dm.clThId')}><ClusterBtn id={c.id} label={c.label} onShow={onShow} /></td>
                <td data-l={t('dm.clThDomains')}>{t('dm.clCounts', { n: fmtInt(c.domains), l: fmtInt(c.listed), f: fmtInt(c.discovered) })}</td>
                <td data-l={t('dm.clThKits')} className="num">{fmtInt(c.hashes)}</td>
                <td data-l={t('dm.clThPids')} className="wrapc">{c.project_ids.length ? c.project_ids.map(p => (
                  <span key={p} className="addr dom-pid"><span className="mono small">{p}</span> <CopyText text={p} label={t('dm.copyPid', { p })} /></span>
                )) : <span className="muted">—</span>}</td>
                <td data-l={t('dm.clThSample')} className="wrapc"><span className="mono small dom-sample">{c.sample.map(defang).join(', ')}</span>{' '}
                  {c.sample.length ? <CopyText text={c.sample.join('\n')} label={t('dm.copySample')} /> : null}</td>
                <td data-l={t('dm.clThLast')}>{c.last_seen ? <span title={fmtStamp(c.last_seen)}>{ago(c.last_seen, now)}</span> : <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

const KIT_SHOWN = 10
const fmtBytes = (n: number | null | undefined) =>
  n == null ? '' : n >= 1048576 ? fmtDec(n / 1048576, 1) + ' MB' : n >= 1024 ? fmtInt(Math.round(n / 1024)) + ' KB' : fmtInt(n) + ' B'
/** first – last seen as days; one day when both are the same */
function SeenRange({ first, last }: { first: string; last: string }) {
  if (!first && !last) return <span className="muted">—</span>
  const a = first ? fmtDay(first) : '', b = last ? fmtDay(last) : ''
  return <span title={[first && fmtStamp(first), last && fmtStamp(last)].filter(Boolean).join(' – ')}>{a && b && a !== b ? <>{a} –<br />{b}</> : a || b}</span>
}

/** A sha256 shortened to 12 hex (`0121eeca54c7…`) with a button that copies the full hash. Plain text, never a link. */
export function HashText({ hash }: { hash: string }) {
  return (
    <span className="addr dom-hash"><span className="mono small" title={hash}>{shortHash(hash)}</span> <CopyText text={hash} label={t('dm.copyHash', { h: hash })} /></span>
  )
}

/** Hosts a kit's pages contacted: defanged text, never links; the button copies the raw names. */
function KitHosts({ hosts }: { hosts: KitFile['hosts'] }) {
  if (!hosts.length) return <span className="muted">—</span>
  return (
    <span className="dom-hosts" title={t('dm.kfHostsTitle')}>
      {hosts.map(h => <span key={h.host} className="mono small dom-host" title={t('dm.kfPages', { n: fmtInt(h.pages) })}>{defang(h.host)}</span>)}
      <CopyText text={hosts.map(h => h.host).join('\n')} label={t('dm.copyHosts')} />
    </span>
  )
}

/** Qualified kit files (domains_total.kit_files, top 50 by domains): 10 shown, then more. */
export function KitFiles({ files, onShow }: { files: KitFile[]; onShow: (id: string) => void }) {
  const [n, setN] = useState(KIT_SHOWN)
  const rows = useMemo(() => [...files].sort((a, b) => b.domains - a.domains), [files])
  return (
    <div className="dom-clusters dom-kits" data-dom-kits>
      <h3 className="dom-cl-h">{t('dm.kfH')}</h3>
      <p className="muted small">{t('dm.kfP')}</p>
      <div className="rank-wrap">
        <table className="ledger rank dom-ioc">
          <thead><tr><th>{t('dm.kfThHash')}</th><th>{t('dm.kfThFile')}</th><th>{t('dm.kfThSeen')}</th><th>{t('dm.kfThDomains')}</th><th>{t('dm.clThId')}</th><th>{t('dm.kfThHosts')}</th></tr></thead>
          <tbody>
            {rows.slice(0, n).map(k => (
              <tr key={k.sha256} data-kit-row={k.sha256}>
                <td data-l={t('dm.kfThHash')}><HashText hash={k.sha256} /></td>
                <td data-l={t('dm.kfThFile')} className="wrapc">{k.path ? <span className="mono small dom-path">{k.path}</span> : <span className="muted small">{t('dm.kfNoPath')}</span>}
                  <span className="sub">{[fmtBytes(k.size), k.mime].filter(Boolean).join(' · ')}</span></td>
                <td data-l={t('dm.kfThSeen')}><SeenRange first={k.first_seen} last={k.last_seen} /></td>
                <td data-l={t('dm.kfThDomains')}>{t('dm.kfCounts', { n: fmtInt(k.domains), l: fmtInt(k.listed), f: fmtInt(k.discovered), a: fmtInt(k.alive) })}</td>
                <td data-l={t('dm.clThId')}>{k.cluster ? <ClusterBtn id={k.cluster} label={k.cluster_label} onShow={onShow} /> : <span className="muted">—</span>}</td>
                <td data-l={t('dm.kfThHosts')} className="wrapc"><KitHosts hosts={k.hosts} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + KIT_SHOWN)}>{t('dm.moreOf', { k: Math.min(KIT_SHOWN, rows.length - n), m: rows.length - n })}</button> : null}
    </div>
  )
}

/** WalletConnect projectIds (domains_total.project_ids); an empty state when none was seen yet. */
export function ProjectIds({ pids, onShow }: { pids: ProjectIdInfo[]; onShow: (id: string) => void }) {
  const [n, setN] = useState(KIT_SHOWN)
  return (
    <div className="dom-clusters dom-pids" data-dom-pids>
      <h3 className="dom-cl-h">{t('dm.pidH')}</h3>
      {!pids.length ? <p className="muted small" data-pid-empty>{t('dm.pidEmpty')}</p> : <>
        <p className="muted small">{t('dm.pidP')}</p>
        <div className="rank-wrap">
          <table className="ledger rank dom-ioc">
            <thead><tr><th>{t('dm.pidThId')}</th><th>{t('dm.kfThDomains')}</th><th>{t('dm.kfThSeen')}</th><th>{t('dm.pidThWhere')}</th><th>{t('dm.clThId')}</th></tr></thead>
            <tbody>
              {pids.slice(0, n).map(p => (
                <tr key={p.id} data-pid-row={p.id}>
                  <td data-l={t('dm.pidThId')} className="wrapc"><span className="addr dom-pid"><span className="mono small">{p.id}</span> <CopyText text={p.id} label={t('dm.copyPid', { p: p.id })} /></span></td>
                  <td data-l={t('dm.kfThDomains')}>{t('dm.kfCounts', { n: fmtInt(p.domains), l: fmtInt(p.listed), f: fmtInt(p.discovered), a: fmtInt(p.alive) })}</td>
                  <td data-l={t('dm.kfThSeen')}><SeenRange first={p.first_seen} last={p.last_seen} /></td>
                  <td data-l={t('dm.pidThWhere')}>{p.sources.map(s => (s === 'url' || s === 'dom' || s === 'kit_js' ? t(('dm.pidSrc.' + s) as 'dm.pidSrc.url') : s)).join(', ')}</td>
                  <td data-l={t('dm.clThId')}>{p.cluster ? <ClusterBtn id={p.cluster} label={p.cluster_label} onShow={onShow} /> : <span className="muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {pids.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + KIT_SHOWN)}>{t('dm.moreOf', { k: Math.min(KIT_SHOWN, pids.length - n), m: pids.length - n })}</button> : null}
      </>}
    </div>
  )
}

/** Kit-file and projectId chips under a domain row: short text, the button copies the full value. */
export function IdChips({ r }: { r: DomainRow }) {
  const kits = r.kit_hashes || []
  const pids = r.project_ids || []
  if (!kits.length && !pids.length) return null
  return (
    <span className="sub dom-ids" data-dom-ids>
      {kits.map(h => <span key={h} className="dom-idchip" data-kit-chip={h}><span className="muted">{t('dm.chipKit')}</span> <HashText hash={h} /></span>)}
      {pids.map(p => <span key={p} className="dom-idchip" data-pid-chip={p}><span className="muted">projectId</span> <span className="addr"><span className="mono small" title={p}>{shortHash(p)}</span> <CopyText text={p} label={t('dm.copyPid', { p })} /></span></span>)}
    </span>
  )
}

/** Chainabuse chain names -> ours (only chains we track can open a case) */
const CA_CHAIN: Record<string, string> = { ETH: 'eth', BINANCE: 'bsc', BASE: 'base', TRON: 'tron' }
const cut = (s: string, n = 56) => (s.length > n ? s.slice(0, n - 1) + '…' : s)

/** PhishDestroy's record of one of our finds, compact: target brand, kit, VirusTotal detections, registration date, its list verdict */
function PdFacts({ pd }: { pd?: PdFactsT }) {
  if (!pd) return null
  const parts = [
    pd.brand && t('dm.pdBrand', { b: pd.brand }), pd.kit && t('dm.pdKit', { k: pd.kit }),
    pd.vt != null && t('dm.pdVt', { n: String(pd.vt), m: String(pd.vt_vendors ?? '?') }), pd.created && t('dm.pdCreated', { d: pd.created }),
    pd.listed_in && t('dm.pdListed', { l: pd.listed_in }),
  ].filter(Boolean)
  return <span className="dom-also-item" data-pd>{parts.join(' · ')}</span>
}

/** "Also reported" line: other sources that list the domain. Chainabuse addresses in full (mono); a tracked one opens its case. */
export function AlsoLine({ r, model, onOpen }: { r: DomainRow; model: Model; onOpen: (c: Case) => void }) {
  if (!r.also?.length) return null
  return (
    <span className="sub dom-also" data-dom-also>
      <span className="muted">{t('dm.alsoH')}</span>
      {r.also.map(a => {
        const items = a.items || []
        const shown = items.slice(0, 2)
        return (
          <span key={a.src} className="dom-also-src" data-also={a.src}>
            <b>{SOURCE_NAME[a.src] || a.src}</b>{' '}
            {a.src === 'phishdestroy' ? <PdFacts pd={a.pd} /> : a.src === 'chainabuse' ? <>
              {t('dm.alsoReports', { n: fmtInt(a.n) })}
              {(a.addresses || []).map(x => {
                const c = CA_CHAIN[x.chain?.toUpperCase()] ? model.byKey.get(CA_CHAIN[x.chain.toUpperCase()] + ':' + x.address) : undefined
                const label = <><span className="mono small dom-ca-addr">{x.address}</span> <span className="muted small">{x.chain}</span></>
                return c ? <button key={x.chain + x.address} type="button" className="linkbtn small dom-ca" onClick={() => onOpen(c)} aria-label={t('dm.openCase', { a: x.address })}>{label}</button>
                  : <span key={x.chain + x.address} className="dom-ca">{label}</span>
              })}
            </> : <>
              {a.src === 'otx' && a.n > shown.length ? t('dm.alsoPulses', { n: fmtInt(a.n) }) + (shown.length ? ': ' : '') : ''}
              {shown.map(i => <span key={i.id} className="dom-also-item" title={i.name}>{cut(i.name || i.id)}</span>)}
              {a.src !== 'otx' && a.n > shown.length ? ' ' + t('dm.alsoMore', { n: fmtInt(a.n - shown.length) }) : ''}
            </>}
          </span>
        )
      })}
    </span>
  )
}

/** last read of each intel source, or why it is not read */
export function SourcesLine({ s, now }: { s: Record<string, SourceStatus>; now: number }) {
  const parts = Object.entries(s).map(([k, v]) => {
    const name = SOURCE_NAME[k] || k
    if (v.status === 'no key') return t('dm.srcNoKey', { name })
    if (v.status === 'failed') return t('dm.srcFailed', { name })
    if (!v.at) return t('dm.srcNever', { name })
    return t('dm.srcOk', { name, ago: ago(v.at, now), n: fmtInt(v.domains) })
  })
  return <span>{t('dm.nSources', { list: parts.join(' · ') })}</span>
}

/** Domains tab: newest domains from the public blocklists (data.json `domains`). Not a rating input. */
export function DrainerDomains({ model, onOpen, initialQuery = '' }: { model: Model; onOpen: (c: Case) => void; initialQuery?: string }) {
  const rows = model.data.domains
  const dt = model.data.domains_total
  const [n, setN] = useState(PAGE)
  const [linkedOnly, setLinkedOnly] = useState(false)
  const [oursOnly, setOursOnly] = useState(false)
  const [aliveOnly, setAliveOnly] = useState(false)
  const [q, setQ] = useState(initialQuery)
  const [idx, setIdx] = useState<IndexState>({ state: 'idle' })
  useEffect(() => { setQ(initialQuery); setN(PAGE) }, [initialQuery])
  const dq = useDeferredValue(q)                               // typing stays instant; the filter runs a beat later
  const queried = useMemo(() => (rows || []).filter(r => matchesQuery(r, dq)), [rows, dq])
  const shown = useMemo(() => queried.filter(r => (!linkedOnly || r.linked.length) && (!oursOnly || foundByUs(r)) && (!aliveOnly || r.alive === true)),
    [queried, linkedOnly, oursOnly, aliveOnly])
  const nOurs = useMemo(() => queried.filter(foundByUs).length, [queried])
  const nAlive = useMemo(() => queried.filter(r => r.alive === true).length, [queried])
  const needle = useMemo(() => {
    const raw = dq.trim().toLowerCase()
    return /\s/.test(raw) ? '' : looksLikeIp(raw) || /^[^/]*_[^/]*(\/[^/]*)?$/.test(raw) && !raw.includes('://') ? raw : normalizeQuery(dq)      // an IPv6 `::1` is not a port
  }, [dq])
  const index = dt?.index
  const labelById = useMemo(() => {                              // every cluster label data.json knows, by id
    const m = new Map<string, ClusterName>()
    for (const x of [...(dt?.clusters || []), ...(dt?.kit_files || []).map(k => ({ id: k.cluster, label: k.cluster_label })),
      ...(dt?.project_ids || []).map(p => ({ id: p.cluster, label: p.cluster_label }))]) if (x.id && x.label) m.set(x.id, x.label)
    return m
  }, [dt])
  const wantIndex = !!index && needle.length >= MIN_INDEX_QUERY
  const indexUrl = index ? index.file + '?v=' + encodeURIComponent(index.generated_at) : ''
  const found = useMemo(() => {
    if (!(idx.state === 'ready' && wantIndex && idx.text != null)) return null
    const base = searchIndex(idx.text, needle, INDEX_SHOWN, index?.columns)
    if (!needle.includes('_')) return base
    const ids = [...labelById].filter(([, l]) => l.en.toLowerCase().includes(needle) || l.uk.toLowerCase().includes(needle)).map(([id]) => id).slice(0, 10)
    const seen = new Set(base.hits.map(h => h.domain))              // a label of the other language: search by the cluster ids it names
    let { total } = base
    const hits = [...base.hits]
    for (const id of ids) {
      const r = searchIndex(idx.text, id, INDEX_SHOWN, index?.columns)
      for (const h of r.hits) if (!seen.has(h.domain)) { seen.add(h.domain); total++; if (hits.length < INDEX_SHOWN) hits.push(h) }
    }
    return { hits, total }
  }, [idx, wantIndex, needle, index?.columns, labelById])
  const rich = !!index?.columns && index.columns.length > 3            // the newer index with listed / DNS / IP / archive / cluster columns
  const showCluster = (id: string) => {
    setQ(id); setN(PAGE); setLinkedOnly(false); setOursOnly(false); setAliveOnly(false)
    document.getElementById('domains')?.scrollIntoView?.({ block: 'start', behavior: 'smooth' })
  }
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
  const iocs = dt.ioc_files && /^[\w.-]+$/.test(dt.ioc_files.csv) && /^[\w.-]+$/.test(dt.ioc_files.json) ? dt.ioc_files : null   // own files only
  const csv = () => download('drainer-domains-' + model.data.generated_at.slice(0, 10) + '.csv', domainsCSV(shown))
  return (
    <section className="sect" id="domains">
      {head}
      <div className="card card-pad frz">
        <dl className="dom-stats">
          {([
            ['dm.st24', dt.new_24h, 'data-dom-24h'],
            ['dm.st7', dt.new_7d, 'data-dom-7d'],
            ...(dt.discovered != null ? [['dm.stFound', dt.discovered, 'data-dom-found']] : []),
            ...(dt.alive != null ? [['dm.stAlive', dt.alive, 'data-dom-alive']] : []),
            ...(dt.states?.suspended ? [['dm.stSuspended', dt.states.suspended, 'data-dom-suspended']] : []),
            ...(dt.archived != null ? [['dm.stArchived', dt.archived, 'data-dom-archived']] : []),
            ...(dt.archive_blocked ? [['dm.stBlocked', dt.archive_blocked, 'data-dom-blocked']] : []),
            ['dm.stLinked', dt.linked, 'data-dom-linked'],
            ['dm.stTotal', dt.listed, 'data-dom-total'],
          ] as [Key, number, string][]).map(([k, v, attr]) => (
            <div key={k}><dt>{t(k)}</dt><dd className="num" {...{ [attr]: '' }}>{fmtInt(v || 0)}</dd></div>
          ))}
        </dl>
        {dt.top_asn?.length || dt.shared_hosts?.length ? <HostingDetails asns={dt.top_asn || []} platforms={dt.shared_hosts || []} onAsn={a => { setQ('AS' + a); setN(PAGE) }} /> : null}
        <div className="filters an-filters" role="group" aria-label={t('dm.filterAria')}>
          <input className="search dom-search" type="search" value={q} onChange={e => { setQ(e.target.value); setN(PAGE) }} aria-label={t('dm.searchAria')}
            placeholder={t('dm.searchPh')} title={t('dm.searchTitle')} autoComplete="off" spellCheck={false} />
          <button className="chipf" aria-pressed={linkedOnly} onClick={() => { setLinkedOnly(x => !x); setN(PAGE) }}>{t('dm.linkedOnly')}</button>
          {dt.discovered != null ? <button className="chipf" data-chip="ours" aria-pressed={oursOnly} onClick={() => { setOursOnly(x => !x); setN(PAGE) }}>{t('dm.foundOnly', { n: nOurs })}</button> : null}
          {dt.alive != null ? <button className="chipf" data-chip="alive" aria-pressed={aliveOnly} onClick={() => { setAliveOnly(x => !x); setN(PAGE) }}>{t('dm.aliveOnly', { n: nAlive })}</button> : null}
          <span className="muted small" data-dom-count>{t('dm.count', { k: shown.length, n: rows.length })}</span>
          <button className="btn csv" onClick={csv} disabled={!shown.length}>{t('dm.csv')}</button>
          {iocs ? <span className="dom-iocdl" title={t('dm.iocTitle', { when: fmtStamp(iocs.generated_at) })}>
            <a className="btn" data-ioc="csv" href={iocs.csv + '?v=' + encodeURIComponent(iocs.generated_at)} download>{t('dm.iocCsv')}</a>
            <a className="btn" data-ioc="json" href={iocs.json + '?v=' + encodeURIComponent(iocs.generated_at)} download>{t('dm.iocJson')}</a>
          </span> : null}
        </div>
        {shown.length ? (
          <div className="rank-wrap">
            <table className="ledger rank">
              <thead><tr><th>{t('dm.thDomain')}</th><th>{t('dm.thFirst')}</th><th>{t('dm.thListed')}</th><th>{t('dm.thResolves')}</th><th>{t('dm.thLinked')}</th><th>{t('dm.thScan')}</th></tr></thead>
              <tbody>
                {shown.slice(0, n).map(r => {
                  const u = r.urlscan
                  return (
                    <tr key={r.domain} data-domain-row={r.domain} className={r.state === 'suspended' ? 'dom-susp' : r.alive === false ? 'dom-dead' : undefined} title={r.state !== 'suspended' && r.alive === false ? t('dm.deadTitle') : undefined}>
                      <td className="who" data-l={t('dm.thDomain')}><DomainName domain={r.domain} /><SuspendedBadge r={r} />{u?.title ? <span className="sub" title={u.title}>{u.title.length > 60 ? u.title.slice(0, 59) + '…' : u.title}</span> : null}<PivotNote r={r} />
                        {r.cluster ? <button type="button" className="linkbtn small dom-cl" title={r.cluster} onClick={() => showCluster(r.cluster!)} aria-label={t('dm.clShow', { id: clusterText(r.cluster, r.cluster_label) })}>{t('dm.inCluster', { id: clusterText(r.cluster, r.cluster_label) })}</button> : null}<IdChips r={r} /><AlsoLine r={r} model={model} onOpen={onOpen} /></td>
                      <td data-l={t('dm.thFirst')}><span title={fmtStamp(r.first_seen)}>{ago(r.first_seen, model.now)}</span><span className="sub">{fmtDay(r.first_seen)}</span></td>
                      <td data-l={t('dm.thListed')}>{r.sources.map(sourceLabel).join(', ')}</td>
                      <td data-l={t('dm.thResolves')} className="wrapc"><ResolvesTo r={r} /></td>
                      <td data-l={t('dm.thLinked')} className="wrapc">
                        {r.linked.length ? r.linked.map(l => {
                          const c = model.byKey.get(l.chain + ':' + l.address)
                          const label = <>{TIER_NAME[l.tier]} <span className="mono">{mid(l.address, 6, 4)}</span> <span className="muted small">{chainShort(l.chain)}{l.via === 'contract' ? '' : t('dm.viaWallet', { via: t(('dm.via.' + l.via) as 'dm.via.payout') })}{l.src === 'chainabuse' ? ' · ' + t('dm.inReport') : ''}</span></>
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
        ) : <p className="empty" data-dom-empty>{q.trim() || linkedOnly || oursOnly || aliveOnly
          ? (q.trim() || oursOnly || aliveOnly ? t('dm.noMatch') : t('dm.noLinked')) + (index && q.trim() ? t('dm.searchBelow') : '.')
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
                        <thead><tr><th>{t('dm.thDomain')}</th><th>{t('dm.thFirst')}</th><th>{t('dm.thListed')}</th>
                          {rich ? <><th>{t('dm.thDns')}</th><th>{t('dm.thArchive')}</th><th>{t('dm.thCluster')}</th></> : null}</tr></thead>
                        <tbody>
                          {found.hits.map(h => (
                            <tr key={h.domain} data-index-row={h.domain} className={h.dns && h.dns !== 'ok' ? 'dom-dead' : undefined}>
                              <td className="who" data-l={t('dm.thDomain')}><DomainName domain={h.domain} />
                                {h.pivot && h.sources.length && h.sources.every(isOurSource) ? <span className="sub dom-pivot"><span className="badge-ours" title={t('dm.foundTitle')}>{t('dm.foundBadge')}</span></span> : null}</td>
                              <td data-l={t('dm.thFirst')}>{h.first_seen ? <><span title={fmtStamp(h.first_seen)}>{ago(h.first_seen, model.now)}</span><span className="sub">{fmtDay(h.first_seen)}</span></> : <span className="muted">{t('dm.alreadyListed')}</span>}</td>
                              <td data-l={t('dm.thListed')}>{h.sources.filter(x => !isOurSource(x)).map(x => SOURCE_NAME[x] || x).join(', ')}
                                {h.listed === false ? <span className="sub muted" data-delisted>{t('dm.delisted')}</span> : null}</td>
                              {rich ? <>
                                <td data-l={t('dm.thDns')} className="wrapc">
                                  {h.dns === 'ok' ? <>{h.ips[0] ? <span className="mono small">{h.ips[0]}</span> : 'ok'}{h.ips.length > 1 ? <span className="sub">{t('dm.moreIps', { n: h.ips.length - 1 })}</span> : null}{h.asn ? <span className="sub">{asLabel(h.asn)}</span> : null}</>
                                    : <span className="muted">{h.dns === 'nx' ? 'NXDOMAIN' : h.dns === 'noanswer' ? t('dm.noA') : h.dns === 'error' ? t('dm.lookupFailed') : t('dm.notResolved')}</span>}
                                </td>
                                <td data-l={t('dm.thArchive')}>{h.archive === 'blocked' ? <span className="muted">{t('dm.archiveBlocked')}</span>
                                  : h.archive ? <span>{t('dm.ixArchived')} <span className="sub">{h.archive.slice(0, 4)}-{h.archive.slice(4, 6)}-{h.archive.slice(6, 8)}</span></span> : <span className="muted">—</span>}</td>
                                <td data-l={t('dm.thCluster')}>{h.cluster ? <ClusterBtn id={h.cluster} label={labelById.get(h.cluster)} enLabel={h.clusterName} onShow={showCluster} /> : <span className="muted">—</span>}</td>
                              </> : null}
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
        {dt.clusters?.length ? <Clusters clusters={dt.clusters} onShow={showCluster} now={model.now} /> : null}
        {dt.kit_files?.length ? <KitFiles files={dt.kit_files} onShow={showCluster} /> : null}
        {dt.project_ids ? <ProjectIds pids={dt.project_ids} onShow={showCluster} /> : null}
        <ul className="dom-notes">
          <li>{rows.length ? t('dm.onlyNewest', { domains: pl('n.newestDomain', rows.length) }) : null}{t('dm.nFirst', { n: fmtInt(dt.baseline) })}</li>
          {dt.discovered != null ? <li>{t('dm.nPivot')}</li> : null}
          <li>{t('dm.nDns')}</li>
          <li>{t('dm.nArchive')}</li>
          <li>{t('dm.nLink')}</li>
          {dt.sources_status ? <li data-dom-sources>{t('dm.nAlso')} <SourcesLine s={dt.sources_status} now={model.now} /></li> : null}
        </ul>
      </div>
    </section>
  )
}
