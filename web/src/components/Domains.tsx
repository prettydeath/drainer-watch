import { useMemo, useState } from 'react'
import { SOURCE_NAME, asName, defang, domainsCSV, urlscanHref } from '@/lib/domains'
import { ago, fmtDay, fmtInt, fmtStamp, mid, plural } from '@/lib/format'
import type { Case, Model } from '@/lib/model'
import type { DomainRow } from '@/lib/types'
import { TIER_NAME, chainShort } from '@/lib/vocab'
import { copyText, download } from './shared'

const PAGE = 25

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
export function DrainerDomains({ model, onOpen }: { model: Model; onOpen: (c: Case) => void }) {
  const rows = model.data.domains
  const t = model.data.domains_total
  const [n, setN] = useState(PAGE)
  const [linkedOnly, setLinkedOnly] = useState(false)
  const shown = useMemo(() => (rows || []).filter(r => !linkedOnly || r.linked.length), [rows, linkedOnly])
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
          <button className="chipf" aria-pressed={linkedOnly} onClick={() => { setLinkedOnly(x => !x); setN(PAGE) }}>Tied to a tracked address</button>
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
                      <td data-l="Scan"><UrlscanLink url={u?.result_url} /></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
            {shown.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + 25)}>Show {Math.min(25, shown.length - n)} more of {shown.length - n}</button> : null}
          </div>
        ) : <p className="empty">{linkedOnly ? 'No listed domain is tied to a tracked address yet.' : 'No new domain since the blocklists were first read.'}</p>}
        <p className="note-row"><span>{rows.length ? <>Only the {plural(rows.length, 'newest domain')} are published. </> : null}{fmtInt(t.baseline)} older entries were already listed when we first read the blocklists and are not shown, so first seen means first seen in a blocklist, not when the site was registered. A domain is tied to an address only when that address appears on the page urlscan saw; many kits load it from a server instead, so most rows have no link. Domains and IPs are shown as plain text, domains defanged, never as links. IPs come from public DNS (Cloudflare and Google DNS-over-HTTPS) and ASNs from Team Cymru; the sites themselves are never contacted. A Cloudflare address means the real host is hidden behind its proxy, and a shared-host domain (pages.dev, github.io and the like) resolves to the platform, not the operator.</span></p>
      </div>
    </section>
  )
}
