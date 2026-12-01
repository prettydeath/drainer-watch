import { useContext, useEffect, useMemo, useRef, useState } from 'react'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, XAxis, YAxis } from 'recharts'
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import {
  DEFAULT_FILTER, WINDOWS, atRisk, drainWindow, fmtAllowance, freezeRows, freezeSummary, drainerRows, fmtDuration, perChainSeries, recipients, sortRows, summarize, toCSV, windowOf,
  type DrainerRow, type Filter, type FreezeRow, type Recipient, type SortKey,
} from '@/lib/analytics'
import { DAY, ago, fmtDay, fmtDec, usdAxisW, fmtInt, fmtStamp, fmtTime, fmtUSD, mid, pl } from '@/lib/format'
import { getLang, t } from '@/i18n/core'
import { tr } from '@/i18n/react'
import type { Case, Model } from '@/lib/model'
import type { Freezable, Tier } from '@/lib/types'
import { TIER_NAME, TIER_ORDER, chainLong, chainShort, famSourceNote, labelInfo, roleInfo } from '@/lib/vocab'
import { Addr, download, tv, useMedia } from './shared'
import { WalletLink, WalletNav } from './nav'

const PAGE = 25
const TOP_BARS = 15
const TOP_GANTT = 15
const TOP_RECIPIENTS = 12

const CHAIN_COLOR: Record<string, string> = { eth: 'var(--chart-1)', bsc: 'var(--t2)', base: 'var(--chart-3)', tron: 'var(--t1)' }
const chainColor = (c: string, i: number) => CHAIN_COLOR[c] || ['var(--chart-2)', 'var(--chart-4)', 'var(--t3)'][i % 3]

const tierPhrase = (ts: Tier[]) => {
  const xs = TIER_ORDER.filter(t => ts.includes(t))
  if (xs.length === 3) return t('an.tracked')
  const n = xs.map(x => t(('tierPl.' + x) as 'tierPl.T1'))
  return n.length === 2 ? t('an.and', { a: n[0], b: n[1] }) : n[0] || t('an.no')
}
const css = (o: Record<string, string>) => o as unknown as React.CSSProperties
const kitLine = (c: Case) => {
  const parts: string[] = []
  if (c.famLabel) parts.push(c.famLabel + (c.famSource && c.famSource !== 'hash' ? ' (' + famSourceNote(c.famSource) + ')' : ''))
  if (c.contract_name && c.contract_name !== c.famLabel) parts.push(c.contract_name)
  if (!parts.length) parts.push(c.title)
  if (c.isWallet && !/wallet|гаманець/i.test(parts[0])) parts.push(t('an.wallet'))
  return parts.join(', ')
}


/* ---------------- open allowances ---------------- */

function AtRiskNow({ model, onOpen }: { model: Model; onOpen: (c: Case) => void }) {
  const rows = useMemo(() => atRisk(model), [model])
  const [n, setN] = useState(8)
  const head = <div className="sect-h"><h2>{t('ar.h')}</h2><p>{t('ar.p')}</p></div>
  if (!rows) return <section className="sect" id="at-risk">{head}<div className="card card-pad margin"><p className="empty">{t('ar.notComputed')}</p></div></section>
  const usd = model.data.exposure_total_usd ?? rows.reduce((s, r) => s + (r.usd || 0), 0)
  const victims = new Set(rows.map(r => r.victim.toLowerCase())).size
  return (
    <section className="sect" id="at-risk">
      {head}
      <div className="card card-pad frz">
        <p className="frz-lead">{rows.length ? tr('ar.lead', { usd: <b className="num">{fmtUSD(usd)}</b>, wallets: pl('n.wallet', victims), approvals: pl('n.openApproval', rows.length) }) : t('ar.none')}</p>
        {rows.length ? (
          <div className="rank-wrap">
            <table className="ledger rank">
              <thead><tr><th>{t('ar.thVictim')}</th><th>{t('ar.thSpender')}</th><th>{t('ar.thToken')}</th><th className="r">{t('ar.thAllowance')}</th><th className="r">{t('ar.thBalance')}</th><th className="r">{t('ar.thRisk')}</th><th>{t('ar.thChecked')}</th></tr></thead>
              <tbody>
                {rows.slice(0, n).map((r, i) => (
                  <tr key={r.c.key + r.victim + r.token} className="row" data-risk-row={r.victim} style={css({ '--tc': tv(r.c.tier) })}>
                    <td className="who" data-l={t('ar.thVictim')} data-rank={i + 1} data-tier={t('ar.onChain', { sym: r.symbol || t('ar.token'), chain: chainLong(r.c.chain) })}><Addr value={r.victim} chain={r.c.chain} link /> <span className="muted small">{chainShort(r.c.chain)}</span></td>
                    <td data-l={t('ar.thSpender')}><span className="tg">{TIER_NAME[r.c.tier]}</span> <button className="linkbtn mono small" onClick={() => onOpen(r.c)}>{mid(r.c.address, 6, 4)}</button></td>
                    <td data-l={t('ar.thToken')}><b>{r.symbol || <Addr value={r.token} chain={r.c.chain} />}</b></td>
                    <td className="r" data-l={t('ar.thAllowance')}>{r.allowance}</td>
                    <td className="r num" data-l={t('ar.thBalance')}>{r.balance == null ? <span className="muted">{t('fmt.unknown')}</span> : fmtAllowance(r.balance)}</td>
                    <td className="r" data-l={t('ar.thRisk')}><b className="num">{r.usd == null ? <span className="muted">{t('fmt.unpriced')}</span> : fmtUSD(r.usd)}</b></td>
                    <td data-l={t('ar.thChecked')}>{r.checked ? <span title={fmtStamp(r.checked)}>{ago(r.checked, model.now)}</span> : <span className="muted">{t('fmt.unknown')}</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + 15)}>{t('ar.moreOf', { k: Math.min(15, rows.length - n), m: rows.length - n })}</button> : null}
          </div>
        ) : null}
        <p className="note-row"><span>{t('ar.note')}</span></p>
      </div>
    </section>
  )
}

/* ---------------- freezable now ---------------- */

const ISSUER_COLOR = (i: string | null | undefined) => (/tether/i.test(i || '') ? 'var(--chart-1)' : /circle/i.test(i || '') ? 'var(--t3)' : 'var(--chart-3)')
const issuerOf = (f: Freezable) => f.issuer || (/usdt/i.test(f.symbol || '') ? 'Tether' : /usdc/i.test(f.symbol || '') ? 'Circle' : t('an.unknownIssuer'))
const fmtBal = (b: Freezable['balance']) => {
  const n = typeof b === 'number' ? b : Number(b)
  return b == null || b === '' ? t('fmt.unknown') : Number.isFinite(n) ? fmtDec(n) : String(b)
}
const frzConfig = () => ({ usd: { label: t('fz.label'), color: 'var(--chart-1)' } }) satisfies ChartConfig

function FreezableNow({ model, onOpen }: { model: Model; onOpen: (c: Case) => void }) {
  const s = useMemo(() => freezeSummary(model), [model])
  const [n, setN] = useState(10)
  const [by, setBy] = useState<'traceable' | 'balance'>('traceable')
  const openWallet = useContext(WalletNav)
  const rows = useMemo(() => freezeRows(model, by), [model, by])
  const head = <div className="sect-h"><h2>{t('fz.h')}</h2><p>{t('fz.p')}</p></div>
  if (!model.freezable || !s)
    return <section className="sect" id="freezable">{head}<div className="card card-pad margin"><p className="empty">{t('fz.notComputed')}</p></div></section>
  const issuerText = s.byIssuer.map(([i, u]) => t('fz.issuerPart', { usd: fmtUSD(u), issuer: i, sym: /tether/i.test(i) ? 'USDT' : /circle/i.test(i) ? 'USDC' : t('fz.tokens') })).join(', ')
  const val = (r: FreezeRow) => Math.round(by === 'traceable' ? r.traceable : r.f.usd || 0)
  const data = rows.filter(r => !r.f.already_frozen && val(r) > 0).slice(0, TOP_RECIPIENTS)
    .map(r => ({ id: r.f.chain + ':' + r.f.address + ':' + (r.f.token || r.f.symbol), usd: val(r), r }))
  const ticks = new Map(data.map(d => [d.id, { addr: d.r.f.address, chain: d.r.f.chain }]))
  const h = 30 + data.length * 28
  const untraced = rows.filter(r => !r.f.already_frozen && r.untraced).length
  return (
    <section className="sect" id="freezable">
      {head}
      <div className="card card-pad frz">
        {s.usd > 0 ? (
          <p className="frz-lead">{tr('fz.lead', { t: <b className="num">{fmtUSD(s.traceable)}</b>, syms: s.symbols.join('/') || t('fz.stablecoins'), usd: fmtUSD(s.usd), issuers: issuerText ? ' (' + issuerText + ')' : '' })}
            {s.frozen > 0 ? t('fz.further', { usd: fmtUSD(s.frozen) }) : null}
            {Number.isFinite(s.checked) ? <span className="muted small">{t('fz.checked', { ago: ago(s.checked, model.now) })}</span> : null}</p>
        ) : <p className="frz-lead">{rows.length ? t('fz.noneLeft', { frozen: s.frozen > 0 ? t('fz.frozenTail', { usd: fmtUSD(s.frozen) }) : '' }) : t('fz.none')}</p>}
        {rows.length ? (
          <>
            <div className="filters an-filters" role="group" aria-label={t('fz.orderAria')}>
              <span className="fl">{t('fz.orderBy')}</span>
              <button className="chipf" aria-pressed={by === 'traceable'} onClick={() => setBy('traceable')}>{t('fz.byTraceable')}</button>
              <button className="chipf" aria-pressed={by === 'balance'} onClick={() => setBy('balance')}>{t('fz.byBalance')}</button>
              {untraced ? <span className="muted small frz-warn-n">{t('fz.untracedN', { n: untraced, balances: pl('n.balance', untraced) })}</span> : null}
            </div>
            <div className="frz-two">
              <div className="rank-wrap">
                <table className="ledger rank">
                  <thead><tr><th className="r">#</th><th>{t('fz.thAddress')}</th><th>{t('fz.thLinked')}</th><th>{t('fz.thToken')}</th><th className="r">{t('fz.thBalance')}</th><th className="r">{t('fz.thKnown')}</th><th>{t('fz.thStatus')}</th></tr></thead>
                  <tbody>
                    {rows.slice(0, n).map((r, i) => {
                      const { f, c } = r
                      const tier = c?.tier || f.drainer_tier
                      const ev = c ? [...new Set([...c.labels, ...c.evidence.map(e => e.type)])].map(l => labelInfo(l)[0]) : []
                      return [
                        <tr key={'r' + i} className={'row' + (f.already_frozen ? ' frozen' : '') + (r.untraced && !f.already_frozen ? ' has-warn' : '')} data-frz-row={f.address} style={css({ '--tc': tv(tier) })}
                          tabIndex={0} onClick={() => openWallet?.(f.chain, f.address)} onKeyDown={e => { if (e.key === 'Enter' && e.target === e.currentTarget) openWallet?.(f.chain, f.address) }}
                          aria-label={t('wl.aria', { a: f.address })}>
                          <td className="r rk" data-l="#">{i + 1}</td>
                          <td className="who" data-l={t('fz.thAddress')} data-rank={i + 1} data-tier={t('ar.onChain', { sym: f.symbol || '', chain: chainLong(f.chain) })}>
                            <Addr value={f.address} chain={f.chain} link /> <span className="muted small">{chainShort(f.chain)}</span>
                            <span className="kit">{roleInfo(f.role)[0].toLowerCase()}</span>
                          </td>
                          <td data-l={t('fz.lLinked')} className="wrapc">
                            {tier ? <span className="tg">{TIER_NAME[tier as Tier] ?? tier}</span> : null} {c ? <button className="linkbtn mono small" onClick={e => { e.stopPropagation(); onOpen(c) }}>{mid(f.drainer, 6, 4)}</button> : <Addr value={f.drainer} chain={f.chain} />}
                            {ev.length ? <span className="sub ev" title={ev.join(', ')}>{ev.slice(0, 2).join(', ')}{ev.length > 2 ? ' +' + (ev.length - 2) : ''}</span> : null}
                          </td>
                          <td data-l={t('fz.thToken')}><span className="iss" style={css({ '--ic': ISSUER_COLOR(issuerOf(f)) })}><i />{f.symbol || t('ar.token')}</span><span className="sub">{issuerOf(f)}</span></td>
                          <td className="r" data-l={t('fz.thBalance')}><b className="num">{f.usd == null ? <span className="muted">{t('fmt.unpriced')}</span> : fmtUSD(f.usd)}</b><span className="sub num">{fmtBal(f.balance)} {f.symbol || ''}</span></td>
                          <td className="r" data-l={t('fz.thKnown')}><span className="num">{c ? fmtUSD(r.known) : <span className="muted">{t('fmt.unknown')}</span>}</span><span className="sub">{t('fz.traceable', { usd: fmtUSD(r.traceable) })}</span></td>
                          <td data-l={t('fz.thStatus')}>{f.already_frozen ? <span className="badge-frozen">{t('fz.frozen')}</span> : <span className="muted">{t('fz.notFrozen')}</span>}{f.checked_at ? <span className="sub" title={fmtStamp(f.checked_at)}>{t('fz.checkedAgo', { ago: ago(f.checked_at, model.now) })}</span> : null}</td>
                        </tr>,
                        r.untraced && !f.already_frozen ? (
                          <tr key={'w' + i} className="warnrow"><td colSpan={7}><span className="frz-warn">{t('fz.warn', { held: fmtUSD(f.usd || 0), known: fmtUSD(r.known) })}</span></td></tr>
                        ) : null,
                      ]
                    })}
                  </tbody>
                </table>
                {rows.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + 15)}>{t('ar.moreOf', { k: Math.min(15, rows.length - n), m: rows.length - n })}</button> : null}
              </div>
              {data.length ? (
                <div className="frz-chart">
                  <h3>{by === 'traceable' ? t('fz.chartTraceable') : t('fz.chartHolders')}</h3>
                  <ChartContainer config={frzConfig()} className="aspect-auto w-full" style={{ height: h }} initialDimension={{ width: 420, height: h }}>
                    <BarChart accessibilityLayer data={data} layout="vertical" margin={{ top: 4, right: 52, left: 4, bottom: 4 }}>
                      <CartesianGrid horizontal={false} strokeDasharray="2 4" />
                      <XAxis type="number" dataKey="usd" tickFormatter={v => fmtUSD(v, true)} tickLine={false} axisLine={{ stroke: 'var(--border)' }} tickCount={3} />
                      <YAxis type="category" dataKey="id" width={128} tickLine={false} axisLine={false} interval={0} tick={<AddrTick rows={ticks} />} />
                      <ChartTooltip cursor={{ fill: 'var(--muted)' }} content={<ChartTooltipContent hideIndicator
                        labelFormatter={(_, p) => { const r = (p?.[0]?.payload as { r: FreezeRow })?.r; return r ? (r.f.symbol || t('ar.token')) + ' (' + issuerOf(r.f) + '), ' + roleInfo(r.f.role)[0].toLowerCase() : '' }}
                        formatter={(_v, _n, item) => { const r = (item.payload as { r: FreezeRow }).r; return (
                          <span className="flex w-full flex-col gap-0.5"><span className="flex justify-between gap-3"><span className="muted">{t('fz.tipBalance')}</span><b className="num">{fmtUSD(r.f.usd || 0)}</b></span><span className="flex justify-between gap-3"><span className="muted">{t('fz.tipTraceable')}</span><b className="num">{fmtUSD(r.traceable)}</b></span><span className="mono" style={{ fontSize: 11 }}>{r.f.address}</span></span>
                        ) }} />} />
                      <Bar dataKey="usd" radius={[0, 2, 2, 0]} isAnimationActive={false}>
                        {data.map(d => <Cell key={d.id} fill={ISSUER_COLOR(issuerOf(d.r.f))} />)}
                        <LabelList dataKey="usd" position="right" className="barlabel" formatter={(v: unknown) => fmtUSD(Number(v), true)} />
                      </Bar>
                    </BarChart>
                  </ChartContainer>
                  <div className="legend small">{[...new Set(data.map(d => issuerOf(d.r.f)))].map(i => <span key={i}><i style={{ background: ISSUER_COLOR(i) }} />{i}</span>)}</div>
                </div>
              ) : null}
            </div>
          </>
        ) : null}
        <p className="note-row"><span>{t('fz.note')}</span></p>
      </div>
    </section>
  )
}

/* ---------------- summary ---------------- */

function SummaryStrip({ model, rows, f, recs }: { model: Model; rows: DrainerRow[]; f: Filter; recs: Recipient[] }) {
  const s = summarize(rows)
  const w = windowOf(f.window)
  const where = f.chain === 'all' ? '' : t('sum.on', { chain: chainLong(f.chain) })
  const kind = tierPhrase(f.tiers)
  const top = rows[0]
  const shared = recs.find(r => r.drainers.length >= 2)
  if (!s.drainers)
    return <p className="summary">{t('sum.none', { kind, where, phrase: w.phrase })}</p>
  return (
    <div className="summary">
      <p>
        {tr('sum.lead', { count: s.drainers, n: <b className="num">{fmtInt(s.drainers)}</b>, kind, where, phrase: w.phrase, usd: <b className="num">{fmtUSD(s.usd)}</b>, victims: <b className="num">{fmtInt(s.victims)}</b>,
          top3: s.drainers > 3 && s.usd > 0 ? tr('sum.top3', { pct: <b className="num">{Math.round(s.top3Share * 100)}%</b> }) : '' })}
        {top && top.usd > 0 ? tr('sum.largest', { addr: <span className="mono">{mid(top.c.address)}</span>, chain: chainLong(top.c.chain), tier: TIER_NAME[top.c.tier].toLowerCase(), usd: fmtUSD(top.usd), from: fmtDay(top.start), to: fmtDay(top.last) }) : null}
        {shared ? tr('sum.shared', { addr: <span className="mono">{mid(shared.wallet)}</span>, drainers: pl('n.drainer', shared.drainers.length), nd: shared.drainers.length }) : null}
      </p>
      {s.unpriced || model.drains.length >= 500 ? (
        <p className="muted small">{s.unpriced ? t('sum.unpriced', { drains: pl('n.drain', s.unpriced) }) : null}{t('sum.cover', { to: Number.isFinite(drainWindow(model).from) ? t('sum.to', { when: fmtStamp(drainWindow(model).from) }) : '' })}</p>
      ) : null}
    </div>
  )
}

/* ---------------- ranked table ---------------- */

// labels are dictionary keys (col.*): resolved at render so they follow the language
const COLS: { key: SortKey | null; label: string; num?: boolean; cls?: string }[] = [
  { key: 'rank', label: 'rank', num: true },
  { key: null, label: 'drainer' },
  { key: 'usd', label: 'taken', num: true },
  { key: 'victims', label: 'victims', num: true },
  { key: 'drains', label: 'drains', num: true },
  { key: 'start', label: 'start', num: true },
  { key: 'last', label: 'last', num: true },
  { key: 'duration', label: 'duration', num: true },
  { key: 'recipients', label: 'recipients', num: true },
  { key: 'exposure', label: 'exchanges', num: true },
  { key: null, label: 'cluster' },
]
const colName = (l: string) => t(('col.' + l) as 'col.rank')

function Recipients({ r }: { r: DrainerRow }) {
  const [all, setAll] = useState(false)
  if (!r.recipients.length) return <span className="muted">{t('rk.noneRecorded')}</span>
  const shown = all ? r.recipients : r.recipients.slice(0, 2)
  return (
    <ul className="recips">
      {shown.map(p => (
        <li key={p.wallet + p.role}>
          <Addr value={p.wallet} chain={r.c.chain} link /> <span className="muted small" title={roleInfo(p.role)[1]}>{roleInfo(p.role)[0].toLowerCase()}{p.share ? ' ' + Math.round(p.share * 100) + '%' : ''}</span> <WalletLink chain={r.c.chain} address={p.wallet} />
        </li>
      ))}
      {r.recipients.length > 2 ? (
        <li><button type="button" className="linkbtn small" onClick={e => { e.stopPropagation(); setAll(a => !a) }} aria-expanded={all}>{all ? t('rk.fewer') : t('rk.more', { n: r.recipients.length - 2 })}</button></li>
      ) : null}
    </ul>
  )
}

function RankTable({ model, rows, onOpen }: { model: Model; rows: DrainerRow[]; onOpen: (c: Case) => void }) {
  const [sort, setSort] = useState<{ key: SortKey; dir: 'asc' | 'desc' }>({ key: 'rank', dir: 'asc' })
  const small = useMedia('(max-width: 640px)')
  const page = small ? 10 : PAGE
  const [n, setN] = useState(page)
  useEffect(() => setN(page), [rows, page])
  const sorted = useMemo(() => sortRows(rows, sort.key, sort.dir), [rows, sort])
  const clusters = useMemo(() => new Map(model.data.clusters.map(c => [c.cluster, c])), [model])
  const click = (k: SortKey) =>
    setSort(s => (s.key === k ? { key: k, dir: s.dir === 'asc' ? 'desc' : 'asc' } : { key: k, dir: k === 'rank' ? 'asc' : 'desc' }))
  return (
    <>
      <div className="rank-wrap">
        <table className="ledger rank">
          <thead>
            <tr>{COLS.map(col => (
              <th key={col.label} className={col.num ? 'r' : undefined} aria-sort={col.key && sort.key === col.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
                {col.key ? (
                  <button type="button" className="sorth" onClick={() => click(col.key!)}>
                    {colName(col.label)}<span aria-hidden="true" className="arrow">{sort.key === col.key ? (sort.dir === 'asc' ? '▲' : '▼') : '↕'}</span>
                  </button>
                ) : colName(col.label)}
              </th>
            ))}</tr>
          </thead>
          <tbody>
            {sorted.slice(0, n).map(r => {
              const c = r.c
              const cl = r.cluster ? clusters.get(r.cluster) : null
              return (
                <tr key={c.key} className="row" data-rank-row={c.key} style={css({ '--tc': tv(c.tier) })} tabIndex={0}
                  onClick={() => onOpen(c)} onKeyDown={e => { if (e.key === 'Enter' && e.target === e.currentTarget) onOpen(c) }}
                  aria-label={t('rk.aria', { no: c.caseNo, rank: r.rank })}>
                  <td className="r rk" data-l={t('col.rankL')}>{r.rank}</td>
                  <td className="who" data-l={t('col.drainer')} data-rank={r.rank} data-tier={c.tier + ' ' + TIER_NAME[c.tier].toLowerCase() + ', ' + chainLong(c.chain)}>
                    <span className="tg">{TIER_NAME[c.tier]}</span> <Addr value={c.address} chain={c.chain} h={8} t={6} link /> <span className="muted small">{chainShort(c.chain)}</span>
                    <span className="kit" title={c.family ? t('cf.famHash', { h: c.family }) : undefined}>{kitLine(c)}</span>
                  </td>
                  <td className="r" data-l={t('col.taken')}><b className="num">{r.usd ? fmtUSD(r.usd) : <span className="muted">{fmtUSD(0)}</span>}</b>{r.unpriced ? <span className="sub">{t('rk.unpriced', { n: r.unpriced })}</span> : null}{c.approvalOnly ? <span className="sub">{t('rk.approvalOnly')}</span> : null}{Math.min(model.freezeByCase.get(c.key)?.usd || 0, r.usd) > 0 ? <span className="frz-b" title={t('rk.frzTitle', { usd: fmtUSD(model.freezeByCase.get(c.key)!.usd) })}>{t('rk.freezable', { usd: fmtUSD(Math.min(model.freezeByCase.get(c.key)!.usd, r.usd), true) })}</span> : null}</td>
                  <td className="r" data-l={t('col.victims')}>{fmtInt(r.victims)}</td>
                  <td className="r" data-l={t('col.drains')}>{fmtInt(r.drains)}</td>
                  <td className="r" data-l={t('col.start')}><span title={fmtStamp(r.start)}>{fmtDay(r.start)}</span><span className="sub">{fmtTime(r.start)} UTC</span></td>
                  <td className="r" data-l={t('col.last')}><span title={fmtStamp(r.last)}>{ago(r.last, model.now)}</span><span className="sub">{fmtDay(r.last)}, {fmtTime(r.last)}</span></td>
                  <td className="r" data-l={t('col.duration')}>{fmtDuration(r.duration)}</td>
                  <td className="wrapc" data-l={t('col.recipients')}><Recipients r={r} /></td>
                  <td className={'wrapc' + (r.exposure.length ? '' : ' nil')} data-col="exchanges" data-l={t('col.exchanges')}>{r.exposure.length ? r.exposure.map(e => <span key={e.entity} className="xp">{e.entity} {e.usd ? fmtUSD(e.usd, true) : <span className="muted">{t('fmt.unpriced')}</span>}</span>) : <span className="muted">{t('rk.noneSeen')}</span>}</td>
                  <td className={r.cluster ? undefined : 'nil'} data-l={t('col.cluster')}>{cl ? <span className="clu" title={t('rk.clusterTitle', { drainers: pl('n.drainer', cl.members.length), wallets: pl('n.payoutWallet', cl.shared_wallets.length), nd: cl.members.length, nw: cl.shared_wallets.length })}><span className="mono small">{cl.cluster}</span><span className="sub">{pl('n.member', cl.members.length)}</span></span> : r.cluster ? <span className="mono small">{r.cluster}</span> : <span className="muted">{t('rk.none')}</span>}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {sorted.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + page)}>{t('rk.moreOf', { k: Math.min(page, sorted.length - n), m: sorted.length - n })}</button> : null}
    </>
  )
}

/* ---------------- charts ---------------- */

const AddrTick = ({ x, y, payload, rows }: { x?: number; y?: number; payload?: { value: string }; rows: Map<string, { addr: string; chain: string }> }) => {
  const r = rows.get(payload?.value || '')
  if (!r) return null
  return (
    <text x={x} y={y} dy={4} textAnchor="end" className="ytick">
      <tspan className="mono">{mid(r.addr, 6, 4)}</tspan><tspan className="muted-t"> {chainShort(r.chain)}</tspan>
    </text>
  )
}

const topConfig = () => ({ usd: { label: t('ch.taken'), color: 'var(--chart-1)' } }) satisfies ChartConfig

function TopDrainers({ rows, onOpen }: { rows: DrainerRow[]; onOpen: (c: Case) => void }) {
  const data = useMemo(() => rows.filter(r => r.usd > 0).sort((a, b) => b.usd - a.usd).slice(0, TOP_BARS)
    .map(r => ({ id: r.c.key, usd: Math.round(r.usd), tier: r.c.tier, r })), [rows])
  const ticks = useMemo(() => new Map(data.map(d => [d.id, { addr: d.r.c.address, chain: d.r.c.chain }])), [data])
  if (!data.length) return <p className="empty">{t('ch.noPriced')}</p>
  const h = 30 + data.length * 28
  return (
    <ChartContainer config={topConfig()} className="aspect-auto w-full" style={{ height: h }} initialDimension={{ width: 560, height: h }}>
      <BarChart accessibilityLayer data={data} layout="vertical" margin={{ top: 4, right: 56, left: 4, bottom: 4 }}>
        <CartesianGrid horizontal={false} strokeDasharray="2 4" />
        <XAxis type="number" dataKey="usd" tickFormatter={v => fmtUSD(v, true)} tickLine={false} axisLine={{ stroke: 'var(--border)' }} tickCount={4} />
        <YAxis type="category" dataKey="id" width={128} tickLine={false} axisLine={false} interval={0} tick={<AddrTick rows={ticks} />} />
        <ChartTooltip cursor={{ fill: 'var(--muted)' }} content={<ChartTooltipContent hideIndicator
          labelFormatter={(_, p) => { const r = (p?.[0]?.payload as { r: DrainerRow })?.r; return r ? r.c.tier + ' ' + r.c.title + ', ' + chainLong(r.c.chain) : '' }}
          formatter={(v, _n, item) => { const r = (item.payload as { r: DrainerRow }).r; return (
            <span className="flex w-full flex-col gap-0.5"><span className="flex justify-between gap-3"><span className="muted">{t('ch.taken')}</span><b className="num">{fmtUSD(Number(v))}</b></span><span className="flex justify-between gap-3"><span className="muted">{t('ch.victims')}</span><b className="num">{fmtInt(r.victims)}</b></span><span className="mono" style={{ fontSize: 11 }}>{r.c.address}</span></span>
          ) }} />} />
        <Bar dataKey="usd" radius={[0, 2, 2, 0]} isAnimationActive={false} cursor="pointer" onClick={(d: unknown) => { const r = (d as { payload?: { r?: DrainerRow } })?.payload?.r; if (r) onOpen(r.c) }}>
          {data.map(d => <Cell key={d.id} fill={tv(d.tier)} />)}
          <LabelList dataKey="usd" position="right" className="barlabel" formatter={(v: unknown) => fmtUSD(Number(v), true)} />
        </Bar>
      </BarChart>
    </ChartContainer>
  )
}

function useWidth<T extends HTMLElement>(fallback: number): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null)
  const [w, setW] = useState(fallback)
  useEffect(() => {
    const el = ref.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(es => { const x = Math.round(es[0].contentRect.width); if (x > 0) setW(x) })
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  return [ref, w]
}

function Gantt({ rows, now, onOpen }: { rows: DrainerRow[]; now: number; onOpen: (c: Case) => void }) {
  const [box, width] = useWidth<HTMLDivElement>(900)
  const [hover, setHover] = useState<{ r: DrainerRow; x: number; y: number } | null>(null)
  const top = useMemo(() => rows.filter(r => Number.isFinite(r.start) && Number.isFinite(r.last))
    .sort((a, b) => b.usd - a.usd || b.drains - a.drains).slice(0, TOP_GANTT), [rows])
  if (!top.length) return <p className="empty">{t('ch.noGantt')}</p>
  // left gutter fits the longest tier name plus a short address in each language
  const W = Math.max(600, width), L = getLang() === 'uk' ? 178 : 142, R = 18, T = 26, RH = 26
  const Hh = T + top.length * RH + 6
  let lo = Math.min(...top.map(r => r.start)), hi = Math.max(now, ...top.map(r => r.last))
  if (hi - lo < 3600e3) lo = hi - 3600e3
  const pad = (hi - lo) * 0.02
  lo -= pad
  const xs = (t: number) => L + ((t - lo) / (hi - lo)) * (W - L - R)
  const short = hi - lo <= 2 * DAY
  const ticks = Array.from({ length: 5 }, (_, i) => lo + pad + ((hi - lo - pad) * i) / 4)
  return (
    <div className="gantt-scroll" ref={box}>
      <div className="gantt-box" style={{ width: W }}>
        <svg className="gantt" width={W} height={Hh} role="img" aria-label={t('ch.ganttAria', { n: top.length })}>
          {ticks.map((t, i) => (
            <g key={i}>
              <line className="gl" x1={xs(t)} x2={xs(t)} y1={T - 6} y2={Hh} />
              <text className="xt" x={xs(t)} y={T - 12} textAnchor={i === 4 ? 'end' : i === 0 ? 'start' : 'middle'}>{short ? fmtDay(t) + ' ' + fmtTime(t) : fmtDay(t)}</text>
            </g>
          ))}
          <line className="nowl" x1={xs(now)} x2={xs(now)} y1={T - 6} y2={Hh} />
          {top.map((r, i) => {
            const y = T + i * RH + RH / 2
            const x0 = xs(r.start), x1 = Math.max(x0 + 3, xs(r.last))
            const ds = r.c.drainList.filter(d => Number.isFinite(d.t) && d.t >= lo)
            return (
              <g key={r.c.key} className="grow" role="button" tabIndex={0} aria-label={t('ch.ganttRowAria', { no: r.c.caseNo, tier: r.c.tier, usd: fmtUSD(r.usd) })}
                style={css({ '--tc': tv(r.c.tier) })}
                onClick={() => onOpen(r.c)} onKeyDown={e => { if (e.key === 'Enter') onOpen(r.c) }}
                onMouseEnter={e => { const b = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect(); setHover({ r, x: Math.min(e.clientX - b.left, W - 220), y }) }}
                onMouseLeave={() => setHover(null)}>
                <rect className="hit" x={0} y={y - RH / 2} width={W} height={RH} />
                <line className="rl" x1={L} x2={W - R} y1={y + RH / 2} y2={y + RH / 2} />
                <text className="lab" x={L - 8} y={y} dy={4} textAnchor="end"><tspan className="tgt">{TIER_NAME[r.c.tier]}</tspan> <tspan className="mono">{mid(r.c.address, 6, 4)}</tspan></text>
                <rect className="bar" x={x0} y={y - 5} width={x1 - x0} height={10} rx={2} />
                {ds.map(d => <circle key={d.tx + d.victim} className="dot" cx={xs(d.t)} cy={y} r={d.usd ? 2.6 + Math.min(3.4, Math.log10(1 + d.usd) * 0.8) : 2.2}><title>{fmtStamp(d.t)}: {d.usd == null ? t('cs.unpricedSym', { sym: d.symbol || '' }) : fmtUSD(d.usd)}</title></circle>)}
              </g>
            )
          })}
        </svg>
        {hover ? (
          <div className="chart-tip gantt-tip" style={{ left: hover.x + 12, top: hover.y + 14 }} role="status">
            <div className="chart-tip-label">{TIER_NAME[hover.r.c.tier]}: {hover.r.c.title}, {chainLong(hover.r.c.chain)}</div>
            <div className="chart-tip-row"><span className="chart-tip-name">{t('ch.start')}</span><span className="chart-tip-val">{fmtStamp(hover.r.start)}</span></div>
            <div className="chart-tip-row"><span className="chart-tip-name">{t('ch.last')}</span><span className="chart-tip-val">{fmtStamp(hover.r.last)}</span></div>
            <div className="chart-tip-row"><span className="chart-tip-name">{t('ch.taken')}</span><span className="chart-tip-val">{fmtUSD(hover.r.usd)}</span></div>
            <div className="chart-tip-row"><span className="chart-tip-name">{t('ch.drains')}</span><span className="chart-tip-val">{t('ch.published', { n: hover.r.drains, k: hover.r.c.drainList.length })}</span></div>
          </div>
        ) : null}
      </div>
    </div>
  )
}

const recConfig = () => ({ usd: { label: t('ch.received'), color: 'var(--chart-3)' } }) satisfies ChartConfig

function WhoReceives({ recs, onOpen }: { recs: Recipient[]; onOpen: (c: Case) => void }) {
  const openWallet = useContext(WalletNav)
  const data = useMemo(() => recs.filter(r => r.usd > 0).slice(0, TOP_RECIPIENTS)
    .map(r => ({ id: r.chain + ':' + r.wallet, usd: Math.round(r.usd), n: r.drainers.length, rec: r })), [recs])
  const ticks = useMemo(() => new Map(data.map(d => [d.id, { addr: d.rec.wallet, chain: d.rec.chain }])), [data])
  const list = recs.slice().sort((a, b) => b.drainers.length - a.drainers.length || b.usd - a.usd).slice(0, 8)
  if (!recs.length) return <p className="empty">{t('ch.noRecipients')}</p>
  const h = 30 + data.length * 28
  return (
    <div className="rec-two">
      {data.length ? (
        <ChartContainer config={recConfig()} className="aspect-auto w-full" style={{ height: h }} initialDimension={{ width: 560, height: h }}>
          <BarChart accessibilityLayer data={data} layout="vertical" margin={{ top: 4, right: 92, left: 4, bottom: 4 }}>
            <CartesianGrid horizontal={false} strokeDasharray="2 4" />
            <XAxis type="number" dataKey="usd" tickFormatter={v => fmtUSD(v, true)} tickLine={false} axisLine={{ stroke: 'var(--border)' }} tickCount={4} />
            <YAxis type="category" dataKey="id" width={128} tickLine={false} axisLine={false} interval={0} tick={<AddrTick rows={ticks} />} />
            <ChartTooltip cursor={{ fill: 'var(--muted)' }} content={<ChartTooltipContent hideIndicator
              labelFormatter={(_, p) => { const r = (p?.[0]?.payload as { rec: Recipient })?.rec; return r ? t('ch.onChain', { roles: r.roles.map(x => roleInfo(x)[0]).join(', '), chain: chainLong(r.chain) }) : '' }}
              formatter={(v, _n, item) => { const r = (item.payload as { rec: Recipient }).rec; return (
                <span className="flex w-full flex-col gap-0.5"><span className="flex justify-between gap-3"><span className="muted">{t('ch.received')}</span><b className="num">{fmtUSD(Number(v))}</b></span><span className="flex justify-between gap-3"><span className="muted">{t('ch.fedBy')}</span><b className="num">{pl('n.drainer', r.drainers.length)}</b></span><span className="mono" style={{ fontSize: 11 }}>{r.wallet}</span>{r.basis === 'window' ? <span className="muted">{t('ch.publishedOnly')}</span> : null}</span>
              ) }} />} />
            <Bar dataKey="usd" radius={[0, 2, 2, 0]} isAnimationActive={false} cursor="pointer" onClick={(d: unknown) => { const r = (d as { payload?: { rec?: Recipient } })?.payload?.rec; if (r) openWallet?.(r.chain, r.wallet) }}>
              {data.map(d => <Cell key={d.id} fill={d.n >= 2 ? 'var(--t1)' : 'var(--chart-3)'} />)}
              <LabelList dataKey="n" position="right" className="barlabel" formatter={(v: unknown) => pl('n.drainer', Number(v))} />
            </Bar>
          </BarChart>
        </ChartContainer>
      ) : <p className="empty">{t('ch.noPricedRec')}</p>}
      <ul className="links reclist">
        {list.map(r => (
          <li key={r.chain + r.wallet}>
            <Addr value={r.wallet} chain={r.chain} h={8} t={6} link /> <WalletLink chain={r.chain} address={r.wallet} />
            <span className="muted small">{r.roles.map(x => roleInfo(x)[0].toLowerCase()).join(', ')}, {chainShort(r.chain)}</span>
            <span className={'small' + (r.drainers.length >= 2 ? ' shared' : '')}>{tr('ch.fedByN', { n: r.drainers.length >= 2 ? <b>{t('ch.nDrainers', { n: r.drainers.length })}</b> : t('ch.oneDrainer') })}</span>
            {r.drainers.slice(0, 3).map(c => <button key={c.key} className="linkbtn small mono" onClick={() => onOpen(c)}>{mid(c.address, 6, 4)}</button>)}
            {r.drainers.length > 3 ? <span className="muted small">+{r.drainers.length - 3}</span> : null}
            <span className="num small rgt">{r.usd ? fmtUSD(r.usd) : <span className="muted">{t('fmt.unpriced')}</span>}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

function PerChain({ rows }: { rows: DrainerRow[] }) {
  const s = useMemo(() => perChainSeries(rows), [rows])
  const config = useMemo(() => Object.fromEntries(s.chains.map((c, i) => [c, { label: chainLong(c), color: chainColor(c, i) }])) as ChartConfig, [s])
  if (!s.rows.length) return <p className="empty">{t('ch.noChainDrains')}</p>
  if (!s.total) return <p className="empty">{t('ch.allUnpriced')}</p>
  const fmtX = (v: number) => (s.bucket === 'day' ? fmtDay(v) : fmtTime(v))
  return (
    <>
      <ChartContainer config={config} className="aspect-auto h-[200px] w-full" initialDimension={{ width: 460, height: 200 }}>
        <AreaChart accessibilityLayer data={s.rows} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid vertical={false} strokeDasharray="2 4" />
          <XAxis dataKey="t" tickFormatter={fmtX} tickLine={false} axisLine={{ stroke: 'var(--border)' }} minTickGap={28} padding={{ left: 12 }} />
          <YAxis tickFormatter={v => fmtUSD(v, true)} tickLine={false} axisLine={false} width={usdAxisW(50)} tickCount={4} />
          <ChartTooltip content={<ChartTooltipContent indicator="dot" labelFormatter={(_, p) => { const t = (p?.[0]?.payload as { t: number })?.t; return s.bucket !== 'day' ? fmtDay(t) + ', ' + fmtTime(t) + ' UTC' : fmtDay(t) }}
            formatter={(v, name, item) => (
              <span className="flex w-full items-center justify-between gap-3"><span className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-[2px]" style={{ background: item.color }} /><span className="muted">{chainLong(String(name))}</span></span><b className="num">{fmtUSD(Number(v))}</b></span>
            )} />} />
          {s.chains.map(c => <Area key={c} dataKey={c} type="monotone" stackId="a" stroke={'var(--color-' + c + ')'} fill={'var(--color-' + c + ')'} fillOpacity={0.35} strokeWidth={1.5} isAnimationActive={false} />)}
        </AreaChart>
      </ChartContainer>
      <div className="legend small chain-legend">{s.chains.map((c, i) => <span key={c}><i style={{ background: chainColor(c, i) }} />{chainLong(c)}</span>)}</div>
    </>
  )
}

/* ---------------- page ---------------- */

export default function Analytics({ model, onOpen }: { model: Model; onOpen: (c: Case) => void }) {
  const [f, setF] = useState<Filter>(DEFAULT_FILTER)
  const small = useMedia('(max-width: 640px)')
  const rows = useMemo(() => drainerRows(model, f), [model, f])
  const recs = useMemo(() => recipients(model, rows), [model, rows])
  const chains = useMemo(() => [...new Set([...model.chains.map(c => c[0]), ...model.cases.map(c => c.chain)])], [model])
  const dw = drainWindow(model)
  const capped = dw.n >= 500
  const toggleTier = (t: Tier) => setF(x => {
    const tiers = x.tiers.includes(t) ? x.tiers.filter(y => y !== t) : TIER_ORDER.filter(y => y === t || x.tiers.includes(y))
    return { ...x, tiers: tiers.length ? tiers : [t] }
  })
  const w = windowOf(f.window)
  const csv = () => download('drainers-' + f.window + '-' + (f.chain === 'all' ? 'all-chains' : f.chain) + '-' + model.data.generated_at.slice(0, 10) + '.csv', toCSV(rows))
  const windowNote = t('an.windowNote', { n: dw.n, range: Number.isFinite(dw.from) ? t('an.range', { from: fmtStamp(dw.from), to: fmtStamp(dw.to) }) : '', capped: capped ? t('an.capped') : '' })

  return (
    <div className="analytics">
      <section className="sect" id="active">
        <SummaryStrip model={model} rows={rows} f={f} recs={recs} />
      </section>
      <FreezableNow model={model} onOpen={onOpen} />
      <AtRiskNow model={model} onOpen={onOpen} />
      <section className="sect" id="active-table">
        <div className="sect-h"><h2>{t('an.activeH')}</h2><p>{t('an.activeP')}</p></div>
        <div className="card card-pad ruled ranked">
          <div className="filters an-filters" role="group" aria-label={t('an.filterAria')}>
            <span className="fl">{t('an.tier')}</span>
            {TIER_ORDER.map(t => <button key={t} className="chipf" aria-pressed={f.tiers.includes(t)} onClick={() => toggleTier(t)} style={css({ '--tc': tv(t) })}>{TIER_NAME[t].toLowerCase()}</button>)}
            <span className="fl">{t('an.chain')}</span>
            {['all', ...chains].map(ch => <button key={ch} className="chipf" aria-pressed={f.chain === ch} onClick={() => setF(x => ({ ...x, chain: ch }))}>{ch === 'all' ? t('an.all') : chainShort(ch)}</button>)}
            <span className="fl">{t('an.activeIn')}</span>
            {WINDOWS.map(x => <button key={x.key} className="chipf" aria-pressed={f.window === x.key} onClick={() => setF(y => ({ ...y, window: x.key }))}>{small && x.key !== 'all' ? x.key : x.label}</button>)}
            <button className="btn csv" onClick={csv} disabled={!rows.length}>{t('an.csv')}</button>
          </div>
          {rows.length ? <RankTable model={model} rows={rows} onOpen={onOpen} /> : (
            <p className="empty">{t('an.empty', { kind: tierPhrase(f.tiers), where: f.chain === 'all' ? '' : t('sum.on', { chain: chainLong(f.chain) }), phrase: w.phrase })}
              {f.window !== 'all' ? <> <button className="linkbtn" onClick={() => setF(x => ({ ...x, window: 'all' }))}>{t('an.showAll')}</button>.</> : null}
              {f.tiers.length < 3 ? <> <button className="linkbtn" onClick={() => setF(x => ({ ...x, tiers: [...TIER_ORDER] }))}>{t('an.everyTier')}</button>.</> : null}</p>
          )}
          <p className="note-row"><span>{t('an.tableNote', { window: windowNote })}</span></p>
        </div>
      </section>

      <section className="sect" id="charts">
        <div className="sect-h"><h2>{t('an.chartsH')}</h2><p>{t('an.chartsP', { drainers: pl('n.drainer', rows.length), kind: tierPhrase(f.tiers), chains: f.chain === 'all' ? t('an.everyChain') : chainLong(f.chain), phrase: w.phrase })}</p></div>
        <div className="an-grid">
          <div className="card card-pad chartcard">
            <h3>{t('an.topH')}</h3>
            <p className="cap">{t('an.topCap', { n: TOP_BARS })}</p>
            <TopDrainers rows={rows} onOpen={onOpen} />
            <div className="legend small">{TIER_ORDER.filter(t => f.tiers.includes(t)).map(t => <span key={t}><i style={{ background: tv(t) }} />{TIER_NAME[t].toLowerCase()}</span>)}</div>
          </div>
          <div className="card card-pad chartcard">
            <h3>{t('an.overTimeH')}</h3>
            <p className="cap">{t('an.overTimeCap', { bucket: t(('bucket.' + perChainSeries(rows).bucket) as 'bucket.day') })}</p>
            <PerChain rows={rows} />
            <p className="cap">{windowNote}</p>
          </div>
          <div className="card card-pad chartcard wide">
            <h3>{t('an.ganttH')}</h3>
            <p className="cap">{t('an.ganttCap', { n: TOP_GANTT })}</p>
            <Gantt rows={rows} now={model.now} onOpen={onOpen} />
            <p className="cap">{t('an.ganttNote', { since: Number.isFinite(dw.from) ? t('an.since', { when: fmtStamp(dw.from) }) : '' })}</p>
          </div>
          <div className="card card-pad chartcard wide">
            <h3>{t('an.whoH')}</h3>
            <p className="cap">{t('an.whoCap')}</p>
            <WhoReceives recs={recs} onOpen={onOpen} />
            <p className="cap">{t('an.whoNote')}</p>
          </div>
        </div>
      </section>
    </div>
  )
}
