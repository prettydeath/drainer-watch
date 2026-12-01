import { useEffect, useMemo, useRef, useState } from 'react'
import { animate, createScope, scrambleText, stagger } from 'animejs'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from 'recharts'
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import { DAY, H, usdAxisW, fmtDay, fmtStamp, fmtTime, fmtUSD, pl } from '@/lib/format'
import { t } from '@/i18n/core'
import { tr } from '@/i18n/react'
import { trConfidence } from '@/i18n/data'
import type { Case, Model } from '@/lib/model'
import { walletFile, type WalletFile } from '@/lib/wallet'
import { TIER_NAME, chainLong, chainShort, kindText, labelInfo, roleInfo } from '@/lib/vocab'
import { Addr, FullId, Tx, reduceMotion, tv } from './shared'

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const cfg = () => ({
  cum: { label: t('ws.cum'), color: 'var(--tc)' },
  n: { label: t('ws.n'), color: 'var(--chart-2)' },
}) satisfies ChartConfig

function Inflows({ w, now }: { w: WalletFile; now: number }) {
  const rows = useMemo(() => {
    const ts = w.inflows.map(i => i.t).filter(Number.isFinite)
    if (!ts.length) return { data: [], size: DAY }
    const lo = Math.min(...ts), hi = Math.max(now, ...ts)
    const size = hi - lo <= 3 * DAY ? H : DAY
    const first = Math.floor(lo / size) * size, last = Math.floor(hi / size) * size
    const m = new Map<number, { usd: number; n: number }>()
    w.inflows.forEach(i => {
      if (!Number.isFinite(i.t)) return
      const k = Math.floor(i.t / size) * size
      const x = m.get(k) || { usd: 0, n: 0 }
      x.usd += i.usd || 0
      x.n++
      m.set(k, x)
    })
    let cum = 0
    const data: { t: number; cum: number; n: number }[] = []
    for (let t = first; t <= last && data.length < 400; t += size) {
      const x = m.get(t) || { usd: 0, n: 0 }
      cum += x.usd
      data.push({ t, cum: Math.round(cum), n: x.n })
    }
    data.unshift({ t: first - size, cum: 0, n: 0 })          // start from zero before the first inflow
    return { data, size }
  }, [w, now])
  if (!rows.data.length) return <p className="muted">{t('ws.noInflow', { lim: w.full ? '' : t('ws.limPublished') })}</p>
  const fx = (v: number) => (rows.size === H ? fmtTime(v) : fmtDay(v))
  return (
    <>
      <ChartContainer config={cfg()} className="aspect-auto h-[190px] w-full" style={{ marginLeft: -6 }} initialDimension={{ width: 460, height: 190 }}>
        <LineChart accessibilityLayer data={rows.data} margin={{ top: 10, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid vertical={false} strokeDasharray="2 4" />
          <XAxis dataKey="t" tickFormatter={fx} tickLine={false} axisLine={{ stroke: 'var(--border)' }} minTickGap={28} padding={{ left: 12, right: 12 }} />
          <YAxis yAxisId="u" tickFormatter={v => fmtUSD(v, true)} tickLine={false} axisLine={false} width={usdAxisW(52)} tickCount={4} />
          <YAxis yAxisId="n" orientation="right" tickLine={false} axisLine={false} width={26} allowDecimals={false} tickCount={4} />
          <ChartTooltip content={<ChartTooltipContent labelFormatter={(_, p) => { const t = (p?.[0]?.payload as { t: number })?.t; return rows.size === H ? fmtDay(t) + ', ' + fmtTime(t) + ' UTC' : fmtDay(t) }}
            formatter={(v, name) => (
              <span className="flex w-full justify-between gap-3"><span className="muted">{name === 'cum' ? t('ws.cum') : t('ws.n')}</span><b className="num">{name === 'cum' ? fmtUSD(Number(v)) : String(v)}</b></span>
            )} />} />
          <Line yAxisId="u" dataKey="cum" type="stepAfter" stroke="var(--color-cum)" strokeWidth={2} dot={false} isAnimationActive={false} />
          <Line yAxisId="n" dataKey="n" type="monotone" stroke="var(--color-n)" strokeWidth={1} strokeDasharray="3 3" dot={{ r: 2.5, fill: 'var(--color-n)', strokeWidth: 0 }} isAnimationActive={false} />
        </LineChart>
      </ChartContainer>
      <div className="meta">{t('ws.meta', { unit: rows.size === H ? t('ws.hour') : t('ws.day'), tail: w.full ? (w.nIn > w.inflows.length ? t('ws.drawnLatest', { k: w.inflows.length, n: w.nIn }) : '') : t('ws.drawnPublished') })}</div>
    </>
  )
}

export default function WalletSpread({ chain, address, model, onClose, onOpen }: {
  chain: string; address: string; model: Model; onClose: () => void; onOpen: (c: Case) => void
}) {
  const ref = useRef<HTMLDivElement>(null)
  const [copied, setCopied] = useState(false)
  const w = useMemo(() => walletFile(model, chain, address), [model, chain, address])
  useEffect(() => {
    document.documentElement.classList.add('has-open')
    return () => document.documentElement.classList.remove('has-open')
  }, [])
  useEffect(() => {
    const root = ref.current
    if (!root) return
    const scroller = root.closest('.scrim')
    if (scroller) scroller.scrollTop = 0
    if (reduceMotion()) return
    const scope = createScope({ root: root as unknown as HTMLElement }).add(() => {
      animate(root.querySelector('.page.left')!, { opacity: [0, 1], rotateY: [8, 0], duration: 420, ease: 'out(3)' })
      animate(root.querySelector('.page.right')!, { opacity: [0, 1], rotateY: [-8, 0], duration: 420, ease: 'out(3)', delay: 70 })
      const ids = root.querySelectorAll('.subjects .full[data-full]')
      if (ids.length)
        animate(ids, {
          innerHTML: scrambleText({ chars: chain === 'tron' ? B58 : '0-9a-f', revealRate: 110, settleDuration: 260, from: 'left' } as never),
          delay: stagger(60, { start: 260 }),
        })
    })
    return () => scope.revert()
  }, [w, chain])

  const roleName = w.roles.length ? roleInfo(w.roles[0])[0] : t('ws.linked')
  const strong = w.drainers.filter(d => (d.c?.tier || d.tier) && (d.c?.tier || d.tier) !== 'T3')
  const traceable = w.holdings.filter(r => !r.f.already_frozen).reduce((s, r) => s + r.traceable, 0)
  const held = w.holdings.filter(r => !r.f.already_frozen).reduce((s, r) => s + (r.f.usd || 0), 0)
  const deposits = [...new Map(w.outflows.filter(o => o.kind === 'deposit_sweep').map(o => [o.counterparty, o])).values()]
  const copyLink = () => {
    try { navigator.clipboard?.writeText(location.href).catch(() => {}) } catch { /* unavailable */ }
    setCopied(true)
    setTimeout(() => setCopied(false), 1400)
  }
  const ev = (c: Case | null) => (c ? [...new Set([...c.labels, ...c.evidence.map(e => e.type)])].map(l => labelInfo(l)[0]) : [])

  return (
    <DialogPrimitive.Root open onOpenChange={o => { if (!o) onClose() }}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="scrim">
          <DialogPrimitive.Content ref={ref} className="spread" aria-describedby={undefined} style={{ '--tc': tv(w.bestTier) } as React.CSSProperties} data-wallet={w.key}>
            <DialogPrimitive.Close className="closex" aria-label={t('cs.close')}>✕</DialogPrimitive.Close>
            <section className="page left">
              <div className="meta">{t('ws.fileNo', { no: 'DW-W-' + chainShort(chain).toUpperCase().slice(0, 3) + '-' + w.address.slice(-4).toUpperCase() })}{Number.isFinite(w.firstIn) ? t('ws.firstMoney', { when: fmtStamp(w.firstIn) }) : ''}</div>
              <DialogPrimitive.Title asChild><h2>{t('ws.title', { role: roleName, chain: chainLong(chain) })}</h2></DialogPrimitive.Title>
              <div className="verdict">
                {w.bestTier ? <span className="big">{t('ws.linkedTo', { code: w.bestTier, tier: TIER_NAME[w.bestTier].toLowerCase() })}</span> : <span className="big">{t('ws.noTracked')}</span>}
                <span className="meta">{w.roles.length ? w.roles.map(r => roleInfo(r)[0].toLowerCase()).join(', ') : t('ws.noRole')}</span>
              </div>
              {w.known ? (
                <p>
                  {w.drainers.length ? t('ws.receives', { drainers: pl('n.trackedDrainer', w.drainers.length), strong: strong.length ? t('ws.strong', { n: strong.length }) : '' }) : null}
                  {w.nIn ? tr('ws.received', { usd: <b>{fmtUSD(w.totalIn)}</b>, drains: pl('n.drain', w.nIn), nd: w.nIn, between: Number.isFinite(w.firstIn) ? t('ws.between', { from: fmtDay(w.firstIn), to: fmtDay(w.lastIn) }) : '', lim: w.full ? '' : t('ws.limOnly') }) : t('ws.noDirect', { lim: w.full ? '' : t('ws.limPublished') })}
                  {w.clusters.filter(c => c.shared).map(c => <span key={c.cluster}>{tr('ws.sharedOf', { cl: <span className="mono small">{c.cluster}</span>, drainers: pl('n.drainer', c.members) })}</span>)}
                  <span className="muted">{t('ws.rolesNote')}</span>
                </p>
              ) : <p className="muted">{t('ws.unknown')}</p>}

              <h4>{t('ws.holdings')}</h4>
              {!model.freezable ? <p className="muted">{t('cs.notComputed')}</p> : w.holdings.length ? (
                <>
                  <ul className="links">{w.holdings.map((r, i) => (
                    <li key={i}>
                      <b>{r.f.usd == null ? t('fmt.unpriced') : fmtUSD(r.f.usd)}</b> <span>{r.f.symbol}</span><span className="muted small">{r.f.issuer || ''}</span>
                      {r.f.already_frozen ? <span className="badge-frozen">{t('cs.frozen')}</span> : <span className="muted small">{t('ws.notFrozen')}</span>}
                      {r.f.checked_at ? <span className="muted small">{t('cs.checked', { when: fmtStamp(r.f.checked_at) })}</span> : null}
                    </li>
                  ))}</ul>
                  {held > 0 ? (
                    <p className="meta">{tr('ws.traceable', { t: <b>{fmtUSD(traceable)}</b>, held: fmtUSD(held), rest: held > traceable ? tr('ws.untraced', { u: <b>{fmtUSD(held - traceable)}</b> }) : t('ws.covered') })}</p>
                  ) : null}
                </>
              ) : <p className="muted">{t('ws.noHoldings')}</p>}

              <h4>{t('cs.timeline')}</h4>
              <Inflows w={w} now={model.now} />

              <h4>{t('ws.linkedH')}</h4>
              {w.drainers.length ? (
                <div className="rank-wrap">
                  <table className="ledger wl-drainers">
                    <thead><tr><th>{t('ws.thDrainer')}</th><th>{t('ws.thRole')}</th><th className="r">{t('ws.thSent')}</th><th className="r">{t('ws.thFirstLast')}</th></tr></thead>
                    <tbody>{w.drainers.map(d => {
                      const tier = d.c?.tier || d.tier
                      return (
                        <tr key={d.drainer} className={d.c ? 'row' : ''} style={{ '--tc': tv(tier) } as React.CSSProperties} onClick={() => d.c && onOpen(d.c)} tabIndex={d.c ? 0 : undefined} onKeyDown={e => { if (e.key === 'Enter' && d.c) onOpen(d.c) }}>
                          <td>{tier ? <span className="tg">{tier}</span> : null} <Addr value={d.drainer} chain={chain} link /><span className="sub ev">{ev(d.c).slice(0, 2).join(', ')}</span></td>
                          <td>{d.role ? roleInfo(d.role)[0].toLowerCase() : <span className="muted">{t('ws.recipient')}</span>}{d.share ? ' ' + Math.round(d.share * 100) + '%' : ''}</td>
                          <td className="r">{d.usd ? fmtUSD(d.usd) : <span className="muted">$0</span>}<span className="sub">{pl('n.drain', d.txs)}</span></td>
                          <td className="r small">{d.first ? fmtDay(d.first) : <span className="muted">{t('ws.na')}</span>}{d.last && d.last !== d.first ? <span className="sub">{fmtDay(d.last)}</span> : null}</td>
                        </tr>
                      )
                    })}</tbody>
                  </table>
                </div>
              ) : <p className="muted">{t('ws.noDrainers')}</p>}

              <h4>{t('cs.subjects')}</h4>
              <ul className="subjects">
                <li><span>{t('cs.Wallet')}</span><FullId value={w.address} chain={chain} /></li>
                {w.drainers.slice(0, 6).map(d => <li key={d.drainer}><span>{t('ws.drainerSubj', { tier: d.c?.tier || d.tier || '' })}</span><FullId value={d.drainer} chain={chain} /></li>)}
                {deposits.slice(0, 4).map(o => <li key={o.counterparty}><span>{t('cs.deposit', { entity: o.entity || t('cs.Exchange') })}</span><FullId value={o.counterparty} chain={chain} /></li>)}
              </ul>
            </section>

            <section className="page right">
              <h4 style={{ marginTop: 0 }}>{t('ws.inflowsH')}</h4>
              {w.inflows.length ? (
                <ol className="exhibits">{w.inflows.map((i, k) => (
                  <li key={i.tx + k}>
                    <b>{i.usd == null ? t('ws.unpricedTokens', { sym: i.symbol || t('ws.tokens') }) : fmtUSD(i.usd) + ' ' + (i.symbol || '')}</b>, {fmtStamp(i.ts)}. <Tx chain={chain} tx={i.tx}>{t('cs.transactionCap')}</Tx>
                    <p>{tr('ws.fromVictim', { victim: <Addr value={i.victim} chain={chain} link />, drainer: <Addr value={i.drainer} chain={chain} link />, amount: i.amount ? t('ws.amount', { a: i.amount, sym: i.symbol || '' }) : '' })}</p>
                  </li>
                ))}</ol>
              ) : <p className="muted">{t('ws.noneRecord', { lim: w.full ? '' : t('ws.limPublished') })}</p>}
              {w.full && w.nIn > w.inflows.length ? <p className="meta">{t('ws.latestOf', { k: w.inflows.length, n: w.nIn })}</p> : null}
              {!w.full ? <p className="meta">{t('ws.limitedNote')}</p> : null}

              <h4>{t('ws.outH')}</h4>
              {w.outflows.length ? (
                <ol className="exhibits" style={{ '--start': w.inflows.length } as React.CSSProperties}>{w.outflows.map((o, k) => (
                  <li key={(o.tx || '') + k}>
                    {tr('ws.outRow', { entity: <b>{o.entity || t('cs.anExchange')}</b>, amount: o.usd != null ? fmtUSD(o.usd) : t('cs.unpricedAmount') + (o.symbol ? t('cs.ofSym', { sym: o.symbol }) : ''), when: o.ts ? ', ' + fmtStamp(o.ts) : '' })}<Tx chain={chain} tx={o.tx}>{t('cs.transactionCap')}</Tx>
                    <p>{tr('ws.outTo', { kind: kindText(o.kind), conf: o.confidence ? t('cs.confidence', { c: trConfidence(o.confidence) }) : '', addr: <Addr value={o.counterparty} chain={chain} link /> })}</p>
                  </li>
                ))}</ol>
              ) : <p className="muted">{t('ws.noOut')}</p>}

              <h4>{t('ws.nextH')}</h4>
              {w.outflows.length ? (
                <ul className="links">{[...new Map(w.outflows.map(o => [o.entity || t('ws.unnamedExchange'), o])).keys()].map(e => {
                  const os = w.outflows.filter(o => (o.entity || t('ws.unnamedExchange')) === e)
                  return <li key={e}><b>{e}</b><span className="muted small">{pl('n.transfer', os.length)}, {fmtUSD(os.reduce((s, o) => s + (o.usd || 0), 0))}</span></li>
                })}</ul>
              ) : <p className="muted">{t('ws.notTraced')}</p>}

              <div className="spread-tools">
                <button className="btn" onClick={() => window.print()}>{t('cs.print')}</button>
                <button className="btn" onClick={copyLink}>{copied ? t('cs.linkCopied') : t('cs.copyLink')}</button>
              </div>
            </section>
          </DialogPrimitive.Content>
        </DialogPrimitive.Overlay>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
