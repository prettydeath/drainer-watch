import { useEffect, useMemo, useRef, useState } from 'react'
import { animate, createScope, scrambleText, stagger } from 'animejs'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from 'recharts'
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import { DAY, usdAxisW, fmtDay, fmtInt, fmtStamp, fmtTime, fmtUSD, pl } from '@/lib/format'
import { t } from '@/i18n/core'
import { tr } from '@/i18n/react'
import { trConfidence, trDetail } from '@/i18n/data'
import { addrUrl, hasExplorer, tokenSymbol, type Case, type Model } from '@/lib/model'
import { fmtAllowance, isUnlimited } from '@/lib/analytics'
import { TIERS, TIER_NAME, chainLong, chainShort, famSourceNote, kindText, labelInfo, roleInfo, viaText } from '@/lib/vocab'
import { Addr, FullId, Tx, reduceMotion, tv } from './shared'
import { WalletLink } from './nav'
import { DomainName, UrlscanLink } from './Domains'

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const MAX_TIMELINE_DAYS = 90

const timelineConfig = () => ({
  cum: { label: t('cs.cumLabel'), color: 'var(--tc)' },
  n: { label: t('cs.nLabel'), color: 'var(--chart-2)' },
}) satisfies ChartConfig

function Timeline({ c, now }: { c: Case; now: number }) {
  const rows = useMemo(() => {
    const ts = c.drainList.map(d => d.t).filter(Number.isFinite)
    if (!ts.length) return []
    const lastDay = Math.floor(Math.max(now, ...ts) / DAY) * DAY
    const firstDay = Math.max(Math.floor(Math.min(...ts) / DAY) * DAY, lastDay - (MAX_TIMELINE_DAYS - 1) * DAY)
    const m = new Map<number, { usd: number; n: number }>()
    c.drainList.forEach(d => {
      const k = Math.floor(d.t / DAY) * DAY
      const x = m.get(k) || { usd: 0, n: 0 }
      x.usd += d.usd || 0
      x.n++
      m.set(k, x)
    })
    let cum = 0
    const out: { t: number; cum: number; n: number }[] = []
    for (let t = firstDay; t <= lastDay; t += DAY) {
      const x = m.get(t) || { usd: 0, n: 0 }
      cum += x.usd
      out.push({ t, cum: Math.round(cum), n: x.n })
    }
    if (out.length === 1) out.unshift({ t: firstDay - DAY, cum: 0, n: 0 })
    return out
  }, [c, now])
  if (!rows.length) return <p className="muted">{c.approvalOnly ? t('cs.noDrainYet') : t('cs.noTimeline')}</p>
  return (
    <>
      <ChartContainer config={timelineConfig()} className="aspect-auto h-[200px] w-full" style={{ marginLeft: -6 }} initialDimension={{ width: 460, height: 200 }}>
        <LineChart accessibilityLayer data={rows} margin={{ top: 10, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid vertical={false} strokeDasharray="2 4" />
          <XAxis dataKey="t" tickFormatter={v => fmtDay(v)} tickLine={false} axisLine={{ stroke: 'var(--border)' }} minTickGap={28} padding={{ left: 12, right: 12 }} />
          <YAxis yAxisId="u" tickFormatter={v => fmtUSD(v, true)} tickLine={false} axisLine={false} width={usdAxisW(52)} tickCount={4} />
          <YAxis yAxisId="n" orientation="right" tickLine={false} axisLine={false} width={26} allowDecimals={false} tickCount={4} />
          <ChartTooltip content={<ChartTooltipContent labelFormatter={(_, p) => fmtDay((p?.[0]?.payload as { t: number })?.t)}
            formatter={(v, name) => (
              <span className="flex w-full justify-between gap-3"><span className="muted">{name === 'cum' ? t('cs.cumLabel') : t('cs.nLabel')}</span><b className="num">{name === 'cum' ? fmtUSD(Number(v)) : String(v)}</b></span>
            )} />} />
          <Line yAxisId="u" dataKey="cum" type="stepAfter" stroke="var(--color-cum)" strokeWidth={2} dot={false} isAnimationActive={false} />
          <Line yAxisId="n" dataKey="n" type="monotone" stroke="var(--color-n)" strokeWidth={1} strokeDasharray="3 3" dot={{ r: 2.5, fill: 'var(--color-n)', strokeWidth: 0 }} isAnimationActive={false} />
        </LineChart>
      </ChartContainer>
      <div className="meta">{t('cs.timelineMeta', { last90: rows.length >= MAX_TIMELINE_DAYS ? t('cs.last90') : '' })}</div>
    </>
  )
}


const EVM_APPROVALS = new Set(['eth', 'bsc', 'base'])
function StillExposed({ c }: { c: Case }) {
  const rows = c.open_allowances
  const checker = EVM_APPROVALS.has(c.chain) && hasExplorer(c.chain) ? addrUrl(c.chain, 'x').replace(/\/address\/x$/, '/tokenapprovalchecker') : null
  const tail = checker ? <p className="meta">{tr('cs.checkerTail', { link: <a className="txlink" href={checker} target="_blank" rel="noopener noreferrer">{t('cs.checker')}</a> })}</p> : null
  if (!rows) {
    if (!c.approvalOnly) return null
    return <><h4>{t('cs.stillExposed')}</h4><p className="muted">{t('cs.notChecked')}</p>{tail}</>
  }
  if (!rows.length) return <><h4>{t('cs.stillExposed')}</h4><p className="muted">{c.isWallet ? t('cs.noOpenWallet') : t('cs.noOpenAddress')}</p></>
  return (
    <>
      <h4>{t('cs.stillExposed')}</h4>
      {(() => { const u = rows.filter(a => !a.pulled).reduce((s, a) => s + (a.usd_at_risk || 0), 0); return u ? <p>{tr('cs.canPull', { usd: <b>{fmtUSD(u)}</b> })}</p> : null })()}
      <ul className="links">
        {rows.map((a, i) => (
          <li key={i}>
            <Addr value={a.victim} chain={c.chain} link />
            <span>{t('cs.allowance', { sym: tokenSymbol(a.token, a.symbol) || t('cs.token'), a: fmtAllowance(a.allowance) })}</span>
            {a.pulled ? <span className="muted small">{t('cs.pulled')}</span> : <span>{a.usd_at_risk != null ? t('cs.atRisk', { usd: fmtUSD(a.usd_at_risk) }) : a.victim_balance != null ? t('cs.balance', { b: fmtAllowance(a.victim_balance) }) : <span className="muted">{t('cs.balanceUnknown')}</span>}</span>}
            {a.checked_at ? <span className="muted small">{t('cs.checked', { when: fmtStamp(a.checked_at) })}</span> : null}
          </li>
        ))}
      </ul>
      {tail}
    </>
  )
}

function Freeze({ c, model }: { c: Case; model: Model }) {
  if (!model.freezable) return <p className="muted">{t('cs.notComputed')}</p>
  const g = model.freezeByCase.get(c.key)
  const req = c.payouts.filter(p => p.kind === 'custodial_deposit')
  const requests = req.map(p => (
    <li key={'r' + p.wallet}>
      <Addr value={p.wallet} chain={c.chain} link /> <WalletLink chain={c.chain} address={p.wallet} />
      <span className="muted small">{t('cs.requestService', { svc: p.service ? ' (' + p.service + ')' : '' })}</span>
    </li>
  ))
  if (!g || !g.rows.length) return requests.length ? <><p className="muted">{t('cs.noFreeze')}</p><ul className="links">{requests}</ul></> : <p className="muted">{t('cs.noFreeze')}</p>
  return (
    <ul className="links">
      {requests}
      {g.rows.map((f, i) => (
        <li key={i}>
          <Addr value={f.address} chain={f.chain} link /> <WalletLink chain={f.chain} address={f.address} />
          <span className="muted small">{roleInfo(f.role)[0].toLowerCase()}</span>
          <span>{f.usd == null ? <span className="muted">{t('fmt.unpriced')}</span> : fmtUSD(f.usd)} {f.symbol || ''}{f.issuer ? <span className="muted small"> ({f.issuer})</span> : null}</span>
          {f.already_frozen ? <span className="badge-frozen">{t('cs.frozen')}</span> : null}
          {f.checked_at ? <span className="muted small">{t('cs.checked', { when: fmtStamp(f.checked_at) })}</span> : null}
        </li>
      ))}
    </ul>
  )
}

function ApprovalOnly({ c }: { c: Case }) {
  const ap = c.approvals
  const syms = [...new Set([...(c.open_allowances || []).map(a => tokenSymbol(a.token, a.symbol)), ...ap.map(a => tokenSymbol(a.token))].filter(Boolean))]
  const unlimited = (c.open_allowances || []).some(a => isUnlimited(a.allowance))
  const n = c.victims || new Set([...ap.map(a => a.victim), ...(c.open_allowances || []).map(a => a.victim)]).size || 1
  const first = ap[0]
  return (
    <>
      {t('cs.approvalOnly', { n, nv: n, wallets: pl('n.wallet', n), what: t(c.isWallet ? 'cs.what.wallet' : 'cs.what.address'), unl: unlimited ? t('cs.unlimited') : '', their: n === 1 ? t('cs.its') : t('cs.their'), syms: syms.join(t('cs.and')) || t('cs.tokens'), kitAmt: !unlimited && ap.length ? t('cs.kitAmount') : '' })}{' '}
      <span className="muted">{t('cs.emptyDanger')}</span>
      {first ? tr('cs.approvalBy', { tx: <Tx chain={c.chain} tx={first.tx}>{t('cs.approvalTx')}</Tx>, addr: <Addr value={first.victim} chain={c.chain} link /> }) : null}{' '}
    </>
  )
}

function Deployer({ c }: { c: Case }) {
  const d = c.deployer
  if (c.isWallet === true)
    return <p>{t('cs.eoa')}{d.funder ? tr('cs.eoaFunded', { addr: <Addr value={d.funder} chain={c.chain} link />, entity: d.funder_entity ? ' (' + d.funder_entity + ')' : '' }) : null}</p>
  if (d.address)
    return (
      <p>
        {tr('cs.deployedBy', { addr: <Addr value={d.address} chain={c.chain} link /> })}{d.tx ? tr('cs.inTx', { tx: <Tx chain={c.chain} tx={d.tx} /> }) : null}
        {d.factory ? tr('cs.viaFactory', { addr: <Addr value={d.factory} chain={c.chain} link /> }) : null}
        {d.block ? t('cs.atBlock', { n: fmtInt(d.block) }) : null}.
        {d.funder ? tr('cs.deployerFunded', { addr: <Addr value={d.funder} chain={c.chain} link />, entity: d.funder_entity ? ' (' + d.funder_entity + ')' : '', tx: d.funder_tx ? <>, <Tx chain={c.chain} tx={d.funder_tx}>{t('cs.transaction')}</Tx></> : '' }) : d.funder_entity ? t('cs.fundedFrom', { entity: d.funder_entity }) : null}
        {' '}{t('cs.hasOther', { n: pl('n.otherContract', d.other_contracts) })} <span className="muted small">{t('cs.source', { via: viaText(d.via) })}</span>
      </p>
    )
  return (
    <p>
      {c.isWallet === null
        ? t('cs.pending')
        : t('cs.notVisible')}{' '}
      <span className="muted small">{t('cs.lookup', { via: viaText(d.via) })}</span>
    </p>
  )
}

export default function CaseSpread({ c, model, onClose, onOpen }: { c: Case; model: Model; onClose: () => void; onOpen: (c: Case) => void }) {
  const ref = useRef<HTMLDivElement>(null)
  const [linkCopied, setLinkCopied] = useState(false)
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
      // page turn: the two pages swing in from the spine
      animate(root.querySelector('.page.left')!, { opacity: [0, 1], rotateY: [8, 0], duration: 420, ease: 'out(3)' })
      animate(root.querySelector('.page.right')!, { opacity: [0, 1], rotateY: [-8, 0], duration: 420, ease: 'out(3)', delay: 70 })
      const ids = root.querySelectorAll('.subjects .full[data-full]')
      if (ids.length)
        animate(ids, {
          innerHTML: scrambleText({ chars: c.chain === 'tron' ? B58 : '0-9a-f', revealRate: 110, settleDuration: 260, from: 'left' } as never),
          delay: stagger(60, { start: 260 }),
        })
    })
    return () => scope.revert()
  }, [c])

  const self: [string, string] = [c.isWallet ? t('cs.Wallet') : c.isWallet === false ? t('cs.Contract') : t('cs.Address'), c.address]
  const subj: [string, string | null][] = [
    self,
    ...(c.isWallet ? [] : [[t('cs.Deployer'), c.deployer.address] as [string, string | null]]),
    ...c.payouts.map(p => [roleInfo(p.role)[0] + (p.share ? ' ' + Math.round(p.share * 100) + '%' : '') + (p.kind ? ', ' + labelInfo(p.kind)[0].toLowerCase() + (p.service ? ' (' + p.service + ')' : '') : ''), p.wallet] as [string, string]),
    ...[...new Set(c.vasp_links.filter(v => v.kind === 'deposit_sweep').map(v => (v.entity || t('cs.Exchange')) + '|' + v.counterparty))]
      .map(s => [t('cs.deposit', { entity: s.split('|')[0] }), s.split('|')[1]] as [string, string]),
  ]
  const reached = c.vasp_links.filter(v => v.role !== 'deployer')
  const cl = c.cluster ? model.data.clusters.find(x => x.cluster === c.cluster) : null
  const mates = cl ? cl.members.filter(a => a !== c.address).map(a => model.byKey.get(cl.chain + ':' + a)).filter((x): x is Case => !!x) : []
  const twins = (c.cross_chain || []).map(x => model.byKey.get(x.chain + ':' + c.address)).filter((x): x is Case => !!x)
  const recent = c.drainList.slice(0, 8)
  const whatKey = c.isWallet ? 'wallet' : c.isWallet === false ? 'contract' : 'address'
  const whatGen = t(('cs.whatGen.' + whatKey) as 'cs.whatGen.wallet')
  const copyLink = () => {
    try { navigator.clipboard?.writeText(location.href).catch(() => {}) } catch { /* unavailable */ }
    setLinkCopied(true)
    setTimeout(() => setLinkCopied(false), 1400)
  }

  return (
    <DialogPrimitive.Root open onOpenChange={o => { if (!o) onClose() }}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="scrim">
          <DialogPrimitive.Content ref={ref} className="spread" aria-describedby={undefined} style={{ '--tc': tv(c.tier) } as React.CSSProperties} data-case={c.key}>
            <DialogPrimitive.Close className="closex" aria-label={t('cs.close')}>✕</DialogPrimitive.Close>
            <section className="page left">
              <div className="meta">{t('cs.opened', { no: c.caseNo, when: fmtStamp(c.first_seen) })}</div>
              <DialogPrimitive.Title asChild><h2>{t('cs.title', { title: c.title, chain: chainLong(c.chain) })}</h2></DialogPrimitive.Title>
              <div className="verdict">
                <span className="big">{TIER_NAME[c.tier]}</span>
                <span className="meta">{t('cs.scoreLine', { n: c.score })}{c.source && c.source !== 'detector' ? t('cs.listedBy', { src: c.source }) : ''}</span>
              </div>
              <p>
                {c.approvalOnly ? <ApprovalOnly c={c} /> : c.victims ? t('cs.lost', { n: c.victims, nv: c.victims, wallets: pl('n.wallet', c.victims), usd: c.usd ? fmtUSD(c.usd) : t('cs.cantPrice'), what: whatGen, from: fmtDay(c.first_seen), to: fmtDay(c.last_seen) }) : t('cs.noVictim', { what: whatGen, from: fmtDay(c.first_seen), to: fmtDay(c.last_seen) })}
                {c.approvalOnly ? <span className="muted">{t('cs.kitSpender', { tier: TIER_NAME[c.tier] })}</span> : TIERS[c.tier] ? <span className="muted">{TIER_NAME[c.tier]}: {TIERS[c.tier][1]}</span> : null}
              </p>
              {c.family ? <p className="meta">{tr('cs.family', { name: c.famLabel, src: c.famSource && c.famSource !== 'hash' ? ' (' + famSourceNote(c.famSource) + ')' : '', hash: /^f_/.test(c.family) ? tr('kits.codeHash', { h: <span className="mono">{c.family}</span> }) : '' })}</p> : null}
              {c.contract_name || c.verified != null ? (
                <p className="meta">{c.verified ? t('cs.verified') : c.verified === false ? t('cs.notVerified') : ''}{c.contract_name ? (c.verified != null ? ', ' : '') + t('cs.contractName', { name: c.contract_name }) : ''}{c.code_size ? t('cs.bytes', { n: c.code_size }) : ''}.</p>
              ) : null}
              <h4>{t('cs.why')}</h4>
              {c.labels.length ? (
                <ul className="whys">{c.labels.map(l => { const [n, d] = labelInfo(l); return <li key={l}><b>{n}.</b> <span className="muted">{d}</span></li> })}</ul>
              ) : <p className="muted">{t('cs.noLabel')}</p>}
              <h4>{t('cs.timeline')}</h4>
              <Timeline c={c} now={model.now} />
              <h4>{t('cs.subjects')}</h4>
              <ul className="subjects">{subj.map(([k, v], i) => <li key={i}><span>{k}</span><FullId value={v} chain={c.chain} />{i > 0 && v && c.payouts.some(p => p.wallet === v) ? <WalletLink chain={c.chain} address={v} label={t('wl.walletFile')} /> : null}</li>)}</ul>
              {c.arkham?.length ? (
                <>
                  <h4>{t('cs.arkham')}</h4>
                  <ul className="links">{c.arkham.map(x => <li key={x.address + x.role}><span>{x.role}</span><Addr value={x.address} chain={c.chain} /><span className="muted small">{[x.entity, x.entity_type, x.label, x.deposit_service ? t('cs.depositOf', { s: x.deposit_service }) : null].filter(Boolean).join(' · ') || t('cs.noAttribution')}</span></li>)}</ul>
                </>
              ) : null}
              <h4>{t('cs.cluster')}</h4>
              {cl ? (
                <ul className="links">
                  <li><span className="mono small">{cl.cluster}</span><span className="muted small">{t('cs.clusterShare', { drainers: pl('n.drainer', cl.members.length), wallets: pl('n.payoutWallet', cl.shared_wallets.length), nd: cl.members.length, nw: cl.shared_wallets.length })}</span></li>
                  {mates.map(m => <li key={m.key}><button className="linkbtn" onClick={() => onOpen(m)}>{TIER_NAME[m.tier]}: {m.title}</button><Addr value={m.address} chain={m.chain} /></li>)}
                </ul>
              ) : <p className="muted">{t('cs.noCluster')}</p>}
            </section>
            <section className="page right">
              <h4 style={{ marginTop: 0 }}>{t('cs.evidence')}</h4>
              {c.evidence.length ? (
                <ol className="exhibits">{c.evidence.map((e, i) => <li key={i}><b>{labelInfo(e.type)[0]}</b>, {fmtStamp(e.ts)}. {e.tx ? <Tx chain={c.chain} tx={e.tx}>{t('cs.transactionCap')}</Tx> : null}<p>{trDetail(e.detail)}</p></li>)}</ol>
              ) : <p className="muted">{t('cs.noEvidence')}</p>}
              <h4>{t('cs.latest')}</h4>
              {recent.length ? (
                <ul className="links">{recent.map(d => (
                  <li key={d.tx + d.victim}><span className="muted small">{fmtDay(d.ts)}, {fmtTime(d.ts)}</span><span>{d.usd == null ? <span className="muted">{t('cs.unpricedSym', { sym: d.symbol || '' })}</span> : fmtUSD(d.usd)}</span><span className="small">{tr('cs.from', { addr: <Addr value={d.victim} chain={d.chain} /> })}</span><Tx chain={d.chain} tx={d.tx}>{t('lg.tx')}</Tx></li>
                ))}{c.drainList.length > recent.length ? <li className="muted small">{t('cs.morePublished', { n: c.drainList.length - recent.length })}</li> : null}</ul>
              ) : <p className="muted">{t('cs.noneLatest')}</p>}
              <StillExposed c={c} />
              <h4>{t('cs.surfaced')}</h4>
              {reached.length ? (
                <ol className="exhibits" style={{ '--start': c.evidence.length } as React.CSSProperties}>
                  {reached.map((v, i) => <li key={i}>{tr('cs.received', { entity: <b>{v.entity || t('cs.anExchange')}</b>, amount: v.usd != null ? fmtUSD(v.usd) : t('cs.unpricedAmount') + (v.symbol ? t('cs.ofSym', { sym: v.symbol }) : ''), who: v.role === 'drainer' ? t('cs.theWhat', { what: whatGen }) : t('cs.aPayout') })}<Tx chain={c.chain} tx={v.tx}>{t('cs.transactionCap')}</Tx><p>{kindText(v.kind)}{v.confidence ? t('cs.confidence', { c: trConfidence(v.confidence) }) : ''}.</p></li>)}
                </ol>
              ) : <p className="muted">{t('cs.noDeposit')}</p>}
              <h4>{t('cs.freezeH')}</h4>
              <Freeze c={c} model={model} />
              <h4>{t('cs.deployerH')}</h4>
              <Deployer c={c} />
              {c.domains?.length ? (
                <>
                  <h4>{t('cs.domainsH')}</h4>
                  <ul className="links">{c.domains.map(d => <li key={d.domain}><DomainName domain={d.domain} /><span className="muted small">{t('cs.listed', { day: fmtDay(d.first_seen) })}</span><UrlscanLink url={d.result_url} /></li>)}</ul>
                  <p className="meta">{t('cs.domainsNote')}</p>
                </>
              ) : null}
              <h4>{t('cs.otherChains', { what: whatGen })}</h4>
              {twins.length ? (
                <ul className="links">{twins.map(tw => <li key={tw.key}><button className="linkbtn" onClick={() => onOpen(tw)}>{chainLong(tw.chain)}, {TIER_NAME[tw.tier].toLowerCase()}</button><span className="muted small">{t('cs.takenThere', { usd: fmtUSD(tw.usd) })}</span></li>)}</ul>
              ) : (c.cross_chain || []).length ? (
                <p className="muted">{t('cs.flaggedOn', { list: (c.cross_chain || []).map(x => chainShort(x.chain) + ' (' + x.tier + ')').join(', ') })}</p>
              ) : <p className="muted">{t('cs.notOther')}</p>}
              <div className="spread-tools">
                <button className="btn" onClick={() => window.print()}>{t('cs.print')}</button>
                <button className="btn" onClick={copyLink}>{linkCopied ? t('cs.linkCopied') : t('cs.copyLink')}</button>
              </div>
            </section>
          </DialogPrimitive.Content>
        </DialogPrimitive.Overlay>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
