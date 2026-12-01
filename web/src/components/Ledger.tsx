import { useState } from 'react'
import { fmtDay, fmtTime, fmtUSD, pl } from '@/lib/format'
import { t } from '@/i18n/core'
import type { Case, Model } from '@/lib/model'
import { TIER_NAME, chainShort } from '@/lib/vocab'
import type { Tier } from '@/lib/types'
import { Addr, Tx, tv } from './shared'
import { WalletLink } from './nav'

const PAGE = 14

// explorer link only when the chain is unambiguous (an EVM deposit address may sit on several chains)
const depositChain = (a: string, chains: string[]) => {
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(a)) return 'tron'
  const evm = chains.filter(c => c !== 'tron')
  return evm.length === 1 ? evm[0] : undefined
}

export function DrainLedger({ model, onOpen }: { model: Model; onOpen: (c: Case) => void }) {
  const strong = model.drains.filter(d => d.tier && d.tier !== 'T3')
  const [all, setAll] = useState(strong.length === 0)
  const [n, setN] = useState(PAGE)
  const rows = (all ? model.drains.filter(d => d.tier) : strong)
  return (
    <div className="card card-pad margin ruled ledger-wrap">
      <div className="filters small-filters" role="group" aria-label={t('lg.which')}>
        <button className="chipf" aria-pressed={!all} onClick={() => { setAll(false); setN(PAGE) }}>{t('lg.strong')}</button>
        <button className="chipf" aria-pressed={all} onClick={() => { setAll(true); setN(PAGE) }}>{t('lg.all')}</button>
      </div>
      {rows.length ? (
        <table className="ledger">
          <thead><tr><th>{t('lg.time')}</th><th>{t('lg.tier')}</th><th>{t('lg.drainer')}</th><th className="hide-sm">{t('lg.victim')}</th><th className="hide-sm">{t('lg.to')}</th><th className="r">{t('lg.value')}</th><th className="r">{t('lg.proof')}</th></tr></thead>
          <tbody>
            {rows.slice(0, n).map(d => {
              const c = model.byKey.get(d.key)
              return (
                <tr key={d.tx + d.victim + d.drainer} className="row" data-drain-row={d.key} style={{ '--tc': tv(d.tier) } as React.CSSProperties} onClick={() => c && onOpen(c)}
                  tabIndex={0} onKeyDown={e => { if (e.key === 'Enter' && c) onOpen(c) }} aria-label={t('lg.aria', { when: fmtDay(d.ts) + ' ' + fmtTime(d.ts) })}>
                  <td className="muted">{fmtDay(d.ts)}, {fmtTime(d.ts)}</td>
                  <td><span className="tg">{d.tier ? TIER_NAME[d.tier as Tier] : ""}</span></td>
                  <td><Addr value={d.drainer} chain={d.chain} /> <span className="muted small">{chainShort(d.chain)}</span></td>
                  <td className="hide-sm"><Addr value={d.victim} chain={d.chain} /></td>
                  <td className="hide-sm">{d.recipient && d.recipient !== d.drainer ? <><Addr value={d.recipient} chain={d.chain} /> <WalletLink chain={d.chain} address={d.recipient} /></> : <span className="muted small">{t('lg.toDrainer')}</span>}</td>
                  <td className="r">{d.usd == null ? <span className="muted">{t('fmt.unpriced')}{d.symbol ? ' ' + d.symbol : ''}</span> : fmtUSD(d.usd)}</td>
                  <td className="r"><Tx chain={d.chain} tx={d.tx}>{t('lg.tx')}</Tx></td>
                </tr>
              )
            })}
          </tbody>
        </table>
      ) : <p className="muted empty">{t('lg.empty')}</p>}
      {rows.length > n ? <button className="btn more-btn" onClick={() => setN(x => x + PAGE)}>{t('lg.more', { n: Math.min(PAGE, rows.length - n) })}</button> : null}
    </div>
  )
}

export function Exposure({ model }: { model: Model }) {
  const v = model.data.vasps.slice().sort((a, b) => b.usd - a.usd || b.links - a.links)
  if (!v.length) return <div className="card card-pad margin"><p className="muted empty">{t('ex.empty')}</p></div>
  const max = Math.max(v[0].usd, 1)
  return (
    <div className="card card-pad margin">
      {v.map(x => (
        <div className="vx" key={x.entity}>
          <b>{x.entity}</b><span className="num">{x.usd ? fmtUSD(x.usd) : <span className="muted">{t('fmt.unpriced')}</span>}</span>
          <div className="bar"><i style={{ width: Math.max(1.5, (100 * x.usd) / max) + '%' }} /></div>
          <div className="deps"><span>{t('ex.links', { links: pl('n.link', x.links), subjects: pl('n.subject', x.subjects), ns: x.subjects, chains: x.chains.map(chainShort).join(', ') })}</span></div>
          {x.deposit_addresses.length ? <div className="deps">{x.deposit_addresses.slice(0, 8).map(a => <Addr key={a} value={a} chain={depositChain(a, x.chains)} link />)}{x.deposit_addresses.length > 8 ? <span>{t('ex.andMore', { n: x.deposit_addresses.length - 8 })}</span> : null}</div> : null}
        </div>
      ))}
    </div>
  )
}
