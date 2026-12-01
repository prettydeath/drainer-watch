import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { ago, fmtInt, fmtStamp } from '@/lib/format'
import { t } from '@/i18n/core'
import type { Model } from '@/lib/model'
import type { ChainInfo, Gap } from '@/lib/types'
import { chainLong, chainShort } from '@/lib/vocab'

const lagText = (c: ChainInfo) => {
  const sec = c.block_sec ? c.lag_blocks * c.block_sec : null
  const about = sec == null ? '' : sec < 90 ? t('cov.aboutS', { n: Math.max(1, Math.round(sec)) }) : sec < 5400 ? t('cov.aboutMin', { n: Math.round(sec / 60) }) : t('cov.aboutH', { n: Math.round(sec / 3600) })
  return c.lag_blocks ? t('cov.behind', { n: c.lag_blocks }) + about : t('cov.atHead')
}
const rangeText = (gs: Gap[]) => gs.slice(-4).map(g => fmtInt(g.from) + '–' + fmtInt(g.to)).join(', ')
const byState = (c: ChainInfo, state: 'pending' | 'lost') => (c.gaps || []).filter(g => (g.state || 'pending') === state)

/** Compact scan status under the masthead: lag and gap blocks per chain (not scanned yet / lost / filled). */
export function Coverage({ model }: { model: Model }) {
  if (!model.chains.length) return <p className="coverage muted">{t('cov.none')}</p>
  return (
    <div className="coverage" aria-label={t('cov.aria')}>
      {model.chains.map(([ch, c]) => {
        const pending = c.gap_blocks || 0, lost = c.gap_lost_blocks || 0, filled = c.gap_filled_blocks || 0
        return (
          <span key={ch} className="cov">
            <b>{chainShort(ch)}</b> {lagText(c)}{t('cov.scanned', { ago: c.last_scan_at ? ago(c.last_scan_at) : t('cov.never') })}
            {pending || lost ? (
              <Tooltip>
                <TooltipTrigger asChild>
                  <button type="button" className="gapbtn">
                    {[pending ? t('cov.pendingBtn', { n: pending }) : '', lost ? t('cov.lostBtn', { n: lost }) : ''].filter(Boolean).join(', ')}
                  </button>
                </TooltipTrigger>
                <TooltipContent className="gaptip">
                  <span>
                    {pending ? t('cov.tipPending', { n: pending, chain: chainLong(ch), ranges: rangeText(byState(c, 'pending')) }) : null}
                    {lost ? t('cov.tipLost', { n: lost }) : null}
                    {filled ? t('cov.tipFilled', { n: filled }) : null}
                  </span>
                </TooltipContent>
              </Tooltip>
            ) : null}
            {c.note ? <span className="covnote" title={c.note}> ({c.note})</span> : null}
          </span>
        )
      })}
    </div>
  )
}

/** Full coverage table in the method section. */
export function CoverageNotes({ model }: { model: Model }) {
  if (!model.chains.length) return null
  return (
    <div className="card card-pad margin ruled ledger-wrap coverage-table">
      <h3>{t('cov.table')}</h3>
      <table className="ledger">
        <thead><tr><th>{t('cov.thChain')}</th><th className="r">{t('cov.thTo')}</th><th className="r">{t('cov.thHead')}</th><th>{t('cov.thBehind')}</th><th className="hide-sm">{t('cov.thLast')}</th><th>{t('cov.thSkipped')}</th></tr></thead>
        <tbody>
          {model.chains.map(([ch, c]) => {
            const pending = c.gap_blocks || 0, lost = c.gap_lost_blocks || 0, filled = c.gap_filled_blocks || 0
            return (
              <tr key={ch}>
                <td>{chainLong(ch)}</td>
                <td className="r">{fmtInt(c.cursor_block)}</td>
                <td className="r">{fmtInt(c.head_block)}</td>
                <td>{lagText(c)}</td>
                <td className="hide-sm muted">{c.last_scan_at ? fmtStamp(c.last_scan_at) : t('cov.never')}</td>
                <td>
                  {pending || lost || filled ? <>
                    {pending ? <div>{t('cov.pendingRow', { n: pending })}</div> : null}
                    {lost ? <div>{t('cov.lostRow', { n: lost })}</div> : null}
                    {filled ? <div className="muted">{t('cov.filledRow', { n: filled })}</div> : null}
                  </> : <span className="muted">{t('cov.noneRecorded')}</span>}
                  {c.note ? <div className="muted small wrap">{c.note}</div> : null}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
      {model.chains.some(([, c]) => (c.gaps || []).length) ? (
        <ul className="gaplist">
          {model.chains.filter(([, c]) => (c.gaps || []).length).map(([ch, c]) => (
            <li key={ch}>
              <b>{chainShort(ch)}</b>
              {byState(c, 'pending').length ? <> <span className="muted">{t('cov.pendingLabel')}</span> <span className="mono small">{rangeText(byState(c, 'pending'))}</span></> : null}
              {byState(c, 'lost').length ? <> <span className="muted">{t('cov.lostLabel')}</span> <span className="mono small">{rangeText(byState(c, 'lost'))}</span></> : null}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}
