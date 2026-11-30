import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { ago, fmtInt, fmtStamp } from '@/lib/format'
import type { Model } from '@/lib/model'
import type { ChainInfo, Gap } from '@/lib/types'
import { chainLong, chainShort } from '@/lib/vocab'

const lagText = (c: ChainInfo) => {
  const sec = c.block_sec ? c.lag_blocks * c.block_sec : null
  const t = sec == null ? '' : sec < 90 ? ', about ' + Math.max(1, Math.round(sec)) + ' s' : sec < 5400 ? ', about ' + Math.round(sec / 60) + ' min' : ', about ' + Math.round(sec / 3600) + ' h'
  return c.lag_blocks ? fmtInt(c.lag_blocks) + ' blocks behind' + t : 'at the head'
}
const rangeText = (gs: Gap[]) => gs.slice(-4).map(g => fmtInt(g.from) + '–' + fmtInt(g.to)).join(', ')
const byState = (c: ChainInfo, state: 'pending' | 'lost') => (c.gaps || []).filter(g => (g.state || 'pending') === state)

/** Compact scan status under the masthead: lag and gap blocks per chain (not scanned yet / lost / filled). */
export function Coverage({ model }: { model: Model }) {
  if (!model.chains.length) return <p className="coverage muted">No chain has been scanned yet.</p>
  return (
    <div className="coverage" aria-label="Scan coverage">
      {model.chains.map(([ch, c]) => {
        const pending = c.gap_blocks || 0, lost = c.gap_lost_blocks || 0, filled = c.gap_filled_blocks || 0
        return (
          <span key={ch} className="cov">
            <b>{chainShort(ch)}</b> {lagText(c)}, scanned {c.last_scan_at ? ago(c.last_scan_at) : 'never'}
            {pending || lost ? (
              <Tooltip>
                <TooltipTrigger asChild>
                  <button type="button" className="gapbtn">
                    {[pending ? 'not scanned yet: ' + fmtInt(pending) + ' blocks' : '', lost ? 'lost: ' + fmtInt(lost) + ' blocks' : ''].filter(Boolean).join(', ')}
                  </button>
                </TooltipTrigger>
                <TooltipContent className="gaptip">
                  <span>
                    {pending ? <>{fmtInt(pending)} blocks on {chainLong(ch)} were skipped when the scanner fell behind and are being backfilled, newest first (latest ranges: {rangeText(byState(c, 'pending'))}). Drains in them are missing until then. </> : null}
                    {lost ? <>Lost: {fmtInt(lost)} blocks that the public node no longer has, so they can never be scanned. </> : null}
                    {filled ? <>Filled so far: {fmtInt(filled)} blocks.</> : null}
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
      <h3>Scan coverage</h3>
      <table className="ledger">
        <thead><tr><th>Chain</th><th className="r">Scanned to</th><th className="r">Head</th><th>Behind</th><th className="hide-sm">Last scan</th><th>Skipped blocks</th></tr></thead>
        <tbody>
          {model.chains.map(([ch, c]) => {
            const pending = c.gap_blocks || 0, lost = c.gap_lost_blocks || 0, filled = c.gap_filled_blocks || 0
            return (
              <tr key={ch}>
                <td>{chainLong(ch)}</td>
                <td className="r">{fmtInt(c.cursor_block)}</td>
                <td className="r">{fmtInt(c.head_block)}</td>
                <td>{lagText(c)}</td>
                <td className="hide-sm muted">{c.last_scan_at ? fmtStamp(c.last_scan_at) : 'never'}</td>
                <td>
                  {pending || lost || filled ? <>
                    {pending ? <div>{fmtInt(pending)} blocks not scanned yet (being backfilled)</div> : null}
                    {lost ? <div>{fmtInt(lost)} blocks lost: the public node no longer has them</div> : null}
                    {filled ? <div className="muted">{fmtInt(filled)} blocks filled</div> : null}
                  </> : <span className="muted">none recorded</span>}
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
              {byState(c, 'pending').length ? <> <span className="muted">not scanned yet:</span> <span className="mono small">{rangeText(byState(c, 'pending'))}</span></> : null}
              {byState(c, 'lost').length ? <> <span className="muted">lost:</span> <span className="mono small">{rangeText(byState(c, 'lost'))}</span></> : null}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}
