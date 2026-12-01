import { ago, pl } from '@/lib/format'
import { t } from '@/i18n/core'
import type { Model } from '@/lib/model'
import { chainShort } from '@/lib/vocab'
import { Addr } from './shared'

const SHOWN = 25

/** Address poisoning (backend policy.py, data.json `poisoning`): kept apart from the drainers and out of every total. */
export function Poisoning({ model }: { model: Model }) {
  const rows = model.data.poisoning ?? []
  const n = model.data.totals.poisoning ?? rows.length
  if (!n) return null
  return (
    <section className="sect" id="poisoning">
      <div className="sect-h">
        <h2>{t('po.h')}</h2>
        <p>{t('po.p', { n, addrs: pl('n.address', n) })}</p>
      </div>
      <div className="card ruled margin">
        <table className="ledger">
          <thead><tr><th>{t('po.address')}</th><th>{t('po.chain')}</th><th>{t('po.targets')}</th><th>{t('po.last')}</th></tr></thead>
          <tbody>
            {rows.slice(0, SHOWN).map(r => (
              <tr key={r.chain + ':' + r.address}>
                <td><Addr value={r.address} chain={r.chain} link /></td>
                <td>{chainShort(r.chain)}</td>
                <td className="num">{r.victims}</td>
                <td className="muted">{r.last_seen ? ago(r.last_seen) : ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {n > SHOWN ? <p className="muted small">{t('po.more', { shown: SHOWN, n })}</p> : null}
      </div>
    </section>
  )
}
