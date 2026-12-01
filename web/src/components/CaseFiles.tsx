import { useEffect, useMemo, useState } from 'react'
import { Input } from '@/components/ui/input'
import { ago, fmtUSD, mid, pl } from '@/lib/format'
import { t } from '@/i18n/core'
import { search, type Case, type Model } from '@/lib/model'
import type { Tier } from '@/lib/types'
import { TIER_BLURB, TIER_NAME, TIER_ORDER, chainLong, chainShort, famSourceNote } from '@/lib/vocab'
import { Addr, tv, useMedia } from './shared'

function FileCard({ c, onOpen }: { c: Case; onOpen: (c: Case) => void }) {
  return (
    <button className="file" data-case-row={c.key} onClick={() => onOpen(c)} style={{ '--tc': tv(c.tier) } as React.CSSProperties} aria-label={t('cf.aria', { no: c.caseNo, tier: c.tier, title: c.title, address: c.address })}>
      <span className="tab"><i /><b>{TIER_NAME[c.tier]}</b></span>
      <div className="card ruled">
        <span className="stamp" title={t('cf.score', { n: c.score })}>{c.score}</span>
        <h3 title={c.family ? t('cf.famHash', { h: c.family }) : undefined}>{c.title}</h3>
        <div className="addr-line mono">{mid(c.address, 10, 6)}{c.isWallet ? <span className="kind">{t('cf.wallet')}</span> : null}{c.famSource && c.famSource !== 'hash' ? <span className="kind"> · {famSourceNote(c.famSource)}</span> : null}</div>
        <dl>
          <dt>{t('cf.chain')}</dt><dd>{chainLong(c.chain)}</dd>
          <dt>{t('cf.victims')}</dt><dd>{c.victims}</dd>
          <dt>{t('cf.taken')}</dt><dd>{fmtUSD(c.usd)}</dd>
          <dt>{t('cf.lastDrain')}</dt><dd>{ago(c.last_seen)}</dd>
        </dl>
        <p className="compact">{chainShort(c.chain)} · {pl('n.victim', c.victims)} · {fmtUSD(c.usd)} · {ago(c.last_seen)}</p>
      </div>
    </button>
  )
}

function Group({ tier, files, onOpen, defaultOpen, page }: { tier: Tier; files: Case[]; onOpen: (c: Case) => void; defaultOpen: boolean; page: number }) {
  const [open, setOpen] = useState(defaultOpen)
  const [n, setN] = useState(page)
  useEffect(() => setOpen(defaultOpen), [defaultOpen])
  useEffect(() => setN(page), [page, files])
  const id = 'grp-' + tier
  return (
    <div className="group" data-group={tier}>
      <div className="group-h" style={{ '--tc': tv(tier) } as React.CSSProperties}>
        <i /><h3>{TIER_NAME[tier]}</h3>
        <p>{t('cf.group', { files: pl('n.file', files.length), blurb: TIER_BLURB[tier] })}</p>
        <button className="btn group-toggle" aria-expanded={open} aria-controls={id} onClick={() => setOpen(o => !o)}>{open ? t('cf.collapse') : t('cf.show', { n: files.length })}</button>
      </div>
      {open ? (
        <div id={id}>
          <div className="files">{files.slice(0, n).map(c => <FileCard key={c.key} c={c} onOpen={onOpen} />)}</div>
          {files.length > n ? (
            <button className="btn more-btn" onClick={() => setN(x => x + page)}>{t('cf.moreOf', { k: Math.min(page, files.length - n), m: files.length - n })}</button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

export function CaseFiles({ model, onOpen, query, setQuery }: { model: Model; onOpen: (c: Case) => void; query: string; setQuery: (q: string) => void }) {
  const [chain, setChain] = useState('all')
  const small = useMedia('(max-width: 640px)')
  const page = small ? 6 : 24
  const chains = useMemo(() => [...new Set([...model.chains.map(c => c[0]), ...model.cases.map(c => c.chain)])], [model])
  const q = query.trim().toLowerCase()
  const hits = useMemo(() => search(model, query), [model, query])
  const list = useMemo(() => {
    const keys = new Set(hits.map(h => h.key))
    return model.cases.filter(c => (chain === 'all' || c.chain === chain) &&
      (!q || keys.has(c.key) || c.title.toLowerCase().includes(q) || (c.family || '').toLowerCase().includes(q) || (c.famLabel || '').toLowerCase().includes(q) || c.labels.some(l => l.includes(q))))
  }, [model, chain, q, hits])
  const strongCount = list.filter(c => c.tier !== 'T3').length
  return (
    <>
      <div className="filters" role="group" aria-label={t('cf.filterAria')}>
        {['all', ...chains].map(ch => (
          <button key={ch} className="chipf" aria-pressed={chain === ch} onClick={() => setChain(ch)}>{ch === 'all' ? t('cf.allChains') : chainLong(ch)}</button>
        ))}
        <Input className="search" type="search" placeholder={t('cf.searchPh')} value={query} onChange={e => setQuery(e.target.value)} aria-label={t('cf.searchAria')} />
      </div>
      {q.length >= 3 && hits.length ? (
        <div className="card card-pad margin hits" role="region" aria-label={t('cf.hitsAria')}>
          <p className="muted small">{t('cf.hitsLead', { m: hits.length >= 60 ? t('cf.first60') : pl('n.match', hits.length) })}</p>
          <ul>
            {hits.slice(0, 12).map((h, i) => {
              const c = model.byKey.get(h.key)
              if (!c) return null
              return (
                <li key={i}>
                  <Addr value={h.value} chain={c.chain} h={10} t={6} link />
                  <span className="muted small">{t('cf.roleOf', { role: h.role })}</span>
                  <button className="linkbtn" onClick={() => onOpen(c)} style={{ '--tc': tv(c.tier) } as React.CSSProperties}><b className="tg">{TIER_NAME[c.tier]}</b> {c.title} {c.caseNo}</button>
                </li>
              )
            })}
          </ul>
          {hits.length > 12 ? <p className="muted small">{t('cf.andMore', { n: hits.length - 12 })}</p> : null}
        </div>
      ) : q.length >= 3 ? <p className="muted">{t('cf.noMatch', { q: query.trim() })}</p> : null}
      {TIER_ORDER.map(t => {
        const files = list.filter(c => c.tier === t)
        if (!files.length) return null
        return <Group key={t} tier={t} files={files} onOpen={onOpen} page={page} defaultOpen={t !== 'T3' || !!q || strongCount === 0} />
      })}
      {!list.length && !q ? <p className="muted">{model.cases.length ? t('cf.noChain') : t('cf.noFiles')}</p> : null}
    </>
  )
}
