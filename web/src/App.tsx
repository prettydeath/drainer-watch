import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react'
import { TooltipProvider } from '@/components/ui/tooltip'
import { Boundary } from '@/components/Boundary'
import { Coverage, CoverageNotes } from '@/components/Coverage'
import { CaseFiles } from '@/components/CaseFiles'
import { DrainLedger, Exposure } from '@/components/Ledger'
import { Flow } from '@/components/Flow'
import { Poisoning } from '@/components/Poisoning'
import { ThemeToggle, tv, useTheme } from '@/components/shared'
import { WalletNav } from '@/components/nav'
import { ago, fmtInt, fmtStamp, fmtUSD, pl } from '@/lib/format'
import { I18nProvider, LangToggle, tr, useLang } from '@/i18n/react'
import { t } from '@/i18n/core'
import { buildModel, type Case, type Model } from '@/lib/model'
import { parseRoute, type Tab } from '@/lib/analytics'
import type { DataJson } from '@/lib/types'
import { TIERS, TIER_NAME, TIER_ORDER } from '@/lib/vocab'

/** After a deploy the old chunk names are gone; a page loaded before it fails to import them. Reload once to get the
 *  new index.html (at most once a minute, so a real outage shows the error instead of looping). */
function chunk<T>(load: () => Promise<T>): () => Promise<T> {
  return () => load().catch(e => {
    const msg = String((e as Error)?.message || e)
    let tried = false
    try { tried = Date.now() - Number(sessionStorage.getItem('dw-chunk-reload') || 0) < 60_000 } catch { /* storage blocked */ }
    if (/dynamically imported module|Importing a module script failed|error loading dynamically/i.test(msg) && !tried) {
      try { sessionStorage.setItem('dw-chunk-reload', String(Date.now())) } catch { /* storage blocked */ }
      location.reload()
      return new Promise<T>(() => {})
    }
    throw e
  })
}
const Kits = lazy(chunk(() => import('@/components/Kits')))
const Analytics = lazy(chunk(() => import('@/components/Analytics')))
const DrainerDomains = lazy(chunk(() => import('@/components/Domains').then(m => ({ default: m.DrainerDomains }))))
const CaseSpread = lazy(chunk(() => import('@/components/CaseSpread')))
const WalletSpread = lazy(chunk(() => import('@/components/WalletSpread')))

type Load = { state: 'loading' } | { state: 'error'; error: string } | { state: 'ready'; data: DataJson }

const parseHash = () => parseRoute(location.hash).caseRef

export default function App({ data }: { data?: DataJson }) {
  return <I18nProvider><Shell data={data} /></I18nProvider>
}

function Shell({ data }: { data?: DataJson }) {
  const { lang } = useLang()
  // the raw data is fetched once; the model (titles, family names, search roles) is rebuilt in the current language
  const [load, setLoad] = useState<Load>(() => (data ? { state: 'ready', data } : { state: 'loading' }))
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const model = useMemo(() => (load.state === 'ready' ? buildModel(load.data) : null), [load, lang])
  useEffect(() => {
    if (data) return
    let off = false
    fetch('data.json', { cache: 'no-cache' })
      .then(r => {
        if (!r.ok) throw new Error('HTTP ' + r.status)
        return r.json() as Promise<DataJson>
      })
      .then(d => { if (!off) setLoad({ state: 'ready', data: d }) })
      .catch(e => { if (!off) setLoad({ state: 'error', error: String(e && e.message ? e.message : e) }) })
    return () => { off = true }
  }, [data])
  const [theme, toggle] = useTheme()
  return (
    <TooltipProvider delayDuration={150}>
      {model ? (
        <Desk model={model} theme={theme} toggle={toggle} />
      ) : (
        <div className="desk">
          <header className="mast"><div><p className="brand">Drainer Watch</p><h1>{load.state === 'error' ? t('app.loadError') : t('app.loading')}</h1></div>
            <div className="tools"><LangToggle /><ThemeToggle theme={theme} onToggle={toggle} /></div></header>
          {load.state === 'error' ? <p className="sect muted">{t('app.errorNote', { error: load.error })}</p> : null}
        </div>
      )}
    </TooltipProvider>
  )
}

function Desk({ model, theme, toggle }: { model: Model; theme: string; toggle: () => void }) {
  const [open0, setOpen] = useState<Case | null>(null)
  const open = open0 ? model.byKey.get(open0.key) || open0 : null      // the model is rebuilt when the language changes
  const [wallet, setWallet] = useState<{ chain: string; address: string } | null>(null)
  const [notice, setNotice] = useState<{ address: string; chain: string } | null>(null)
  const [query, setQuery] = useState('')
  const [withSuspects, setWithSuspects] = useState(false)
  const [tab, setTab] = useState<Tab>(() => parseRoute(location.hash).tab || 'overview')
  const [domQuery, setDomQuery] = useState(() => parseRoute(location.hash).query || '')    // '#domains?q=...' fills the domain search

  // #analytics / #overview pick the tab; deep link #chain:address opens the case spread over either tab
  const syncHash = useCallback(() => {
    const r = parseRoute(location.hash)
    if (r.tab) setTab(r.tab)
    if (r.query !== undefined) setDomQuery(r.query)
    setWallet(r.walletRef || null)
    const h = r.caseRef
    if (!h) { setOpen(null); return }
    const c = model.byKey.get(h.chain + ':' + h.address) ||
      model.cases.find(x => x.chain === h.chain && x.address.toLowerCase() === h.address.toLowerCase())
    if (c) { setOpen(c); setNotice(null) } else {
      setOpen(null)
      setNotice({ address: h.address, chain: h.chain })
      setQuery(h.address)
      setTab('overview')
      requestAnimationFrame(() => document.getElementById('files')?.scrollIntoView())
    }
  }, [model])
  useEffect(() => {
    syncHash()
    addEventListener('hashchange', syncHash)
    addEventListener('popstate', syncHash)
    return () => { removeEventListener('hashchange', syncHash); removeEventListener('popstate', syncHash) }
  }, [syncHash])
  const openCase = useCallback((c: Case) => {
    setWallet(null)
    setOpen(c)
    const want = '#' + c.key
    if (location.hash !== want) history.pushState(null, '', want)
  }, [])
  const openWallet = useCallback((chain: string, address: string) => {
    setOpen(null)
    setWallet({ chain, address })
    const want = '#wallet:' + chain + ':' + address
    if (location.hash !== want) history.pushState(null, '', want)
  }, [])
  const close = useCallback(() => {
    setOpen(null)
    setWallet(null)
    if (parseHash() || parseRoute(location.hash).walletRef) history.replaceState(null, '', location.pathname + location.search + (tab !== 'overview' ? '#' + tab : ''))
  }, [tab])
  const pickTab = useCallback((t: Tab) => (e: React.MouseEvent) => {
    e.preventDefault()
    setOpen(null)
    setWallet(null)
    setTab(t)
    if (location.hash !== '#' + t) history.pushState(null, '', '#' + t)
    window.scrollTo(0, 0)
  }, [])

  const tt = model.data.totals
  const h = model.headline
  const flowCases = useMemo(() => model.cases.filter(c => withSuspects || c.tier !== 'T3'), [model, withSuspects])
  const flowTotal = flowCases.reduce((s, c) => s + c.usd, 0)
  const activeFams = model.fams.filter(f => f.d7 > 0).length
  const namedFams = model.fams.filter(f => f.key).length
  const stale = Date.now() - model.now > 2 * 3600e3

  return (
    <WalletNav.Provider value={openWallet}>
    <div className="desk">
      <header className="mast">
        <div>
          <p className="brand">
            <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><rect x="1.5" y="3" width="15" height="12.5" rx="1.5" fill="none" stroke="currentColor" strokeWidth="1.4" /><path d="M1.5 6.5h15M5 3V1.5h5V3" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg>
            <span>{t('app.brand', { stamp: fmtStamp(model.data.generated_at) })}{stale ? <span className="stale">{t('app.stale', { ago: ago(model.data.generated_at) })}</span> : null}</span>
          </p>
          {h.drainers ? (
            <h1>{tr('head.taken', { count: h.victims, usd: <span className="n">{fmtUSD(h.usd)}</span>, victims: fmtInt(h.victims), drainers: pl('head.drainers', h.drainers) })}{h.surfaced ? tr('head.surfaced', { surfaced: <span className="n">{fmtUSD(h.surfaced)}</span> }) : t('head.noneSurfaced')}</h1>
          ) : (
            <h1>{t('head.none', { n: h.suspects })}</h1>
          )}
          <p className="kicker">{t('head.kicker', { usd24: fmtUSD(tt.usd_24h), wallets: pl('n.wallet', tt.victims_24h), nw: tt.victims_24h, drains: pl('n.drain', tt.drains_24h), nd: tt.drains_24h, usd7: fmtUSD(tt.usd_7d), all: tt.drains_24h_all ? t('head.kickerAll', { n: tt.drains_24h_all }) : '' })}</p>
        </div>
        <div className="tools"><button className="btn hide-sm" onClick={() => window.print()}>{t('app.print')}</button><LangToggle /><ThemeToggle theme={theme} onToggle={toggle} /></div>
        <nav className="tabs" role="tablist" aria-label={t('app.views')}>
          {(['overview', 'analytics', 'domains'] as Tab[]).map(x => (
            <a key={x} id={'tab-' + x} href={'#' + x} role="tab" aria-selected={tab === x} aria-controls={'panel-' + x} className="tabl" onClick={pickTab(x)}>{t(('tab.' + x) as 'tab.overview')}</a>
          ))}
        </nav>
      </header>
      <Coverage model={model} />
      {notice ? <p className="notice" role="status">{t('app.notFound', notice)} <button className="linkbtn" onClick={() => setNotice(null)}>{t('app.dismiss')}</button></p> : null}
      {tab === 'analytics' ? (
        <main id="panel-analytics" role="tabpanel" aria-labelledby="tab-analytics">
          <Boundary what={t('bnd.analytics')}><Suspense fallback={<p className="sect muted">{t('load.analytics')}</p>}><Analytics model={model} onOpen={openCase} /></Suspense></Boundary>
        </main>
      ) : tab === 'domains' ? (
        <main id="panel-domains" role="tabpanel" aria-labelledby="tab-domains">
          <Boundary what={t('bnd.domains')}><Suspense fallback={<p className="sect muted">{t('load.domains')}</p>}><DrainerDomains model={model} onOpen={openCase} initialQuery={domQuery} /></Suspense></Boundary>
        </main>
      ) : (
      <main id="panel-overview" role="tabpanel" aria-labelledby="tab-overview">
      <nav className="toc" aria-label={t('toc.label')}><a href="#flow">{t('toc.flow')}</a><a href="#kits">{t('toc.kits')}</a><a href="#files">{t('toc.files')}</a><a href="#drains">{t('toc.drains')}</a><a href="#method">{t('toc.method')}</a></nav>

      <section className="sect" id="flow">
        <div className="sect-h"><h2>{t('flow.h')}</h2><p>{t('flow.p')}</p></div>
        <div className="card flowcard">
          <div className="flow-head">
            <p className="swipe">{t('flow.swipe')}</p>
            <label className="toggle"><input type="checkbox" checked={withSuspects} onChange={e => setWithSuspects(e.target.checked)} /> {t('flow.withSuspects')}</label>
          </div>
          {flowTotal > 0 ? <Boundary what={t('bnd.flow')}><Flow cases={flowCases} onOpen={openCase} /></Boundary> : (
            <p className="empty">{withSuspects ? t('flow.emptyAll') : t('flow.emptyStrong')}{!withSuspects && model.cases.some(c => c.tier === 'T3' && c.usd > 0) ? <> <button className="linkbtn" onClick={() => setWithSuspects(true)}>{t('flow.showSuspects')}</button>.</> : null}</p>
          )}
          <div className="note-row">
            <span>{t('flow.note')}</span>
            <span className="legend">{TIER_ORDER.map(x => <span key={x}><i style={{ background: tv(x) }} />{TIER_NAME[x].toLowerCase()}</span>)}<span><i style={{ background: 'var(--flow)' }} />{t('flow.after')}</span></span>
          </div>
        </div>
      </section>

      <section className="sect" id="kits">
        <div className="sect-h"><h2>{t('kits.h')}</h2><p>{model.fams.length ? t('kits.p', { fams: pl('n.knownFamily', namedFams), unattr: model.fams.some(f => !f.key) ? t('kits.unattr') : '', active: activeFams }) : t('kits.none')}</p></div>
        {model.fams.length ? <Boundary what={t('bnd.kits')}><Suspense fallback={<p className="muted">{t('load.kits')}</p>}><Kits model={model} onOpen={openCase} /></Suspense></Boundary> : null}
      </section>

      <section className="sect" id="files">
        <div className="sect-h"><h2>{t('files.h')}</h2><p>{t('files.p', { files: pl('n.openFile', model.cases.length), t1: tt.tiers.T1 ?? 0, t2: tt.tiers.T2 ?? 0, t3: tt.tiers.T3 ?? 0, pub: model.cases.length < (tt.tiers.T1 + tt.tiers.T2 + tt.tiers.T3) ? t('files.pub', { n: model.cases.length }) : '' })}</p></div>
        <CaseFiles model={model} onOpen={openCase} query={query} setQuery={setQuery} />
      </section>

      <Poisoning model={model} />

      <section className="sect" id="drains">
        <div className="two">
          <div>
            <div className="sect-h"><h2>{t('drains.h')}</h2><p>{t('drains.p')}</p></div>
            <DrainLedger model={model} onOpen={openCase} />
          </div>
          <div>
            <div className="sect-h"><h2>{t('surf.h')}</h2><p>{t('surf.p')}</p></div>
            <Exposure model={model} />
          </div>
        </div>
      </section>

      <section className="sect" id="method">
        <div className="sect-h"><h2>{t('method.h')}</h2><p>{t('method.p')}</p></div>
        <div className="notes">
          <div className="card ruled margin">{TIER_ORDER.map(x => <p key={x} className="tierline" style={{ '--tc': tv(x), marginBottom: 6 } as React.CSSProperties}><i /><span><b>{TIER_NAME[x]}.</b> {TIERS[x]?.[1]}</span></p>)}</div>
          <div className="card ruled margin"><ul>
            <li>{t('method.1')}</li>
            <li>{t('method.2')}</li>
            <li>{t('method.3')}</li>
            <li>{t('method.4')}</li>
          </ul></div>
          <div className="card ruled margin"><ul>
            <li>{t('method.5')}</li>
            <li>{t('method.6')}</li>
            <li>{t('method.7')}</li>
          </ul></div>
        </div>
        <CoverageNotes model={model} />
      </section>
      </main>
      )}
      <footer className="foot">
        {tr('foot.text', { data: <a href="data.json">data.json</a>, src: <a href="https://github.com/prettydeath/drainer-watch">github.com/prettydeath/drainer-watch</a> })}
      </footer>
      {wallet ? <Boundary key={'w' + wallet.chain + wallet.address} what={t('bnd.wallet')}><Suspense fallback={null}><WalletSpread chain={wallet.chain} address={wallet.address} model={model} onClose={close} onOpen={openCase} /></Suspense></Boundary> : null}
      {open ? <Boundary key={open.key} what={t('bnd.case')}><Suspense fallback={null}><CaseSpread c={open} model={model} onClose={close} onOpen={openCase} /></Suspense></Boundary> : null}
    </div>
    </WalletNav.Provider>
  )
}
