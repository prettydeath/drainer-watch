import { Fragment, createContext, useCallback, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from 'react'
import type { Key } from './en'
import { LANGS, fmtNum, getLang, initialLang, isLang, setCurrentLang, storeLang, t, template, type Lang, type Vars } from './core'

interface Ctx { lang: Lang; setLang: (l: Lang) => void }
const LangCtx = createContext<Ctx>({ lang: 'en', setLang: () => {} })

/** Rich variant of t(): placeholders may be React nodes (links, <b>, addresses). */
export function tr(key: Key, vars: Record<string, ReactNode> = {}): ReactNode {
  const parts = template(key, vars).split(/\{(\w+)\}/g)
  return parts.map((p, i) => {
    if (i % 2 === 0) return p
    const v = vars[p]
    return <Fragment key={i}>{typeof v === 'number' ? fmtNum(v) : v}</Fragment>
  })
}

export function I18nProvider({ children, initial }: { children: ReactNode; initial?: Lang }) {
  const [lang, setLangState] = useState<Lang>(() => {
    const l = initial || initialLang()
    setCurrentLang(l)
    return l
  })
  if (getLang() !== lang) setCurrentLang(lang)             // keep the module-level language in step before children render
  useLayoutEffect(() => {
    document.documentElement.lang = lang
    try {
      if (isLang(new URLSearchParams(location.search).get('lang'))) storeLang(lang)   // ?lang= also counts as a choice
    } catch { /* no location */ }
  }, [lang])
  const setLang = useCallback((l: Lang) => {
    setCurrentLang(l)
    setLangState(l)
    storeLang(l)
    try {
      // keep an explicit ?lang= in the address bar in step, without a reload and without touching the hash
      if (/[?&]lang=/.test(location.search))
        history.replaceState(history.state, '', location.pathname + location.search.replace(/([?&]lang=)[^&]*/, '$1' + l) + location.hash)
    } catch { /* no history */ }
  }, [])
  const v = useMemo(() => ({ lang, setLang }), [lang, setLang])
  return <LangCtx.Provider value={v}>{children}</LangCtx.Provider>
}

/** Subscribes the component to language changes. */
export function useLang() { return useContext(LangCtx) }
export function useT() {
  const { lang } = useContext(LangCtx)
  return { t, tr, lang }
}

const NAMES: Record<Lang, [string, string]> = { en: ['EN', 'English'], uk: ['УК', 'Українська'] }
/** Compact EN | УК switch. */
export function LangToggle() {
  const { lang, setLang } = useLang()
  return (
    <div className="langsw" role="group" aria-label={t('lang.group')}>
      {LANGS.map(l => (
        <button key={l} type="button" lang={l} aria-pressed={lang === l} aria-label={NAMES[l][1]} title={NAMES[l][1]} onClick={() => setLang(l)}>{NAMES[l][0]}</button>
      ))}
    </div>
  )
}

export type { Vars }
