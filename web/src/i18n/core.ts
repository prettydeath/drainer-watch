// Tiny in-house i18n: English is the default and the source (en.ts); Ukrainian (uk.ts) is a full translation.
// The current language lives at module level so plain helpers (lib/format.ts, lib/vocab.ts, buildModel) can read it;
// the React provider (i18n/react.tsx) sets it and re-renders the tree when it changes.
import { en, type Key, type Msg } from './en'
import { uk } from './uk'

export type Lang = 'en' | 'uk'
export const LANGS: Lang[] = ['en', 'uk']
export const LOCALE: Record<Lang, string> = { en: 'en-GB', uk: 'uk-UA' }
const DICT: Record<Lang, Partial<Record<Key, Msg>>> = { en, uk }
export const STORAGE_KEY = 'dw-lang'

let current: Lang = 'en'
export const getLang = (): Lang => current
export const setCurrentLang = (l: Lang) => { current = l }
export const isLang = (x: unknown): x is Lang => x === 'en' || x === 'uk'

const rulesCache = new Map<string, Intl.PluralRules>()
export function pluralCategory(n: number, lang: Lang = current): Intl.LDMLPluralRule {
  let r = rulesCache.get(lang)
  if (!r) { r = new Intl.PluralRules(LOCALE[lang]); rulesCache.set(lang, r) }
  return r.select(n)
}

const nfCache = new Map<string, Intl.NumberFormat>()
/** integer with the locale's grouping (en: 1,234; uk: 1 234) */
export function fmtNum(n: number, lang: Lang = current) {
  let f = nfCache.get(lang)
  if (!f) { f = new Intl.NumberFormat(LOCALE[lang], { maximumFractionDigits: 0 }); nfCache.set(lang, f) }
  return f.format(n)
}

export type Vars = Record<string, string | number | null | undefined>

/** pick the template: plain string, or a plural form chosen by vars.count (or vars.n when it is a number) */
export function template(key: Key, vars?: Record<string, unknown>, lang: Lang = current): string {
  const m = DICT[lang][key] ?? en[key]
  if (typeof m === 'string') return m
  const c = vars?.count ?? vars?.n
  const n = typeof c === 'number' ? c : Number(c ?? 0)
  const cat = pluralCategory(n, lang)
  return (m as Record<string, string>)[cat] ?? m.other
}

/** t('key', { n: 3 }) -> translated string; {name} placeholders are filled, numbers get the locale's grouping */
export function t(key: Key, vars?: Vars, lang: Lang = current): string {
  const s = template(key, vars, lang)
  if (!vars) return s
  return s.replace(/\{(\w+)\}/g, (all, k: string) => {
    const v = vars[k]
    return v == null ? (k in vars ? '' : all) : typeof v === 'number' ? fmtNum(v, lang) : v
  })
}

/** first visit: ?lang=, then the stored choice, then the browser languages (uk* -> uk), else en */
export function initialLang(): Lang {
  try {
    const q = new URLSearchParams(location.search).get('lang')
    if (isLang(q)) return q
  } catch { /* no location */ }
  try {
    const s = localStorage.getItem(STORAGE_KEY)
    if (isLang(s)) return s
  } catch { /* storage blocked */ }
  try {
    const langs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language]
    if (langs[0] && /^uk\b/i.test(langs[0])) return 'uk'
  } catch { /* no navigator */ }
  return 'en'
}

export function storeLang(l: Lang) {
  try { localStorage.setItem(STORAGE_KEY, l) } catch { /* storage blocked */ }
}
