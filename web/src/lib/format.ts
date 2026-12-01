import { LOCALE, fmtNum, getLang, t, type Lang } from '@/i18n/core'
import type { Key } from '@/i18n/en'

// USD: English '$6,483,611' / '$6.5M' / '$12k'; Ukrainian follows the uk-UA convention '6 483 611 $' / '6,5 млн $' / '12 тис. $'
const usdFmt = new Map<Lang, Intl.NumberFormat>()
const usdUk = (n: number) => {
  let f = usdFmt.get('uk')
  if (!f) { f = new Intl.NumberFormat(LOCALE.uk, { style: 'currency', currency: 'USD', currencyDisplay: 'narrowSymbol', maximumFractionDigits: 0, minimumFractionDigits: 0 }); usdFmt.set('uk', f) }
  return f.format(n)
}
export const fmtUSD = (n: number | null | undefined, compact = false) => {
  if (n == null) return t('fmt.unpriced')
  const uk = getLang() === 'uk'
  if (compact && Math.abs(n) >= 1000) {
    const m = Math.abs(n) >= 1e6
    const v = m ? (n / 1e6).toFixed(1) : (n / 1000).toFixed(n >= 10000 ? 0 : 1)
    return uk ? v.replace('.', ',') + (m ? ' млн $' : ' тис. $') : '$' + v + (m ? 'M' : 'k')
  }
  return uk ? usdUk(n) : '$' + fmtNum(n, 'en')
}
/** width of a compact-USD chart axis: Ukrainian ticks ('45 тис. $') are wider than English ('$45k') */
export const usdAxisW = (w: number) => (getLang() === 'uk' ? w + 16 : w)
export const fmtInt = (n: number | null | undefined) => fmtNum(n || 0)
/** decimal number in the current locale (allowances, balances) */
export const fmtDec = (n: number, digits = 2) => n.toLocaleString(LOCALE[getLang()], { maximumFractionDigits: digits })

export const H = 3600e3
export const DAY = 24 * H

/** ISO string, epoch milliseconds, or epoch seconds (some backend fields, e.g. checked_at) -> epoch ms */
export const toMs = (ts: string | number | null | undefined): number =>
  ts == null || ts === '' ? NaN : typeof ts === 'number' ? (Math.abs(ts) < 1e11 ? ts * 1000 : ts) : /^\d+(\.\d+)?$/.test(ts) ? toMs(Number(ts)) : Date.parse(ts)

export function ago(ts: string | number, now = Date.now()) {
  const tm = toMs(ts)
  if (!Number.isFinite(tm)) return t('fmt.unknown')
  const s = (now - tm) / 1000
  if (s < 90) return t('fmt.justNow')
  if (s < 3600) return t('fmt.minAgo', { n: Math.round(s / 60) })
  if (s < 86400) return t('fmt.hAgo', { n: Math.round(s / 3600) })
  return t('fmt.dAgo', { n: Math.round(s / 86400) })
}
const valid = (ts: string | number) => Number.isFinite(toMs(ts))
// en-GB keeps the English output ('24 Nov', '09:10'); Ukrainian uses the numeric '24.11' (the abbreviated 'лист.'
// ends in a full stop that doubles at the end of a sentence)
export const fmtDay = (ts: string | number) =>
  valid(ts)
    ? new Date(toMs(ts)).toLocaleDateString(LOCALE[getLang()], getLang() === 'uk' ? { day: '2-digit', month: '2-digit', timeZone: 'UTC' } : { day: 'numeric', month: 'short', timeZone: 'UTC' })
    : t('fmt.unknownDate')
export const fmtTime = (ts: string | number) =>
  valid(ts) ? new Date(toMs(ts)).toLocaleTimeString(LOCALE[getLang()], { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) : ''
export const fmtStamp = (ts: string | number) => (valid(ts) ? t('fmt.stamp', { day: fmtDay(ts), time: fmtTime(ts) }) : t('fmt.unknownTime'))

export const mid = (a: string | null | undefined, h = 6, t = 4) =>
  !a ? '' : a.length <= h + t + 1 ? a : a.slice(0, h) + '…' + a.slice(-t)

/** English-only legacy helper (count + noun); UI text uses the plural keys in i18n (pl()). */
export const plural = (n: number, one: string, many = one + 's') => fmtInt(n) + ' ' + (n === 1 ? one : many)
/** counted noun from the dictionary: pl('n.wallet', 5) -> '5 wallets' / '5 гаманців' */
export const pl = (key: Key, n: number) => t(key, { n })
