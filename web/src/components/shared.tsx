import { useEffect, useState } from 'react'
import { addrUrl, arkhamUrl, hasExplorer, txUrl } from '@/lib/model'
import { mid } from '@/lib/format'
import { t } from '@/i18n/core'

export const tv = (t: string | null | undefined) => (t ? 'var(--' + t.toLowerCase() + ')' : 'var(--flow)')

export function reduceMotion() {
  if (typeof window === 'undefined' || !window.matchMedia) return true
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches || new URLSearchParams(location.search).has('still')
}

export function useMedia(q: string) {
  const get = () => (typeof window !== 'undefined' && window.matchMedia ? window.matchMedia(q).matches : false)
  const [m, setM] = useState(get)
  useEffect(() => {
    if (!window.matchMedia) return
    const mq = window.matchMedia(q)
    const f = () => setM(mq.matches)
    mq.addEventListener('change', f)
    return () => mq.removeEventListener('change', f)
  }, [q])
  return m
}

export function copyText(v: string) {
  try {
    navigator.clipboard?.writeText(v).catch(() => {})
  } catch {
    /* clipboard unavailable */
  }
}

/** Short identifier: click copies the full value; optional explorer link. */
export function Addr({ value, chain, h = 6, t: tl = 4, link = false, className = '' }: {
  value: string | null | undefined; chain?: string; h?: number; t?: number; link?: boolean; className?: string
}) {
  const [copied, setCopied] = useState(false)
  if (!value) return <span className="muted">{t('sh.notVisible')}</span>
  const copy = (e: React.MouseEvent) => {
    e.stopPropagation()
    copyText(value)
    setCopied(true)
    setTimeout(() => setCopied(false), 1200)
  }
  return (
    <span className={'addr ' + className}>
      <button type="button" className="mono addr-btn" title={t('sh.clickCopy', { v: value })} aria-label={t('sh.copyAria', { v: value })} onClick={copy}>
        {copied ? t('sh.copied') : mid(value, h, tl)}
      </button>
      {link && chain && hasExplorer(chain) ? (
        <a className="addr-ext" href={addrUrl(chain, value)} target="_blank" rel="noopener noreferrer" onClick={e => e.stopPropagation()} aria-label={t('sh.explorerAria', { v: value })}>↗</a>
      ) : null}
    </span>
  )
}

/** Full identifier with copy and explorer buttons (case spread). */
export function FullId({ value, chain, kind = 'address' }: { value: string | null | undefined; chain: string; kind?: 'address' | 'tx' }) {
  const [copied, setCopied] = useState(false)
  if (!value) return <span className="full muted">{t('sh.notVisible')}</span>
  return (
    <span className="fullid">
      <span className="full" data-full={value}>{value}</span>
      <span className="fullid-tools">
        <button type="button" className="iconbtn" aria-label={t('sh.copyAria', { v: value })} title={t('sh.copyTitle')} onClick={() => { copyText(value); setCopied(true); setTimeout(() => setCopied(false), 1200) }}>
          {copied ? t('sh.copied') : t('sh.copy')}
        </button>
        {hasExplorer(chain) ? (
          <a className="iconbtn" href={kind === 'tx' ? txUrl(chain, value) : addrUrl(chain, value)} target="_blank" rel="noopener noreferrer" aria-label={t('sh.explorerAria', { v: value })}>{t('sh.explorer')}</a>
        ) : null}
        {kind === 'address' ? (
          <a className="iconbtn" href={arkhamUrl(value)} target="_blank" rel="noopener noreferrer" aria-label={t('sh.arkhamAria', { v: value })}>Arkham ↗</a>
        ) : null}
      </span>
    </span>
  )
}

export function Tx({ chain, tx, children }: { chain: string; tx: string | null | undefined; children?: React.ReactNode }) {
  if (!tx) return <span className="muted">{t('sh.notVisible')}</span>
  if (!hasExplorer(chain)) return <span className="mono" title={tx}>{children || mid(tx, 8, 6)}</span>
  return (
    <a className={'txlink' + (children ? '' : ' mono')} href={txUrl(chain, tx)} target="_blank" rel="noopener noreferrer" title={tx} onClick={e => e.stopPropagation()}>
      {children || mid(tx, 8, 6)}
    </a>
  )
}

export function ThemeToggle({ theme, onToggle }: { theme: string; onToggle: () => void }) {
  return (
    <button type="button" onClick={onToggle} className="theme-toggle" aria-label={theme === 'dark' ? t('sh.toLight') : t('sh.toDark')} title={t('sh.theme')}>
      <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.25" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="M8 1.75a6.25 6.25 0 0 1 0 12.5z" fill="currentColor" /></svg>
    </button>
  )
}

function initialTheme(): 'light' | 'dark' {
  const q = new URLSearchParams(location.search).get('theme')
  if (q === 'dark' || q === 'light') return q
  try {
    const s = localStorage.getItem('dw-theme')
    if (s === 'dark' || s === 'light') return s
  } catch {
    /* storage blocked */
  }
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}
export function useTheme(): ['light' | 'dark', () => void] {
  const [theme, setTheme] = useState(initialTheme)
  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark')
    document.documentElement.dataset.theme = theme
  }, [theme])
  const toggle = () =>
    setTheme(t => {
      const n = t === 'dark' ? 'light' : 'dark'
      try { localStorage.setItem('dw-theme', n) } catch { /* storage blocked */ }
      return n
    })
  return [theme, toggle]
}

/** CSV download (UTF-8 with BOM, opens in Excel) */
export function download(name: string, text: string) {
  try {
    const url = URL.createObjectURL(new Blob(['﻿' + text], { type: 'text/csv;charset=utf-8' }))
    const a = document.createElement('a')
    a.href = url
    a.download = name
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch { /* download unavailable */ }
}
