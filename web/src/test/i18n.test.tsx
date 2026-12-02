// Language switch (English default, Ukrainian full translation): dictionaries complete, plurals, dates, ?lang=, persistence.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { STORAGE_KEY, initialLang, setCurrentLang, t } from '@/i18n/core'
import { en } from '@/i18n/en'
import { uk } from '@/i18n/uk'
import { VOCAB_UK } from '@/i18n/vocab.uk'
import { trDetail } from '@/i18n/data'
import { fmtDuration } from '@/lib/analytics'
import { ago, fmtDay, fmtStamp, fmtUSD } from '@/lib/format'
import { VOCAB_EN, famLabel, labelInfo } from '@/lib/vocab'
import type { DataJson } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson

afterEach(() => {
  cleanup()
  try { localStorage.removeItem(STORAGE_KEY) } catch { /* none */ }
  history.replaceState(null, '', '/')
  setCurrentLang('en')
  document.documentElement.lang = ''
})

const ukBtn = () => screen.getByRole('button', { name: 'Українська' })

describe('dictionaries', () => {
  it('has a Ukrainian entry for every English UI key', () => {
    const missing = Object.keys(en).filter(k => !(k in uk) || !uk[k as keyof typeof uk])
    expect(missing).toEqual([])
  })

  it('has a Ukrainian name and description for every vocabulary key (labels without one fail here)', () => {
    const missing: string[] = []
    for (const [sec, entries] of Object.entries(VOCAB_EN)) {
      const ukSec = (VOCAB_UK as unknown as Record<string, Record<string, unknown>>)[sec] || {}
      for (const [k, v] of Object.entries(entries as Record<string, unknown>)) {
        const u = ukSec[k]
        if (Array.isArray(v) ? !(Array.isArray(u) && u.length === 2 && u[0] && u[1]) : !(typeof u === 'string' && u)) missing.push(sec + '.' + k)
      }
    }
    expect(missing).toEqual([])
  })

  it('falls back to English for an unknown label and translates known ones', () => {
    setCurrentLang('uk')
    expect(labelInfo('deploy_drain')[0]).toBe(VOCAB_UK.LABELS.deploy_drain[0])
    expect(labelInfo('no_such_label_yet')[1]).toMatch(/Мітка детектора/)
    expect(famLabel('f_abc123', 'transferFrom/transfer contract', 'functions')).toBe('контракт transferFrom/transfer')
    expect(famLabel('f_abc123', 'Unnamed code family abc123', 'hash')).toBe('Родина коду abc123')
  })
})

describe('Ukrainian plurals and formats', () => {
  it('chooses one / few / many forms', () => {
    const w = (n: number) => t('n.wallet', { n }, 'uk')
    expect([1, 2, 5, 11, 21, 22, 25].map(w)).toEqual(['1 гаманець', '2 гаманці', '5 гаманців', '11 гаманців', '21 гаманець', '22 гаманці', '25 гаманців'])
    expect([1, 2, 5, 11, 21].map(n => t('n.drain', { n }, 'uk'))).toEqual(['1 злив', '2 зливи', '5 зливів', '11 зливів', '21 злив'])
    expect(t('n.wallet', { n: 1 }, 'en')).toBe('1 wallet')
    expect(t('n.wallet', { n: 2 }, 'en')).toBe('2 wallets')
    expect(t('n.wallet', { n: 1234 }, 'uk')).toMatch(/^1\s234 гаманці$/)
  })

  it('formats dates, relative time, durations and USD in Ukrainian', () => {
    const now = Date.parse('2026-11-24T12:00:00Z')
    expect(fmtDay('2026-11-24T09:10:00Z')).toBe('24 Nov')
    setCurrentLang('uk')
    expect(fmtDay('2026-11-24T09:10:00Z')).toBe('24.11')
    expect(fmtStamp('2026-11-24T09:10:00Z')).toBe('24.11, 09:10 UTC')
    expect(ago('2026-11-24T11:59:30Z', now)).toBe('щойно')
    expect(ago('2026-11-24T09:00:00Z', now)).toBe('3 год тому')
    expect(ago('2026-11-24T11:20:00Z', now)).toBe('40 хв тому')
    expect(fmtDuration(52 * 3600e3)).toBe('2 дн. 4 год')
    expect(fmtUSD(6483611).replace(/\s/g, ' ')).toBe('6 483 611 $')
    expect(fmtUSD(6483611, true).replace(/\s/g, ' ')).toBe('6,5 млн $')
    expect(fmtUSD(12500, true).replace(/\s/g, ' ')).toBe('13 тис. $')
    expect(fmtUSD(null)).toBe('без ціни')
  })

  it('translates templated evidence details and keeps the captured values', () => {
    setCurrentLang('uk')
    const d = 'EOA spender pulled 0xa0b8 from victim 0x6b3c to 0xc3b3 (via transferFrom)'
    expect(trDetail(d)).toBe('spender-гаманець (EOA) стягнув 0xa0b8 з потерпілого 0x6b3c на 0xc3b3 (через transferFrom)')
    expect(trDetail('{"token": "x"}')).toBe('{"token": "x"}')
    expect(trDetail('something new from the backend')).toBe('something new from the backend')
    expect(trDetail('Payout wallet of 3 flagged drainers: affiliate 2 / operator 0 / collector 1; deposit address at a custodial service (OKX (OKEx)): a request to the service identifies the account'))
      .toBe('гаманець виплат позначених дрейнерів (3): афіліат 2 / оператор 0 / збирач 1; депозитна адреса в кастодіальному сервісі (OKX (OKEx)): запит до сервісу ідентифікує акаунт')
    expect(trDetail('Payout wallet of 2 flagged drainers: affiliate 1 / operator 0 / collector 0 / split 1; payment address of an energy-rental service: the service owner received the payouts'))
      .toBe('гаманець виплат позначених дрейнерів (2): афіліат 1 / оператор 0 / збирач 0 / частка розподілу 1; адреса оплати сервісу оренди енергії: виплати отримав власник сервісу')
    setCurrentLang('en')
    expect(trDetail(d)).toBe(d)
  })
})

describe('language switch in the app', () => {
  it('defaults to English and switches every tab and a case file to Ukrainian', async () => {
    render(<App data={fixture} />)
    expect(screen.getByRole('heading', { name: 'Where the money went' })).toBeTruthy()
    expect(document.documentElement.lang).toBe('en')
    fireEvent.click(ukBtn())
    expect(ukBtn().getAttribute('aria-pressed')).toBe('true')
    expect(document.documentElement.lang).toBe('uk')
    expect(screen.getByRole('heading', { name: 'Куди пішли гроші' })).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Справи' })).toBeTruthy()
    expect(screen.getByRole('tab', { name: 'Аналітика' })).toBeTruthy()
    expect(screen.getByRole('heading', { level: 1 }).textContent).toMatch(/викрал/)
    expect(await screen.findByText('Набори, що стоять за зливами')).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: 'Аналітика' }))
    expect(await screen.findByRole('heading', { name: 'Активні дрейнери' }, { timeout: 15000 })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Експорт CSV' })).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: 'Домени' }))
    expect(await screen.findByRole('heading', { name: 'Домени дрейнерів' }, { timeout: 15000 })).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: 'Огляд' }))
    const card = document.querySelector('[data-case-row]') as HTMLElement
    fireEvent.click(card)
    await waitFor(() => expect(document.querySelector('[data-case]')).toBeTruthy(), { timeout: 15000 })
    expect(screen.getByText('Чому позначено')).toBeTruthy()
    expect(screen.getByText('Докази')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Закрити картку' })).toBeTruthy()
  })

  it('keeps the open case, hash and search query when the language changes', async () => {
    render(<App data={fixture} />)
    const q = fixture.contracts[0].payouts[0].wallet.slice(2, 12)
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search every address and transaction' }), { target: { value: q } })
    fireEvent.click(ukBtn())
    expect((screen.getByRole('searchbox', { name: 'Пошук серед усіх адрес і транзакцій' }) as HTMLInputElement).value).toBe(q)
    const c = fixture.contracts[3]
    act(() => { history.pushState(null, '', '#' + c.chain + ':' + c.address); dispatchEvent(new HashChangeEvent('hashchange')) })
    await waitFor(() => expect(document.querySelector('[data-case]')).toBeTruthy(), { timeout: 15000 })
    // the dialog makes the page behind it aria-hidden; the switch is still the same button
    fireEvent.click(screen.getByRole('button', { name: 'English', hidden: true }))
    expect(screen.getByText('Why it is flagged')).toBeTruthy()
    expect(location.hash).toBe('#' + c.chain + ':' + c.address)
  })

  it('preselects from ?lang=uk, persists the choice and reads it back', () => {
    history.replaceState(null, '', '/?lang=uk')
    render(<App data={fixture} />)
    expect(screen.getByRole('tab', { name: 'Огляд' })).toBeTruthy()
    expect(document.documentElement.lang).toBe('uk')
    expect(localStorage.getItem(STORAGE_KEY)).toBe('uk')
    fireEvent.click(screen.getByRole('button', { name: 'English' }))
    expect(location.search).toBe('?lang=en')                 // the explicit parameter follows the switch, no reload
    expect(localStorage.getItem(STORAGE_KEY)).toBe('en')
    cleanup()
    history.replaceState(null, '', '/')
    localStorage.setItem(STORAGE_KEY, 'uk')
    render(<App data={fixture} />)
    expect(screen.getByRole('heading', { name: 'Куди пішли гроші' })).toBeTruthy()
  })

  it('uses the browser language on a first visit', () => {
    const orig = Object.getOwnPropertyDescriptor(Navigator.prototype, 'languages')
    Object.defineProperty(navigator, 'languages', { value: ['uk-UA', 'en'], configurable: true })
    try {
      expect(initialLang()).toBe('uk')
      Object.defineProperty(navigator, 'languages', { value: ['ru-RU', 'uk'], configurable: true })
      expect(initialLang()).toBe('en')
    } finally {
      delete (navigator as unknown as Record<string, unknown>).languages
      if (orig) Object.defineProperty(Navigator.prototype, 'languages', orig)
    }
  })
})
