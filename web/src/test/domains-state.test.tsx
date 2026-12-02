// Domains tab: registrar-suspended badge + registration date, dead rows dimmed, the "(likely)" confidence on the campaign line, the
// state tile; and the label of the parsing finds ("Парсинг" / "Parsing"), never the old wording. Both languages. Fake example.* names only.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, render, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { setCurrentLang } from '@/i18n/core'
import type { DataJson, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const LABEL = { en: 'Campaign A', uk: 'Кампанія А' }
const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const DOMS = [
  row({ domain: 'held.example', sources: ['urlscan_pivot'], alive: false, state: 'suspended', registered: '2026-10-17', registrar_status: ['client hold'], dns: { status: 'nxdomain', resolved_at: '2026-12-01T00:00:00Z', cname: null, ips: [] } }),
  row({ domain: 'gone.example', alive: false, state: 'dead' }),
  row({ domain: 'maybe.example', sources: ['research'], campaign: 'camp_a', campaign_label: LABEL, confidence: 'likely' }),
  row({ domain: 'sure.example', sources: ['research'], campaign: 'camp_a', campaign_label: LABEL, confidence: 'confirmed' }),
]
const data = (): DataJson => ({ ...fixture, domains: DOMS,
  domains_total: { listed: 4, baseline: 0, new_24h: 4, new_7d: 4, linked: 0, discovered: 3, alive: 2, states: { alive: 2, dead: 1, suspended: 1 }, campaigns: { camp_a: { ...LABEL, domains: 2 } } } })
const open = async (url = '#domains') => {
  history.replaceState(null, '', url)
  render(<App data={data()} />)
  return await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s?.querySelector('[data-domain-row]')) throw new Error('no'); return s }, { timeout: 15000 })
}
afterEach(() => { cleanup(); history.replaceState(null, '', '/'); setCurrentLang('en') })

describe('registrar state and confidence', () => {
  it('marks a suspended domain, keeps it undimmed, dims a dead one (en)', async () => {
    const sec = await open('/?lang=en#domains')
    const h = sec.querySelector('[data-domain-row="held.example"]') as HTMLElement
    expect(h.querySelector('[data-state="suspended"]')!.textContent).toBe('suspended by registrar')
    expect(h.querySelector('[data-state="suspended"]')!.getAttribute('title')).toContain('client hold')
    expect(h.querySelector('[data-registered]')!.textContent).toBe('registered 2026-10-17')
    expect(h.className).toBe('dom-susp')
    const g = sec.querySelector('[data-domain-row="gone.example"]') as HTMLElement
    expect(g.className).toBe('dom-dead')
    expect(g.querySelector('[data-state]')).toBeNull()
    expect(sec.querySelector('[data-dom-suspended]')!.textContent).toBe('1')
  })
  it('shows (likely) only for likely research rows, in both languages', async () => {
    const sec = await open('/?lang=en#domains')
    expect(sec.querySelector('[data-domain-row="maybe.example"] [data-campaign]')!.textContent).toBe('Campaign A (likely)')
    expect(sec.querySelector('[data-domain-row="sure.example"] [data-campaign]')!.textContent).toBe('Campaign A')
    cleanup()
    const sec2 = await open('/?lang=uk#domains')
    expect(sec2.querySelector('[data-domain-row="maybe.example"] [data-campaign]')!.textContent).toBe('Кампанія А (ймовірно)')
    expect(sec2.querySelector('[data-domain-row="held.example"] [data-state="suspended"]')!.textContent).toBe('призупинено реєстратором')
    expect(sec2.querySelector('[data-domain-row="held.example"] [data-registered]')!.textContent).toBe('зареєстровано 2026-10-17')
  })
})

describe('parsing label', () => {
  it('uses Парсинг / Parsing and never the old wording in the Domains tab', async () => {
    const sec = await open('/?lang=en#domains')
    expect(sec.textContent).toContain('Parsing (3)')
    expect(sec.textContent).not.toMatch(/Found by us|· found by us|our own finds/)
    cleanup()
    const sec2 = await open('/?lang=uk#domains')
    expect(sec2.textContent).toContain('Парсинг (3)')
    expect(sec2.textContent).not.toMatch(/знайдено нами|наші власні знахідки/i)
  })
  it('keeps the old wording out of both dictionaries', () => {
    for (const f of ['en', 'uk']) {
      const text = readFileSync(resolve(import.meta.dirname, `../i18n/${f}.ts`), 'utf8')
      expect(text).not.toMatch(/'found by us'|Found by us|\{f\} found by us|знайдено нами|Знайдено нами|наші власні знахідки|our own finds/)
    }
  })
})
