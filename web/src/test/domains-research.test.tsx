// Our research seeds in the Domains tab: `research` is a found-by-us source (chip, count, badge), the campaign line per row in the
// current language, and the campaign label is searchable. Fake example.* names only.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { setCurrentLang } from '@/i18n/core'
import { foundByUs, matchesQuery } from '@/lib/domains'
import type { DataJson, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const LABEL = { en: 'Campaign A', uk: 'Кампанія А' }
const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const DOMS = [row({ domain: 'seed-one.example', sources: ['research'], campaign: 'camp_a', campaign_label: LABEL }), row({ domain: 'plain.example' }),
  row({ domain: 'both.example', sources: ['scamsniffer', 'research'], campaign: 'camp_a', campaign_label: LABEL })]
const BRAND = row({ domain: 'brand-lure.example', sources: ['urlscan_pivot'], campaign: 'brand_acme', campaign_label: { en: 'AcmeGuard lookalike', uk: 'Двійник AcmeGuard' },
  pivot: { via: 'brand_favicon', value_short: 'acme', seed_domain: null } })
const data = (): DataJson => ({ ...fixture, domains: [...DOMS, BRAND],
  domains_total: { listed: 4, baseline: 0, new_24h: 4, new_7d: 4, linked: 0, discovered: 2, campaigns: { camp_a: { ...LABEL, domains: 2 } } } })
const open = async (url = '#domains') => {
  history.replaceState(null, '', url)
  render(<App data={data()} />)
  return await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s?.querySelector('[data-domain-row]')) throw new Error('no'); return s }, { timeout: 15000 })
}
afterEach(() => { cleanup(); history.replaceState(null, '', '/'); setCurrentLang('en') })

describe('research seeds', () => {
  it('counts research as found by us and matches the campaign label in both languages', () => {
    expect(DOMS.map(foundByUs)).toEqual([true, false, false])
    for (const q of ['campaign a', 'кампанія', 'CAMP']) expect(matchesQuery(DOMS[0], q)).toBe(true)
    expect(matchesQuery(DOMS[1], 'campaign')).toBe(false)
  })
  it('shows the campaign line, no separate source name, and filters with the found-by-us chip', async () => {
    const sec = await open()
    const line = sec.querySelector('[data-domain-row="seed-one.example"] [data-campaign]') as HTMLElement
    expect(line.textContent).toBe('Campaign A')
    expect(sec.querySelector('[data-domain-row="seed-one.example"]')!.textContent).not.toContain('research')
    expect(sec.querySelector('[data-domain-row="plain.example"] [data-campaign]')).toBeNull()
    fireEvent.click(sec.querySelector('[data-chip="ours"]') as HTMLElement)
    await waitFor(() => expect([...sec.querySelectorAll('[data-domain-row]')].map(e => e.getAttribute('data-domain-row'))).toEqual(['seed-one.example', 'brand-lure.example']))   // the brand row is ours too (urlscan_pivot)
  })
  it('searches by the campaign label', async () => {
    const sec = await open()
    fireEvent.change(sec.querySelector('input.dom-search') as HTMLInputElement, { target: { value: 'кампанія а' } })
    await waitFor(() => expect([...sec.querySelectorAll('[data-domain-row]')].map(e => e.getAttribute('data-domain-row'))).toEqual(['seed-one.example', 'both.example']))
  })
})

describe('brand watch rows', () => {
  it('shows the brand line and the favicon note, in both languages', async () => {
    const sec = await open()
    const r = sec.querySelector('[data-domain-row="brand-lure.example"]') as HTMLElement
    expect(r.querySelector('[data-campaign]')!.textContent).toBe('AcmeGuard lookalike')
    expect(r.querySelector('[data-pivot="brand_favicon"]')!.textContent).toBe('serves the official favicon of a brand it is not')
    cleanup()
    const sec2 = await open('/?lang=uk#domains')
    expect(sec2.querySelector('[data-domain-row="brand-lure.example"] [data-campaign]')!.textContent).toBe('Двійник AcmeGuard')
    fireEvent.change(sec2.querySelector('input.dom-search') as HTMLInputElement, { target: { value: 'acmeguard' } })
    await waitFor(() => expect([...sec2.querySelectorAll('[data-domain-row]')].map(e => e.getAttribute('data-domain-row'))).toEqual(['brand-lure.example']))
  })
})
