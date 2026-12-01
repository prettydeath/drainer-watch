// Domains tab, PhishDestroy: the source name in "Listed by", the registrant / same-actor pivot lines (seed defanged, never an e-mail),
// the also-reported facts of our own finds, the sources status; both languages.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { setCurrentLang } from '@/i18n/core'
import { foundByUs } from '@/lib/domains'
import type { DataJson, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const DOMS: DomainRow[] = [
  row({ domain: 'listed-pd.example', sources: ['phishdestroy', 'phishdestroy_crypto'] }),
  row({ domain: 'same-owner.example', sources: ['registrant'], pivot: { via: 'registrant', value_short: '5', seed_domain: 'seed-one.example' } }),
  row({ domain: 'same-actor.example', sources: ['pd_similar'], pivot: { via: 'pd_similar', value_short: 'favicon,kit', seed_domain: 'seed-one.example' },
    also: [{ src: 'phishdestroy', n: 1, pd: { brand: 'AMLBot', kit: 'kit-x', vt: 7, vt_vendors: 90, created: '2026-11-20', listed_in: 'community' } }] }),
]
const data = (): DataJson => ({
  ...fixture,
  domains: DOMS,
  domains_total: {
    listed: 3, baseline: 0, new_24h: 3, new_7d: 3, linked: 0, archived: 0, discovered: 2, alive: 0, archive_blocked: 0, clusters: [],
    sources_status: {
      phishdestroy: { status: 'ok', at: '2026-11-23T08:00:00Z', checked: '2026-11-23T08:00:00Z', domains: 239114 },
      registrant: { status: 'ok', at: '2026-11-23T08:00:00Z', checked: '2026-11-23T08:00:00Z', domains: 9 },
    },
  },
})
const open = async () => {
  history.replaceState(null, '', '#domains')
  render(<App data={data()} />)
  return (await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s || !s.querySelector('[data-domain-row]')) throw new Error('not yet'); return s }, { timeout: 15000 }))
}

afterEach(() => { cleanup(); history.replaceState(null, '', '/'); setCurrentLang('en') })

describe('PhishDestroy on the Domains tab', () => {
  it('lists PhishDestroy as a list; registrant and same-actor finds are ours', () => {
    expect(DOMS.map(foundByUs)).toEqual([false, true, true])
  })

  it('names the source, shows the pivot lines and the facts', async () => {
    const sec = await open()
    expect(sec.querySelector('[data-domain-row="listed-pd.example"]')!.textContent).toContain('PhishDestroy, PhishDestroy (crypto list)')
    const o = sec.querySelector('[data-domain-row="same-owner.example"]') as HTMLElement
    expect(o.textContent).toContain('same registrant as seed-one[.]example (5 domains)')
    expect(o.textContent).toContain('found by us')
    const a = sec.querySelector('[data-domain-row="same-actor.example"]') as HTMLElement
    expect(a.textContent).toContain('same actor as seed-one[.]example (PhishDestroy: favicon + kit)')
    expect(a.querySelector('[data-also="phishdestroy"]')!.textContent).toContain('target: AMLBot · kit: kit-x · VirusTotal: 7/90 · registered 2026-11-20 · on its community list')
    expect(sec.querySelector('[data-dom-sources]')!.textContent).toContain('PhishDestroy read')
    expect(sec.querySelector('[data-dom-sources]')!.textContent).toContain('listed: 239')
  })

  it('speaks Ukrainian', async () => {
    const sec = await open()
    fireEvent.click(screen.getByRole('button', { name: 'Українська' }))
    await waitFor(() => expect(sec.querySelector('[data-domain-row="same-owner.example"]')!.textContent).toContain('той самий реєстрант, що й seed-one[.]example (5 доменів)'))
    expect(sec.querySelector('[data-domain-row="same-actor.example"]')!.textContent).toContain('фавікон + набір')
    expect(sec.querySelector('[data-also="phishdestroy"]')!.textContent).toContain('ціль: AMLBot')
  })
})
