// Domains tab, other intel sources: source names in "Listed by", the "Also reported" line (Chainabuse addresses in full, a tracked
// one opens its case), the passive-DNS pivot line, found-by-us for both pivots, the sources status note; both languages.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { setCurrentLang } from '@/i18n/core'
import { foundByUs } from '@/lib/domains'
import type { DataJson, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const tracked = fixture.contracts.find(c => c.chain === 'eth')!
const OTHER = '0x' + '77'.repeat(20)
const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const DOMS: DomainRow[] = [
  row({ domain: 'pdns-found.example', sources: ['otx_pdns'], pivot: { via: 'otx_pdns', value_short: '203.0.113.10', seed_domain: 'changenow-exch.example' } }),
  row({ domain: 'reported.example', sources: ['otx', 'chainabuse'],
    linked: [{ chain: 'eth', address: tracked.address, tier: tracked.tier, via: 'contract', src: 'chainabuse' }],
    also: [
      { src: 'otx', n: 7, items: [{ id: 'a'.repeat(24), name: 'Phishing site impersonating Ledger – reported.example' }, { id: 'b'.repeat(24), name: 'Crypto phishing wave' }] },
      { src: 'threatfox', n: 3, items: [{ id: '1', name: 'Inferno Drainer · drainer' }, { id: '2', name: 'Unknown malware · crypto, phishing' }] },
      { src: 'chainabuse', n: 2, addresses: [{ chain: 'ETH', address: tracked.address }, { chain: 'BTC', address: 'bc1qexampleexampleexampleexample0000' }, { chain: 'ETH', address: OTHER }] },
    ] }),
  row({ domain: 'threatfox-only.example', sources: ['threatfox'] }),
]
const data = (status = true): DataJson => ({
  ...fixture,
  domains: DOMS,
  domains_total: {
    listed: 3, baseline: 0, new_24h: 3, new_7d: 3, linked: 1, archived: 0, discovered: 1, alive: 0, archive_blocked: 0, clusters: [],
    ...(status ? { sources_status: {
      otx: { status: 'ok', at: '2026-11-23T08:00:00Z', checked: '2026-11-23T08:00:00Z', domains: 971 },
      threatfox: { status: 'no key', at: '', checked: '2026-11-23T08:00:00Z', domains: 0 },
      chainabuse: { status: 'never', at: '', checked: '', domains: 0 },
    } } : {}),
  },
})
const open = async (status = true) => {
  history.replaceState(null, '', '#domains')
  render(<App data={data(status)} />)
  return (await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s || !s.querySelector('[data-domain-row]')) throw new Error('not yet'); return s }, { timeout: 15000 }))
}

afterEach(() => { cleanup(); history.replaceState(null, '', '/'); setCurrentLang('en') })

describe('intel sources on the Domains tab', () => {
  it('counts both pivots as found by us, not the intel sources', () => {
    expect(DOMS.map(foundByUs)).toEqual([true, false, false])
  })

  it('names the sources, shows the pivot line and the also-reported line', async () => {
    const sec = await open()
    const p = sec.querySelector('[data-domain-row="pdns-found.example"]') as HTMLElement
    expect(p.textContent).toContain('same server as changenow-exch[.]example (OTX passive DNS)')
    expect(p.textContent).toContain('found by us')
    const r = sec.querySelector('[data-domain-row="reported.example"]') as HTMLElement
    expect(r.textContent).toContain('OTX, Chainabuse')
    expect(sec.querySelector('[data-domain-row="threatfox-only.example"]')!.textContent).toContain('ThreatFox')
    const also = r.querySelector('[data-dom-also]') as HTMLElement
    expect(also.textContent).toContain('Also reported:')
    expect(also.querySelector('[data-also="otx"]')!.textContent).toContain('7 pulses: ')
    expect(also.querySelector('[data-also="threatfox"]')!.textContent).toContain('Inferno Drainer · drainer')
    expect(also.querySelector('[data-also="threatfox"]')!.textContent).toContain('+1 more')
    const ca = also.querySelector('[data-also="chainabuse"]') as HTMLElement
    expect(ca.textContent).toContain('2 reports')
    expect(ca.textContent).toContain(OTHER)                                    // full address
    expect(ca.textContent).toContain('bc1qexampleexampleexampleexample0000')
    expect(r.querySelector('a')).toBeNull()
    expect(r.textContent).toContain('in a Chainabuse report')                  // the linked-case chip says where the link came from
    fireEvent.click(within(ca).getByRole('button', { name: 'Open the case file of ' + tracked.address }))
    await waitFor(() => expect(location.hash).toContain(tracked.address))
    expect(within(ca).queryByRole('button', { name: 'Open the case file of ' + OTHER })).toBeNull()   // not tracked: plain text
  })

  it('shows each source status in the notes, absent in older data.json', async () => {
    const sec = await open()
    const n = sec.querySelector('[data-dom-sources]') as HTMLElement
    expect(n.textContent).toContain('data from Chainabuse')
    expect(n.textContent).toContain('OTX read')
    expect(n.textContent).toContain('listed: 971')
    expect(n.textContent).toContain('ThreatFox: no key')
    expect(n.textContent).toContain('Chainabuse: not read yet')
    cleanup()
    const sec2 = await open(false)
    expect(sec2.querySelector('[data-dom-sources]')).toBeNull()
  })

  it('speaks Ukrainian', async () => {
    const sec = await open()
    fireEvent.click(screen.getByRole('button', { name: 'Українська' }))
    await waitFor(() => expect(sec.querySelector('[data-dom-also]')!.textContent).toContain('Також повідомляли:'))
    expect(sec.querySelector('[data-also="chainabuse"]')!.textContent).toContain('звітів: 2')
    expect(sec.querySelector('[data-domain-row="pdns-found.example"]')!.textContent).toContain('пасивний DNS OTX')
    expect(sec.querySelector('[data-dom-sources]')!.textContent).toContain('ThreatFox: немає ключа')
  })
})
