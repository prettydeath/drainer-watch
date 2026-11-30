// Phishing-domain layer in the UI: Analytics table (defanged text, never a link), counts, linked chip, CSV, case-file block.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { defang, domainsCSV, urlscanHref } from '@/lib/domains'
import type { DataJson, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const UUID = '01a226f2-bf34-724c-a5d7-f40cfe80b69a'
const RESULT = 'https://urlscan.io/result/' + UUID + '/'
const c0 = fixture.contracts[0]

const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const withDomains = (): DataJson => ({
  ...fixture,
  domains_total: { listed: 460000, baseline: 459998, new_24h: 2, new_7d: 2, linked: 1 },
  domains: [
    row({ domain: 'fresh-drain.xyz', sources: ['scamsniffer', 'metamask'], linked: [{ chain: c0.chain, address: c0.address, tier: c0.tier, via: 'contract' }],
      urlscan: { ip: '188.114.97.3', asn: 'AS13335', asnname: 'CLOUDFLARENET', country: 'US', title: 'Claim your airdrop', url: 'https://fresh-drain.xyz/claim', result_url: RESULT, scanned_at: '2026-11-23T09:30:00Z' } }),
    row({ domain: 'no-scan.example', first_seen: '2026-11-22T09:00:00Z' }),
  ],
  contracts: fixture.contracts.map((c, i) => (i === 0 ? { ...c, domains: [{ domain: 'fresh-drain.xyz', first_seen: '2026-11-23T09:00:00Z', result_url: RESULT }] } : c)),
})

afterEach(() => { cleanup(); history.replaceState(null, '', '/') })

describe('domain helpers', () => {
  it('defangs, accepts only urlscan result pages and exports raw domains', () => {
    expect(defang('a.b.example.com')).toBe('a[.]b[.]example[.]com')
    expect(urlscanHref(RESULT)).toBe(RESULT)
    expect(urlscanHref('https://evil.example/result/' + UUID + '/')).toBeNull()
    expect(urlscanHref('javascript:alert(1)')).toBeNull()
    const csv = domainsCSV(withDomains().domains!)
    expect(csv.split('\r\n')[0]).toBe('domain,first_seen,sources,ip,asn,asn_name,country,page_title,urlscan_result,linked_cases')
    expect(csv).toContain('fresh-drain.xyz,2026-11-23T09:00:00Z,scamsniffer; metamask,188.114.97.3,AS13335,CLOUDFLARENET,US,Claim your airdrop,' + RESULT + ',' + c0.chain + ':' + c0.address)
  })
})

describe('Drainer domains', () => {
  it('says so when data.json has no domain layer', async () => {
    history.replaceState(null, '', '#analytics')
    render(<App data={fixture} />)
    expect(await screen.findByRole('heading', { name: 'Drainer domains' }, { timeout: 15000 })).toBeTruthy()
    expect(screen.getByText(/predates the domain layer/)).toBeTruthy()
  })

  it('lists domains as text with counts, a case chip and a urlscan link', async () => {
    history.replaceState(null, '', '#analytics')
    render(<App data={withDomains()} />)
    expect(await screen.findByRole('heading', { name: 'Drainer domains' }, { timeout: 15000 })).toBeTruthy()
    const sec = document.querySelector('#domains') as HTMLElement
    expect(sec.querySelector('[data-dom-24h]')!.textContent).toBe('2')
    expect(sec.querySelector('[data-dom-7d]')!.textContent).toBe('2')
    expect(sec.querySelectorAll('tbody tr').length).toBe(2)
    expect(within(sec).getByText('fresh-drain[.]xyz')).toBeTruthy()
    expect(sec.textContent).not.toContain('fresh-drain.xyz')                       // only the defanged form is on screen
    expect(sec.querySelector('a[href*="fresh-drain"]')).toBeNull()                 // never a link to the phishing site
    const link = within(sec).getByRole('link', { name: /urlscan/ }) as HTMLAnchorElement
    expect(link.href).toBe(RESULT)
    expect(link.rel).toContain('noopener')
    expect(within(sec).getByText('AS13335 · CLOUDFLARENET · US')).toBeTruthy()
    expect(within(sec).getByText('not scanned')).toBeTruthy()
    expect(sec.textContent).not.toMatch(/\bT[123]\b/)                              // ratings are named, never coded
    fireEvent.click(within(sec).getByRole('button', { name: 'Tied to a tracked address' }))
    expect(sec.querySelectorAll('tbody tr').length).toBe(1)
    fireEvent.click(sec.querySelector('button.domchip') as HTMLElement)             // the chip opens the case file
    await waitFor(() => expect(document.querySelector('[data-case="' + c0.chain + ':' + c0.address + '"]')).toBeTruthy(), { timeout: 15000 })
  })

  it('shows the block in the case file only when domains are linked', async () => {
    history.replaceState(null, '', '#' + c0.chain + ':' + c0.address)
    render(<App data={withDomains()} />)
    expect(await screen.findByText('Domains seen with this address', undefined, { timeout: 15000 })).toBeTruthy()
    const spread = document.querySelector('[data-case]') as HTMLElement
    expect(within(spread).getByText('fresh-drain[.]xyz')).toBeTruthy()
    cleanup()
    const c1 = fixture.contracts[1]
    history.replaceState(null, '', '#' + c1.chain + ':' + c1.address)
    render(<App data={withDomains()} />)
    await waitFor(() => expect(document.querySelector('[data-case]')).toBeTruthy(), { timeout: 15000 })
    expect(screen.queryByText('Domains seen with this address')).toBeNull()
  })
})
