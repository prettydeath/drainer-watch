// Phishing-domain layer in the UI: Analytics table (defanged text, never a link), counts, linked chip, CSV, case-file block.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { asName, defang, domainsCSV, urlscanHref } from '@/lib/domains'
import type { DataJson, DomainIp, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const UUID = '01a226f2-bf34-724c-a5d7-f40cfe80b69a'
const RESULT = 'https://urlscan.io/result/' + UUID + '/'
const c0 = fixture.contracts[0]

const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const ip = (o: Partial<DomainIp> & Pick<DomainIp, 'ip'>): DomainIp => ({ asn: '13335', asname: 'CLOUDFLARENET - Cloudflare, Inc., US', cc: 'US', first_seen: '2026-11-23T10:00:00Z', last_seen: '2026-11-23T10:00:00Z', ...o })
const withDomains = (): DataJson => ({
  ...fixture,
  domains_total: { listed: 460000, baseline: 459998, new_24h: 2, new_7d: 2, linked: 1, resolved: 1,
    top_asn: [{ asn: '13335', asname: 'CLOUDFLARENET - Cloudflare, Inc., US', cc: 'US', n: 41 }, { asn: 'AS24940', asname: 'HETZNER-AS', cc: 'DE', n: 3 }],
    shared_hosts: [{ platform: 'pages.dev', n: 12 }] },
  domains: [
    row({ domain: 'fresh-drain.xyz', sources: ['scamsniffer', 'metamask'], linked: [{ chain: c0.chain, address: c0.address, tier: c0.tier, via: 'contract' }],
      urlscan: { ip: '188.114.97.3', asn: 'AS13335', asnname: 'CLOUDFLARENET', country: 'US', title: 'Claim your airdrop', url: 'https://fresh-drain.xyz/claim', result_url: RESULT, scanned_at: '2026-11-23T09:30:00Z' },
      dns: { status: 'ok', resolved_at: '2026-11-23T10:00:00Z', cname: 'edge.cdn.example', ips: [ip({ ip: '188.114.97.3' }), ip({ ip: '188.114.97.4' }), ip({ ip: '9.9.9.9', past: true })] } }),
    row({ domain: 'no-scan.example', first_seen: '2026-11-22T09:00:00Z', dns: { status: 'nxdomain', resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [ip({ ip: '1.1.1.1', past: true })] } }),
    row({ domain: 'x.pages.dev', first_seen: '2026-11-22T08:00:00Z', shared_host: true, shared_platform: 'pages.dev', dns: { status: 'ok', resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [ip({ ip: '104.21.1.1' })] } }),
    row({ domain: 'lonely.example', first_seen: '2026-11-22T07:00:00Z', dns: { status: 'noanswer', resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [] } }),
    row({ domain: 'moved.example', first_seen: '2026-11-22T06:00:00Z', urlscan: { ip: '5.5.5.5', asn: 'AS1', asnname: 'X, DE', country: 'DE', title: null, url: null, result_url: null, scanned_at: '2026-11-22T06:30:00Z' }, dns: { status: 'ok', resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [ip({ ip: '6.6.6.6' })] } }),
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
    expect(csv.split('\r\n')[0]).toBe('domain,first_seen,sources,ip,asn,asn_name,country,page_title,urlscan_result,linked_cases,dns_status,resolved_ips,past_ips,dns_asn,dns_asn_name,dns_cc,cname,wayback_snapshot,found_by_us,cluster,alive')
    expect(csv).toContain('fresh-drain.xyz,2026-11-23T09:00:00Z,scamsniffer; metamask,188.114.97.3,AS13335,CLOUDFLARENET,US,Claim your airdrop,' + RESULT + ',' + c0.chain + ':' + c0.address + ',ok,188.114.97.3; 188.114.97.4,9.9.9.9,AS13335,"CLOUDFLARENET - Cloudflare, Inc., US",US,edge.cdn.example,')
    expect(csv).toContain('no-scan.example,2026-11-22T09:00:00Z,scamsniffer,,,,,,,,nxdomain,,1.1.1.1,,,,,')
  })
})

describe('Drainer domains', () => {
  it('says so when data.json has no domain layer', async () => {
    history.replaceState(null, '', '#domains')
    render(<App data={fixture} />)
    expect(await screen.findByRole('heading', { name: 'Drainer domains' }, { timeout: 15000 })).toBeTruthy()
    expect(screen.getByText(/predates the domain layer/)).toBeTruthy()
  })

  it('lists domains as text with counts, a case chip and a urlscan link', async () => {
    history.replaceState(null, '', '#domains')
    render(<App data={withDomains()} />)
    expect(await screen.findByRole('heading', { name: 'Drainer domains' }, { timeout: 15000 })).toBeTruthy()
    const sec = document.querySelector('#domains') as HTMLElement
    expect(sec.querySelector('[data-dom-24h]')!.textContent).toBe('2')
    expect(sec.querySelector('[data-dom-7d]')!.textContent).toBe('2')
    expect(sec.querySelectorAll('[data-domain-row]').length).toBe(5)
    expect(within(sec).getByText('fresh-drain[.]xyz')).toBeTruthy()
    expect(sec.textContent).not.toContain('fresh-drain.xyz')                       // only the defanged form is on screen
    expect(sec.querySelector('a[href*="fresh-drain"]')).toBeNull()                 // never a link to the phishing site
    const link = within(sec).getByRole('link', { name: /urlscan/ }) as HTMLAnchorElement
    expect(link.href).toBe(RESULT)
    expect(link.rel).toContain('noopener')
    expect(within(sec).getAllByText('AS13335 · CLOUDFLARENET - Cloudflare, Inc. · US').length).toBeGreaterThan(0)   // trailing ", US" dropped
    expect(sec.textContent).toContain('188.114.97.3, 188.114.97.4')
    expect(sec.textContent).toContain('before: 9.9.9.9')
    expect(sec.textContent).toContain('via edge[.]cdn[.]example')
    expect(within(sec).getByText('NXDOMAIN')).toBeTruthy()
    expect(sec.textContent).toContain('before: 1.1.1.1')
    expect(within(sec).getByText('no A record')).toBeTruthy()
    expect(sec.querySelector('[data-shared-host]')!.textContent).toContain('shared host: pages.dev')
    expect(sec.textContent).toContain('urlscan saw 5.5.5.5')                         // urlscan IP differs from DNS
    const hosting = sec.querySelector('details[data-dom-hosting]') as HTMLDetailsElement
    expect(hosting.open).toBe(false)                                                  // collapsed by default
    expect(hosting.querySelector('summary')!.textContent).toBe('Hosting of new domains: 2 networks, 1 free platforms')
    expect(sec.querySelector('[data-top-asn]')!.textContent).toContain('AS13335 CLOUDFLARENET - Cloudflare, Inc.41')
    expect(sec.querySelector('[data-top-asn]')!.textContent).toContain('AS24940 HETZNER-AS3')
    expect(sec.querySelector('[data-shared-hosts]')!.textContent).toContain('pages.dev12')
    expect(sec.textContent).toContain('ASNs from Team Cymru')
    expect(sec.querySelector('a[href*="188.114"]')).toBeNull()                       // IPs are text too
    expect(sec.textContent).not.toMatch(/\bT[123]\b/)                              // ratings are named, never coded
    fireEvent.click(within(sec).getByRole('button', { name: 'Tied to a tracked address' }))
    expect(sec.querySelectorAll('[data-domain-row]').length).toBe(1)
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

describe('Domains tab', () => {
  it('is its own tab: a click switches to it, Analytics no longer holds the table', async () => {
    history.replaceState(null, '', '#analytics')
    render(<App data={withDomains()} />)
    expect(await screen.findByRole('tab', { name: 'Domains' }, { timeout: 15000 })).toBeTruthy()
    await waitFor(() => expect(document.querySelector('#panel-analytics')).toBeTruthy(), { timeout: 15000 })
    expect(document.querySelector('#domains')).toBeNull()
    fireEvent.click(screen.getByRole('tab', { name: 'Domains' }))
    expect(await screen.findByRole('heading', { name: 'Drainer domains' }, { timeout: 15000 })).toBeTruthy()
    expect(screen.getByRole('tab', { name: 'Domains' }).getAttribute('aria-selected')).toBe('true')
    expect(document.querySelector('#panel-domains #domains tbody tr')).toBeTruthy()
    expect(location.hash).toBe('#domains')
  })

  it('renders old data.json without dns fields', async () => {
    history.replaceState(null, '', '#domains')
    const old = withDomains()
    old.domains = old.domains!.slice(0, 1).map(r => ({ ...r, dns: undefined, shared_host: undefined }))
    old.domains_total = { listed: 5, baseline: 4, new_24h: 1, new_7d: 1, linked: 0 }
    render(<App data={old} />)
    const sec = await waitFor(() => document.querySelector('#domains') as HTMLElement, { timeout: 15000 })
    expect(sec.querySelector('[data-top-asn]')).toBeNull()
    expect(within(sec).getAllByText('188.114.97.3').length).toBe(1)                   // falls back to the urlscan hosting data
  })
})

describe('asName', () => {
  it('drops a trailing ", CC" only when it repeats the shown country', () => {
    expect(asName('CLOUDFLARENET - Cloudflare, Inc., US', 'US')).toBe('CLOUDFLARENET - Cloudflare, Inc.')
    expect(asName('CLOUDFLARENET - Cloudflare, Inc., US', 'DE')).toBe('CLOUDFLARENET - Cloudflare, Inc., US')
    expect(asName('HETZNER-AS', 'DE')).toBe('HETZNER-AS')
    expect(asName(null, 'US')).toBeNull()
  })
})
