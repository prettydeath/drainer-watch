// Domains tab: search box (published rows), full-list search (domains-index.txt, fetched on demand), #domains?q= and the Wayback archive cell.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '@/App'
import { resetIndexCache } from '@/components/Domains'
import { parseRoute } from '@/lib/analytics'
import { domainsCSV, matchesQuery, normalizeQuery, searchIndex } from '@/lib/domains'
import type { DataJson, DomainIp, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const c0 = fixture.contracts[0]
const SNAP = 'https://web.archive.org/web/20261123101500/https://fresh-drain.xyz/'

const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const ip = (o: Partial<DomainIp> & Pick<DomainIp, 'ip'>): DomainIp => ({ asn: '13335', asname: 'CLOUDFLARENET - Cloudflare, Inc., US', cc: 'US', first_seen: '2026-11-23T10:00:00Z', last_seen: '2026-11-23T10:00:00Z', ...o })
const DOMS: DomainRow[] = [
  row({ domain: 'fresh-drain.xyz', linked: [{ chain: c0.chain, address: c0.address, tier: c0.tier, via: 'contract' }],
    urlscan: { ip: '188.114.97.3', asn: 'AS13335', asnname: 'CLOUDFLARENET', country: 'US', title: 'Claim your airdrop', url: null, result_url: null, scanned_at: '2026-11-23T09:30:00Z' },
    dns: { status: 'ok', resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [ip({ ip: '188.114.97.3' }), ip({ ip: '9.9.9.9', asn: '19281', asname: 'QUAD9-AS-1, CH', past: true })] },
    archive: { status: 'archived', snapshot_ts: '2026-11-23T10:15:00Z', snapshot_url: SNAP } }),
  row({ domain: 'hetz.example', first_seen: '2026-11-22T09:00:00Z', dns: { status: 'ok', resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [ip({ ip: '5.9.1.1', asn: '24940', asname: 'HETZNER-AS, DE', cc: 'DE' })] },
    archive: { status: 'pending', snapshot_ts: '', snapshot_url: null } }),
  row({ domain: 'x.pages.dev', first_seen: '2026-11-22T08:00:00Z', shared_host: true, shared_platform: 'pages.dev', archive: { status: 'error', snapshot_ts: '', snapshot_url: null } }),
]
const INDEX_TEXT = ['aaa-drain.com\t\tscamsniffer', 'fresh-drain.xyz\t2026-11-23T09:00:00Z\tscamsniffer,metamask', 'old-drain.net\t\tmetamask', 'zzz.org\t\tscamsniffer'].join('\n') + '\n'
const data = (index = true): DataJson => ({
  ...fixture,
  domains: DOMS,
  domains_total: { listed: 4, baseline: 3, new_24h: 3, new_7d: 3, linked: 1, archived: 1,
    ...(index ? { index: { file: 'domains-index.txt', count: 4, generated_at: '2026-11-23T10:00:00Z' } } : {}) },
})

const input = () => screen.getByLabelText('Search domains') as HTMLInputElement
const type = (v: string) => fireEvent.change(input(), { target: { value: v } })
const rows = () => [...document.querySelectorAll('#domains [data-domain-row]')].map(e => e.getAttribute('data-domain-row'))
const open = async (d = data(), hash = '#domains') => {
  history.replaceState(null, '', hash)
  render(<App data={d} />)
  return (await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s || !s.querySelector('[data-domain-row]')) throw new Error('not yet'); return s }, { timeout: 15000 }))
}

beforeEach(() => resetIndexCache())
afterEach(() => { cleanup(); history.replaceState(null, '', '/'); vi.unstubAllGlobals() })

describe('query helpers', () => {
  it('normalizes pasted URLs and defanged hosts', () => {
    expect(normalizeQuery('https://WWW.Fresh-Drain.xyz/claim?a=1')).toBe('fresh-drain.xyz')
    expect(normalizeQuery('fresh-drain[.]xyz')).toBe('fresh-drain.xyz')
    expect(normalizeQuery('hxxps://fresh-drain[.]xyz/x')).toBe('fresh-drain.xyz')
    expect(normalizeQuery('user@evil.io:8080/x')).toBe('evil.io')
    expect(normalizeQuery('  www.a.com ')).toBe('a.com')
  })
  it('matches domain, defanged, URL, IP (current or past), ASN, AS name, title and platform', () => {
    const [a, b, c] = DOMS
    expect(matchesQuery(a, 'FRESH')).toBe(true)
    expect(matchesQuery(a, 'fresh-drain[.]xyz')).toBe(true)
    expect(matchesQuery(a, 'https://fresh-drain.xyz/some/path')).toBe(true)
    expect(matchesQuery(a, '188.114.97.3')).toBe(true)
    expect(matchesQuery(a, '9.9.9.9')).toBe(true)                      // past IP
    expect(matchesQuery(a, '9[.]9[.]9[.]9')).toBe(true)
    expect(matchesQuery(a, '13335')).toBe(true)
    expect(matchesQuery(a, 'as13335')).toBe(true)
    expect(matchesQuery(a, 'AS24940')).toBe(false)
    expect(matchesQuery(b, 'AS24940')).toBe(true)
    expect(matchesQuery(a, '1333')).toBe(false)                        // an ASN is matched whole
    expect(matchesQuery(b, 'hetzner')).toBe(true)
    expect(matchesQuery(a, 'claim your')).toBe(true)                   // page title
    expect(matchesQuery(a, 'airdrop')).toBe(true)
    expect(matchesQuery(c, 'pages.dev')).toBe(true)
    expect(matchesQuery(c, 'hetzner')).toBe(false)
    expect(matchesQuery(c, '')).toBe(true)
  })
  it('searches the index text inside the domain column only', () => {
    const r = searchIndex(INDEX_TEXT, 'drain')
    expect(r.total).toBe(3)
    expect(r.hits.map(h => h.domain)).toEqual(['aaa-drain.com', 'fresh-drain.xyz', 'old-drain.net'])
    expect(r.hits[1]).toEqual({ domain: 'fresh-drain.xyz', first_seen: '2026-11-23T09:00:00Z', sources: ['scamsniffer', 'metamask'],
      listed: null, dns: '', ips: [], asn: '', archive: '', cluster: '', clusterName: '', pivot: false, kits: [], pids: [] })     // old three-column file: the rest is empty
    expect(r.hits[0].first_seen).toBe('')
    expect(searchIndex(INDEX_TEXT, 'metamask').total).toBe(0)           // source names are not domains
    expect(searchIndex(INDEX_TEXT, '2026').total).toBe(0)               // nor are dates
    expect(searchIndex(INDEX_TEXT, 'drain', 2).hits.length).toBe(2)
    expect(searchIndex(INDEX_TEXT, 'drain', 2).total).toBe(3)
  })
  it('reads #domains?q= and keeps the old routes', () => {
    expect(parseRoute('#domains?q=pages.dev')).toEqual({ tab: 'domains', caseRef: null, query: 'pages.dev' })
    expect(parseRoute('#domains?q=https%3A%2F%2Fx.com%2Fp')).toMatchObject({ tab: 'domains', query: 'https://x.com/p' })
    expect(parseRoute('#domains?q=https://x.com/p')).toMatchObject({ tab: 'domains', query: 'https://x.com/p' })
    expect(parseRoute('#domains?q=100%')).toMatchObject({ tab: 'domains', query: '100%' })
    expect(parseRoute('#domains')).toEqual({ tab: 'domains', caseRef: null })
    expect(parseRoute('#eth:0xabc')).toEqual({ tab: null, caseRef: { chain: 'eth', address: '0xabc' } })
    expect(parseRoute('')).toEqual({ tab: 'overview', caseRef: null })
  })
  it('exports the snapshot address in a wayback_snapshot column', () => {
    const csv = domainsCSV(DOMS).split('\r\n')
    expect(csv[0].endsWith(',cname,wayback_snapshot,found_by_us,cluster,alive')).toBe(true)
    expect(csv[1].endsWith(',' + SNAP + ',0,,')).toBe(true)                 // older data.json: not found by us, no cluster, alive unknown
    expect(csv[2].endsWith(',,0,,')).toBe(true)
  })
})

describe('domain search box', () => {
  it('filters as you type, shows N of M, resets paging and combines with the tracked-address filter', async () => {
    const sec = await open()
    expect(rows()).toHaveLength(3)
    expect(sec.querySelector('[data-dom-count]')!.textContent).toBe('3 of 3')
    type('https://x.pages.dev/path')
    await waitFor(() => expect(rows()).toEqual(['x.pages.dev']))
    expect(sec.querySelector('[data-dom-count]')!.textContent).toBe('1 of 3')
    type('as24940')
    await waitFor(() => expect(rows()).toEqual(['hetz.example']))
    type('claim your')
    await waitFor(() => expect(rows()).toEqual(['fresh-drain.xyz']))
    type('188.114')
    await waitFor(() => expect(rows()).toEqual(['fresh-drain.xyz']))
    fireEvent.click(within(sec).getByRole('button', { name: 'Tied to a tracked address' }))
    type('hetz')
    await waitFor(() => expect(rows()).toEqual([]))                    // matches the query but is not tied to an address
    expect(sec.querySelector('[data-dom-empty]')!.textContent).toContain('No published domain matches')
    expect(sec.querySelector('[data-dom-empty]')!.textContent).toContain('full list')
    type('')
    await waitFor(() => expect(rows()).toEqual(['fresh-drain.xyz']))
  })

  it('says plainly when nothing matches and there is no full list', async () => {
    const sec = await open(data(false))
    type('nothing-like-this')
    await waitFor(() => expect(sec.querySelector('[data-dom-empty]')).toBeTruthy())
    expect(sec.querySelector('[data-dom-empty]')!.textContent).toBe('No published domain matches.')
    expect(sec.querySelector('[data-dom-index]')).toBeNull()
  })

  it('prefills from #domains?q=', async () => {
    const sec = await open(data(), '#domains?q=pages.dev')
    expect(input().value).toBe('pages.dev')
    await waitFor(() => expect(rows()).toEqual(['x.pages.dev']))
    expect(sec.querySelector('[data-dom-count]')!.textContent).toBe('1 of 3')
  })

  it('writes the query to the address bar so it can be shared', async () => {
    await open()
    type('hetz example')
    await waitFor(() => expect(location.hash).toBe('#domains?q=hetz%20example'), { timeout: 3000 })
    type('')
    await waitFor(() => expect(location.hash).toBe('#domains'), { timeout: 3000 })
  })
})

describe('full domain list', () => {
  const stubFetch = (impl?: () => Promise<unknown>) => {
    const f = vi.fn(impl || (() => Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(INDEX_TEXT) })))
    vi.stubGlobal('fetch', f)
    return f
  }

  it('is never downloaded on load or while typing; one click fetches it once and later queries reuse it', async () => {
    const f = stubFetch()
    const sec = await open()
    type('dr')
    expect(sec.querySelector('[data-dom-index]')!.textContent).toContain('at least 3 characters')
    expect(screen.queryByRole('button', { name: /Search all/ })).toBeNull()
    type('drain')
    const btn = await screen.findByRole('button', { name: 'Search all 4 domains' })
    expect(f).not.toHaveBeenCalled()
    fireEvent.click(btn)
    await waitFor(() => expect(sec.querySelector('[data-index-results]')).toBeTruthy())
    expect(f).toHaveBeenCalledTimes(1)
    expect((f.mock.calls as unknown[][])[0][0]).toBe('domains-index.txt?v=2026-11-23T10%3A00%3A00Z')
    const res = sec.querySelector('[data-index-results]') as HTMLElement
    expect(res.textContent).toContain('3 domains match dr[.]ain'.replace('dr[.]ain', 'drain'))
    expect([...res.querySelectorAll('[data-index-row]')].map(e => e.getAttribute('data-index-row'))).toEqual(['aaa-drain.com', 'fresh-drain.xyz', 'old-drain.net'])
    expect(res.textContent).toContain('already listed when we first read the blocklists')
    expect(res.textContent).toContain('ScamSniffer, MetaMask')
    expect(res.textContent).not.toContain('aaa-drain.com')                                // defanged text only
    expect(res.textContent).toContain('aaa-drain[.]com')
    expect(res.querySelector('a')).toBeNull()
    type('https://www.zzz.org/x')                                                          // a pasted URL searches the host; no second download
    await waitFor(() => expect([...document.querySelectorAll('[data-index-row]')].map(e => e.getAttribute('data-index-row'))).toEqual(['zzz.org']))
    expect(f).toHaveBeenCalledTimes(1)
  })

  it('shows a loading state and an error with a retry', async () => {
    let fail = true
    const f = stubFetch(() => (fail ? Promise.reject(new Error('offline')) : Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(INDEX_TEXT) })))
    const sec = await open()
    type('drain')
    fireEvent.click(await screen.findByRole('button', { name: /Search all/ }))
    await waitFor(() => expect(sec.querySelector('[role="alert"]')).toBeTruthy())
    expect(sec.querySelector('[role="alert"]')!.textContent).toContain('offline')
    fail = false
    fireEvent.click(within(sec).getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(sec.querySelector('[data-index-results]')).toBeTruthy())
    expect(f).toHaveBeenCalledTimes(2)
  })

  it('treats an HTTP error as an error', async () => {
    stubFetch(() => Promise.resolve({ ok: false, status: 404, text: () => Promise.resolve('') }))
    const sec = await open()
    type('drain')
    fireEvent.click(await screen.findByRole('button', { name: /Search all/ }))
    await waitFor(() => expect(sec.querySelector('[role="alert"]')!.textContent).toContain('HTTP 404'))
  })

  it('old data.json without an index shows no button', async () => {
    stubFetch()
    await open(data(false))
    type('drain')
    expect(screen.queryByRole('button', { name: /Search all/ })).toBeNull()
  })
})

describe('Wayback archive cell', () => {
  it('shows the snapshot address as copyable text, never a link; pending and failed are muted', async () => {
    const sec = await open()
    const first = sec.querySelector('[data-domain-row="fresh-drain.xyz"]') as HTMLElement
    const note = first.querySelector('[data-archive="archived"]') as HTMLElement
    expect(note.textContent).toContain('archived')
    expect(note.textContent).toContain('web[.]archive[.]org/web/20261123101500/https://fresh-drain[.]xyz/')
    expect(first.querySelector('a[href*="archive.org"]')).toBeNull()
    expect(first.querySelectorAll('a').length).toBe(0)                    // no result_url in this fixture: no link at all
    const writeText = vi.fn(() => Promise.resolve())
    Object.assign(navigator, { clipboard: { writeText } })
    fireEvent.click(within(note).getByRole('button', { name: 'Copy the Wayback snapshot address' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(SNAP))
    expect(sec.querySelector('[data-domain-row="hetz.example"] [data-archive="pending"]')!.textContent).toBe('archive pending')
    expect(sec.querySelector('[data-domain-row="x.pages.dev"] [data-archive="error"]')!.textContent).toBe('archive failed')
    expect(sec.textContent).toContain('text to copy, not a link')
    expect(sec.querySelector('[data-dom-archived]')!.textContent).toBe('1')
  })
})
