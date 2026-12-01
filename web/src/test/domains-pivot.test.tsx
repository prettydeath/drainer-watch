// Domains tab, kit pivot: "found by us" / alive filters, pivot line, dead rows, clusters block, blocked archive, the newer
// index columns (IP / ASN / cluster search), CSV columns; both languages.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '@/App'
import { resetIndexCache } from '@/components/Domains'
import { setCurrentLang } from '@/i18n/core'
import { domainsCSV, foundByUs, looksLikeIp, matchesQuery, searchIndex } from '@/lib/domains'
import type { DataJson, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const KIT = 'k_0a1b2c3d4e'
const PID = '0123456789abcdef0123456789abcdef'
const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const ok = { status: 'ok' as const, resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [{ ip: '198.51.100.7', asn: '64500', asname: 'EXAMPLE-AS, US', cc: 'US', first_seen: '2026-11-23T10:00:00Z', last_seen: '2026-11-23T10:00:00Z' }] }
const nx = { status: 'nxdomain' as const, resolved_at: '2026-11-23T10:00:00Z', cname: null, ips: [] }
const DOMS: DomainRow[] = [
  row({ domain: 'ours-alive.example', sources: ['urlscan_pivot'], dns: ok, alive: true, cluster: KIT, project_ids: [PID],
    pivot: { via: 'kit_hash', value_short: 'aaaaaaaaaaaa', seed_domain: 'seed-kit.example' } }),
  row({ domain: 'ours-dead.example', sources: ['urlscan_pivot'], dns: nx, alive: false, cluster: KIT,
    pivot: { via: 'project_id', value_short: '0123456789ab', seed_domain: 'seed-kit.example' },
    archive: { status: 'blocked', snapshot_ts: '', snapshot_url: null } }),
  row({ domain: 'seed-kit.example', sources: ['scamsniffer', 'urlscan_pivot'], dns: ok, alive: true, cluster: KIT,
    pivot: { via: 'kit_hash', value_short: 'aaaaaaaaaaaa', seed_domain: 'seed-kit.example' } }),
  row({ domain: 'feed-dead.example', dns: nx, alive: false }),
]
const COLS = ['domain', 'first_seen', 'sources', 'listed', 'dns', 'ips', 'asn', 'archive', 'cluster', 'pivot']
const INDEX = [
  'gone-drain.example\t\tscamsniffer\t0\tnx\t\t\t\t\t',
  'ours-alive.example\t2026-11-23T09:00:00Z\turlscan_pivot\t1\tok\t198.51.100.7,2001:db8::1\t64500\t20261123101500\t' + KIT + '\t1',
  'seed-kit.example\t2026-11-22T09:00:00Z\tscamsniffer,urlscan_pivot\t1\tok\t203.0.113.9\t64501\t\t' + KIT + '\t',
  'z64500z.example\t\tmetamask\t1\tnoanswer\t\t\tblocked\t\t',
].join('\n') + '\n'
const data = (): DataJson => ({
  ...fixture,
  domains: DOMS,
  domains_total: {
    listed: 4, baseline: 1, new_24h: 2, new_7d: 4, linked: 0, archived: 0, discovered: 2, alive: 2, archive_blocked: 1,
    index: { file: 'domains-index.txt', count: 4, generated_at: '2026-11-23T10:00:00Z', columns: COLS },
    clusters: [{ id: KIT, domains: 3, listed: 1, discovered: 2, hashes: 1, project_ids: [PID], sample: ['ours-alive.example', 'ours-dead.example', 'seed-kit.example'], last_seen: '2026-11-23T09:00:00Z' }],
  },
})
const rows = () => [...document.querySelectorAll('#domains [data-domain-row]')].map(e => e.getAttribute('data-domain-row'))
const open = async (hash = '#domains') => {
  history.replaceState(null, '', hash)
  render(<App data={data()} />)
  return (await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s || !s.querySelector('[data-domain-row]')) throw new Error('not yet'); return s }, { timeout: 15000 }))
}

beforeEach(() => resetIndexCache())
afterEach(() => { cleanup(); history.replaceState(null, '', '/'); vi.unstubAllGlobals(); setCurrentLang('en') })

describe('pivot helpers', () => {
  it('knows which rows we found and searches cluster ids and projectIds', () => {
    expect(DOMS.map(foundByUs)).toEqual([true, true, false, false])
    expect(matchesQuery(DOMS[0], KIT)).toBe(true)
    expect(matchesQuery(DOMS[0], 'k_0a1b')).toBe(true)                    // prefix
    expect(matchesQuery(DOMS[3], KIT)).toBe(false)
    expect(matchesQuery(DOMS[0], PID)).toBe(true)
    expect(matchesQuery(DOMS[1], PID)).toBe(false)
  })
  it('exports found_by_us, cluster and alive', () => {
    const csv = domainsCSV(DOMS).split('\r\n')
    expect(csv[1].endsWith(',1,' + KIT + ',1')).toBe(true)
    expect(csv[2].endsWith(',1,' + KIT + ',0')).toBe(true)
    expect(csv[3].endsWith(',0,' + KIT + ',1')).toBe(true)
  })
  it('searches the newer index by domain, IP, ASN and cluster', () => {
    const s = (q: string) => searchIndex(INDEX, q, 100, COLS).hits.map(h => h.domain)
    expect(s('drain')).toEqual(['gone-drain.example'])
    expect(s('198.51.100')).toEqual(['ours-alive.example'])                  // IP prefix
    expect(s('2001:db8::1')).toEqual(['ours-alive.example'])                 // IPv6 as typed
    expect(s('as64500')).toEqual(['ours-alive.example', 'z64500z.example'])  // exact ASN, plus a domain that contains the digits
    expect(s('64501')).toEqual(['seed-kit.example'])
    expect(s('6450')).toEqual(['z64500z.example'])                           // an ASN is matched whole (this is a domain hit)
    expect(s(KIT)).toEqual(['ours-alive.example', 'seed-kit.example'])
    expect(s('20261123')).toEqual([])                                        // archive stamps are not searched
    const h = searchIndex(INDEX, 'drain', 100, COLS).hits[0]
    expect(h).toMatchObject({ listed: false, dns: 'nx', ips: [], archive: '', cluster: '', pivot: false })
    expect(searchIndex(INDEX, 'ours', 100, COLS).hits[0]).toMatchObject({ listed: true, dns: 'ok', ips: ['198.51.100.7', '2001:db8::1'], asn: '64500', pivot: true })
    expect(searchIndex(INDEX, '198.51.100').total).toBe(0)                   // the old format has no IP column
    expect(looksLikeIp('198.51.100.7') && looksLikeIp('2001:db8::1') && !looksLikeIp('pages.dev') && !looksLikeIp('1234')).toBe(true)
  })
})

describe('Domains tab with the kit pivot', () => {
  it('shows counts, the found-by-us badge and line, dims dead rows and filters', async () => {
    const sec = await open()
    expect(sec.querySelector('.frz-lead')!.textContent).toContain('2 found by us, not in any blocklist.')
    expect(sec.querySelector('.frz-lead')!.textContent).toContain('2 still resolve (alive).')
    const r0 = sec.querySelector('[data-domain-row="ours-alive.example"]') as HTMLElement
    expect(r0.textContent).toContain('found by us')
    expect(r0.textContent).toContain('same kit file as seed-kit[.]example')
    expect(r0.querySelector('a')).toBeNull()                                 // no link to a domain anywhere
    const r1 = sec.querySelector('[data-domain-row="ours-dead.example"]') as HTMLElement
    expect(r1.className).toContain('dom-dead')
    expect(r1.textContent).toContain('shares a WalletConnect projectId with seed-kit[.]example')
    expect(r1.textContent).toContain('site blocked the archive')
    const seed = sec.querySelector('[data-domain-row="seed-kit.example"]') as HTMLElement
    expect(seed.textContent).not.toContain('same kit file as seed-kit')      // its own row: no "same as itself"
    expect(seed.textContent).toContain('same kit file as listed phishing pages')
    expect(seed.querySelector('.badge-ours')).toBeNull()                     // in a blocklist: not "found by us"
    const ours = screen.getByRole('button', { name: 'Found by us (2)' })
    const alive = screen.getByRole('button', { name: 'Alive only (2)' })
    fireEvent.click(ours)
    expect(rows()).toEqual(['ours-alive.example', 'ours-dead.example'])
    fireEvent.click(alive)
    expect(rows()).toEqual(['ours-alive.example'])
    fireEvent.click(ours)
    expect(rows()).toEqual(['ours-alive.example', 'seed-kit.example'])
    expect(sec.querySelector('.note-row')!.textContent).toContain('; 1 blocked the archive')
  })

  it('lists clusters; picking one filters the table by its id', async () => {
    const sec = await open()
    const cl = sec.querySelector('[data-dom-clusters]') as HTMLElement
    expect(cl.textContent).toContain('Clusters')
    expect(cl.textContent).toContain('3 · 1 listed · 2 found by us')
    expect(cl.textContent).toContain(PID)
    expect(cl.textContent).toContain('ours-alive[.]example, ours-dead[.]example, seed-kit[.]example')
    expect(cl.querySelector('a')).toBeNull()
    fireEvent.click(within(cl).getByRole('button', { name: 'Show the domains of cluster ' + KIT }))
    await waitFor(() => expect(rows()).toEqual(['ours-alive.example', 'ours-dead.example', 'seed-kit.example']))
    expect((screen.getByLabelText('Search domains') as HTMLInputElement).value).toBe(KIT)
  })

  it('shows the newer index columns for full-list hits', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(INDEX) })))
    const sec = await open()
    fireEvent.change(screen.getByLabelText('Search domains'), { target: { value: 'AS64500' } })
    fireEvent.click(await screen.findByRole('button', { name: 'Search all 4 domains' }))
    const res = await waitFor(() => { const r = sec.querySelector('[data-index-results]') as HTMLElement; if (!r) throw new Error('not yet'); return r })
    const hit = res.querySelector('[data-index-row="ours-alive.example"]') as HTMLElement
    expect(hit.textContent).toContain('198.51.100.7')
    expect(hit.textContent).toContain('AS64500')
    expect(hit.textContent).toContain('archived')
    expect(hit.textContent).toContain(KIT)
    expect(hit.textContent).toContain('found by us')
    const other = res.querySelector('[data-index-row="z64500z.example"]') as HTMLElement
    expect(other.textContent).toContain('site blocked the archive')
    expect(other.className).toContain('dom-dead')
    fireEvent.change(screen.getByLabelText('Search domains'), { target: { value: 'gone-drain' } })
    await waitFor(() => expect(sec.querySelector('[data-index-row="gone-drain.example"]')).toBeTruthy())
    expect(sec.querySelector('[data-index-row="gone-drain.example"]')!.textContent).toContain('delisted')
  })

  it('speaks Ukrainian', async () => {
    const sec = await open()
    fireEvent.click(screen.getByRole('button', { name: 'Українська' }))
    await waitFor(() => expect(sec.querySelector('.frz-lead')!.textContent).toContain('Знайдено нами: 2'))
    expect(screen.getByRole('button', { name: 'Знайдено нами (2)' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Лише живі (2)' })).toBeTruthy()
    expect(sec.textContent).toContain('Угруповання')
    expect(sec.textContent).toContain('сайт не пустив архів')
    expect(sec.textContent).toContain('той самий файл набору, що й у seed-kit[.]example')
  })
})
