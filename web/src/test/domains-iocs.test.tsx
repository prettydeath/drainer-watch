// Domains tab, kit files and WalletConnect projectIds as indicators: the two blocks, row chips, copy gives the full value, search by
// sha256 prefix / projectId (rows and full index), IOC download buttons, older data.json without these fields; both languages.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '@/App'
import { resetIndexCache } from '@/components/Domains'
import { setCurrentLang } from '@/i18n/core'
import { matchesQuery, searchIndex, shortHash } from '@/lib/domains'
import type { DataJson, DomainRow, KitFile, ProjectIdInfo } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const SHA = '0121eeca54c723cb6f07bec7de3d264830fb9da73f8d514c5a1af470f6bdb054'
const SHA2 = '1341be1c268fc4b5397aeee8dbc9b7f26bba6b659a28a27ffc6383a1376408d7'
const PID = '0123456789abcdef0123456789abcdef'
const KIT = 'k_0121eeca54'
const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const DOMS: DomainRow[] = [
  row({ domain: 'kit-one.example', sources: ['urlscan_pivot'], cluster: KIT, kit_hashes: [SHA, SHA2], project_ids: [PID],
    pivot: { via: 'kit_hash', value_short: SHA.slice(0, 12), seed_domain: 'seed.example' } }),
  row({ domain: 'plain.example' }),
]
const kit = (i: number, o: Partial<KitFile> = {}): KitFile => ({
  sha256: i.toString(16).padStart(64, 'a'), size: 51000, mime: 'application/javascript', path: '/assets/x' + i + '.js', first_seen: '2026-11-12T21:02:21Z',
  last_seen: '2026-11-27T08:21:14Z', status: 'qualified', hits: 10, result_domains: 5, domains: 20 - i, listed: 3, discovered: 2, alive: 1, cluster: null,
  seed_domain: 'seed.example', hosts: [], ...o,
})
const KITS: KitFile[] = [
  kit(1, { sha256: SHA, domains: 147, listed: 141, discovered: 6, alive: 4, cluster: KIT, path: '/assets/index-5f1c0a9b2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a.js',
    hosts: [{ host: 'api.drain-backend.example', pages: 3 }, { host: 'ws.drain-backend.example', pages: 1 }] }),
  ...Array.from({ length: 11 }, (_, i) => kit(i + 2)),
]
const COLS = ['domain', 'first_seen', 'sources', 'listed', 'dns', 'ips', 'asn', 'archive', 'cluster', 'pivot', 'kits', 'pids']
const INDEX = [
  'kit-one.example\t2026-11-23T09:00:00Z\turlscan_pivot\t1\tok\t198.51.100.7\t64500\t\t' + KIT + '\t1\t' + SHA.slice(0, 12) + ',' + SHA2.slice(0, 12) + '\t' + PID,
  'other.example\t\tscamsniffer\t1\t\t\t\t\t\t\t\t',
  'pid-only.example\t\tmetamask\t1\t\t\t\t\t\t\t\tfedcba9876543210fedcba9876543210',
].join('\n') + '\n'
type Over = { kit_files?: KitFile[]; project_ids?: ProjectIdInfo[]; ioc?: boolean; old?: boolean }
const data = (o: Over = {}): DataJson => ({
  ...fixture,
  domains: DOMS,
  domains_total: {
    listed: 2, baseline: 0, new_24h: 2, new_7d: 2, linked: 0, archived: 0, discovered: 1, alive: 1, archive_blocked: 0,
    index: { file: 'domains-index.txt', count: 3, generated_at: '2026-11-23T10:00:00Z', columns: COLS },
    clusters: [],
    ...(o.old ? {} : {
      kit_files: o.kit_files ?? KITS,
      project_ids: o.project_ids ?? [{ id: PID, first_seen: '2026-11-20T10:00:00Z', last_seen: '2026-11-23T10:00:00Z', domains: 2, listed: 1, discovered: 1, alive: 1, sources: ['url', 'kit_js'], cluster: KIT }],
      ...(o.ioc === false ? {} : { ioc_files: { csv: 'kit-iocs.csv', json: 'kit-iocs.json', generated_at: '2026-11-23T10:00:00Z', counts: { sha256: 12, walletconnect_project_id: 1, kit_host: 2 } } }),
    }),
  },
})
const rows = () => [...document.querySelectorAll('#domains [data-domain-row]')].map(e => e.getAttribute('data-domain-row'))
const open = async (o: Over = {}) => {
  history.replaceState(null, '', '#domains')
  render(<App data={data(o)} />)
  return (await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s || !s.querySelector('[data-domain-row]')) throw new Error('not yet'); return s }, { timeout: 15000 }))
}

beforeEach(() => resetIndexCache())
afterEach(() => { cleanup(); history.replaceState(null, '', '/'); vi.unstubAllGlobals(); setCurrentLang('en') })

describe('kit IOC helpers', () => {
  it('shortens hashes and matches rows by sha256 prefix or projectId', () => {
    expect(shortHash(SHA)).toBe('0121eeca54c7…')
    expect(matchesQuery(DOMS[0], SHA)).toBe(true)
    expect(matchesQuery(DOMS[0], SHA.slice(0, 8))).toBe(true)
    expect(matchesQuery(DOMS[0], SHA2.slice(0, 20))).toBe(true)
    expect(matchesQuery(DOMS[0], PID)).toBe(true)
    expect(matchesQuery(DOMS[0], PID.slice(0, 10))).toBe(true)
    expect(matchesQuery(DOMS[1], SHA.slice(0, 8))).toBe(false)
    expect(matchesQuery(DOMS[0], 'ffffffff')).toBe(false)
  })
  it('searches the index by 8+ hex of a kit file (prefix or the full hash) and by projectId', () => {
    const s = (q: string) => searchIndex(INDEX, q, 100, COLS).hits.map(h => h.domain)
    expect(s(SHA.slice(0, 8))).toEqual(['kit-one.example'])
    expect(s(SHA)).toEqual(['kit-one.example'])                              // the full hash: the file keeps 12-char prefixes
    expect(s(SHA2.slice(0, 12))).toEqual(['kit-one.example'])
    expect(s(SHA.slice(0, 13) + 'f')).toEqual(['kit-one.example'])           // longer than the prefix: matched on its 12 chars
    expect(s(PID)).toEqual(['kit-one.example'])
    expect(s('fedcba98')).toEqual(['pid-only.example'])
    expect(s('abcdef01')).toEqual([])
    expect(searchIndex(INDEX, SHA.slice(0, 8), 100, COLS).hits[0]).toMatchObject({ kits: [SHA.slice(0, 12), SHA2.slice(0, 12)], pids: [PID] })
    expect(searchIndex(INDEX, SHA.slice(0, 8), 100, COLS.slice(0, 10)).total).toBe(0)       // an older index has no kits column
  })
})

describe('Domains tab: kit files and projectIds', () => {
  it('lists kit files: short hash, copy gives the full sha256, path, counts, defanged hosts, 10 then more', async () => {
    const sec = await open()
    const box = sec.querySelector('[data-dom-kits]') as HTMLElement
    expect(box.textContent).toContain('Kit files')
    expect(box.querySelectorAll('[data-kit-row]').length).toBe(10)
    const r = box.querySelector(`[data-kit-row="${SHA}"]`) as HTMLElement
    expect(r.textContent).toContain('0121eeca54c7…')
    expect(r.textContent).not.toContain(SHA)                                   // shown shortened
    expect(r.textContent).toContain('/assets/index-')
    expect(r.textContent).toContain('50 KB')
    expect(r.textContent).toContain('147 · 141 listed · 6 found by us · 4 alive')
    expect(r.textContent).toContain('api[.]drain-backend[.]example')
    expect(r.textContent).not.toContain('api.drain-backend.example')
    expect(box.querySelector('a')).toBeNull()
    const writeText = vi.fn(() => Promise.resolve())
    Object.assign(navigator, { clipboard: { writeText } })
    fireEvent.click(within(r).getByRole('button', { name: 'Copy the sha256 ' + SHA }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(SHA))
    fireEvent.click(within(r).getByRole('button', { name: 'Copy the hosts' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('api.drain-backend.example\nws.drain-backend.example'))
    fireEvent.click(within(box).getByRole('button', { name: 'Show 2 more of 2' }))
    expect(box.querySelectorAll('[data-kit-row]').length).toBe(12)
    fireEvent.click(within(r).getByRole('button', { name: 'Show the domains of cluster ' + KIT }))
    await waitFor(() => expect(rows()).toEqual(['kit-one.example']))
  })

  it('lists projectIds, and says so when there is none', async () => {
    const sec = await open()
    const box = sec.querySelector('[data-dom-pids]') as HTMLElement
    expect(box.textContent).toContain('WalletConnect projectIds')
    const r = box.querySelector(`[data-pid-row="${PID}"]`) as HTMLElement
    expect(r.textContent).toContain(PID)
    expect(r.textContent).toContain('request URL, kit file')
    expect(r.textContent).toContain('2 · 1 listed · 1 found by us · 1 alive')
    cleanup()
    const sec2 = await open({ project_ids: [] })
    expect(sec2.querySelector('[data-pid-empty]')!.textContent).toBe('No projectId seen yet: most current kits fake the WalletConnect window.')
  })

  it('shows kit / projectId chips on a row; copy gives the full value', async () => {
    const sec = await open()
    const r = sec.querySelector('[data-domain-row="kit-one.example"]') as HTMLElement
    const chips = r.querySelector('[data-dom-ids]') as HTMLElement
    expect(chips.querySelectorAll('[data-kit-chip]').length).toBe(2)
    expect(chips.textContent).toContain('0121eeca54c7…')
    expect(chips.textContent).toContain('0123456789ab…')
    const writeText = vi.fn(() => Promise.resolve())
    Object.assign(navigator, { clipboard: { writeText } })
    fireEvent.click(within(chips).getByRole('button', { name: 'Copy the projectId ' + PID }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(PID))
    expect(sec.querySelector('[data-domain-row="plain.example"] [data-dom-ids]')).toBeNull()
  })

  it('filters the table by a hash prefix or projectId and finds them in the full index', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(INDEX) })))
    const sec = await open()
    const box = screen.getByLabelText('Search domains')
    fireEvent.change(box, { target: { value: SHA.slice(0, 8) } })
    await waitFor(() => expect(rows()).toEqual(['kit-one.example']))
    fireEvent.change(box, { target: { value: PID } })
    await waitFor(() => expect(rows()).toEqual(['kit-one.example']))
    fireEvent.change(box, { target: { value: 'fedcba98' } })
    fireEvent.click(await screen.findByRole('button', { name: 'Search all 3 domains' }))
    await waitFor(() => expect(sec.querySelector('[data-index-row="pid-only.example"]')).toBeTruthy())
  })

  it('offers the IOC files as plain same-origin downloads, hidden without them', async () => {
    const sec = await open()
    const csv = sec.querySelector('[data-ioc="csv"]') as HTMLAnchorElement
    const json = sec.querySelector('[data-ioc="json"]') as HTMLAnchorElement
    expect(csv.textContent).toBe('IOCs CSV')
    expect(csv.getAttribute('href')).toBe('kit-iocs.csv?v=2026-11-23T10%3A00%3A00Z')
    expect(json.getAttribute('href')).toBe('kit-iocs.json?v=2026-11-23T10%3A00%3A00Z')
    expect(csv.hasAttribute('download')).toBe(true)
    cleanup()
    const sec2 = await open({ ioc: false })
    expect(sec2.querySelector('[data-ioc]')).toBeNull()
  })

  it('renders an older data.json without kit files, projectIds or IOC files', async () => {
    const sec = await open({ old: true })
    expect(sec.querySelector('[data-dom-kits]')).toBeNull()
    expect(sec.querySelector('[data-dom-pids]')).toBeNull()
    expect(sec.querySelector('[data-ioc]')).toBeNull()
    expect(rows()).toEqual(['kit-one.example', 'plain.example'])
  })

  it('speaks Ukrainian', async () => {
    const sec = await open()
    fireEvent.click(screen.getByRole('button', { name: 'Українська' }))
    await waitFor(() => expect(sec.querySelector('[data-dom-kits]')!.textContent).toContain('Файли наборів'))
    const kits = sec.querySelector('[data-dom-kits]') as HTMLElement
    expect(kits.textContent).toContain('147 · у списках 141 · знайдено нами 6 · живих 4')
    expect(kits.textContent).toContain('Звертається до')
    expect(within(kits).getAllByRole('button', { name: 'Скопіювати хеш ' + SHA }).length).toBe(1)
    expect(sec.querySelector('[data-dom-pids]')!.textContent).toContain('projectId WalletConnect')
    expect(sec.querySelector('[data-dom-pids]')!.textContent).toContain('URL запиту, файл набору')
    expect(sec.querySelector('[data-ioc="csv"]')!.textContent).toBe('IOC CSV')
    expect(sec.querySelector('[data-domain-row="kit-one.example"] [data-dom-ids]')!.textContent).toContain('набір')
  })
})
