// Readable cluster labels (`<Theme>_<hash10>`): shown instead of the raw id (id in the tooltip), searchable in both languages.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { cleanup, fireEvent, render, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import App from '@/App'
import { resetIndexCache } from '@/components/Domains'
import { setCurrentLang } from '@/i18n/core'
import { clusterText, matchesQuery, searchIndex } from '@/lib/domains'
import type { DataJson, DomainRow } from '@/lib/types'

const fixture = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../tests/fixtures/sample_data.json'), 'utf8')) as DataJson
const ID = 'k_04c7924891'
const LABEL = { en: 'Fake_airdrop/refund_04c7924891', uk: 'Фейкові_airdrop/refund_04c7924891' }
const row = (o: Partial<DomainRow> & Pick<DomainRow, 'domain'>): DomainRow => ({ sources: ['scamsniffer'], first_seen: '2026-11-23T09:00:00Z', urlscan: null, linked: [], ...o })
const DOMS = [row({ domain: 'claim-one.example', cluster: ID, cluster_label: LABEL }), row({ domain: 'plain.example' })]
const COLS = ['domain', 'first_seen', 'sources', 'listed', 'dns', 'ips', 'asn', 'archive', 'cluster', 'pivot', 'kits', 'pids', 'cluster_name']
const INDEX = ['a-claim.example\t\tscamsniffer\t1\t\t\t\t\t' + ID + '\t\t\t\t' + LABEL.en, 'plain.example\t\tmetamask\t1\t\t\t\t\t\t\t\t\t'].join('\n') + '\n'
const data = (): DataJson => ({
  ...fixture, domains: DOMS,
  domains_total: { listed: 2, baseline: 0, new_24h: 2, new_7d: 2, linked: 0, clusters: [{ id: ID, name: { en: 'Fake_airdrop/refund', uk: 'Фейкові_airdrop/refund' }, label: LABEL, domains: 2, listed: 2, discovered: 0, hashes: 1, project_ids: [], sample: ['claim-one.example'], last_seen: '2026-11-23T09:00:00Z' }],
    index: { file: 'domains-index.txt', count: 2, generated_at: '2026-11-23T10:00:00Z', columns: COLS } },
})

beforeEach(() => resetIndexCache())
afterEach(() => { cleanup(); history.replaceState(null, '', '/'); setCurrentLang('en') })

describe('cluster labels', () => {
  it('picks the language and translates an index-only English label', () => {
    expect(clusterText(ID, LABEL)).toBe(LABEL.en)
    setCurrentLang('uk')
    expect(clusterText(ID, LABEL)).toBe(LABEL.uk)
    expect(clusterText(ID, null, 'Fake_listings_Coinbase_d096d55e05')).toBe('Фейкові_лістинги_Coinbase_d096d55e05')
    expect(clusterText(ID)).toBe(ID)
  })
  it('matches rows by label text in both languages, the id and the hash10', () => {
    const r = DOMS[0]
    for (const q of ['fake_airdrop', 'фейкові_airdrop/refund', 'airdrop/refund_04c', ID, '04c7924891', '04c792']) expect(matchesQuery(r, q)).toBe(true)
    expect(matchesQuery(DOMS[1], 'fake_airdrop')).toBe(false)
    expect(matchesQuery(r, 'fake_votes')).toBe(false)
  })
  it('searches the index by label text and by hash10', () => {
    const s = (q: string) => searchIndex(INDEX, q, 100, COLS).hits.map(h => h.domain)
    expect(s('fake_airdrop')).toEqual(['a-claim.example'])
    expect(s('FAKE_airdrop/refund_04')).toEqual(['a-claim.example'])
    expect(s('04c7924891')).toEqual(['a-claim.example'])
    expect(searchIndex(INDEX, ID, 100, COLS).hits[0].clusterName).toBe(LABEL.en)
  })
  it('shows the label with the id as tooltip, in both languages, and filters by it', async () => {
    history.replaceState(null, '', '#domains')
    render(<App data={data()} />)
    const sec = await waitFor(() => { const s = document.querySelector('#domains') as HTMLElement; if (!s?.querySelector('[data-cluster-row]')) throw new Error('no'); return s }, { timeout: 15000 })
    const btn = sec.querySelector('[data-cluster-row] .dom-clbtn') as HTMLElement
    expect(btn.textContent).toBe(LABEL.en)
    expect(btn.getAttribute('title')).toBe(ID)
    expect(sec.querySelector('[data-domain-row] .dom-cl')!.textContent).toBe('cluster ' + LABEL.en)
    fireEvent.click(btn)
    await waitFor(() => expect((sec.querySelector('input.dom-search') as HTMLInputElement).value).toBe(ID))
  })
})
