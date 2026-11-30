// Coverage bar and table: pending gaps say "not scanned yet (being backfilled)", lost ones say the public node no longer has them.
import { cleanup, render } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { Coverage, CoverageNotes } from '@/components/Coverage'
import { TooltipProvider } from '@/components/ui/tooltip'
import type { Model } from '@/lib/model'
import type { ChainInfo } from '@/lib/types'

const info = (o: Partial<ChainInfo>): ChainInfo => ({ cursor_block: 1000, head_block: 1010, lag_blocks: 10, last_scan_at: '2026-11-30T10:00:00Z', explorer: 'https://x', block_sec: 12, ...o })
const model = (chains: [string, ChainInfo][]) => ({ chains }) as unknown as Model
const gaps = [{ from: 10, to: 20, at: '2026-11-30T09:00:00Z', state: 'lost' as const }, { from: 500, to: 900, at: '2026-11-30T09:30:00Z', state: 'pending' as const }]

afterEach(cleanup)

describe('Coverage', () => {
  it('shows pending, lost and filled blocks in plain words', () => {
    const m = model([['bsc', info({ gaps, gap_blocks: 401, gap_lost_blocks: 11, gap_filled_blocks: 70 })]])
    const { container } = render(<TooltipProvider><Coverage model={m} /><CoverageNotes model={m} /></TooltipProvider>)
    expect(container.querySelector('.gapbtn')!.textContent).toBe('not scanned yet: 401 blocks, lost: 11 blocks')
    const table = container.querySelector('.coverage-table')!.textContent!
    expect(table).toContain('401 blocks not scanned yet (being backfilled)')
    expect(table).toContain('11 blocks lost: the public node no longer has them')
    expect(table).toContain('70 blocks filled')
    expect(table).toContain('500–900')
    expect(table).not.toContain('skipped range')
  })

  it('shows a button only when something is pending or lost, and tolerates an old data.json', () => {
    const m = model([['eth', info({ gap_filled_blocks: 5 })], ['tron', info({ gaps: [{ from: 1, to: 2, at: 'x' }], gap_blocks: 2 })]])
    const { container } = render(<TooltipProvider><Coverage model={m} /><CoverageNotes model={m} /></TooltipProvider>)
    expect(container.querySelectorAll('.gapbtn').length).toBe(1)
    expect(container.querySelector('.gapbtn')!.textContent).toBe('not scanned yet: 2 blocks')
    expect(container.querySelector('.coverage-table')!.textContent).toContain('5 blocks filled')
  })
})
