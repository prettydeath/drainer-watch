// Human names and one-line explanations. Generated at build time from drainerwatch/template.html (scripts/vocab.mjs).
// Ukrainian: i18n/vocab.uk.ts, keyed by the same keys; an entry missing there falls back to English.
import vocab from '@/generated/vocab.json'
import { getLang, t } from '@/i18n/core'
import { VOCAB_UK } from '@/i18n/vocab.uk'
import type { Tier } from './types'

type Pair = [string, string]
interface Vocab {
  TIERS: Record<Tier, Pair>
  LABELS: Record<string, Pair>
  FAMILIES: Record<string, Pair>
  ROLES: Record<string, Pair>
  VIA: Record<string, string>
  KIND: Record<string, string>
  SUBJ: Record<string, string>
  NATIVE: Record<string, string>
}
const V = vocab as unknown as Vocab
export const VOCAB_EN = V
type Section = keyof Vocab
/** entry in the current language, English per entry when the Ukrainian dictionary lacks it */
function get(sec: Section, k: string): unknown {
  const uk = getLang() === 'uk' ? (VOCAB_UK[sec] as Record<string, unknown>)[k] : undefined
  return uk ?? (V[sec] as Record<string, unknown>)[k]
}

// plain names shown to readers; T1/T2/T3 stay internal codes in data.json (getters: they follow the current language)
export const TIER_NAME: Record<Tier, string> = {
  get T1() { return t('tier.T1') }, get T2() { return t('tier.T2') }, get T3() { return t('tier.T3') },
}
export const TIER_BLURB: Record<Tier, string> = {
  get T1() { return t('tierBlurb.T1') }, get T2() { return t('tierBlurb.T2') }, get T3() { return t('tierBlurb.T3') },
}
export const TIER_ORDER: Tier[] = ['T1', 'T2', 'T3']
export const TIER_RANK: Record<string, number> = { T1: 1, T2: 2, T3: 3 }

const human = (k: string) => {
  const s = String(k).replace(/_/g, ' ')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

/** replace internal tier codes in prose with the plain names */
export const plainTiers = (s: string) =>
  s.replace(/\bT1\b/g, TIER_NAME.T1).replace(/\bT2\b/g, TIER_NAME.T2).replace(/\bT3\b/g, TIER_NAME.T3)

const tierPair = (k: Tier): Pair => [TIER_NAME[k], plainTiers((get('TIERS', k) as Pair | undefined)?.[1] || '')]
export const TIERS: Record<string, Pair> = {
  get T1() { return tierPair('T1') }, get T2() { return tierPair('T2') }, get T3() { return tierPair('T3') },
}

export const labelInfo = (l: string): Pair => {
  const p = (get('LABELS', l) as Pair | undefined) || [human(l), t('vocab.noDesc')]
  return [plainTiers(p[0]), plainTiers(p[1])]
}

export const famName = (f: string | null | undefined) =>
  !f ? t('vocab.unattributed') : V.FAMILIES[f] ? (get('FAMILIES', f) as Pair)[0] : /^f_/.test(f) ? t('vocab.codeFamily', { h: f.slice(2) }) : human(f)

/** where a family's human name comes from (data.json family_name_source) */
export const FAM_SOURCE = ['kit', 'contract_name', 'token_name', 'functions', 'hash']
export const famSourceNote = (src: string | null | undefined) =>
  (src ? (FAM_SOURCE.includes(src) ? t(('src.' + src) as 'src.kit') : src.replace(/_/g, ' ')) : null)

/** Ukrainian for the backend's generated family names ('a/b contract', 'Unnamed code family 3f2a1c'); free names stay as they are */
export function trFamilyName(name: string) {
  if (getLang() !== 'uk') return name
  let m = /^Unnamed code family ([0-9a-f]+)$/i.exec(name)
  if (m) return 'Безіменна родина коду ' + m[1]
  m = /^(\S+) contract$/.exec(name)
  if (m) return 'контракт ' + m[1]
  return name
}
/** primary family label: family_name when the data has it (except a bare hash), else the vocab name of the hash */
export const famLabel = (hash: string | null | undefined, name?: string | null, src?: string | null) =>
  name && name.trim() && src !== 'hash' && name !== hash ? trFamilyName(name.trim()) : famName(hash)

export const famBlurb = (f: string | null | undefined) =>
  !f
    ? t('vocab.blurbNone')
    : V.FAMILIES[f]
      ? (get('FAMILIES', f) as Pair)[1]
      : t('vocab.blurbHash')

export const roleInfo = (r: string | null | undefined): Pair => (get('ROLES', r || '') as Pair | undefined) || [human(r || 'unknown'), t('vocab.payoutRole')]
export const viaText = (v: string | null | undefined) => (get('VIA', v || 'unknown') as string | undefined) || human(v || 'unknown')
export const kindText = (k: string) => (get('KIND', k) as string | undefined) || human(k)
export const nativeOf = (ch: string) => (get('NATIVE', ch) as string | undefined) || ch.toUpperCase()
/** method axis name (METHOD_AXES keys stay English) in the current language */
export const axisName = (a: string) => t(('axis.' + a) as 'axis.Approve')

export const CHAIN_SHORT: Record<string, string> = { eth: 'ETH', bsc: 'BSC', base: 'Base', tron: 'TRON' }
export const CHAIN_LONG: Record<string, string> = { eth: 'Ethereum', bsc: 'BNB Chain', base: 'Base', tron: 'TRON' }
export const chainShort = (c: string) => CHAIN_SHORT[c] || c.toUpperCase()
export const chainLong = (c: string) => CHAIN_LONG[c] || c.toUpperCase()

// labels that only a wallet (EOA) can carry: used when the code size was not looked up
export const EOA_LABELS = new Set([
  'eoa_spender_pull', 'eoa_spender_multi', 'emergency_gas', 'emergency_gas_self', 'emergency_gas_kit', 'oneshot_hub',
  'oneshot_multi', 'prefund_hub', 'prefund_multi', 'prefund_approve', 'prefund_approve_multi', 'operator_wallet',
  'operator_wallet_multi', 'serial_deployer', 'serial_deployer_multi', 'perm_hijack', 'perm_hijack_multi',
  'perm_hijack_drain', 'fixed_fee', 'fixed_fee_multi', 'foreign_recipient_swap', 'foreign_swap_multi', 'foreign_swap_kit',
  'batch_approval_drain', 'kit_router_swap', 'eip7702_operator', 'nft_operator_pull', 'batch7702_approve',
])

/* method axes for the kit profile (labels + evidence types) */
export const METHOD_AXES: [string, string[]][] = [
  ['Approve', ['approval_fingerprint', 'batch_approval_drain', 'kit_router_swap', 'eoa_spender_pull', 'eoa_spender_multi',
    'multi_victim_pull', 'approval_kit_shape', 'prefund_approve', 'prefund_approve_multi', 'approve_all_call',
    'aml_approve_transfer', 'increase_max', 'token_spender_pull', 'safe_spender_pull', 'vanity_drainer']],
  ['Permit', ['ms_deadline', 'ms_deadline_pull', 'deploy_drain']],
  ['Signed swap', ['foreign_recipient_swap', 'foreign_swap_multi', 'foreign_swap_kit', 'seaport_zero']],
  ['Bait payable', ['bait_payable', 'bait_withdraw', 'redflag_payable', 'kit_deposit', 'kit_exact', 'gen_back_transfer',
    'redflag_selectors', 'bait_forward', 'claimer_split']],
  ['Split payout', ['split_pull', 'split_xtx', 'pays_known_operator', 'fixed_fee', 'fixed_fee_multi', 'share_grid']],
  ['One-shot', ['oneshot_spender', 'oneshot_hub', 'oneshot_multi', 'prefund_hub', 'prefund_multi', 'owner_collect',
    'owner_gated_puller', 'kit_pull', 'ghost_forward']],
  ['7702', ['eip7702_sweeper', 'eip7702_operator', 'eip7702_batch', 'batch7702_approve', 'sweeper_7702', 'sweeper_7702_multi']],
  ['Takeover', ['perm_hijack', 'perm_hijack_multi', 'perm_hijack_drain', 'owner_takeover']],
]
