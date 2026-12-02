// Data contract of site/data.json, produced by drainerwatch/render.py (build_payload). See SPEC.md.
export type Tier = 'T1' | 'T2' | 'T3'

export interface Gap { from: number; to: number; at: string; state?: 'pending' | 'lost' }

export interface ChainInfo {
  cursor_block: number
  head_block: number
  lag_blocks: number
  last_scan_at: string
  explorer: string
  tx_path?: string
  native?: string | null
  block_sec?: number | null
  gaps?: Gap[]
  gap_blocks?: number
  gap_lost_blocks?: number
  gap_filled_blocks?: number
  note?: string
}

export interface Payout {
  wallet: string; role: string; share: number | null; txs: number | null
  affiliate_txs?: number; operator_txs?: number      // both present when the wallet took both sides in different splits
  kind?: 'custodial_deposit' | 'energy_payment'; service?: string
}

export interface Deployer {
  address: string | null
  tx: string | null
  via: string
  factory: string | null
  block: number | null
  funder: string | null
  funder_entity: string | null
  funder_tx: string | null
  other_contracts: number
}

export interface VaspLink {
  subject: string
  role: string
  counterparty: string
  kind: string
  entity: string | null
  category: string | null
  tx: string | null
  tx_in: string | null
  ts: string
  amount: string | null
  symbol: string | null
  usd: number | null
  confidence: string | null
}

export interface Evidence { type: string; tx: string | null; ts: string; detail: string }

export interface Contract {
  chain: string
  address: string
  tier: Tier
  score: number
  source: string
  family: string | null
  labels: string[]
  first_seen: string
  last_seen: string
  victims: number
  drains: number
  usd: number
  code_size: number | null
  verified: boolean | null
  contract_name?: string | null
  /** human family label (backend >= family naming); `family` stays the code hash */
  family_name?: string | null
  family_name_source?: FamilyNameSource | null
  is_contract?: boolean | null
  payouts: Payout[]
  deployer: Deployer
  vasp_links: VaspLink[]
  evidence: Evidence[]
  cluster?: string | null
  /** codeclass.classify(): drainer_code | legit_code | tiny | generic | eoa (poisoner rows are in `poisoning`) */
  code_class?: string | null
  cross_chain?: { chain: string; tier: Tier }[]
  /** phishing domains whose page showed this address (only when linked) */
  domains?: CaseDomain[]
  /** approvals to this spender that are still open (backend >= allowance check) */
  open_allowances?: OpenAllowance[]
  /** the spender has executed any pull */
  pulled?: boolean | null
  /** Arkham Intel attribution of the subject, its payout wallets and largest victims (backend with ARKHAM_API_KEY) */
  arkham?: ArkhamAttribution[]
}

export interface ArkhamAttribution {
  address: string
  role: string
  entity: string | null
  entity_type: string | null
  label: string | null
  service: boolean | null
  deposit_service: string | null
}

export interface OpenAllowance {
  victim: string
  token: string
  symbol: string | null
  /** raw amount, or 'unlimited' */
  allowance: string | number | null
  victim_balance: string | number | null
  usd_at_risk: number | null
  pulled: boolean | null
  checked_at: string | number | null
}

export type FamilyNameSource = 'kit' | 'contract_name' | 'token_name' | 'functions' | 'hash'

export interface Drain {
  chain: string
  tx: string
  ts: string
  victim: string
  drainer: string
  token: string | null
  symbol: string | null
  amount: string | null
  usd: number | null
  recipient: string | null
}

export interface Vasp {
  entity: string
  category: string
  links: number
  usd: number
  subjects: number
  deposit_addresses: string[]
  chains: string[]
}

export interface Cluster {
  cluster: string
  chain: string
  members: string[]
  shared_wallets: string[]
  max_tier: Tier
  tiers: Partial<Record<Tier, number>>
}

export interface Totals {
  tiers: Record<Tier, number>
  victims_24h: number
  usd_24h: number
  usd_7d: number
  drains_24h: number
  drains_24h_all?: number
  /** address-poisoning subjects (policy.py), kept out of the tiers and totals */
  poisoning?: number
}

/** stablecoin balance on a drainer-linked address that the issuer can freeze (backend `freezable`) */
export interface Freezable {
  chain: string
  address: string
  role: string
  drainer: string
  drainer_tier: Tier | null
  token: string | null
  symbol: string | null
  issuer: string | null
  balance: string | number | null
  usd: number | null
  already_frozen: boolean | null
  checked_at: string | number | null
}

/** per-wallet aggregate from render.py (`wallets`), keyed "chain:address" */
export interface WalletDrainer { drainer: string; tier: Tier | null; role: string | null; share: number | null; usd: number; txs: number; first: string | null; last: string | null }
export interface WalletInflow { tx: string; ts: string; victim: string; drainer: string; token: string | null; symbol: string | null; amount: string | null; usd: number | null }
export interface WalletOutflow { counterparty: string; kind: string; entity: string | null; category: string | null; tx: string | null; tx_in: string | null; ts: string; amount: string | null; symbol: string | null; usd: number | null; confidence: string | null }
export interface WalletAgg {
  roles: string[]
  /** payout-wallet shape (backend payclass.py): custodial deposit address / energy-rental payment address */
  kind?: 'custodial_deposit' | 'energy_payment'; service?: string | null
  drainers: WalletDrainer[]
  inflows: WalletInflow[]
  outflows_known: WalletOutflow[]
  first_in: string | null
  last_in: string | null
  total_in_usd: number
  n_in: number
}

/** phishing domain from the public blocklists (backend domains.py); never part of a rating */
export interface DomainLink {
  chain: string; address: string; tier: Tier; via: 'contract' | 'payout' | 'deployer'; page_address?: string
  /** 'chainabuse': the address is in a Chainabuse report of this domain (else it was on the urlscan page) */
  src?: string
}
export interface DomainScan {
  ip: string | null; asn: string | null; asnname: string | null; country: string | null; title: string | null
  url: string | null; result_url: string | null; scanned_at: string
}
/** an IP a domain resolved to (public DNS-over-HTTPS) with its Team Cymru ASN; `past` = not in the latest answer */
export interface DomainIp { ip: string; asn: string | null; asname: string | null; cc: string | null; first_seen: string; last_seen: string; past?: boolean }
export interface DomainDns { status: 'ok' | 'nxdomain' | 'noanswer' | 'error'; resolved_at: string; cname: string | null; ips: DomainIp[] }
/** Wayback Machine capture of a listed domain; the snapshot URL is shown as text, never as a link */
/** `blocked`: the site refused archive.org (cloaking); tried once more after a day */
export interface DomainArchive { status: 'archived' | 'exists' | 'pending' | 'error' | 'blocked'; snapshot_ts: string; snapshot_url: string | null }
/** how we reached a domain: the same kit file (sha256, shortened) or WalletConnect projectId as a seed domain */
export interface DomainPivot { via: 'kit_hash' | 'project_id' | 'otx_pdns' | 'brand_favicon' | 'brand_title' | 'pd_similar' | 'registrant'; value_short: string; seed_domain: string | null }
/** readable cluster name / label (`<Theme>_<hash10>`) in both languages (backend clnames.py); absent in older data.json */
export interface ClusterName { en: string; uk: string }
/** domains joined by a shared kit file or projectId (backend pivot.py) */
export interface DomainCluster {
  id: string; name?: ClusterName; label?: ClusterName; domains: number; listed: number; discovered: number; hashes: number; project_ids: string[]; sample: string[]; last_seen: string
}
export interface DomainRow {
  domain: string; sources: string[]; first_seen: string; urlscan: DomainScan | null; linked: DomainLink[]
  dns?: DomainDns | null
  archive?: DomainArchive | null
  /** subdomain of a free hosting platform: its DNS answer is the platform's, not the operator's */
  shared_host?: boolean; shared_platform?: string | null
  /** latest DNS answer was ok; absent in older data.json */
  alive?: boolean
  /** set when the kit pivot reached this domain (source `urlscan_pivot` alone = found by us, in no blocklist) */
  pivot?: DomainPivot | null
  cluster?: string | null
  cluster_label?: ClusterName
  /** our research campaign / watched brand of this domain: slug + label in both languages (absent when none) */
  campaign?: string
  campaign_label?: ClusterName
  project_ids?: string[]
  /** full sha256 of up to 3 qualified kit files this domain served (absent when none / in older data.json) */
  kit_hashes?: string[]
  /** other intel sources that list it (absent when none) */
  also?: AlsoEntry[]
  /** suspended = registrar / registry hold (RDAP); dead = DNS nxdomain / noanswer for 2+ checks or a week; alive = the rest (absent in older data.json) */
  state?: 'alive' | 'dead' | 'suspended'
  /** RDAP registration date (YYYY-MM-DD) and status values, when looked up */
  registered?: string; registrar_status?: string[]; registrar_hold?: boolean
  /** confirmed | likely: research seeds (from our notes) and brand lookalikes (favicon / title only = likely until a second signal) */
  confidence?: 'confirmed' | 'likely'
  /** own evidence behind the order of the list (kit, brand, project_id, urlscan_malicious, listed, research) and the order score 0..3 */
  evidence?: string[]; score?: number
}
/** PhishDestroy facts of a domain found by us (/v1/intel + /v1/check): all optional */
export interface PdFacts {
  brand?: string; kit?: string; drainer?: string; scam?: string; vt?: number; vt_vendors?: number; gsb?: boolean; created?: string; status?: string
  listed_in?: string; severity?: string; since?: string
}
/** otx: pulses (n = pulse count); threatfox: IOCs (name = malware · tags); chainabuse: reports + reported addresses (max 3) */
export interface AlsoEntry {
  src: 'otx' | 'threatfox' | 'chainabuse' | 'phishdestroy' | string; n: number
  /** phishdestroy: its record of one of our finds (brand, kit, VirusTotal count, registration date, its list verdict); no empty fields */
  pd?: PdFacts
  items?: { id: string; name: string }[]
  addresses?: { chain: string; address: string }[]
}
/** status of an intel source: status ok | partial | failed | no key | never; at = last good read */
export interface SourceStatus { status: string; at: string; checked: string; domains: number }
/** a qualified kit file (backend pivot.indicators): counts are our domains that served it */
export interface KitFile {
  sha256: string; size: number | null; mime: string | null
  /** path part of the file URL only (never the host); null when the scan was stored before paths were kept */
  path: string | null
  /** urlscan scan times (ISO) or '' */
  first_seen: string; last_seen: string
  status: string; hits: number | null; result_domains: number | null
  domains: number; listed: number; discovered: number; alive: number
  cluster: string | null; cluster_name?: ClusterName | null; cluster_label?: ClusterName | null; seed_domain: string | null
  /** third-party hosts its pages contacted (raw names: always shown defanged), pages = scans */
  hosts: { host: string; pages: number }[]
}
/** a WalletConnect / Reown projectId seen on our domains; sources url | dom | kit_js */
export interface ProjectIdInfo {
  id: string; first_seen: string; last_seen: string; domains: number; listed: number; discovered: number; alive: number
  sources: string[]; cluster: string | null; cluster_name?: ClusterName | null; cluster_label?: ClusterName | null
}
/** kit-iocs.csv / kit-iocs.json next to data.json (machine-readable, raw values) */
export interface IocFiles { csv: string; json: string; generated_at: string; counts: Record<string, number> }
export interface DomainsTotal {
  listed: number; baseline: number; new_24h: number; new_7d: number; linked: number
  resolved?: number
  /** domains with a Wayback capture of their own (all listed domains, not only the published rows) */
  archived?: number
  /** the full list of listed domains (static text file next to data.json); absent in older data.json */
  /** every domain row (listed, delisted, found by us) as a static text file next to data.json; absent in older data.json.
   *  `columns` names the tab-separated columns; without it the file has three: domain, first_seen, sources */
  index?: { file: string; count: number; generated_at: string; columns?: string[] }
  /** found by us via the kit pivot and in no blocklist */
  discovered?: number
  /** listed domains whose latest DNS answer is ok */
  alive?: number
  /** state counts of the published rows, and domains with an RDAP answer */
  states?: { alive: number; dead: number; suspended: number }
  rdap_checked?: number
  /** domains whose site refused the Wayback Machine */
  archive_blocked?: number
  clusters?: DomainCluster[]
  /** campaigns of our research seeds with their domain counts */
  campaigns?: Record<string, ClusterName & { domains: number }>
  /** watched brands (backend brandwatch.py): hosts seen with the official favicon / brand title, how many qualified / were added / are evidence only */
  brand_watch?: Record<string, { brand: string; label: ClusterName; found: number; qualified: number; added: number; evidence: number }>
  /** top 50 qualified kit files by domains; absent in older data.json */
  kit_files?: KitFile[]
  /** every projectId (max 200); absent in older data.json */
  project_ids?: ProjectIdInfo[]
  ioc_files?: IocFiles
  /** otx / threatfox / chainabuse; absent in older data.json */
  sources_status?: Record<string, SourceStatus>
  top_asn?: { asn: string; asname: string | null; cc: string | null; n: number }[]
  shared_hosts?: { platform: string; n: number }[]
}
/** per case file: a domain whose page showed this address */
export interface CaseDomain { domain: string; first_seen: string; result_url: string | null }

export interface PoisoningRow {
  chain: string
  address: string
  labels: string[]
  victims: number
  first_seen: string
  last_seen: string
  cluster: string | null
  code_class: string | null
  contract_name: string | null
}

export interface DataJson {
  generated_at: string
  chains: Record<string, ChainInfo>
  totals: Totals
  contracts: Contract[]
  /** address poisoning, shown apart from the drainers (absent before the precision-audit policy) */
  poisoning?: PoisoningRow[]
  drains: Drain[]
  operators: { chain: string; wallet: string; drainers: number; affiliates: number; usd: number }[]
  families: { family: string; members: number; seed_members: number; chains: string[]; family_name?: string | null; family_name_source?: FamilyNameSource | null }[]
  deployers: { chain: string; address: string; contracts: number; funder_entity: string | null }[]
  vasps: Vasp[]
  daily: { date: string; usd: number; victims: number; new_contracts: number }[]
  clusters: Cluster[]
  /** absent in data.json produced before the freezable check existed */
  freezable?: Freezable[]
  freezable_total?: Record<string, number>
  /** custodial deposit addresses among payout wallets of T1/T2 subjects: a request to the service, not a freeze */
  service_requests?: { chain: string; address: string; service: string | null; sink: string | null; drainer_tier: string;
    drainers: { drainer: string; tier: string; role: string }[] }[]
  /** USD still pullable through open approvals, all subjects */
  exposure_total_usd?: number | null
  wallets?: Record<string, WalletAgg>
  /** newest non-baseline phishing domains (absent before the domain layer) */
  domains?: DomainRow[]
  domains_total?: DomainsTotal
}
