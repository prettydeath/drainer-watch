# drainer-watch — MVP spec (P0)

Real-time-ish monitor of crypto drainer contracts on ETH / BSC / Base / TRON, published as a static
dashboard (GitHub Actions + Pages), same pattern as `C:\Claude code\usdt-freeze-watch`
(package `freezewatch`: requests-only, sqlite in `data/`, `template.html` -> `site/index.html`).
Read that project first and mirror its conventions (util.http_json retries, key_pool, meta cursor,
write_if_changed, logging style).

Honesty rules: every flagged address carries evidence (tx hashes) and a tier; never invent data;
detectors must be explainable rule-by-rule. Full addresses/tx hashes everywhere (no truncation in data).

## Layout
```
drainer-watch/
  drainerwatch/  __init__ __main__ cli constants util db rpc seeds scan detectors bytecode
                 tokens prices enrich alerts render domains template.html
  tests/         unit tests (synthetic logs/blocks), fixtures/sample_data.json
  data/          drainerwatch.sqlite (gitignored on main), contracts.csv, drains.csv
  site/          index.html (rendered), data.json
  .github/workflows/ ci.yml, watch.yml (cron */10, data branch), pages.yml
  pyproject.toml README.md (English) LICENSE (MIT) .gitignore
```
Deps: `requests`, `pycryptodome` (keccak for selectors/topics). Python >=3.11.

## Sources
- RPC (env override `ETH_RPC_URL`, `BSC_RPC_URL`, `BASE_RPC_URL`), defaults
  `https://ethereum-rpc.publicnode.com`, `https://bsc-rpc.publicnode.com`, `https://base-rpc.publicnode.com`
  (verified: all support `eth_getBlockReceipts`, JSON-RPC batch).
- Seeds: ScamSniffer `https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json`
  (JSON list of ~2.5k lowercase addresses, chain-agnostic) + local `data/seeds.csv`
  (`chain,address,label,source`) for operator-supplied seeds. Refresh at most once per 6 h.
- Optional keyed enrichment: Etherscan V2 (`ETHERSCAN_API_KEYS`, comma list, chainid 1/56/8453) —
  best-effort only (free tier may not cover BSC/Base; failure must not break the run).
- TRON: full-node HTTP API: TronGrid `https://api.trongrid.io` with `TRONGRID_API_KEYS` (comma list, header
  `TRON-PRO-API-KEY`, round robin with cooldown on the credit limit, keys sent to TronGrid only), else keyless
  `https://tron-rpc.publicnode.com`; `TRON_API_URL` overrides.
- Phishing domains (domains.py, context only, never an input of a tier): ScamSniffer
  `.../scamsniffer/scam-database/main/blacklist/domains.json` (flat JSON list, ~360k, no dates) and MetaMask
  `.../MetaMask/eth-phishing-detect/main/src/config.json` (`blacklist`, ~120k), each at most once per 6 h (ETag /
  If-Modified-Since kept in `meta`), plus keyless `urlscan.io/api/v1/search/?q=page.domain:<d>&size=1`
  (30 searches/min per IP; scans of the last 30 days). `URLSCAN_API_KEY` (optional, header `API-Key`, sent to urlscan.io
  only) is needed for the DOM text (`/dom/<uuid>/`): keyless it answers 403 "not logged in". With the key also the kit pivot
  (pivot.py): `/api/v1/result/<uuid>/` (files a page loaded, sha256), `/api/v1/search/?q=hash:<sha256>`, `/responses/<sha256>/`
  (file body, text only) and `/user/quotas/` (free key: search 1000/day, retrieve 10000/day, 120/min each; the quota call counts
  against none).
  DNS: DoH JSON `https://cloudflare-dns.com/dns-query?name=<d>&type=A|AAAA` (`accept: application/dns-json`), fallback
  `https://dns.google/resolve`; ASN via Team Cymru over the same DoH: `<reversed ip>.origin.asn.cymru.com` (v6: `origin6`, nibbles) TXT
  and `AS<n>.asn.cymru.com` TXT. The phishing site is never contacted.
- Other intel sources (intel.py + one module each; every key optional: no key = the pass is skipped and data.json says "no key";
  each pass has its own time box inside the domain step and its own cadence in meta, so most runs make no call; a key is sent only to
  its own host and never logged, util.redact also hides the values of these env variables). Their domains are listing sources
  (bits 8 otx, 16 threatfox, 32 chainabuse; part of FEED_BITS = "listed by someone else") but additive: they never delist;
  the first complete read of a source is its baseline (first_seen NULL).
  - PhishDestroy (intel_phishdestroy.py, keyless https://api.destroy.tools, `phishdestroy` bit 256 in INTEL_SOURCES; text feed
    `phishdestroy_crypto` bit 512 in DOMAIN_FEEDS; found-by-us bits `pd_similar` 1024, `registrant` 2048; PD_TIME_BOX 40 s, list 6 h):
    full read GET /v1/feed/primary.csv (domain, listed_since; listed within PD_FRESH_SEC 14 d -> first_seen, older -> baseline), then
    GET /v1/feed/primary/delta?since=<cursor in meta intel:phishdestroy:cursor> (`until` / `next_since`, pages saved one by one, 410 ->
    full read); `removed` clears only the bit (listed recomputed, row kept); raw GitHub list.txt is the fallback; a list losing more
    than half of our phishdestroy domains is ignored. GET /v1/campaign?brand=<brand_watch brand> daily -> bit 256 + brand_hosts
    decision `listed` via `phishdestroy`. /v1/intel (24 h cache, PD_INTEL_PER_RUN 10, our finds only) -> pd_intel; /v1/check/bulk (daily,
    our finds not in its primary list) -> pd_check; both shown in data.json `also` as {src "phishdestroy", n 1, pd {brand, kit, drainer,
    scam, vt, vt_vendors, gsb, created, status, listed_in, severity, since}} (no empty fields). /v1/similar per research / kit /
    brand-pivot seed (7 d, PD_SIMILAR_PER_RUN 4): favicon or kit matches we do not have -> `pd_similar` + domain_pivots via
    pd_similar (value = matched_by, seed); IP-only matches evidence only (pd_similar_seeds).
  - Registrant groups (intel_registrant.py, daily, REGISTRANT_TIME_BOX 20 s, ETag): DestroyScammers data/data.json -> registrant_domains
    (grp = first 16 hex of sha256(salt + lower-case e-mail), size, domain); only `email` and `domains` are read, nothing else is kept
    and no group id, e-mail or personal field is published. Seeds: PIVOT / RESEARCH bit or a domain_links row. A group of 2..50
    domains with a seed gives its other domains the `registrant` bit when they are in a list (FEED_MASK) or resolve now (DoH,
    registrant_pending, 20 per run, 3 tries); evidence row domain_pivots via `registrant`, value = group size. sources_status
    carries `phishdestroy` and `registrant`.
  - AlienVault OTX (`OTX_API_KEY`, header `X-OTX-API-KEY`, otx.alienvault.com/api/v1, intel_otx.py, pass at most every 30 min,
    OTX_TIME_BOX 20 s): curated pulse 6b0ddd395020f744ca731710 (PhishDestroy live 30 days, 6 pages of 2000, every 6 h) only marks
    domains we already have (smoke 2026-12-01: 8146 domains, 966 already in ScamSniffer / MetaMask, the rest mostly general phishing),
    its other domains keep an evidence row; `search/pulses?q=drainer` (in a pass of its own, every 6 h, ~12 s): pulses modified in
    the last 30 days with "drain" in name / tags or by ANtiBondar554 (one pulse per crypto-phishing site), not phishdestroy's
    monthly lists, at most 20, 2000 indicators each, unchanged ones not re-read: their domains are listed. FileHash-SHA256 ->
    intel_iocs. Enrichment: `indicators/hostname/<d>/general` for 12 alive published domains per pass (ours first, weekly) ->
    otx_domain_info. Passive-DNS pivot: `indicators/IPv4/<ip>/passive_dns` for 4 current IPv4 per pass (alive, ASN known and not in
    PDNS_SKIP_ASNS, no shared-platform subdomain; weekly, a failed lookup after 6 h, 10 s per lookup): if <= 50 distinct hostnames
    and >= 1 other is one of our listed domains, up to 20 hostnames seen on the IP in the last 30 days are added with bit 64
    `otx_pdns` (found by us) + domain_pivots(via 'otx_pdns', value = IP, seed_domain).
  - abuse.ch ThreatFox (`ABUSECH_AUTH_KEY`, header `Auth-Key`, POST threatfox-api.abuse.ch/api/v1/, intel_threatfox.py, hourly,
    10 s): `taginfo` for crypto / drainer / wallet-drainer / cryptodrainer (limit 1000) + `get_iocs` days=1, kept when a tag or the
    malware name contains "drain" (or tagged crypto + phishing). domain / url host -> domains; domain, url, ip:port, sha256, md5 ->
    intel_iocs (malware, tags, confidence, reporter, ThreatFox first_seen). No drainer tag exists there (2026-12-01).
  - Chainabuse (`CHAINABUSE_API_KEY`, HTTP Basic user = key, empty password, GET api.chainabuse.com/v0/reports, intel_chainabuse.py):
    category PHISHING, orderByField CREATED_AT, perPage 50, `since` = newest report seen minus a day. A standard key has 10 calls a
    month: at most CHAINABUSE_CALLS_PER_MONTH 9 a calendar month (env override for a partner key), spread to one every 30 d / 9,
    never more often than 2 h. Report domains -> domains; (domain, chain, address) -> chainabuse_addrs; a reported address that is
    already ours on the same chain (ETH->eth, BINANCE->bsc, BASE->base, TRON->tron; domains.known_addresses) gives every domain of the
    report a domain_links row with src 'chainabuse'. Built from the public API reference; not run against the live API yet (no key).
- Prices: CoinGecko simple price (keyless) for ETH, BNB, TRX; stablecoins = 1.0. Other tokens: amount only, usd=null.

## Ingestion (per chain, incremental cursor in `meta`)
- First run starts at `latest - initial_blocks` (default 300). Each run processes up to
  `--max-blocks` (default eth 100, base 450, bsc 2000, tron 300) within `--budget-sec`; lag is reported, not hidden.
- Head-first: when the lag exceeds one run's `max_blocks`, the cursor jumps to `head - max_blocks` and the skipped
  range is stored in `meta gaps:<chain>` as merged non-overlapping intervals `{from, to, at, state}` (state `pending` | `lost`; no count cap, dropped after GAP_HORIZON_SEC = 30 days by `at`, a dropped pending one counts as lost; old entries without state are pending) and published as `chains[c].gaps` (newest 20) / `gap_blocks` (pending, all) / `gap_lost_blocks` / `gap_filled_blocks` (running totals from `meta gapfill:<chain>` = `{filled_blocks, lost_blocks, last_at}`).
- Backfill (`gaps.py`, in the `scan` job after the head scan): with the budget left (minus BACKFILL_RESERVE_SEC = 30 s) the NEWEST pending interval is scanned from its newest end with `persist_cursor=False` (cursor, head and scan_at never move; evidence is insert-or-ignore with block timestamps, so order does not matter), then shrunk. Not run when the head scan failed or its lag exceeds one run's `max_blocks`. A block the node cannot serve (null header / receipts, "pruned", "missing trie node", "header not found", "block range is too old"; list in `gaps.MISSING_MARKERS`) marks the older part of the interval `lost`; timeouts / 429 never do. `CHAINS[c].backfill_max_age_sec` (BSC 12 h) marks older pending blocks lost unprobed.
- TRON (`tron_scan.py`): `getblockbylimitnext` (all txs with type, owner, calldata, call value, fee limit, signatures)
  + `gettransactioninfobyblocknum` per block (TRC-20 Transfer/Approval logs, fee, internal TRX), chunks of 20 blocks.
  Addresses are stored in base58 (`T…`); contract info (`getcontractinfo`: runtime + origin) cached in `tron_contracts`.
- All chains: `eth_getLogs` for topic0 ∈ {Transfer, Approval} over adaptive block chunks
  (halve on "too many results"/timeout). Transfer with 3 topics = ERC-20 (ignore 4-topic ERC-721 in MVP,
  but count `ApprovalForAll` (topic0) to seed operators).
- ETH only (light enough): `eth_getBlockByNumber(full=true)` for each block -> type-0x4 txs
  (`authorizationList`), top-level contract creations (to == null; address from receipt), and
  `value>0` calls whose 4-byte selector is in the red-flag set.
- Tx lookups (`eth_getTransactionByHash`) ONLY for candidate txs produced by detectors (to learn tx.from / tx.to).
- `eth_getCode` cached in db (addr -> code hash, size, is_contract).

## Detectors (each emits `evidence` rows: type, chain, address, tx, detail JSON)
- D1 `seed_activity`: Approval/ApprovalForAll where spender ∈ seeds, or Transfer to ∈ seeds -> victim event.
  Seed address with observed activity => contract row, source=`scamsniffer`/`local`.
- D2 `split_pull` (core): within one tx, ≥2 Transfer logs of the same token, same `from` (=victim),
  to ≥2 distinct recipients, largest share in [0.60, 0.95]; then fetch tx: require tx.from != victim and
  tx.to not in ALLOWLIST (CoW GPv2Settlement, UniswapX reactors, 1inch v5/v6 routers, 0x settler(s),
  Uniswap Universal Router, Safe singletons/multisend — put the list in constants with sources noted).
  drainer = tx.to; recipients -> payout wallets (role operator = smaller share, affiliate = larger share
  WITHIN THAT SPLIT; label "inferred" — this matches DaaS fee splits). Roles are never re-ranked across splits:
  payouts.affiliate_txs / operator_txs count the splits per side, the published role is the majority (`split` =
  side unknown for a pre-2026-12-02 row without split evidence and with a mixed share); txs counts each tx once per
  wallet (a kit pull + the split of the same tx = 1).
- D3 `multi_victim_pull`: tx.to (not allowlisted) caused Transfer from ≥3 distinct non-sender addresses
  within the rolling 24 h window (across runs, via db). Candidate generation: Transfer.from != tx.from
  requires tx lookup — limit lookups to txs whose Transfer.from had an Approval to the same tx.to seen in
  the last 7 days in our db, OR whose recipient is a known payout wallet.
- D4 `pays_known_operator`: address whose outgoing token transfers reach a known operator/payout wallet
  (seed or inferred) in ≥2 distinct txs.
- D5 `bytecode` (bytecode.py): skeleton hash = opcode stream with PUSH immediates zeroed and trailing
  solidity CBOR metadata stripped -> sha256; selector set = PUSH4 values followed by EQ/JUMPI pattern.
  Red-flag selectors (compute keccak at import): `Claim()`, `claim()`? NO — only capitalised kit names:
  `Claim()`, `ClaimReward()`, `ClaimRewards()`, `SecurityUpdate()`, `Connect()`, `Execute()`, `Multicall()`,
  `NetworkMerge()`, `ClaimAirdrop()`. Skeleton/selector-Jaccard (≥0.8) match against skeletons of seed
  contracts (lazily fetch code for seeds that are contracts on that chain, ≤100 per run, cached) => family id.
  Applied to: top-level creations (ETH), every D2/D3/D4 drainer, every 7702 delegate.
- D6 `eip7702_sweeper` (ETH): per delegate address count authorizations; fetch delegate code; heuristic
  sweeper = code size < 1024 and contains CALLVALUE + PUSH20 + CALL and no SLOAD-gated owner check
  (best-effort) OR delegate ∈ seeds. Record delegators as potential victims.
- D7 `redflag_payable` (ETH): value>0 tx to contract with red-flag selector -> evidence; native forwarding
  not visible without traces (note this in README "limitations"); optional Etherscan txlistinternal for
  such contracts to detect native split ratio.

## Kit rules (private kit notes)
- MS Drainer S1-S4 / VerifyAccount R-A1..R-A4: D7 `bait_payable`, D9 `approval_fingerprint`, D10
  `foreign_recipient_swap`, `split_xtx`, `owner_gated_puller`, `kit_signature`, clusters (see README table).
- kit notes K1-K14 (EVM): K1 MS_NEW 5-arg bait (`ms_new`, roles customer/worker); K2 generated bait
  (`ms_generated`, exact runtime keccak `kit_exact`, storage receivers, `gen_back_transfer`); K3 pass-through variant;
  K4 `ms_deadline` (permit/Permit2 deadline in [1e12, 1e13]); K5/K12 `oneshot_spender` (nonce <= 3 pull, hub fund /
  25 200-gas return); K6 `kit_deposit`; K7 `batch_approval_drain`; K8 `kit_router_swap` + V3 exactInputSingle decode;
  K9 `owner_collect` / `owner_collector`; K13 `eip7702_operator` (boost); K14 `cross_chain` (+ `enrich.cross_chain_check`).
  kit notes N1-N11: N1 `ms_cashback`; N2 family `trusty_v1` + `kit_public` (exact runtime); N3 `kit_confirmed`
  (watchlist `KIT_PUBLIC_CONTRACTS`; Base via per-tx lookup of txs to those addresses); N4 `dust_approve`; N5
  `emergency_gas`; N6 ETH-in V2 swaps in D10; N7 `kit_router_swap` across txs (<= 300 s, same run); N8 gas 30 000 (K5) /
  150 000 (K6); N9 `kit_vanity` (boost); N10 covered by R-A1; N11 detail only.
  TRON K10/K11 pending. Tiers in `detectors.assign_tier`. Calldata/gas/nonce rules (K1-K8) run in the ETH full-block
  pass only; K9 needs the receipts source.

## Web-research rules W1-W13 (wrules.py pure functions, wscan.py wiring, roll-up W11-W13)
- Receipts source keeps extra topics (`constants.EXTRA_TOPICS`): OwnershipTransferred, DSProxy LogSetOwner, Safe
  AddedOwner / RemovedOwner / ChangedThreshold, Seaport OrderFulfilled, Permit2 Permit / Approval, EIP-3009
  AuthorizationUsed; ERC-721 (4-topic) Transfers are parsed for W7.
- W1 `deploy_drain` (top-level creation moving third-party tokens; in-tx permit used by a spender without code at
  block - 1 / Etherscan creation tx = this tx; strong only when the victim gets nothing back and tokens end at an EOA,
  else `deploy_drain_weak`), W1c `ghost_forward` (Suspicious), W2 `vanity_drainer` (`vanity_approval` evidence, approvals stored),
  W3 `bait_forward` (Etherscan txlistinternal by tx hash, <= 30 per run, else balance delta; >= 95 % or a W11 grid share
  forwarded), W4 `token_spender_pull`, W5 `owner_takeover` (pending owner changes kept 1 h), W6 `safe_approval` /
  `safe_pull`, W7 `seaport_zero` / `nft_operator_pull`, W8a `eip7702_batch` (block pass), W8b `batch7702_approve`, W10
  `poison_zero`, W11 `share_grid` / `kept_share` (score), W12 `operator_wallet` (displayed "Payout wallet of several drainers": affiliate, operator or
  collector; the subject's first evidence row gives the role breakdown), W13 `serial_deployer` (new subject rows).
- Tiers (`detectors.W_T2` / `W_T3`): one W rule never gives Confirmed; two different W rules, or W2 + independent behaviour with
  2+ victims, give Confirmed. Verified-source cap extends to deploy_drain, ghost_forward, bait_forward, token_spender_pull.

## GitHub / paper research rules G1-G13 (grules.py pure functions, gscan.py wiring: g_chunk per chunk, g_block in the ETH block pass)
- G1 `fake_call` (no-arg kit bait selector + value to an EOA; filters: other tx within 2 blocks, round amounts, recipient
  nonce < 2000, sender < 9999) and `fake_call_contract` (no-arg value call to code, zero logs, >= 95 % forwarded); G2
  `many_funders` (7+ EOAs, 80-120 % of median, 5 days, table `g_funds`, nonce-batch filter); G3 `phish_deploy` (code +
  storage chain) / `phish_multicall`; G4 `router_sweep`; G5 `nft_bulk` (TransferHelper 0x32389b71) / `seaport_fee_drain`;
  G6 `poison_tiny` / `poison_counterfeit` / `poison_batch` (+ `px_` clusters); G7 `lookalike_contract`; G8
  `counterfactual_forward` (+ `codehash_cluster`); G9 `c2_config_intel` (data/intel.csv); G10 TRON `tron_sweeper` kit
  markers; G11 `forwarder_7702` / `batch7702_decoy`; G12 `increase_allowance_eoa` / `full_balance_pull`; G13
  `zero_nonce_spender`. Receipts txmeta carries `nlogs` (all logs of the receipt).
- Tiers (`detectors.G_T2` / `G_T3`, rule ids in `G_RULE`): never Confirmed from one G rule; Confirmed = two different G rules at Likely, a G
  Likely + a W Likely, or `phish_deploy` + `phish_multicall` with 2+ victims. Guards: allowlist additions, legitimate 7702
  delegates, optional FP lists (`DRAINERWATCH_FP_DIR`), CEX deposit-sweep cap (`enrich.victim_funding`, table
  `victim_funding`, label `cex_sweep_capped`).
- Service-sweep guard (`fpguard.py`): a Confirmed / Likely subject with >= 50 000 USD and no kit evidence is capped at Suspicious
  (`service_sweep_capped`) when >= 60 % of its drain USD comes from service-shaped legs: `fp_repeat_victim` (same victim
  pulled 3+ times on 2+ UTC days; not counted for subjects with a split), `fp_same_owner` (victim funded the spender /
  recipient or the reverse, from the first incoming native transfers in `addr_history`), `fp_deposit_address` (victim
  token history: >= 10 outgoing transfers to <= 5 sinks and >= 5 incoming), `fp_round_amounts` (2+ pulls >= 100 000 USD
  in multiples of 1000 with a fractional tag < 0.01). `addr_history` is filled after the roll-up for the 10 largest such
  subjects (their 3 largest victims, the subject and its main recipient; Etherscan on EVM, TronGrid v1 on TRON, re-checked
  weekly). Verified BitGo `WalletSimple` / `Forwarder*` contracts are capped as `custody_contract_capped`. Capped subjects
  stay out of the headline totals and the operators table.
  Recipient shapes (per leg, from the recipient's `addr_history`: last 200 token transfers, `in_senders`, `out_usd` in
  stablecoins, `created_at` = first activity seen, `contract_name`): `fp_aggregator` (>= 100 distinct senders and >= 5x
  the subject's victims into it), `fp_distributor` (>= 100 distinct receivers from <= 3 senders), `fp_pipeline` (>= 180
  days older than the subject's first drain, `out_usd` >= 5x the subject's USD into it, <= 10 senders). `fp_dex_pool`:
  a victim's pulls into AMM pairs / pools (token0()+token1() in `codes.selectors`, a verified Uniswap / Pancake / ... pair
  or pool name, or a `dex` label) >= 5 times on >= 2 UTC days - also for subjects with a split. The two largest
  recipients of each looked-up subject are fetched (TRON contract name via `/wallet/getcontract`, EVM via getsourcecode).
- Arkham Intel layer (optional, `ARKHAM_API_KEY`): `POST https://api.arkm.com/intelligence/address/batch?chain=` (header
  `API-Key`) for the 40 largest uncapped Confirmed / Likely subjects >= 250 000 USD without kit evidence: the subject, its 2 main
  recipients and 5 largest victims, cached in `arkham_cache` for 30 days (unattributed addresses too). Only the confirmed
  `arkhamEntity` / `arkhamLabel` / `depositServiceID` are used, never `predictedEntity`. A subject attributed to a service
  entity (`service: true` or type cex / otc / custodian / market maker / payments / fund / bridge / dex) is capped
  (`fp_arkham_entity`, `service_sweep_capped`); a victim attributed to a service, or a recipient that is a service wallet
  other than a deposit address, makes that leg service-shaped (`fp_arkham_entity`). A subject or recipient Arkham calls
  malicious (scam / hacker / drainer / phishing / sanctioned / mixer ...) is never capped (`arkham_malicious`).
  data.json `contracts[].arkham`: `[{address, role, entity, entity_type, label, service, deposit_service}]` for the subject,
  payout wallets and largest victims with a cached attribution. The dashboard links every full address to
  `https://intel.arkm.com/explorer/address/<address>`.

## Family names (famname.py)
`family` stays the skeleton hash (or kit id); `family_name` / `family_name_source` are resolved in this order: kit
fingerprint (`kit`); the most common name the members give themselves, Etherscan-verified ContractName (EVM, cached
verified lookups) or the TRON contract `name`, marked `self-named "X" (not the real Y)` when it imitates a well-known
protocol (`contract_name`); ERC-20 name()/symbol() (`token_name`, <= 40 eth_calls per run); the 1-2 most frequent
non-standard dispatcher functions resolved through the public openchain signature database (`functions`, <= 200
selectors per run, cached in `sig_names`, misses re-checked after 14 days); else "Unnamed code family <hash>" (`hash`).
Render reads caches only; `cli run` fills them.

## Deployer & VASP links (operator request — first-class feature)
- Labels: wallet-attribution dataset (public, MIT) — raw
  `https://raw.githubusercontent.com/prettydeath/wallet-attribution/main/data/{ethereum,bsc,base}.csv`
  (local fallback `C:\Claude code\wallet-attribution\data\*.csv` via env `WA_DATA_DIR`), columns
  `address,network,entity,label,category,...`. Keep categories exchange, instant-exchange/service, bridge,
  mixer, sanctioned, gambling, payment (treat `exchange` as VASP; others shown with their category).
  Load into table `labels(chain,address,entity,label,category)`, refresh ≤ once/24 h.
- Deployer (enrich.py, for every Confirmed / Likely contract, cached, ≤50 lookups/run):
  1) top-level creations: deployer = tx.from (already known);
  2) else Etherscan V2 `module=contract&action=getcontractcreation` (contractCreator, txHash);
  3) else unknown (do NOT guess). For CREATE2 children also record `factory` (the creator contract) and
     the factory's own deployer if resolvable.
  Then deployer funding: first incoming native tx to deployer (Etherscan `txlist` sort=asc page=1 offset=5,
  and `txlistinternal`) -> `funder`, with label from `labels` if any (e.g. "FixedFloat", "Binance").
- VASP flow links (passive, from logs we already scan + db): for drainer, payout wallets, deployer:
  a) direct: Transfer to an address in `labels` -> link(kind=direct, entity, category, tx, amount, usd);
  b) deposit-address heuristic: X receives from drainer/payout wallet, and within 72 h X forwards to an
     exchange-labelled hot wallet -> X = probable deposit address of that entity (kind=deposit_sweep,
     confidence medium, both txs as evidence);
  c) funding: deployer funder labelled -> link(kind=funding).
  1–2 hop forward walk of the payout wallets of Confirmed and Likely subjects, largest USD first: Etherscan V2
  `tokentx` + `txlist` + `txlistinternal` (native coin), eth_getLogs of priced tokens on EVM chains outside the
  Etherscan plan, TronGrid v1 TRC-20 + TRX on TRON; up to 5 recipients per wallet to hop 2. Per-run call budgets
  (env DW_WALK_CALLS / DW_WALK_TRON_CALLS / DW_WALK_RPC_CALLS, default 80 / 80 / 40); cursors and pending hop-2
  work persist in meta (`walkcur:*`, `walked:*`), so large wallets continue on the next run.
- Table `vasp_links(chain,subject,subject_role[drainer|payout|deployer],counterparty,kind,entity,category,
  tx,ts,amount,usd,confidence, UNIQUE(chain,subject,counterparty,kind,tx))`.
- Per-entity aggregate in data.json for law-enforcement use (where to send VASP requests).

## TRON rules (tron_detectors.py, tron_scan.py)
- T-1 `kit_pull`: a third party's tokens pulled through a contract whose dispatcher is a drainer kit (`verify_account`,
  `owner_collector`, `ms_drainer`, `buytron_*`) or the R-A2 owner-gated parametric puller (TVM-aware: CALLTOKEN counts as
  a call). Kit dispatcher + pull = Confirmed; puller only = Likely. Cross-tx split R-A1 (`split_xtx`, share ≤ 0.99, 98/2).
- D2 `split_pull` single-tx split through a contract (0.60–0.95, 2–3 recipients).
- T-3 `tron_approval`: 10^46 with feeLimit 35 TRX = `approval_fingerprint` (Confirmed), 10^46 otherwise (Likely); `daea85c5(address)`
  (Likely); approve(exact) with feeLimit 300 TRX followed by transfer(spender, 0|amount) (Likely, Confirmed with ≥ 3 victims);
  increaseApproval MAX to a < 30-day-old EOA or a kit/puller contract (Suspicious). A spender with any of these that then calls
  `transferFrom` gets `eoa_spender_pull`.
- T-4 `prefund_approve`: whole-TRX 5–100 transfer to a wallet that approves the funder or a contract it created within
  6 h (Suspicious; ≥ 3 victims with the same amount Likely). Payout role `funder` links the spender to the funder.
- T-5 `bait_payable` on TRON: payable bait(address) on a contract with bait selectors; `claimer_split` when the value is
  min(balance − 50 TRX, 0.8·balance) (post-call balance from getaccount) → Confirmed with the kit dispatcher.
- T-6 `perm_hijack`: AccountPermissionUpdate leaving the account's own key insufficient (owner, or all actives) on an
  account ≥ 30 days old, where one foreign key alone (or with the account's own key) can sign — several foreign keys that
  must co-sign are an organisation multisig and are skipped; subject = heaviest foreign key; Suspicious, ≥ 3 accounts Likely; an outflow whose signature
  recovers to the controller key = `perm_hijack_drain` Confirmed.
- T-7 `fixed_fee`: whole-TRX transfer 5–100 from the puller (or recipient) within 60 s after a third-party pull; ≥ 2 hits
  with the same amount Suspicious, ≥ 3 victims Likely.
- T-8 `zero_transfer_spoof`: ≥ 3 zero-value USDT legs out of other wallets in one chunk; Suspicious only, no victims/drains.
- T-9 `tron_eoa_pull` (D8 analogue): transferFrom signed by an account for another account; guards: labels, contract
  victims, service volume (TRON_SIGNER_MAX_TXS / _VICTIMS_RUN), own deposit wallets (TRON_SAME_OWNER_FUNDINGS),
  whole-token amounts excluded from the multi count; Suspicious, 3+ victims / 24 h Likely, Confirmed only with `tron_max_approval` +
  an independent signal (`detectors.TRON_PULL_T1_WITH`). T-10 `tron_contract_pull` (D3 analogue): a non-kit contract
  pulling 3+ non-signers / 24 h, Suspicious; Likely with owner-gated code or a split. Contract-info lookups have their own
  budget (TRON_GENERIC_MAX_LOOKUPS) so the kit rules are never starved.

## Tiers / score
- Rule tier (detectors.assign_tier + rollup caps, kept as `rule_tier` on roll-up rows): as listed per detector.
- Final tier = policy.py (precision audit 2026-11-28), lower-only, over every stored subject on every roll-up:
  - poisoning (`poison_*` / `spoof_split` evidence or the poisoner code `transferFrom(address[],address[],address[],uint256[])`
    + `events()`) -> `category = "poisoning"`, tier Suspicious, out of the tier counts and drain totals (data.json `poisoning`).
  - Confirmed only with a kit fingerprint (policy.STRONG) or codeclass `drainer_code` + an observed third-party pull.
  - codeclass `legit_code` -> Suspicious unless kit evidence; service shapes (contract re-pulling a victim on another day; EOA
    round payments swept whole, < 3 USD median fees, pulls fanned out to many recipients) -> Suspicious unless kit evidence.
  - policy.WEAK labels (measured ~0 % precision) are Suspicious-only; `split_xtx` / `share_grid` count only on drainer-shaped
    contracts (`drainer_code` / `tiny`); otherwise the rule tier capped at Likely.
  - rescues: TRON permission hijack Likely when a drain recipient is shared by >= 2 hijacking keys (crew), else Suspicious;
    `eoa_spender_multi` Likely only if the victim-harm test passes (one collector, priced, non-round pulls).
  - audit D (2026-12-12): approval-only kit labels (`approval_fingerprint`, `oneshot_spender`) need an observed pull for
    Confirmed; `zero_nonce_*` without a pull is Suspicious; batch sweeps (>= 5 wallets per tx in >= 2 txs) are a service
    shape; `deploy_drain` keeping the payment in the created contract (+ a fee leg) is `intent_proxy`; same-party checks
    (sameparty.py over the cached `party_cache` facts, fail open): `self_test_capped`, crew legs filtered,
    `emergency_gas_own`, `nft_own_pull`, `contract_victim_pull`.
- codeclass (stored metadata: size, selectors, sig_names, verified / TRON names, bytecode flags): drainer_code /
  poisoner / legit_code / tiny / generic / eoa, stored in contracts.code_class.
- score 0–100 = documented additive weights in constants; tier is the published field.
- False-positive guards: ALLOWLIST, ignore victims that are contracts (except 7702-delegated EOAs),
  min transfer usd 1 where price known; verified-source cap and unpriced single-victim split cap (`unpriced_capped`).

## DB (sqlite)
contracts(chain,address,tier,score,source,family,labels JSON,first_seen,last_seen,victims,drains,usd,
code_hash,code_size,is_contract,verified NULL/0/1,cluster,contract_name,category NULL|'poisoning',code_class,
PRIMARY KEY(chain,address))
evidence(id,chain,address,type,tx,block,ts,detail JSON, UNIQUE(chain,address,type,tx))
drains(chain,tx,log_index,ts,victim,drainer,token,symbol,decimals,amount,usd,recipient, UNIQUE(chain,tx,log_index))
payouts(chain,drainer,wallet,role,share,txs, PRIMARY KEY(chain,drainer,wallet))
approvals(chain,owner,spender,token,tx,block,ts)  -- rolling 7 d, pruned
tokens(chain,address,symbol,decimals) · codes(chain,address,code_hash,size,skeleton,selectors JSON)
tron_contracts(address,is_contract,size,kit,puller,origin,name,selectors,checked_at,abi JSON) · tron_fund(funder,recipient,amount,tx,ts,block)
seeds(address,chain NULL,label,source,added) · meta(k,v)
party_cache(kind hist|allow|code|tx|mint|perm,chain,key,value JSON,checked_at, PK(kind,chain,key))
  -- sameparty.py facts for the policy (transfer histories, allowances, code, approval-tx senders, NFT minters, TRON
  -- permission ops); filled by sameparty.lookup in finish, read offline; re-checked after 7 days
domains(domain PK,sources bitmask 1=scamsniffer 2=metamask 4=urlscan_pivot (+8/16/32 intel, 64 otx_pdns, 128 research),first_seen NULL|epoch,last_seen,listed 0/1) WITHOUT ROWID
  -- never deleted: a domain that leaves a feed keeps its row (listed=0) and all child rows. Bit 4 (kit pivot) is not a feed: the feed
  -- diff never sets or clears it, and a row with it stays listed
  -- first_seen NULL = already listed when that feed was first read (baseline); a real first_seen = first time the domain
  -- appeared in a later diff of any feed (never "registered at"); last_seen = last change (new, re-listed, delisted)
research_domains(domain PK,campaign,role,confidence) · research_ips(ip PK,campaign,role) · research_pids(id PK,campaign)
  -- research.py: seed list drainerwatch/data/research_iocs.json (domains, kit backend hosts, WalletConnect projectIds, backend IPs; no
  -- personal data), re-read when its content changes. Bit 128 = found by us, never cleared. Research IPs are OTX passive-DNS seeds.
brand_evidence(domain,brand,signal favicon|title|name,uuid,scanned_at,title,apex_age,seen_at) · brand_hosts(domain,brand,decision added|listed|evidence|aged,via,seen_at)
  -- brandwatch.py (data/brand_watch.json, URLSCAN_API_KEY only): urlscan hash:<official favicon> / page.title searches; favicon match,
  -- or title + host-name match, adds the host as found by us (domain_pivots via brand_favicon | brand_title)
domain_scans(domain PK,checked_at,tries,uuid NULL,scanned_at,ip,asn,asnname,country,title,url,other_addrs NULL)
  -- latest public urlscan scan; uuid NULL = urlscan had none (looked up twice at most); other_addrs = addresses on the
  -- page that are not ours, NULL when the DOM text was not available. tries=0: scan stored by the kit pivot, only its DOM is read
  -- (before any search). Searched: listed non-baseline domains whose domain_dns.status='ok' (newest first, one recheck of an
  -- alive not-found one after 24 h); with the key no search while /user/quotas/ search remaining < URLSCAN_SEARCH_RESERVE 300
  -- (cached URLSCAN_QUOTA_CACHE_SEC 600 s in meta urlscan:quota, lowered by every search)
domain_dns(domain PK,resolved_at,tries,status ok|nxdomain|noanswer|error,cname) WITHOUT ROWID
  -- latest DoH resolve; due: never resolved, first_seen < 7 d and resolved_at > 24 h old, error after 1 h (3 tries max);
  -- order: pivot-only domains first, then feed domains; never-resolved before rechecks; newest first
domain_ips(domain,ip,first_seen,last_seen, PRIMARY KEY(domain,ip))   -- history; current = last_seen equals domain_dns.resolved_at
ip_asn(ip PK,asn NULL,prefix,cc,asname,checked_at) · asn_names(asn PK,name,cc,checked_at)   -- Team Cymru, re-checked after 7 d
domain_archive(domain PK,tries,checked_at,status archived|pending|error|exists|blocked,job_id,snapshot_ts 'YYYYMMDDhhmmss',snapshot_url,note) WITHOUT ROWID
  -- Wayback Machine capture (wayback.py). Candidates, in order: pivot-only domains (newest first) whose domain_dns.status='ok', or - once
  -- (tries=0) - not ok but domain_scans.scanned_at within WAYBACK_SCAN_FRESH_SEC 24 h; then feed domains with domain_dns.status='ok',
  -- resolved_at within WAYBACK_DNS_FRESH_SEC 24 h and first_seen within WAYBACK_FEED_MAX_AGE_SEC 3 d (newest first).
  -- Keyed (IA_ACCESS_KEY + IA_SECRET_KEY): no CDX; SPN2 POST /save url=https://<domain>/ capture_outlinks=0 capture_screenshot=1
  -- skip_first_archive=1 if_not_archived_within=7d, header `Authorization: LOW <access>:<secret>` -> {job_id} stored as 'pending', not
  -- awaited; the next run asks GET /save/status/<job_id> once per pending job: success -> 'archived', error -> 'error' or 'blocked'.
  -- WAYBACK_PER_RUN 6 submits paced WAYBACK_PACE_SEC 9 s; none while WAYBACK_MAX_PENDING 10 jobs of the last 10 min are pending;
  -- error:user-session-limit / "too many" / "concurrent" ends the submits of the run (nothing recorded).
  -- Anonymous: CDX first for domains older than WAYBACK_CDX_MIN_AGE_SEC 24 h (a capture since first_seen -> 'exists'), then
  -- GET /save/https://<domain>/ (no redirect followed; snapshot time from Location / Content-Location), WAYBACK_PER_RUN_ANON 3, paced 5 s.
  -- 'error' retried after WAYBACK_RETRY_SEC 6 h, WAYBACK_MAX_TRIES 3. 'blocked' ("The target server blocks access", error:blocked*,
  -- error:forbidden, error:no-access): one retry after WAYBACK_BLOCKED_RETRY_SEC 24 h, a second block ends the tries. 429, 520-523,
  -- 401/403 stop the pass and set meta wayback:cooldown_until = now + 1 h. WAYBACK_TIME_BOX 55 s. Keys: sent only to web.archive.org,
  -- never logged. run() result out['wayback'] = {checked, existing, saved, pending, submitted, errors, blocked, stopped}.
-- kit pivot (pivot.py, URLSCAN_API_KEY only; only urlscan.io is called)
scan_harvest(uuid PK,domain,harvested_at,tries,status ok|gone|error,resources,scanned_at)   -- one result-JSON read per scan uuid;
  -- scanned_at = urlscan task.time of the scan
scan_resources(uuid,domain,hash sha256,url_host,same_origin,size,mime,candidate 0/1,path, PRIMARY KEY(uuid,hash))
  -- path = URL path of the file only (no host, no query; 300 chars), NULL for rows stored before it was kept
  -- JS / HTML / wasm / JSON files of the page; candidate = at most PIVOT_HASHES_PER_SCAN 3 per scan: JS / HTML / wasm >= PIVOT_MIN_SIZE
  -- 4096 bytes, host not in PIVOT_CDN_HOSTS (libraries, CDNs, analytics, wallet SDKs, urlscan), path not /cdn-cgi/; largest JS first
kit_hashes(hash PK,status pending|qualified|rejected|single,total,distinct_n,listed,aged,reason common|few listed,searched_at,tries,
           first_domain,size,mime,added_at,body_checked_at,project_ids,path,first_seen,last_seen)
  -- path = first file path seen; first_seen / last_seen = oldest / newest urlscan scan time seen with the file (harvested
  -- scans and hash-search results)
  -- GET /api/v1/search/?q=hash:<sha256>&size=1000 (re-search size 200). qualified: total <= PIVOT_MAX_TOTAL 3000 and listed >=
  -- PIVOT_MIN_LISTED 2 and listed / distinct >= PIVOT_MIN_LISTED_SHARE 0.2 (listed = result domains with a feed bit and listed=1);
  -- single: fewer than 2 distinct domains (searched once more after 3 d); rejected: never searched again; qualified: again after 24 h
domain_pivots(domain,via kit_hash|project_id,value,seed_domain,uuid,seen_at, PRIMARY KEY(domain,via,value))
  -- evidence. A result domain of a qualified file not in `domains` is inserted with bit 4, listed=1, first_seen = its oldest scan
  -- time in the results, its newest scan into domain_scans with tries=0; at most PIVOT_MAX_NEW_PER_HASH 1000 per search; never when
  -- page.apexDomainAgeDays > PIVOT_MAX_APEX_AGE_DAYS 365 (shared-host subdomains exempt); a delisted row is not re-listed
domain_projectids(domain,project_id 32 hex,source url|dom|kit_js,seen_at,first_seen, PRIMARY KEY(domain,project_id,source))
  -- seen_at = last run that saw it, first_seen = first (NULL on rows from before: seen_at is used)
scan_hosts(uuid,domain,host,scanned_at, PRIMARY KEY(uuid,host))   -- third-party hosts a harvested page contacted (request URLs and
  -- urlscan lists.domains): not the page's own host, not PIVOT_CDN_HOSTS / shared platforms
kit_hosts(hash,host,pages,first_seen,last_seen, PRIMARY KEY(hash,host))   -- per kit file (candidate or known): hosts its pages
  -- contacted, pages = scans. Often the drainer backend, sometimes the imitated brand's site. Stored and shown only (defanged), never
  -- searched yet. Rows from before these tables: filled once from scan_resources.url_host (meta pivot:hosts_v1).
  -- All kit tables are never deleted from (tests/test_pivot.py::test_no_code_deletes_domain_rows).
  -- WalletConnect projectId from request URLs (projectId=), DOM text and kit-file bodies (/responses/<sha256>/, text, 2 MB cap)
  -- Budget: PIVOT_SEARCHES_PER_RUN 2, PIVOT_SEARCHES_PER_DAY 150 spread over the UTC day, PIVOT_HARVEST_PER_RUN 3, PIVOT_BODIES_PER_RUN 2,
  -- PIVOT_TIME_BOX 20 s; no search while urlscan search remaining < PIVOT_SEARCH_DAY_RESERVE 50, no retrieve while < 3000.
  -- run() result out['pivot'] = {harvested, resources, hashes_searched, qualified, rejected, single, discovered, evidence,
  -- project_ids, bodies, errors, stopped, quota?}
domain_links(domain,chain,address,role contract|payout|deployer,src, PRIMARY KEY(domain,chain,address))   -- src NULL = on the
  -- urlscan page, 'chainabuse' = in a Chainabuse report of the domain
intel_domains(domain,source otx|threatfox|chainabuse,ref,name,first_seen,last_seen, PK(domain,source,ref))   -- listing evidence:
  -- ref = OTX pulse id / ThreatFox IOC id / Chainabuse report id, name = pulse name / malware + tags / category
intel_iocs(source,type domain|url|sha256|md5|ip_port,value,ref,name,tags,confidence,reporter,first_seen,last_seen, PK(source,type,value))
otx_domain_info(domain PK,checked_at,status ok|error,pulses,top JSON [{id,name}] max 3)
otx_pdns_ips(ip PK,checked_at,status ok|shared|no_other|error,hostnames,added,seed_domain)
chainabuse_reports(id PK,created,category,checked,trusted,fetched_at); chainabuse_addrs(report_id,domain,chain,address, PK all four)
  -- '' when a part is absent. None of these tables is ever deleted from; none is read by policy.py / codeclass.py.
  -- only addresses on the scanned page that already exist as a flagged contract, or as a payout wallet / deployer of a
  -- Confirmed / Likely drainer (service sweeps and poisoning excluded)

## CLI
`drainerwatch scan --chain C [--db shard]` (one chain into data/drainerwatch-C.sqlite + chain-local roll-up) · `drainerwatch merge SHARD...` (shards.py: scan-state tables replaced per chain, enrichment tables unioned, meta name:<chain>) · `drainerwatch finish` (roll-up, enrichment, freeze, exposure, alerts, render). CI: watch.yml matrix job per chain, then a merge job; gaps only when a chain is > GAP_AFTER_SEC (45 min) behind; each scan job then backfills them with its leftover budget.
`drainerwatch run [--chains eth,bsc,base,tron] [--max-blocks N] [--budget-sec S] [--env-file F]` (scan + detect + render)
`drainerwatch loop --interval 60` (for a Linux box) · `drainerwatch render` · `drainerwatch seeds`
`drainerwatch domains [--db F] [--budget-sec S] [--limit N] [--force]` (domain feeds + urlscan; `finish` runs the same step inside its own
sub-budget DOMAINS_TIME_BOX = 150 s (feeds, DNS, urlscan 25 s, kit pivot 20 s, Wayback 55 s; DNS pass: DNS_PER_RUN 80 domains, DNS_TIME_BOX 15 s, 8 worker threads; sqlite writes on the main thread), never longer than the budget left minus 20 s; failures are logged, never raised)
`drainerwatch backtest --chain eth --from-block A --to-block B` (no cursor change)
Alerts (alerts.py): Telegram if `TELEGRAM_BOT_TOKEN`+`TELEGRAM_CHAT_ID` set, on new Confirmed / Likely only; else no-op.

## Data contract: `site/data.json` (fetched by the web app; embedded into the template fallback at `/*__DATA__*/null`)

Ratings are stored as short codes in every `tier` / `drainer_tier` / `max_tier` field and in `totals.tiers`: `T1` = Confirmed,
`T2` = Likely, `T3` = Suspicious. The dashboard shows only the names.

```json
{
  "generated_at": "2026-11-23T10:00:00Z",
  "chains": {"eth": {"cursor_block": 0, "head_block": 0, "lag_blocks": 0, "last_scan_at": "", "explorer": "https://etherscan.io",
                     "tx_path": "tx", "native": "ETH", "block_sec": 12, "gap_blocks": 0,
                     "gap_lost_blocks": 0, "gap_filled_blocks": 0,
                     "gaps": [{"from": 0, "to": 0, "at": "2026-11-24T10:00:00Z", "state": "pending"}]}},
  "totals": {"tiers": {"T1": 0, "T2": 0, "T3": 0}, "victims_24h": 0, "usd_24h": 0, "usd_7d": 0, "drains_24h": 0, "poisoning": 0},
  "poisoning": [{"chain": "eth", "address": "0x…", "labels": [], "victims": 0, "first_seen": "", "last_seen": "", "cluster": null,
                 "code_class": "poisoner", "contract_name": null}],
  "domains": [{"domain": "claim-airdrop.xyz", "sources": ["scamsniffer", "metamask"], "first_seen": "2026-11-29T08:00:00Z",
               "urlscan": {"ip": "188.114.97.3", "asn": "AS13335", "asnname": "CLOUDFLARENET - Cloudflare, Inc., US", "country": "US",
                           "title": "…", "url": "https://claim-airdrop.xyz/", "result_url": "https://urlscan.io/result/<uuid>/",
                           "scanned_at": "2026-11-29T07:56:20Z", "fresh": true},   // null when urlscan has no scan; fresh (only when true) =
                                                                    // captured on our own unlisted submission (urlscan_submit.py)
               "dns": {"status": "ok|nxdomain|noanswer|error", "resolved_at": "…Z", "cname": "last CNAME target or null",
                       "ips": [{"ip": "188.114.97.3", "asn": "AS13335", "asname": "CLOUDFLARENET - Cloudflare, Inc., US", "cc": "US",
                                "first_seen": "…Z", "last_seen": "…Z", "past": true}]},   // dns null = never resolved; current IPs first, `past` = not in the latest answer, max 8
               "shared_host": false, "shared_platform": null,    // true + "pages.dev" for subdomains of free hosts (SHARED_HOSTS)
               "linked": [{"chain": "eth", "address": "0x… (the case)", "tier": "T1", "via": "contract|payout|deployer",
                           "page_address": "0x… (only when via != contract)"}],
               "archive": {"status": "archived|exists|pending|error|blocked", "snapshot_ts": "…Z or empty", "snapshot_url": "https://web.archive.org/web/<ts>/https://<domain>/ or null"},   // null = not attempted; the URL is shown as text, never a link
               "alive": true,                                    // latest DNS answer ok
               "pivot": {"via": "kit_hash|project_id", "value_short": "12 hex", "seed_domain": "…"},   // null when the kit pivot never reached it
               "cluster": "k_0123456789 | p_0123456789 | null", "project_ids": ["32 hex"],
               "kit_hashes": ["64 hex"],                           // up to 3 qualified kit files (widest first); absent when none
               "also": [{"src": "otx", "n": 7, "items": [{"id": "pulse id", "name": "…"}]},          // other sources that list it,
                        {"src": "threatfox", "n": 1, "items": [{"id": "ioc id", "name": "malware · tags"}]},   // max 3 items each;
                        {"src": "chainabuse", "n": 2, "addresses": [{"chain": "ETH", "address": "…"}]}]}],   // absent when none
               // sources may also hold "otx", "threatfox", "chainabuse" (lists) and "otx_pdns", "pd_similar", "registrant" (found by us, like urlscan_pivot), "phishdestroy", "phishdestroy_crypto" (lists);
               // linked[].src = "chainabuse" when the link comes from a report
               // order: pivot-only domains first (up to MAX_DISCOVERED_PUBLISHED 150, newest first), then feed domains newest first,
               // MAX_DOMAINS_PUBLISHED 300 rows in all
  "domains_total": {"listed": 0, "baseline": 0, "new_24h": 0, "new_7d": 0, "linked": 0, "resolved": 0,
                    "archived": 0,                                        // domains with a Wayback capture of their own (status archived|exists), all listed domains
                    "index": {"file": "domains-index.txt", "count": 0, "generated_at": "…Z",
                              "columns": ["domain", "first_seen", "sources", "listed", "dns", "ips", "asn", "archive", "cluster", "pivot", "kits", "pids"]},
                    // every domain row (listed, delisted, found by us), sorted, tab-separated, no header; dns ok|nx|noanswer|error|empty,
                    // ips = current, comma-joined, max 4; asn digits; archive yyyymmddhhmmss|blocked|empty; pivot 1|empty;
                    // kits = 12-hex prefixes of its qualified kit files (max 5), pids = its projectIds, both comma-joined.
                    // Columns are only appended; without `columns` the file has the first three. Absent when there is no domain.
                    "discovered": 0, "alive": 0, "archive_blocked": 0, "urlscan_submitted": 0,   // our urlscan submissions accepted in the last 24 h
                    "clusters": [{"id": "k_…", "domains": 0, "listed": 0, "discovered": 0, "hashes": 0, "project_ids": [], "sample": ["…"], "last_seen": "…Z"}],   // top 20
                    "kit_files": [{"sha256": "64 hex", "size": 0, "mime": "…", "path": "/assets/x.js or null", "first_seen": "…Z", "last_seen": "…Z",
                                   "status": "qualified", "hits": 0, "result_domains": 0, "domains": 0, "listed": 0, "discovered": 0, "alive": 0,
                                   "cluster": "k_… or null", "seed_domain": "…", "hosts": [{"host": "raw name", "pages": 0}]}],
                    // top 50 qualified kit files by our domains (domains = ours that served it: listed = in a blocklist, discovered =
                    // found by us, alive = DNS ok; hits / result_domains = urlscan's last search); hosts top 5, raw (the UI defangs)
                    "project_ids": [{"id": "32 hex", "first_seen": "…Z", "last_seen": "…Z", "domains": 0, "listed": 0, "discovered": 0,
                                     "alive": 0, "sources": ["url|dom|kit_js"], "cluster": "… or null"}],   // all, max 200
                    "sources_status": {"otx": {"status": "ok|partial|failed|no key|never", "at": "last good read …Z or empty",
                                               "checked": "…Z", "domains": 0}, "threatfox": {…}, "chainabuse": {…}, "phishdestroy": {…}, "registrant": {…}},
                    "ioc_files": {"csv": "kit-iocs.csv", "json": "kit-iocs.json", "generated_at": "…Z",
                                  "counts": {"sha256": 0, "walletconnect_project_id": 0, "kit_host": 0}},   // absent when there is no IOC
                    "top_asn": [{"asn": "AS13335", "asname": "…", "cc": "US", "n": 0}],     // top 8 by distinct 7-day domains, shared hosts excluded
                    "shared_hosts": [{"platform": "pages.dev", "n": 0}]},
  "contracts": [{"chain": "eth", "address": "0x…", "tier": "T1", "score": 90, "source": "detector|scamsniffer|local",
                 "family": "f_ab12cd or null", "family_name": "VerifyAccount / self-named \"X\" (not the real Y) / A/B contract / Unnamed code family ab12cd",
                 "family_name_source": "kit|contract_name|token_name|functions|hash", "labels": ["split_pull", "seed"], "first_seen": "", "last_seen": "",
                 "victims": 0, "drains": 0, "usd": 0, "code_size": 0, "verified": null, "contract_name": null,
                 "is_contract": "true|false|null (null = code not looked up)",
                 "payouts": [{"wallet": "0x…", "role": "operator|affiliate", "share": 0.2, "txs": 0}],
                 "deployer": {"address": "0x… or null", "tx": "0x…", "via": "toplevel|etherscan|unknown",
                              "factory": "0x… or null", "funder": "0x… or null", "funder_entity": "FixedFloat or null",
                              "funder_tx": "0x…", "other_contracts": 0},
                 "vasp_links": [{"subject": "0x…", "role": "drainer|payout|deployer", "counterparty": "0x…",
                                 "kind": "direct|deposit_sweep|funding", "entity": "Binance", "category": "exchange",
                                 "tx": "0x…", "ts": "", "amount": "1.0", "symbol": "USDT", "usd": 1.0,
                                 "confidence": "high|medium"}],
                 "evidence": [{"type": "split_pull", "tx": "0x…", "ts": "", "detail": "human readable"}],
                 "cluster": "op_ab12cd34ef or null",
                 "cross_chain": [{"chain": "bsc", "tier": "T2"}],
                 "domains": [{"domain": "claim-airdrop.xyz", "first_seen": "2026-…Z", "result_url": "https://urlscan.io/result/<uuid>/"}]}],
                 // `domains` exists only on a contract whose address (or payout wallet / deployer) was seen on a scanned page; ≤ 10
  "drains": [{"chain": "eth", "tx": "0x…", "ts": "", "victim": "0x…", "drainer": "0x…", "token": "0x…",
              "symbol": "USDT", "amount": "123.45", "usd": 123.45, "recipient": "0x…"}],
  "operators": [{"chain": "eth", "wallet": "0x…", "drainers": 0, "affiliates": 0, "usd": 0}],
  "families": [{"family": "f_ab12cd", "family_name": "...", "family_name_source": "functions", "members": 0, "seed_members": 0, "chains": ["eth"]}],
  "deployers": [{"chain": "eth", "address": "0x…", "contracts": 0, "funder_entity": null}],
  "vasps": [{"entity": "Binance", "category": "exchange", "links": 0, "usd": 0, "subjects": 0,
             "deposit_addresses": ["0x…"], "chains": ["eth"]}],
  "daily": [{"date": "2026-11-23", "usd": 0, "victims": 0, "new_contracts": 0}],
  "freezable": [{"chain": "eth", "address": "0x…", "role": "drainer|operator|affiliate|collector|customer|worker|funder",
                 "drainer": "0x…", "drainer_tier": "T1", "token": "0x…", "symbol": "USDT", "issuer": "Tether|Circle",
                 "balance": "5000.00", "usd": 5000.0, "already_frozen": false, "checked_at": 0}],
  "freezable_total": {"Tether": 5000.0},
  "service_requests": [{"chain": "tron", "address": "T…", "service": "OKX (OKEx)|null", "sink": "T…", "drainer_tier": "T1",
                        "drainers": [{"drainer": "T…", "tier": "T1", "role": "affiliate"}]}],
                               // custodial deposit addresses (payclass.py): no freeze target, a request to the service
  "exposure_total_usd": 0.0,   // contracts[] also carry "open_allowances": [{"victim", "token", "symbol", "allowance":
                               // "unlimited"|raw, "victim_balance", "usd_at_risk", "pulled", "checked_at"}] and "pulled"
  "clusters": [{"cluster": "op_ab12cd34ef", "chain": "eth", "members": ["0x…"], "shared_wallets": ["0x…"],
                "max_tier": "T1", "tiers": {"T1": 1, "T3": 1}}],
  "wallets": {"eth:0x…": {"roles": ["collector"],           // wallet case files (wallets.py), from the FULL drains table
              "drainers": [{"drainer": "0x…", "tier": "T1", "role": "collector", "share": 0.0, "usd": 0.0, "txs": 0,
                            "first": "2026-…Z", "last": "2026-…Z"}],
              "inflows": [{"tx": "0x…", "ts": "2026-…Z", "victim": "0x…", "drainer": "0x…", "token": "0x…",
                           "symbol": "USDT", "amount": "1", "usd": 1.0}],          // drains with recipient = wallet, newest first
              "outflows_known": [{"counterparty": "0x…", "kind": "direct|deposit_sweep", "entity": "Binance", "category": "cex",
                                  "tx": "0x…", "tx_in": null, "ts": "2026-…Z", "amount": "1", "symbol": "USDT",
                                  "usd": 1.0, "confidence": "high"}],          // vasp_links with the wallet as subject
              "first_in": "2026-…Z", "last_in": "2026-…Z", "total_in_usd": 0.0, "n_in": 0}}
}
```
`domains`: the newest 300 listed non-baseline domains (first_seen desc), at most 5 `linked` cases each, best tier first; baseline domains
(listed before we started watching, ~460k) are only counted. A domain never changes a rating (policy.py / codeclass.py do not read it).
`site/domains-index.txt` (written by render next to data.json when the domains table changed since the last write, signature in meta
`domains_index:sig`; else kept, rewritten when missing): UTF-8, LF, one line per listed domain sorted by domain, `domain<TAB>first_seen ISO or empty (baseline)<TAB>sources comma names`;
~456k lines, ~15 MB raw / ~2.7 MB gzip. The page fetches it only on request. The Domains-tab CSV export gains a `wayback_snapshot` column.
`site/kit-iocs.csv` and `site/kit-iocs.json` (render, next to data.json; rewritten only when the content changed, no timestamp inside,
content signature in meta `iocs:sig`, change time `iocs:at` = `ioc_files.generated_at`): the same rows, columns
`type,value,first_seen,last_seen,domains,listed,found_by_us,cluster,status,size,path,source,name,tags`; type `sha256` (every qualified kit file),
`walletconnect_project_id` (every projectId), `kit_host` (hosts the pages of a qualified kit file contacted; domains = ours whose
scan contacted it), plus the intel-source IOCs: sha256 / md5 / ip_port / url with source otx or threatfox, name = pulse name or
malware, tags (counts per type in `ioc_files.counts`). Raw values (machine files); the web UI shows hosts defanged and never links them.
Limits: contracts ≤ 2000 (sorted tier, last_seen desc), drains last 500, evidence ≤ 20 per contract. `wallets`: addresses
in `freezable`, then payout wallets of Confirmed / Likely subjects (by subject usd), then `operators`; ≤ 400 wallets, ≤ 50 inflows and
≤ 50 known outflows each (`n_in` / `total_in_usd` count every inflow). The web app opens a wallet case at
`#wallet:<chain>:<address>`.

## Dashboard: web app (`web/`, the published site)
Vite + React + TypeScript + Tailwind + shadcn/ui, Recharts v3 through the shadcn Chart component, anime.js v4; the
Source Serif 4 font is self-hosted (no runtime CDN). Built in CI (`pages.yml`: `npm ci && npm run build` in `web/`)
and copied over `site/` next to `data.json`, which the app fetches at runtime (`base: './'`). Layout (approved
design V7): money flow hero, kit radar, case files (Confirmed and Strong open, Suspect collapsed, paged), latest
drains and exchanges, method and scan coverage; the Domains tab (`#domains`) holds the drainer-domain table (Resolves-to column: IPs with ASN, NXDOMAIN, past IPs, shared-host note; top-ASN line) (defanged text with a copy button, never a link; CSV export; linked-case chips; a search box over the published rows with an "N of M" count and, when `domains_total.index` exists, a button that downloads `domains-index.txt` once and lists up to 100 matches; `#domains?q=text` fills the box; an archive note per row: snapshot address as copyable text, never a link) and the case file gets a "Domains seen with this address" block when `domains` is present (the template.html fallback does not render domains) (lag and "not scanned yet / lost / filled" gap blocks per chain). `#chain:address` opens a
case spread; the search covers every address and transaction in data.json. Label names and explanations come from
`template.html` (`web/scripts/vocab.mjs` at build time), so new labels are named in one place.
Motion is limited to flow particles, radar sweep, page turn and a one-time address scramble; all off under
prefers-reduced-motion. `drainerwatch render` copies `web/dist` into `site/` when it was built locally.

## Dashboard fallback (template.html, single file, no external JS/CSS CDNs, English)
Used by `drainerwatch render` when `web/dist` is absent (no Node) and kept on the `data` branch until Pages overlays the app.
Analyst-console style like freezewatch: KPI strip (Confirmed / Likely / Suspicious, victims 24h, USD 24h/7d, chain lag),
filterable/sortable contracts table (chain, tier, labels, search by address), detail drawer per contract
(evidence txs with explorer links, payout split bar, family, first/last seen, DEPLOYER block: address,
creation tx, factory, funder + funder entity, other contracts by same deployer; VASP LINKS block: table of
entity/category/kind/counterparty/tx/amount/confidence), deployer column in main table, live drains feed,
operators table, families table, "VASP exposure" table (entity, links, USD, deposit addresses — the
"where to send requests" view), deployers table, daily inline-SVG bar chart, light/dark (prefers-color-scheme + toggle),
works at 375 px width, copy-address buttons, "Limitations & method" section explaining tiers.
Must render correctly with empty arrays and with `tests/fixtures/sample_data.json`.
