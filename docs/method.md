# Method and enrichment

How the case files are filled in after a subject is flagged, and what the scanner cannot see.

## Freezable now

`freezable` in data.json lists issuer-freezable stablecoin balances (>= 100 USD) currently held by Confirmed / Likely subjects and
their payout wallets (operator, affiliate, collector, customer, worker, funder; an address linked to several subjects keeps
its best-tier link): USDT on Ethereum and TRON (Tether, blacklist `isBlackListed(address)` 0xe47d6060, checked on both
contracts) and USDC on Ethereum and Base (Circle, `isBlacklisted(address)` 0xfe575a87). Each row: chain, address, role,
drainer, drainer_tier, token, symbol, issuer, balance, usd, already_frozen, checked_at; `freezable_total` sums the USD
not yet frozen per issuer. Balances come from batched `eth_call` (TRON: `triggerconstantcontract`), at most 300 addresses
per run, cached 30 min, time-boxed inside the run budget; failures never stop a run. BSC "USDT" (Binance-Peg BSC-USD)
is not a Tether token and has no issuer freeze, so BSC is skipped.

## Exposure of approval-based subjects

Every run resolves the code status of each Confirmed / Likely subject (`is_contract`, eth_getCode / TRON getcontractinfo, <= 200
per run, cached in `codes`) and, for subjects with approval evidence (D9 kit amount, N4 dust approval, TRON approvals),
reads the current `allowance(victim, spender)` and the victim's balance of that token (<= 200 pairs per run, cached
30 min). data.json: `open_allowances: [{victim, token, symbol, allowance ('unlimited' above 10^36), victim_balance,
usd_at_risk, pulled, checked_at}]` and `pulled` (the spender has executed any pull) per subject, `exposure_total_usd`
at top level. An EOA spender with no code and at most 3 transactions that received the MS kit approval amount gets the
label `oneshot_spender` and the family name "MS Drainer one-shot spender (wallet randomizer)" (the kit creates a fresh
spender per visitor, funds it with gas and pulls later).

## Deployer and VASP links

* Labels: [wallet-attribution](https://github.com/prettydeath/wallet-attribution) CSVs, refreshed every 24 h.
* Deployer: top-level creation seen on ETH (`tx.from`), else Etherscan `getcontractcreation` (`tx.from` of the creation
  tx; a creating contract is recorded as `factory`), else **unknown. A deployer is never guessed.**
  Funder = first incoming native transfer to the deployer (Etherscan `txlist`/`txlistinternal`).
* Links: `direct` (transfer to a labelled wallet, high), `deposit_sweep` (an address that received from a drainer or
  payout wallet and forwarded to an exchange-labelled wallet within 72 h: probable deposit address, **medium**, both
  txs kept), `funding` (labelled funder of the deployer, high). `vasps[]` aggregates per entity for requests.

## Phishing domains

Context next to the on-chain data, never an input of a rating (`policy.py` and `codeclass.py` do not read it). Public sources only;
a phishing site is never opened, fetched or executed by us.

* **Sources.** ScamSniffer's `domains.json` (~360k names, no dates) and MetaMask's `eth-phishing-detect` `blacklist` (~120k). Each feed
  is downloaded at most every 6 hours (ETag / If-Modified-Since). Names are normalised: lower case, scheme, path, port, `www.` and
  `*.` removed, IDNA (punycode). A feed that shrinks to a fraction of itself is treated as a broken download and ignored.
* **First seen means "first seen in a blocklist".** The first time a feed is read, everything in it is stored as baseline (no
  first_seen; counted, never published). A domain gets a real first_seen only when it shows up in a later diff, so it dates the listing,
  not the registration: a domain registered months ago and listed today is "new". A domain that was already in the other feed's baseline
  stays baseline. No domain is ever deleted: a domain that leaves a feed keeps its row (`listed=0`) and everything learned about it
  (DNS and IP history, ASN, scans, archive, pivot evidence); a relisted one keeps its date. Delisted domains are not in the published rows,
  but they are in the full search file.
* **urlscan.io.** Each run up to 15 lookups. Domains found by the kit pivot (below) come first: their newest scan is already known,
  so only its DOM text is read, no search. Then the newest unchecked non-baseline domains that are alive (latest DNS answer `ok`) are
  searched (`page.domain:<name>`, latest scan only: IP, ASN, country, page title, final URL, result link; no screenshots). A dead feed
  domain is not searched: most blocklist domains are already NXDOMAIN when we see them (42 of 80 in one run), and a search rarely pays off
  for them. An alive domain urlscan does not know yet is looked up once more after a day. With `URLSCAN_API_KEY` the pass reads the
  key's remaining daily quota (`/user/quotas/`, cached 10 minutes) and stops searching while fewer than 300 searches are left, which are
  kept for the kit pivot. Requests are paced, a 429 is waited out only when `Retry-After` fits the budget, and any failure ends the pass.
* **Linking.** The DOM text of that scan is read as text (2 MB cap, never executed) and every EVM and TRON address on it is matched
  against what we already have: flagged contracts, and payout wallets and deployers of Confirmed / Likely drainers (service sweeps and
  poisoning are excluded). Only matches are stored, plus how many other addresses the page had. Limits: urlscan hands out DOM text only
  with an API key (`URLSCAN_API_KEY`; keyless it answers 403, so without the key there are no links at all); kits often load the
  spender from their server after the page renders, so the DOM does not contain it; a link exists only if the address was already known
  when the page was checked; and a domain is looked up once, so addresses we flag later are not added to old domains.
* **DNS and ASN.** Each run resolves up to 80 non-baseline domains (domains found by us first, then feed domains; in each group
  never-resolved newest first; then domains first seen in the last 7 days
  again after 24 h; a failed lookup after 1 h, 3 tries at most) with A and AAAA queries over public DNS-over-HTTPS: Cloudflare, Google
  when Cloudflare fails. Every IP a domain has returned is kept with first and last seen, so a moved site shows its earlier IPs.
  Each IP is mapped to ASN, prefix and country by Team Cymru's DNS service (also over DoH; cached 7 days) and the AS name per ASN.
  The phishing site itself is never contacted. Caveats: a Cloudflare address means the real host is hidden behind the proxy; a
  subdomain of a free host (pages.dev, workers.dev, github.io, ...) resolves to the platform, so it is marked "shared host" and left out of the
  top-ASN count. A domain that answers NXDOMAIN may simply be taken down already.
* **Wayback capture** (evidence preservation, `wayback.py`). Order: first the domains we found (kit pivot, in no blocklist), newest
  first, when their DNS answer is `ok`, or once when it is not but urlscan scanned them in the last 24 hours (the page was up; DoH
  answers differ by resolver and edge, and cloaked hosts flap). Then, with what is left, feed domains whose DNS answer is `ok` and at most
  a day old, first seen in the last 3 days; older feed domains without a capture are skipped (mostly dead). `https://<domain>/` is sent
  to Save Page Now: with `IA_ACCESS_KEY` / `IA_SECRET_KEY` through SPN2 (`POST /save`, header `Authorization: LOW <access>:<secret>`,
  `capture_outlinks=0`, `capture_screenshot=1`, `skip_first_archive=1`, `if_not_archived_within=7d`). A keyed job is not waited for:
  it is stored as pending and its status is asked once at the start of the next run (archive.org keeps a job about an hour, runs are
  minutes apart). Submits are paced 9 s apart (7 captures a minute), 6 per run; a "too many captures running" answer ends the submits of
  that run. Keyed runs skip the CDX pre-check, because `if_not_archived_within` already declines a duplicate. Without keys the anonymous
  `GET /save/<url>` is used (3 a minute, 200 a day, 3 per run), with a CDX lookup first for domains older than a day; its `Location` /
  `Content-Location` header gives the snapshot time. A 429 or 520-523 answer stops the pass and starts a one-hour cool-down. A failed
  capture is retried after 6 hours, 3 tries at most. "The target server blocks access" (cloaking) is stored as `blocked`, tried once more
  after a day, then never again. What is sent: the domain URL, to archive.org only (the keys never go anywhere else and are never logged).
  archive.org, not our runner, fetches the page. A capture is best-effort preservation, not proof of content. Snapshot addresses are
  published as text only, never as links: an archived drainer page replays its JavaScript when opened and could still ask the visitor
  to connect a wallet.
* **Research seeds** (`research.py`, `data/research_iocs.json`). A seed list from the project's own investigations: domains, kit backend
  hosts, WalletConnect projectIds and backend IPs with a neutral campaign label; no personal data. Treated like kit-pivot finds (found by
  us, never delisted) and first in the urlscan search, the kit-file harvest and the Wayback queue; IPs go to the OTX passive-DNS pivot
  once a week (the 50-hostname limit still applies).
* **Brand watch** (`brandwatch.py`, `data/brand_watch.json`, only with `URLSCAN_API_KEY`). Looks for sites that impersonate a watched
  brand: `hash:<official favicon sha256>` and `page.title:"..."` searches, one full pass per query and then `date:>now-3d` every 2 h. The
  official favicon is copied by many operators, so it marks brand impersonation, not one operator. Favicon match (or title and domain
  name together) adds the host as found by us; one weak signal is kept as evidence only; old registered domains are not added.
* **Kit pivot** (`pivot.py`, only with `URLSCAN_API_KEY`). Finds phishing domains that are in no blocklist yet. Only urlscan.io is
  asked; we never contact the sites.
  1. For a scanned domain (blocklisted ones first) the urlscan result lists every file the page loaded, with its sha256. Up to 3
     candidates per page: JavaScript, HTML or wasm of at least 4 KB, not from a library, CDN, analytics or wallet-SDK host (jsdelivr,
     unpkg, cdnjs, Google, Cloudflare and its `/cdn-cgi/` scripts, WalletConnect / Reown, ...).
  2. Each candidate is searched on urlscan (`hash:<sha256>`). It counts as a kit file only when urlscan has at most 3000 hits for it,
     at least 2 of the sites that served it are blocklisted, and blocklisted sites are at least 0.2 of all of them. Framework chunks,
     challenge scripts and copies of a real dApp's bundle fail this: they have thousands of hits or almost no blocklisted sites. A rejected
     file is never searched again; a file seen on one site only is searched once more after 3 days; a kit file again every day.
  3. Every other site that served a kit file is added with the source `urlscan_pivot` ("found by us"), first seen = its oldest urlscan
     scan in the results, at most 1000 per file. A site whose registered domain is more than a year old is never added (an old site
     with the file is legit or hacked); free-hosting subdomains (pages.dev, ...) are exempt. A domain that is already blocklisted only
     gets the evidence row. The pivot source is not a feed: the feed refresh never sets, clears or delists it.
  4. Found domains then go through DNS, the urlscan DOM read and the Wayback capture like the others.
  The thresholds come from a live test on 1 Dec 2026: kit files of known phishing pages had 0.22 to 1.0 of their sites blocklisted; a
  CDN-hosted library on the same pages had 10000+ hits and 0.13; of 329 domains found, the sampled page titles were all phishing clones
  (fake governance votes, "allocations", a fake Coinbase listing page).
  Budget: 2 hash searches per run, at most 150 a day spread over the day, none while urlscan reports fewer than 50 searches left;
  3 result reads and 2 file reads per run, none while fewer than 3000 retrieves are left; own 20 s time box.
* **WalletConnect projectId clusters.** A `projectId=<32 hex>` is read from the page's request URLs, from its DOM text and from the
  text of kit files (read from urlscan's `/responses/<sha256>/` as text, 2 MB cap, never executed or stored as a file). Most kits fake
  the wallet modal without a real projectId (none in the live test), so it is a clustering signal only. Domains that share a kit file
  or a projectId form a cluster (`k_` + 10 hex of the kit file, or `p_` + 10 hex of the projectId); the 20 largest are published.
* **Indicators (IOCs).** Qualified kit files and projectIds are kept for good, like domains: sha256, size, type, the file's URL path
  (never the host), first and last urlscan scan time, our domains that served it (in a blocklist, found by us, alive) and the
  cluster. For each kit file we also keep the other hosts its pages contacted (CDNs and wallet SDKs left out); these are often the
  drainer's backend, but can be the imitated brand's own site, so they are shown as context and not searched. The Domains tab lists
  the 50 widest kit files and every projectId; `kit-iocs.csv` / `kit-iocs.json` hold all of them with raw values for blocklists and
  SIEMs (`type` sha256, walletconnect_project_id or kit_host). They change only when the data does.
* **Search.** The Domains tab filters the published rows in the browser (domain, defanged domain or pasted URL, IP current or past, ASN,
  AS name, page title, shared platform, cluster id, kit-file sha256 or projectId from 8 hex; `#domains?q=...` fills the box), with "Found by us" and "Alive only"
  filters. The published rows are the domains found by us first (up to 150, newest first), then feed domains up to 300 in total. Every
  domain we keep (listed, delisted and found by us) is also written to `domains-index.txt`, one line per domain, sorted, tab-separated
  columns in this fixed order: `domain`, `first_seen`, `sources`, `listed` (1/0), `dns` (ok, nx, noanswer, error or empty), `ips`
  (current, comma-joined, at most 4), `asn` (of the first current IP), `archive` (snapshot time, `blocked` or empty), `cluster`, `pivot`
  (1 = found by us), `kits` (12-hex prefixes of its kit files), `pids` (its projectIds). New columns are only appended; `domains_total.index.columns` names them. About 19 MB (2.8 MB gzip on the wire);
  the page downloads it only when the user asks, once per visit, and searches it by domain, IP, exact ASN, cluster id, kit-file sha256 (8+ hex or the full hash) or projectId.
* **No address search.** Searching urlscan for a known drainer address returns nothing (page text is not a searchable field; 8
  ScamSniffer addresses gave no hit), so there is no reverse lookup from an address to domains. The file-hash search the kit pivot
  uses does work with a free key.

* **Other intel sources** (optional keys, each its own small pass and cadence; context only, never a rating input; nothing is
  deleted, a source never delists). OTX: crypto-phishing pulses found by a `drainer` search (by name / tag "drain", or one pulse per
  site by ANtiBondar554) list their domains; PhishDestroy's live list is too broad (in the first read 966 of 8146 domains were
  already in ScamSniffer / MetaMask and the rest was mostly shops, banks and casinos) and only marks domains we already have.
  Alive domains get the names of up to 3 OTX pulses. The passive-DNS pivot looks at current IPv4 of live phishing domains outside
  CDN / big-cloud / mass-hosting ASNs (Cloudflare, AWS, Google, Microsoft, Fastly, Akamai, Bluehost, GoDaddy, Namecheap,
  Hostinger); VPS hosts stay in, since there one IP is mostly one customer. An IP with more than 50 hostnames counts as shared; with
  at most 50 and another one already listed, the names seen there in the last 30 days are added as found by us (`otx_pdns`). In
  the first test one VPS IP gave 20 lookalikes of ChangeNOW, FixedFloat, THORChain, Hyperliquid and Curve; two others were shared
  (101 and 500 names) and gave nothing. ThreatFox: IOCs whose tags or malware name say "drain", or tagged crypto + phishing; in
  December 2026 that is 23 file hashes and no domain. Chainabuse: phishing reports (domain + chain + address); a reported address
  that we already track on the same chain links the domain to that case (marked "in a Chainabuse report"). The free key allows 10
  calls a month, so it is read about every 3 days.
* **PhishDestroy** (phishdestroy.io, MIT-licensed data; keyless public API api.destroy.tools, no quota; calls are sequential, a 429 is
  waited out). Its curated `primary` list is a listing source (`phishdestroy`): the first read takes `listed_since`, so a listing of the
  last 14 days gets its real date and older ones are baseline; later reads use its delta endpoint from a stored cursor (`removed` clears
  only this source, so a domain of ours or in another list stays listed; no row is ever deleted). The raw GitHub list is the fallback
  when the API is down. The `community` list (1.16M names, 25 MB) is not read: in the smoke 515k of it were in none of our lists, ~21%
  with a crypto word in the name, the rest shops, banks, games. Its brand campaigns for our watched brands are listed by PhishDestroy
  and get the brand label; they are not "found by us". For our own finds it adds target brand, kit, VirusTotal detections and
  registration date (`also` line, corroboration only) and a daily check whether it lists them; its same-actor clustering
  (favicon / kit, not IP alone) from our confirmed seeds adds new domains as found by us (`pd_similar`). Its crypto-scam text list
  (`phishdestroy_crypto`) is a second small feed. **Registrant groups** (DestroyScammers `data.json`): domains grouped by registrant
  e-mail; only the grouping is kept (salted hash, never the e-mail, name, phone or photo, and nothing of it is published). A group of
  at most 50 domains with a confirmed seed gives its other domains as found by us (`registrant`) when they are in a list or resolve
  now; the page says "same registrant as <seed> (N domains)". Context only: none of it changes a rating.

## Scanning and limitations

* **Backtest (2026-11-23).** `tests/backtest/` holds a blind backtest on 202 real ETH incidents (74 ScamSniffer /
  wallet-attribution seeds, 2025-01 .. 2026-11) split by seed component into dev/holdout; see `report_dev_*.md`,
  `report_holdout_*.md`. In that set almost every drain is a **single-recipient pull** (an operator EOA calling
  `transferFrom`, or an operator's 7702 account); DaaS-style split pulls (D2) did not occur. Before D8 the blind recall
  was 0 % on both splits. Recall at Confirmed / Likely remains low; most D8 hits are Suspicious leads because custodial sweepers (exchanges,
  payment gateways) produce the same on-chain shape (hundreds per 120 blocks before the nonce filters).
* **Block source.** Default per chain (`constants.CHAINS[..]["source"]`): **receipts on ETH and Base, logs on BSC**;
  `--source` / `DRAINERWATCH_SOURCE` override all chains. `eth_getBlockReceipts` gives logs plus from/to of every tx (no
  tx lookups, works on historical blocks where publicnode refuses archive getLogs) and enables D8 and R-A1. Measured
  2026-11-23 on 20 recent blocks per chain (incl. the ETH full-block pass), logs vs receipts: ETH 23.0 vs 37.1 MB,
  7.5 vs 14.2 s, and the logs path hit the 400 tx-lookup cap inside those 20 blocks (candidates silently dropped);
  Base 0.6 vs 2.7 MB, 0.6 vs 1.2 s; BSC 4.0 vs 10.7 MB but 1.4 vs 22.9 s (856 code + 355 nonce lookups for D8), i.e.
  ~15 min for the default 800 BSC blocks per run, beyond the 300 s budget, so BSC stays on logs (no D8 / R-A1 there).

* **Parallel chains.** Each watch run scans every chain in its own GitHub Actions job (matrix, own time budget, own
  database shard `drainerwatch-<chain>.sqlite.gz` in the `data-latest` release); a final job merges the shards into the
  main database (scan state replaced per chain, enrichment tables kept) and does the roll-up, enrichment, exposure,
  alerts and render. `python -m drainerwatch scan --chain C` / `merge` / `finish` are the same steps locally. Chunks are
  fetched one ahead in a background thread (the scanner is bound by RPC latency, not CPU).
* **Head-first scanning.** A run takes up to `max_blocks` (about 15 min of each chain: ETH 150, Base 4 500 at 0.2 s
  blocks, BSC 2 400 at 0.45 s, TRON 600) and stops at its time budget; the next run continues from the cursor. Only when
  a chain is more than 45 min of chain time behind does the next run jump to the head and record the skipped range
  (`data.json` `chains[c].gaps` / `gap_blocks`, "not scanned yet: N blocks" in the top bar). Skipped ranges are kept
  as merged intervals (30 days, no count cap) and **backfilled**: after the head scan a run spends its leftover time
  budget (minus 30 s for roll-up and commit) on the newest pending interval, scanning from its newest end without
  touching the cursor; it is skipped when the head scan itself is more than one run behind or failed. An interval whose
  blocks the public node no longer serves ("pruned", "missing trie node", "header not found") is marked **lost**, and
  BSC pending blocks older than 12 h are marked lost without probing; timeouts and 429 never mark anything lost
  (`gap_lost_blocks`, `gap_filled_blocks`). Base has a separate **gap-fill job** instead (its head scan on the keyless
  RPC uses the whole budget, so the in-job backfill never ran): a second runner, in parallel with the scans, takes the
  pending gaps from a read-only copy of the live Base shard and scans the newest of them with the same backfill logic
  into its own fill shard `drainerwatch-base-fill.sqlite.gz` (a copy of the live shard plus the new rows, with the list
  of scanned and lost ranges). The next Base scan job applies it before its head scan in one transaction (new rows only,
  above stored rowid watermarks; scanned ranges settled, lost ones marked lost) and skips its own backfill
  (`scan --no-backfill`); `python -m drainerwatch fill --chain base` is the same step locally. The merge never reads a
  fill shard. On the free public RPC (publicnode) Base and BSC are latency-bound (measured locally
  2026-11-24: Base 3.2-4.0 blocks/s with receipts against 5 produced per second; BSC 2.5 blocks/s with getLogs against
  2.2); if a chain cannot keep up, set `BASE_RPC_URL` / `BSC_RPC_URL` (repository secrets, already passed to the jobs)
  to a faster endpoint.
* **No traces.** Everything comes from logs and top-level transactions (W3 asks Etherscan for the internal transfers of
  the few bait txs, capped per run). Factory/CREATE2 (internal) creations are not visible
  on any chain, contract creations are scanned on ETH only (none on BSC/Base), and native-coin internal splits are
  not visible; native drains are therefore under-counted. Only ERC-20 `Transfer`
  legs are analysed; ERC-721/1155 are ignored (ApprovalForAll is used only to match seeds).
* **Public RPC.** publicnode currently refuses address-less multi-block `eth_getLogs`; the client falls back to one
  `getLogs` per block inside JSON-RPC batches. Backlog is reported as `lag_blocks` per chain, not hidden. The ETH full
  block pass (type-4, creations, red-flag payable) runs on ETH only; at most 400 creations per run are analysed.
* **Approvals** are stored only for spenders that are seeds / known drainers / approved by 3+ owners in a block chunk,
  never allowlisted, kept 7 days (D3 candidate generation). Tx lookups and code lookups are capped per chunk.
* **False-positive guards.** Allowlist of routers/settlers/Safe/4337 EntryPoints (`constants.ALLOWLIST`, extend in
  `data/allowlist.csv`), wallet-attribution `defi/mev/exchange/bridge` labels, contract victims are ignored (except
  7702-delegated EOAs), transfers below 1 USD ignored where a price is known, fake lookalike tokens (non-ASCII or
  within one edit of USDT/USDC/... on a non-canonical contract) are treated as address poisoning and skipped.
  USD is only known for stablecoins/wrapped natives by address; other tokens show amount only.
  Allowlisted subjects and payout wallets are dropped on every roll-up and their stored evidence is purged.
  Redemption guard: a tx that mints/burns a token whose contract or burner is `tx.to` (or pays 4+ recipients with a burn
  each) is a vault redemption, not a split; D2 needs 2-3 recipients. Verified-source cap: an Etherscan-verified contract
  (a proxy counts via its implementation; `getsourcecode`, cached, <= 30 calls per run, ETH only) whose only behavioural
  evidence is split_pull / split_xtx / multi_victim_pull is capped at Suspicious (`verified_capped`); the contract name is shown
  in the case file. Unpriced single-victim cap: a split_pull / split_xtx subject with exactly one victim, no priced amount
  (USD 0 / unknown) and no other behavioural or kit evidence is capped at Suspicious (`unpriced_capped`): fee-on-transfer and
  tax-router tokens split every transfer the same way. This matters most on BSC, where source verification is not
  available on our Etherscan plan. On chains without source verification for us (BSC, Base) a split with a single victim
  stays Likely only with a kit fingerprint or other behaviour (a kit-like share, W11, is not enough: token taxes split the same way) (`unverified_split_capped`). A capped subject
  (`unpriced_capped`, `verified_capped`, `tron_split_capped`, `unverified_split_capped`) is never re-raised by a K14
  cross-chain twin or by cluster inheritance, and a twin without its own behavioural evidence is lifted to Likely at most.
  Idle twin cap: a Confirmed / Likely row whose only evidence on that chain is `cross_chain` and that has no drains and no
  victims there is capped at Suspicious (`twin_idle_capped`); the cluster link stays. Shared-code cap: a non-drainer
  contract whose exact code hash sits at 200+ addresses, with no kit evidence, at least half of its drain legs into
  itself and the rest in stablecoins, is capped at Suspicious (`shared_code_capped`), e.g. common Safe modules.
  A custodial deposit address is never an `operator_wallet` and W12 never raises it. Burn addresses (0x0, 0x…dead,
  the TRON zero address) are never a subject, hub, payout wallet or freeze target. An Approval logged after the
  pull in the same tx is the allowance update of `transferFrom`, not a new approval.
  Same-party guard (`sameparty.py`, fresh precision audit 2026-12-12): money the operator's own side moved is no
  theft. A bounded online lookup per run (TronGrid; Etherscan, ETH only on the free plan; public RPC for allowances,
  code and NFT mints; at most 150 calls per source and 60 s, cached in `party_cache`, re-checked after 7 days) collects
  the transfer history of the victims of small Confirmed / Likely subjects (<= 5 victims, <= 5 000 USD) and of the
  subject's side (subject, deployer and its funder, pull callers, recipients, payout wallets). A pulled wallet is the
  operator's own when the side created it (first-ever transfer: coin or energy from the side, before any token) at most
  24 h before the pull, or when no outside money was lost: the side, or a wallet the side paid tokens, put in up to
  7 days before the pull or sent back within 7 days after it at least 90 % of what was pulled. A subject whose every
  victim is such is an operator self-test or wash loop: capped at Suspicious (`self_test_capped`) even with a kit
  fingerprint (not a listed seed, a scam attribution or a public kit contract). Gas sent to a wallet that already
  existed is no sign: kits and hijack crews gas real victims too. A TRON permission-hijack drain does not make a crew
  when the permission allows only resource operations (energy rental), the key or recipient has a service label, the
  drained TRX is no more than a fee-sized top-up (<= 200 TRX) paid in just before the change, or the account had paid
  that recipient before. Emergency gas sent by a
  wallet that itself approved the same spender (`emergency_gas_own`), NFT operator pulls of NFTs the subject minted to
  the approver or whose approval it sent itself (`nft_own_pull`), and token-spender pulls whose victims are all
  contracts (`contract_victim_pull`) count for nothing. A fact that is not cached never changes a rating.
  Approval-only kit evidence (an MS kit amount, a one-shot spender) is Likely until a pull is observed; an approved
  spender that has never pulled (`zero_nonce_*`) is Suspicious. A `deploy_drain` whose created contract kept the
  payment apart from a fee leg is a per-intent permit / deposit proxy (`intent_proxy`). A contract that pulls 5+ wallets
  in one tx in 2+ txs is a scheduled batch sweep (service shape) even with a generic owner-gated `kit_pull`.
* Etherscan calls are best effort (free plans may not cover BSC/Base); failures never break a run.
