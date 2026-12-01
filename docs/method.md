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
  stays baseline. Delisted domains are kept (a relisted one keeps its date) but are not published.
* **urlscan.io.** Each run the newest 15 unchecked non-baseline domains are looked up with the keyless search
  (`page.domain:<name>`, latest scan only: IP, ASN, country, page title, final URL, result link; no screenshots). The search only
  reaches scans of the last 30 days and many new domains have none; those are looked up once more after a day. Requests are paced,
  a 429 is waited out only when `Retry-After` fits the 45 s budget, and any failure just ends the pass.
* **Linking.** The DOM text of that scan is read as text (2 MB cap, never executed) and every EVM and TRON address on it is matched
  against what we already have: flagged contracts, and payout wallets and deployers of Confirmed / Likely drainers (service sweeps and
  poisoning are excluded). Only matches are stored, plus how many other addresses the page had. Limits: urlscan hands out DOM text only
  with an API key (`URLSCAN_API_KEY`; keyless it answers 403, so without the key there are no links at all); kits often load the
  spender from their server after the page renders, so the DOM does not contain it; a link exists only if the address was already known
  when the page was checked; and a domain is looked up once, so addresses we flag later are not added to old domains.
* **DNS and ASN.** Each run resolves up to 80 non-baseline domains (never-resolved newest first; then domains first seen in the last 7 days
  again after 24 h; a failed lookup after 1 h, 3 tries at most) with A and AAAA queries over public DNS-over-HTTPS: Cloudflare, Google
  when Cloudflare fails. Every IP a domain has returned is kept with first and last seen, so a moved site shows its earlier IPs.
  Each IP is mapped to ASN, prefix and country by Team Cymru's DNS service (also over DoH; cached 7 days) and the AS name per ASN.
  The phishing site itself is never contacted. Caveats: a Cloudflare address means the real host is hidden behind the proxy; a
  subdomain of a free host (pages.dev, workers.dev, github.io, ...) resolves to the platform, so it is marked "shared host" and left out of the
  top-ASN count. A domain that answers NXDOMAIN may simply be taken down already.
* **Wayback capture** (evidence preservation, `wayback.py`). Candidates are listed non-baseline domains whose latest DNS answer is `ok`
  (an NXDOMAIN name cannot be captured), newest first, not archived yet. For each one the CDX index
  (`web.archive.org/cdx/search/cdx?url=<domain>&output=json&limit=-1&from=<first_seen date>`) is asked whether a capture since the first
  listing exists; if so it is stored as `exists` and no capture is requested. Otherwise Save Page Now is asked to capture
  `https://<domain>/`: with `IA_ACCESS_KEY` / `IA_SECRET_KEY` through SPN2 (`POST /save`, header `Authorization: LOW <access>:<secret>`,
  `capture_outlinks=0`, `capture_screenshot=1`, `skip_first_archive=1`, `if_not_archived_within=7d`; the job is polled a few times,
  a still-pending job is checked again on the next run), without keys through the anonymous `GET /save/<url>`, whose `Location` /
  `Content-Location` header gives the snapshot time. Limits kept: SPN2 7 captures a minute for keyed and 3 a minute / 200 a day
  for anonymous users, so a run makes at most 10 (keyed) or 3 (anonymous) save requests, paced; a 429 or 520-523 answer stops the pass and
  starts a one-hour cool-down. A failed capture is retried after 6 hours, 3 tries at most. What is sent: the blocklisted domain URL,
  to archive.org only (the keys never go anywhere else and are never logged). archive.org, not our runner, fetches the page.
  A capture can fail or show an interstitial (the page may already be down, or cloaked); it is a best-effort preservation, not proof of content.
  Snapshot addresses are published as text only, never as links: an archived drainer page replays its JavaScript when opened and could
  still ask the visitor to connect a wallet.
* **Search.** The Domains tab filters the published rows in the browser (domain, defanged domain or pasted URL, IP current or past, ASN,
  AS name, page title, shared platform; `#domains?q=...` fills the box). The published rows are only the newest 300, so the full list of
  listed domains is also written as `domains-index.txt` (one `domain<TAB>first_seen<TAB>sources` line per listed domain, sorted, about 15 MB,
  gzip on the wire); the page downloads it only when the user asks, once per visit, and `domains_total.index` tells it the file exists.
  The file is rewritten only when the domain table changed.
* **Address search does not work keylessly.** Searching urlscan for a known drainer address returns nothing (the page-text and hash
  fields are plan-gated; 8 ScamSniffer addresses gave no hit), so there is no reverse lookup from an address to domains.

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
  (`gap_lost_blocks`, `gap_filled_blocks`). On the free public RPC (publicnode) Base and BSC are latency-bound (measured locally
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
* Etherscan calls are best effort (free plans may not cover BSC/Base); failures never break a run.
