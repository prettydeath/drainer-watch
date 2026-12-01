<p align="center"><img src="assets/social-preview.png" alt="Drainer Watch: wallet drainers caught on chain" width="100%"></p>

<p align="center">
  <a href="https://github.com/prettydeath/drainer-watch/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/prettydeath/drainer-watch/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/prettydeath/drainer-watch/actions/workflows/watch.yml"><img alt="watch" src="https://github.com/prettydeath/drainer-watch/actions/workflows/watch.yml/badge.svg"></a>
  <img alt="chains" src="https://img.shields.io/badge/chains-Ethereum%20%C2%B7%20BNB%20Chain%20%C2%B7%20Base%20%C2%B7%20TRON-1A2330">
  <img alt="python" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-green">
</p>

<h3 align="center">Wallet drainers caught on chain: who took the money, where it went, and what can still be frozen.</h3>

<p align="center"><b><a href="https://prettydeath.github.io/drainer-watch/">Live dashboard</a></b> · <a href="https://prettydeath.github.io/drainer-watch/#analytics">Analytics</a> · <a href="https://prettydeath.github.io/drainer-watch/data.json">data.json</a> · <a href="docs/detectors.md">Detectors</a> · <a href="docs/method.md">Method</a> · <a href="SPEC.md">Spec</a></p>

Drainer Watch reads every new block on Ethereum, BNB Chain, Base and TRON and looks for the traces that wallet-drainer
kits leave: the contracts they deploy, the approvals they trick victims into signing and the way they pull and split
the money. For every address it flags it opens a case file with the evidence transactions, the payout wallets, the
deployer, the exchanges where the money surfaced, the stablecoins that can still be frozen and the approvals that are
still open. It runs on GitHub Actions and GitHub Pages from public RPC endpoints and refreshes about every 8 minutes.

## What you get

<table>
<tr>
<td width="50%"><a href="assets/overview-light.png"><img src="assets/overview-light.png" alt="Overview (light)"></a><br><sub><b>Overview</b>: where the money went, the kits behind the drains, case files</sub></td>
<td width="50%"><a href="assets/overview-dark.png"><img src="assets/overview-dark.png" alt="Overview (dark)"></a><br><sub>Dark theme, same data</sub></td>
</tr>
<tr>
<td><a href="assets/analytics.png"><img src="assets/analytics.png" alt="Analytics tab"></a><br><sub><b>Analytics</b>: drainers active now, freezable balances, open approvals, campaign timeline, who receives the money</sub></td>
<td><a href="assets/case.png"><img src="assets/case.png" alt="Case file"></a><br><sub><b>Case file</b> (<code>#chain:address</code>): verdict, evidence, payout wallets, exchanges, deployer, approvals still open</sub></td>
</tr>
</table>

<p align="center"><img src="assets/mobile-strip.png" alt="Mobile: overview, analytics, case file" width="86%"></p>

Every claim links to its transaction. Tables export to CSV, every address copies in one click and opens in the
explorer, and every tab and case file has its own link.

## How an address is rated

| Rating | What it takes |
|---|---|
| **Confirmed** | Proof of its own: the code of a known drainer kit (kit function names, kit approval amounts, kit pulls, a known kit contract), or drainer code (a tiny contract only its owner can call, whose job is to move other people's tokens) caught pulling from a victim. |
| **Likely** | Drainer behaviour short of proof: fee-grid splits through a small contract, owner-collector pulls, wallets that collect payouts from several drainers, account takeover crews on TRON that share a collector, approval scams that pass the victim-harm test. |
| **Suspicious** | A lead only: signals that also show up on legitimate services, known service code, or money flows that look like a service. Hidden from the headline numbers by default. |
| **Address poisoning** | Look-alike and zero-value transfer campaigns. Listed separately and never counted in the ratings or the totals. |

**The code comes first.** For each flagged contract the classifier (`drainerwatch/codeclass.py`) decides what kind of
code it is before any behaviour is weighed: drainer code, a poisoning contract, known service code (forwarders, Safe,
smart accounts, settlers, routers, position managers, splitters, vaults, bridges, proxies to verified code), a small
unnamed contract, or generic code. The rating policy (`drainerwatch/policy.py`) then works from that:

* only kit fingerprints or drainer code with an observed pull give Confirmed;
* known service code stays Suspicious unless kit evidence is present;
* service-shaped money flows stay Suspicious: a contract that pulls the same wallets again on later days, round
  payments swept whole, tiny fees, payouts fanned out to many recipients;
* signals that turned out to be almost always wrong on their own are leads only.

The policy only ever lowers a rating and is applied to every stored address on every run, so a change in the rules
re-rates the whole history.

**How well it works.** The policy came out of a manual audit of 189 live addresses (2026-11-28), each checked on chain.
On the 175 with a clear answer:

| | Before | After |
|---|---|---|
| Confirmed that really were drainers | 63 % | 100 % |
| Confirmed or Likely that really were drainers | 49 % | 96 % |
| Real drainers kept at Confirmed or Likely | 86 of 86 | 86 of 86 |

The thresholds were tuned on that same sample, so these figures are optimistic; a fresh sample is due for checking.
A rating is an assessment for investigators, not a finding of fact.

## What it detects

| Where | What it looks for |
|---|---|
| **Ethereum, BNB Chain, Base** | split pulls (one transaction or several, with operator and affiliate shares), kit approval amounts (MS Drainer and others), bait `Claim()` / `SecurityUpdate()` contracts and generated baits, one-shot spenders funded by a hub, millisecond permit deadlines, router swaps to someone else's wallet, EIP-7702 sweepers and batch approvals, owner takeovers, vanity drainer contracts |
| **TRON** | VerifyAccount / OwnerCollector kit pulls, two-transaction 98/2 splits, `approve(10^46)` and ApproveAll, prefund-then-approve, Claimer baits, account permission takeovers, fixed-fee follow-ups |
| **All chains** | operator clusters (drainers sharing payout wallets), cross-chain twins (same address and code), deployers and their funders, exchange deposits one hop after the drainer, freezable USDT / USDC balances, open approvals still at risk, address poisoning campaigns, new phishing domains from public blocklists (context, never a rating) |

Every rule, its thresholds and what it is worth on its own: [docs/detectors.md](docs/detectors.md).

## How it works

```mermaid
flowchart LR
  B["New blocks<br/>ETH · BSC · Base · TRON"] --> R["Detectors<br/>logs · receipts · bytecode"]
  R --> C["Code classifier<br/>+ rating policy"]
  C --> E["Enrichment<br/>deployer · exchanges · labels<br/>freezable · allowances"]
  E --> J["data.json"]
  J --> P["GitHub Pages<br/>React dashboard"]
  C --> L["Release data-latest<br/>SQLite + CSV"]
```

1. **Scan.** Each chain is scanned in its own Actions job from public RPC: block receipts on Ethereum and Base,
   `eth_getLogs` on BNB Chain, the full-node HTTP API on TRON. A new run starts about every 8 minutes.
2. **Detect.** Detectors match transfer and approval patterns, decode bait and permit calldata and fingerprint contract
   bytecode against known kits. A rule that fires stores its transaction.
3. **Rate.** The code classifier and the rating policy turn the evidence into Confirmed, Likely, Suspicious or address
   poisoning.
4. **Domains.** Public phishing blocklists are diffed every 6 hours; urlscan.io's latest scan of each new domain gives its
   hosting, and addresses on that page are matched against the ones already tracked. Each new domain is also resolved over public
   DNS-over-HTTPS (Cloudflare, Google as fallback) and every IP gets its ASN from Team Cymru; the phishing site itself is never contacted.
   Domains that still resolve are also saved at the Wayback Machine (see below). The Domains tab has a search box over the published
   rows and a button that searches the full list of listed domains (`domains-index.txt`, fetched only on request).
5. **Publish.** `render` writes `data.json`; `pages.yml` builds the web app in `web/` and deploys it next to the data.
   The full database and the large CSVs go to the `data-latest` release.

Freezable balances, open approvals, deployers, exchange links and the scanner's limits: [docs/method.md](docs/method.md).

## Data

* **`data.json`**: <https://prettydeath.github.io/drainer-watch/data.json>, the dashboard's only input (format in
  [SPEC.md](SPEC.md)). Each address carries its evidence, payout wallets, deployer, exchange links, cluster, family name,
  code class, freezable balances and open approvals; `poisoning` lists the poisoning campaigns; `domains` lists the newest phishing domains; `drains` holds the latest
  500 drains. The rating is stored in the `tier` field as a short code: `T1` Confirmed, `T2` Likely, `T3` Suspicious.
* **Release `data-latest`**: [drainerwatch.sqlite.gz, contracts.csv.gz, drains.csv.gz](https://github.com/prettydeath/drainer-watch/releases/tag/data-latest),
  replaced on every run.

## Limits

* Ratings are leads for investigation. Payout roles (operator, affiliate) and probable deposit addresses are inferred.
* No traces: internal transactions and contracts created by factories are mostly invisible, so drains of native coins
  are under-counted.
* Public RPC has gaps. When a chain falls far behind, the scanner jumps to the head and keeps the skipped blocks as gaps. Each run backfills the newest
  gaps with its leftover time. Blocks the public node no longer has (about 14 h of BSC history) are marked lost, and both
  numbers are shown in the top bar.
* Tokens without a price count as zero. Balances and allowances are snapshots with the time they were checked.
* Phishing domains come from public blocklists (ScamSniffer, MetaMask) and urlscan.io, and are tied to an address only when
  that address appears on the page urlscan saw; many kits load it from a server, so links are sparse and a domain never changes a
  rating. IPs and ASNs come from public DNS and Team Cymru, with history; a Cloudflare address means the real host is hidden behind
  the proxy, and a domain on a free host (pages.dev, github.io, ...) resolves to the platform, not the operator. The people who run the phishing sites, and who they are, are out of scope. A deployer is never guessed.
* Wayback capture: a listed domain whose DNS answer is `ok` is first looked up in the Wayback Machine's CDX index; if a capture since
  its first listing exists it is recorded, otherwise archive.org is asked to capture `https://<domain>/` through Save Page Now.
  Only the blocklisted domain name is sent, and only to web.archive.org. archive.org fetches the page; our runner still never
  contacts the site. With the optional secrets `IA_ACCESS_KEY` and `IA_SECRET_KEY` (archive.org S3-style keys, sent to archive.org only)
  the SPN2 API is used (up to 10 captures per run); without them the anonymous endpoint is used, at most 3 per run, and a 429 or
  520-523 answer pauses the pass for an hour. A failed capture is retried after 6 hours, 3 tries at most. Snapshot addresses are
  shown as text to copy, never as links: an archived drainer page replays its JavaScript in the visitor's browser and could still
  ask to connect a wallet.

## Run it yourself

```bash
pip install requests pycryptodome
python -m drainerwatch run --chains eth,base,bsc,tron --max-blocks 30 --budget-sec 300
python -m drainerwatch render            # data/*.sqlite -> site/data.json (+ site/index.html)
cd web && npm ci && npm run dev          # dashboard; put a data.json in web/public
pytest -q && (cd web && npm test)        # offline tests
```

<details>
<summary><b>All commands</b></summary>

```bash
python -m drainerwatch run --chains eth,base,bsc,tron --max-blocks 30 --budget-sec 300 --env-file keys.env
python -m drainerwatch loop --interval 60                    # for a Linux box
python -m drainerwatch scan --chain base --budget-sec 420    # one chain into data/drainerwatch-base.sqlite (CI job)
python -m drainerwatch merge data/drainerwatch-*.sqlite      # chain databases -> data/drainerwatch.sqlite
python -m drainerwatch finish --budget-sec 240               # rating, enrichment, exposure, alerts, render
python -m drainerwatch render                                # data/*.sqlite -> site/index.html + site/data.json
python -m drainerwatch seeds                                 # refresh known drainer seeds, print counts
python -m drainerwatch backtest --chain eth --from-block 21000000 --to-block 21000200   # separate database
python -m drainerwatch run --chains eth --source logs        # force eth_getLogs (default: receipts on eth/base)
python -m drainerwatch incidents --env-file keys.env         # rebuild tests/backtest/incidents.csv
python -m drainerwatch backtest --incidents tests/backtest/incidents.csv --split dev --blind
cd web && npm ci && npm run build                            # build the dashboard; render copies web/dist into site/
```

</details>

<details>
<summary><b>Configuration</b></summary>

All optional:

* `ETH_RPC_URL`, `BSC_RPC_URL`, `BASE_RPC_URL`: RPC endpoints (default publicnode). A faster endpoint helps Base and
  BNB Chain keep up with their block rate.
* `TRONGRID_API_KEYS`: comma list, sent only to TronGrid in rotation; without keys the scanner uses
  `https://tron-rpc.publicnode.com`. `TRON_API_URL` overrides the endpoint.
* `ETHERSCAN_API_KEYS`: comma list (Etherscan V2), for verified source, deployers and funders.
* `ARKHAM_API_KEY`: entity attribution of the largest Confirmed / Likely addresses (above 250 000 USD); an address that
  turns out to be an exchange, OTC desk or custodian is lowered to Suspicious.
* `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`: alerts on new Confirmed and Likely addresses. `DASHBOARD_URL` adds a link.
* `DRAINERWATCH_CHAINS` (default `eth,bsc,base,tron`), `WA_DATA_DIR` (local wallet-attribution CSVs).

Operator inputs in `data/`: `seeds.csv` (`chain,address,label,source`), `allowlist.csv` (`chain,address,note`),
`intel.csv` (`chain,address,label`).

</details>

**On GitHub:** fork, add the `ETHERSCAN_API_KEYS` secret (and optionally the TronGrid, RPC and Telegram ones), enable
Actions and Pages with source "GitHub Actions". `watch.yml` scans each chain in parallel, merges the results and
dispatches its own next run; the cron is only a fallback heartbeat. `pages.yml` builds and publishes the dashboard.

## License

[MIT](LICENSE)
