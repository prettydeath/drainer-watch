<p align="center"><img src="assets/social-preview.png" alt="Drainer Watch: wallet drainers caught on chain" width="100%"></p>

<p align="center">
  <a href="https://github.com/prettydeath/drainer-watch/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/prettydeath/drainer-watch/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/prettydeath/drainer-watch/actions/workflows/watch.yml"><img alt="watch" src="https://github.com/prettydeath/drainer-watch/actions/workflows/watch.yml/badge.svg"></a>
  <img alt="chains" src="https://img.shields.io/badge/chains-Ethereum%20%C2%B7%20BNB%20Chain%20%C2%B7%20Base%20%C2%B7%20TRON-0F1A2A">
  <img alt="python" src="https://img.shields.io/badge/python-3.11%2B-0F1A2A">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-D42F36">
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
* signals that turned out to be almost always wrong on their own are leads only;
* money that only moved inside the operator's own wallets (self-tests, wash loops, a second wallet of the same
  person) is not theft, and an approval nobody has pulled through yet is not Confirmed.

The policy only ever lowers a rating and is applied to every stored address on every run, so a change in the rules
re-rates the whole history.

**How well it works.** The policy came out of a manual audit of 189 live addresses (2026-11-28), each checked on chain.
On the 175 with a clear answer:

| | Before | After |
|---|---|---|
| Confirmed that really were drainers | 63 % | 100 % |
| Confirmed or Likely that really were drainers | 49 % | 96 % |
| Real drainers kept at Confirmed or Likely | 86 of 86 | 86 of 86 |

The thresholds were tuned on that same sample, so these figures are optimistic. A fresh sample of 100 live addresses
(2026-12-12) confirmed it: Confirmed 90 % and Confirmed or Likely 73 % right. Most of the misses were the operator's
own wallets (kit self-tests, wash loops, key rotation, gas sent to a second wallet of the same person), so the policy
now also checks who funded a "victim" (`drainerwatch/sameparty.py`): on that sample Confirmed 97 % and Confirmed or
Likely 89 % right, 62 of 63 real drainers kept. Those rules were written with that sample in view, so a third sample
is due before trusting these figures.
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
   On Ethereum a fast lane (`lane.py`) runs first, with its own cursor: in every block, only the transactions sent
   straight to a stablecoin contract or to Permit2, and those of addresses already rated Confirmed or Likely, go
   through the same detectors. It costs about a twelfth of the full scan per block, so a direct `transferFrom` theft
   of USDT or USDC is seen even while the full scan is behind. Thefts made through a contract nobody has rated yet
   stay with the full scan.
2. **Detect.** Detectors match transfer and approval patterns, decode bait and permit calldata and fingerprint contract
   bytecode against known kits. A rule that fires stores its transaction.
3. **Rate.** The code classifier and the rating policy turn the evidence into Confirmed, Likely, Suspicious or address
   poisoning.
4. **Domains.** Public phishing blocklists are diffed every 6 hours. With a urlscan.io key, the kit files of known phishing pages
   are searched on urlscan by their hash, and other sites serving the same kit are added as "found by us" (see below). Domains are
   resolved over public DNS-over-HTTPS (Cloudflare, Google as fallback) with ASNs from Team Cymru; urlscan's latest scan gives the
   hosting, and addresses on that page are matched against the ones already tracked. Live domains are saved at the Wayback Machine,
   ours first. The phishing sites themselves are never contacted. The Domains tab has a search box over the published rows and a
   button that searches every domain we keep (`domains-index.txt`, fetched only on request) by name, IP, ASN, cluster, kit-file
   sha256 or projectId. Kit-file hashes, projectIds and the hosts kit pages contact are published as indicators: blocks on the
   Domains tab and machine-readable `kit-iocs.csv` / `kit-iocs.json` next to `data.json`.
   With the key, alive finds whose newest urlscan scan is older than a week are also submitted to urlscan (a few per run,
   visibility `unlisted`, tag `drainer-watch`): urlscan visits the page, and the fresh capture becomes the domain's scan
   (`urlscan.fresh: true` in `data.json`). Unlisted scans stay out of urlscan's public search, but their result page opens by link.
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

* Ratings are leads for investigation. Payout roles (operator, affiliate: the smaller / larger share of each split) and probable deposit addresses are inferred.
* TRON payout wallets that are per-user deposit addresses at a custodial service (every withdrawal swept to one large service wallet) are marked `custodial_deposit`, energy-rental payment addresses `energy_payment`. Both stay subjects with their tier: a request to the service identifies the account. Services are named only from the project's own labels.
* No traces: internal transactions and contracts created by factories are mostly invisible, so drains of native coins
  are under-counted.
* Public RPC has gaps. When a chain falls far behind, the scanner jumps to the head and keeps the skipped blocks as gaps. Each run backfills the newest
  gaps with its leftover time (Base, whose head scan needs the whole run, has a parallel gap-fill job instead). Blocks the public node no longer has (about 14 h of BSC history) are marked lost, and both
  numbers are shown in the top bar.
* Tokens without a price count as zero. Balances and allowances are snapshots with the time they were checked.
* Phishing domains come from public blocklists (ScamSniffer, MetaMask) and urlscan.io, and are tied to an address only when
  that address appears on the page urlscan saw; many kits load it from a server, so links are sparse and a domain never changes a
  rating. IPs and ASNs come from public DNS and Team Cymru, with history; a Cloudflare address means the real host is hidden behind
  the proxy, and a domain on a free host (pages.dev, github.io, ...) resolves to the platform, not the operator. The people who run the phishing sites, and who they are, are out of scope. A deployer is never guessed.
* Kit pivot ("found by us"): a file of at least 4 KB that a known phishing page loaded (not from a public CDN) is searched on
  urlscan by sha256. It counts as a kit only with at most 3000 hits, at least 2 blocklisted sites and at least 0.2 of its sites
  blocklisted; then the other sites that served it are added, except sites whose registered domain is over a year old. Only
  urlscan.io is asked. Domains sharing a kit file or a WalletConnect projectId are grouped into clusters. A found domain is a lead,
  not a verdict, and never changes a rating.
* Research seeds ("found by us"): a seed list from the project's own investigations (`drainerwatch/data/research_iocs.json`): domains,
  kit backend hosts, WalletConnect projectIds and backend IPs, each with a neutral campaign label and a confidence (confirmed / likely).
  Technical indicators only: no personal data. The domains are listed on every run, searched on urlscan first (also when they no longer
  resolve: old scans hold their kit files) and archived first; the IPs are looked up weekly in OTX passive DNS. Never delisted.
* Brand watch (`drainerwatch/data/brand_watch.json`): sites that impersonate a watched AML / compliance brand (AMLBot first). A page that
  serves the official brand favicon on a non-official host, or whose title and domain name both carry the brand, is added as found by us
  with its campaign label ("AMLBot lookalike"); a single weak signal is stored as evidence only. Registered domains over a year old are
  not added (unless a favicon page scanned in the last 30 days). The favicon is a brand-impersonation signal, never an operator link.
* Priority: domains we found are resolved, read on urlscan and archived before feed domains. Feed domains are searched on urlscan only
  while they resolve, and archived only when they resolved in the last day and were listed in the last 3 days (most are dead by then).
* Wayback capture: `https://<domain>/` is sent to Save Page Now, to web.archive.org only; archive.org fetches the page, our runner never
  does. With the optional secrets `IA_ACCESS_KEY` and `IA_SECRET_KEY` the SPN2 API is used (6 paced submits per run, jobs checked on the
  next run); without them the anonymous endpoint, 3 per run. A 429 or 520-523 answer pauses the pass for an hour; a failed capture is
  retried after 6 hours, 3 tries at most; a site that blocks archive.org is tried once more after a day. Snapshot addresses are
  shown as text to copy, never as links: an archived drainer page replays its JavaScript in the visitor's browser and could still
  ask to connect a wallet.
* No domain is ever deleted: delisted domains keep their history and stay searchable in the full list.
* Other sources, each optional (a missing key only skips it; secrets `OTX_API_KEY`, `ABUSECH_AUTH_KEY`, `CHAINABUSE_API_KEY`):
  * **AlienVault OTX**: crypto-phishing pulses add domains; PhishDestroy's broad live list only marks domains we already have
    (most of it is not crypto). Alive domains get their OTX pulse names. Passive DNS: when a non-CDN server of a live phishing
    domain hosted at most 50 names and another of them is already listed, the names it served in the last 30 days are added as
    found by us (first test: 20 exchange / bridge lookalikes on one server).
  * **abuse.ch ThreatFox**: IOCs tagged as drainers or crypto phishing (domains, URLs, ip:port, file hashes), hourly. It has
    almost no drainer data today; mostly file hashes.
  * **Chainabuse**: phishing reports with their domains and addresses. A standard key allows 10 calls a month, so it is read
    about every 3 days. A reported address that is already a case links the domain to that case as context. Data from Chainabuse.
  * **PhishDestroy** (keyless public API, MIT-licensed data): its curated list as a source with real listing dates, delta updates,
    brand campaigns, its record of our own finds, and same-actor domains of our confirmed seeds. **Registrant groups**: domains
    grouped by a salted hash of the registrant e-mail (the e-mail itself is never stored or published); a small group that holds a
    confirmed seed adds its other domains as found by us.
  Shown as "Also reported" on each domain and in the source status note; hashes and ip:port go to `kit-iocs.csv`. None of it
  changes a rating.

## Run it yourself

```bash
pip install requests pycryptodome publicsuffixlist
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

* `URLSCAN_API_KEY`: urlscan.io key (the free plan is enough), sent to urlscan.io only: page text for address links and the kit
  pivot. Without it domains get keyless scan lookups only.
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

<details>
<summary><b>Private kit-file archive (local use only)</b></summary>

`kitarchive` keeps a private copy of the kit files listed in `kit-iocs.json` (or in a local database with `--db`). It is never run
in CI and its output is never published. Each file is fetched from urlscan.io with your `URLSCAN_API_KEY`, its sha256 is checked,
and the bytes go straight into a password-protected archive (password `infected`; AES-256 when `pyzipper` is installed, else
ZipCrypto). No kit file is ever written to disk in the clear. Every run adds one write-once `kits-<UTC time>Z.kitzip` (7-Zip opens it)
and updates `kit-manifest.json` / `kit-manifest.csv` (sha256, size, mime, path, first / last seen, cluster, sample domains defanged,
urlscan uuid, archive). Files already in the manifest are skipped; misses are retried after a week. The folder must be outside the
repository (`--force` overrides); the archive patterns are in `.gitignore`.

```bash
python -m drainerwatch kitarchive --out D:\kit-archive --env-file keys.env --limit 50
python -m drainerwatch kitarchive --out D:\kit-archive --since 2026-12-01 --timestamp   # RFC 3161 stamp of a manifest copy
openssl ts -verify -data manifests\kit-manifest-<time>Z.json -in manifests\kit-manifest-<time>Z.json.tsr -CAfile cacert.pem -untrusted tsa.crt
```

`cacert.pem` and `tsa.crt` come from <https://freetsa.org/files/>. Daily on Windows (Task Scheduler, 06:30):

```bat
schtasks /Create /SC DAILY /ST 06:30 /TN "drainerwatch-kitarchive" /TR "cmd /c cd /d C:\path\to\drainer-watch && python -m drainerwatch kitarchive --out D:\kit-archive --env-file C:\path\to\keys.env --timestamp >> D:\kit-archive\run.log 2>&1"
un.log 2>&1"
```

</details>

**On GitHub:** fork, add the `ETHERSCAN_API_KEYS` secret (and optionally the TronGrid, RPC and Telegram ones), enable
Actions and Pages with source "GitHub Actions". `watch.yml` scans each chain in parallel, merges the results and
dispatches its own next run; the cron is only a fallback heartbeat. `pages.yml` builds and publishes the dashboard.

## License

[MIT](LICENSE)
