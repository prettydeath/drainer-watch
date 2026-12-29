"""SQLite storage."""
import json
import sqlite3

from .constants import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS contracts (
    chain TEXT NOT NULL, address TEXT NOT NULL, tier TEXT, score INTEGER, source TEXT, family TEXT,
    labels TEXT, first_seen TEXT, last_seen TEXT, victims INTEGER DEFAULT 0, drains INTEGER DEFAULT 0,
    usd REAL DEFAULT 0, code_hash TEXT, code_size INTEGER, is_contract INTEGER, verified INTEGER, cluster TEXT,
    PRIMARY KEY (chain, address)
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT, chain TEXT NOT NULL, address TEXT NOT NULL, type TEXT NOT NULL,
    tx TEXT NOT NULL, block INTEGER, ts INTEGER, detail TEXT,
    UNIQUE (chain, address, type, tx)
);
CREATE INDEX IF NOT EXISTS ix_ev_addr ON evidence(chain, address);
CREATE INDEX IF NOT EXISTS ix_ev_type_ts ON evidence(type, ts);
CREATE TABLE IF NOT EXISTS drains (
    chain TEXT NOT NULL, tx TEXT NOT NULL, log_index INTEGER NOT NULL, ts INTEGER, victim TEXT, drainer TEXT,
    token TEXT, symbol TEXT, decimals INTEGER, amount TEXT, usd REAL, recipient TEXT,
    UNIQUE (chain, tx, log_index)
);
CREATE INDEX IF NOT EXISTS ix_drains_ts ON drains(ts);
CREATE INDEX IF NOT EXISTS ix_drains_drainer ON drains(chain, drainer);
CREATE TABLE IF NOT EXISTS payouts (
    chain TEXT NOT NULL, drainer TEXT NOT NULL, wallet TEXT NOT NULL, role TEXT, share REAL, txs INTEGER DEFAULT 0,
    PRIMARY KEY (chain, drainer, wallet)
);
CREATE INDEX IF NOT EXISTS ix_payouts_wallet ON payouts(chain, wallet);
-- payout wallet shape (payclass.py): kind custodial_deposit | energy_payment | none; sink = where its withdrawals go;
-- service = our own label of the sink (labels table), never a third-party attribution
CREATE TABLE IF NOT EXISTS payout_class (
    chain TEXT NOT NULL, address TEXT NOT NULL, kind TEXT NOT NULL, sink TEXT, service TEXT, detail TEXT, checked_at INTEGER,
    PRIMARY KEY (chain, address)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS approvals (
    chain TEXT NOT NULL, owner TEXT NOT NULL, spender TEXT NOT NULL, token TEXT, tx TEXT NOT NULL, block INTEGER,
    ts INTEGER, UNIQUE (chain, owner, spender, token, tx)
);
CREATE INDEX IF NOT EXISTS ix_appr_owner ON approvals(chain, owner);
CREATE INDEX IF NOT EXISTS ix_appr_spender ON approvals(chain, spender);
CREATE TABLE IF NOT EXISTS self_pulls (      -- D8 pulls into a not yet flagged spender itself (scan.self_pull_multi)
    chain TEXT NOT NULL, tx TEXT NOT NULL, log_index INTEGER NOT NULL, block INTEGER, spender TEXT NOT NULL,
    victim TEXT NOT NULL, token TEXT NOT NULL, value TEXT, via TEXT, at INTEGER,
    PRIMARY KEY (chain, tx, log_index)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_selfpull_spender ON self_pulls(chain, spender);
CREATE TABLE IF NOT EXISTS tokens (chain TEXT NOT NULL, address TEXT NOT NULL, symbol TEXT, decimals INTEGER,
    PRIMARY KEY (chain, address));
CREATE TABLE IF NOT EXISTS codes (
    chain TEXT NOT NULL, address TEXT NOT NULL, code_hash TEXT, size INTEGER, skeleton TEXT, selectors TEXT,
    PRIMARY KEY (chain, address)
);
CREATE TABLE IF NOT EXISTS seeds (
    address TEXT NOT NULL, chain TEXT, label TEXT, source TEXT, added TEXT, UNIQUE (address, chain)
);
CREATE TABLE IF NOT EXISTS verified_cache (       -- Etherscan getsourcecode (ETH); proxies resolved to the implementation
    chain TEXT NOT NULL, address TEXT NOT NULL, verified INTEGER, name TEXT, proxy INTEGER, impl TEXT,
    impl_verified INTEGER, impl_name TEXT, checked_at INTEGER, PRIMARY KEY (chain, address)
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);

-- deployer / VASP section
CREATE TABLE IF NOT EXISTS labels (
    chain TEXT NOT NULL, address TEXT NOT NULL, entity TEXT, label TEXT, category TEXT,
    PRIMARY KEY (chain, address)
);
CREATE TABLE IF NOT EXISTS creations (            -- top-level creations seen in the ETH full-block pass (flagged only)
    chain TEXT NOT NULL, address TEXT NOT NULL, deployer TEXT, tx TEXT, block INTEGER, ts INTEGER,
    PRIMARY KEY (chain, address)
);
CREATE TABLE IF NOT EXISTS contract_deployer (
    chain TEXT NOT NULL, address TEXT NOT NULL, deployer TEXT, tx TEXT, via TEXT, factory TEXT, resolved_at INTEGER, block INTEGER,
    PRIMARY KEY (chain, address)
);
CREATE TABLE IF NOT EXISTS deployer_info (
    chain TEXT NOT NULL, address TEXT NOT NULL, funder TEXT, funder_tx TEXT, funder_ts INTEGER, resolved_at INTEGER,
    PRIMARY KEY (chain, address)
);
CREATE TABLE IF NOT EXISTS vasp_links (
    chain TEXT NOT NULL, subject TEXT NOT NULL, subject_role TEXT, counterparty TEXT NOT NULL, kind TEXT NOT NULL,
    entity TEXT, category TEXT, tx TEXT NOT NULL, tx_in TEXT, ts INTEGER, amount TEXT, symbol TEXT, usd REAL,
    confidence TEXT, UNIQUE (chain, subject, counterparty, kind, tx)
);
CREATE TABLE IF NOT EXISTS flows (                -- subject -> X transfers awaiting a forward-to-exchange within 72 h
    chain TEXT NOT NULL, subject TEXT NOT NULL, role TEXT, x TEXT NOT NULL, tx TEXT NOT NULL, block INTEGER,
    ts INTEGER, token TEXT, amount TEXT, usd REAL, UNIQUE (chain, subject, x, tx)
);
CREATE INDEX IF NOT EXISTS ix_flows_x ON flows(chain, x);
-- TRON: contract info cache (getcontractinfo: runtime analysis + origin = creator) and recent small TRX fundings (T-4)
CREATE TABLE IF NOT EXISTS tron_contracts (
    address TEXT PRIMARY KEY, is_contract INTEGER, size INTEGER, kit TEXT, puller INTEGER, origin TEXT, name TEXT,
    selectors TEXT, checked_at INTEGER
);
CREATE TABLE IF NOT EXISTS tron_fund (
    funder TEXT NOT NULL, recipient TEXT NOT NULL, amount INTEGER, tx TEXT NOT NULL, ts INTEGER, block INTEGER,
    UNIQUE (tx)
);
CREATE INDEX IF NOT EXISTS ix_tron_fund_rcpt ON tron_fund(recipient, ts);
-- phishing domains (domains.py): public blocklists; first_seen NULL = already listed when the feed was first read (baseline)
CREATE TABLE IF NOT EXISTS domains (
    domain TEXT PRIMARY KEY, sources INTEGER NOT NULL, first_seen INTEGER, last_seen INTEGER, listed INTEGER NOT NULL DEFAULT 1
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_domains_first ON domains(first_seen) WHERE first_seen IS NOT NULL;
CREATE TABLE IF NOT EXISTS domain_scans (         -- latest public urlscan.io scan of a domain (uuid NULL = none found)
    domain TEXT PRIMARY KEY, checked_at INTEGER, tries INTEGER DEFAULT 1, uuid TEXT, scanned_at INTEGER, ip TEXT, asn TEXT,
    asnname TEXT, country TEXT, title TEXT, url TEXT, other_addrs INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domain_links (         -- addresses on the scanned page that are already in our data
    domain TEXT NOT NULL, chain TEXT NOT NULL, address TEXT NOT NULL, role TEXT, src TEXT, PRIMARY KEY (domain, chain, address)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_dlinks_addr ON domain_links(chain, address);
CREATE TABLE IF NOT EXISTS domain_dns (          -- latest public DNS resolution of a domain (DoH); status ok|nxdomain|noanswer|error
    domain TEXT PRIMARY KEY, resolved_at INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL, cname TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domain_ips (          -- every IP a domain resolved to; last_seen = latest resolve that still returned it
    domain TEXT NOT NULL, ip TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (domain, ip)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_dips_ip ON domain_ips(ip);
CREATE TABLE IF NOT EXISTS ip_asn (              -- Team Cymru origin lookup per IP (asn NULL = unrouted); re-checked after ASN_RECHECK_SEC
    ip TEXT PRIMARY KEY, asn TEXT, prefix TEXT, cc TEXT, asname TEXT, checked_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS asn_names (           -- Team Cymru AS name per ASN
    asn TEXT PRIMARY KEY, name TEXT, cc TEXT, checked_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domain_archive (      -- Wayback Machine capture of a listed domain (wayback.py); status archived|pending|error|exists
    domain TEXT PRIMARY KEY, tries INTEGER NOT NULL DEFAULT 0, checked_at INTEGER NOT NULL, status TEXT NOT NULL, job_id TEXT,
    snapshot_ts TEXT, snapshot_url TEXT, note TEXT
) WITHOUT ROWID;
-- kit pivot (pivot.py): files of known phishing pages -> urlscan hash search -> more domains; clusters by kit file / projectId
CREATE TABLE IF NOT EXISTS scan_harvest (        -- one result-JSON read per urlscan scan; status ok|gone|error
    uuid TEXT PRIMARY KEY, domain TEXT NOT NULL, harvested_at INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL,
    resources INTEGER, scanned_at INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scan_resources (      -- JS / HTML / wasm / JSON files a scanned page loaded (sha256 from urlscan)
    uuid TEXT NOT NULL, domain TEXT NOT NULL, hash TEXT NOT NULL, url_host TEXT, same_origin INTEGER, size INTEGER, mime TEXT,
    candidate INTEGER NOT NULL DEFAULT 0, path TEXT, PRIMARY KEY (uuid, hash)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_sres_hash ON scan_resources(hash);
CREATE INDEX IF NOT EXISTS ix_sres_domain ON scan_resources(domain);
CREATE TABLE IF NOT EXISTS kit_hashes (          -- status pending|qualified|rejected|single; total = urlscan hits, listed = blocklisted result domains
    hash TEXT PRIMARY KEY, status TEXT NOT NULL, total INTEGER, distinct_n INTEGER, listed INTEGER, aged INTEGER, reason TEXT,
    searched_at INTEGER, tries INTEGER NOT NULL DEFAULT 0, first_domain TEXT, size INTEGER, mime TEXT, added_at INTEGER,
    body_checked_at INTEGER, project_ids TEXT, path TEXT, first_seen INTEGER, last_seen INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scan_hosts (          -- third-party hosts a harvested page contacted (not same-origin, not a CDN / library host)
    uuid TEXT NOT NULL, domain TEXT NOT NULL, host TEXT NOT NULL, scanned_at INTEGER, PRIMARY KEY (uuid, host)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_shosts_host ON scan_hosts(host);
CREATE TABLE IF NOT EXISTS kit_hosts (           -- per kit file: third-party hosts its pages contacted (likely drainer backends); pages = scans
    hash TEXT NOT NULL, host TEXT NOT NULL, pages INTEGER NOT NULL DEFAULT 0, first_seen INTEGER, last_seen INTEGER,
    PRIMARY KEY (hash, host)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domain_pivots (       -- how a domain was reached: via kit_hash (value = sha256) or project_id
    domain TEXT NOT NULL, via TEXT NOT NULL, value TEXT NOT NULL, seed_domain TEXT, uuid TEXT, seen_at INTEGER,
    PRIMARY KEY (domain, via, value)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_dpiv_value ON domain_pivots(value);
CREATE TABLE IF NOT EXISTS domain_projectids (   -- WalletConnect / Reown projectId seen for a domain; source url|dom|kit_js
    domain TEXT NOT NULL, project_id TEXT NOT NULL, source TEXT NOT NULL, seen_at INTEGER, first_seen INTEGER,
    PRIMARY KEY (domain, project_id, source)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_dpid_pid ON domain_projectids(project_id);
-- other intel sources (intel_*.py): never deleted from
CREATE TABLE IF NOT EXISTS intel_domains (       -- a domain as listed by an intel source: ref = OTX pulse id / ThreatFox IOC id / Chainabuse report id
    domain TEXT NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, name TEXT, first_seen INTEGER, last_seen INTEGER,
    PRIMARY KEY (domain, source, ref)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_idom_ref ON intel_domains(source, ref);
CREATE TABLE IF NOT EXISTS intel_iocs (          -- IOCs of intel sources: type domain|url|sha256|md5|ip_port; name = malware / pulse name
    source TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, ref TEXT, name TEXT, tags TEXT, confidence INTEGER, reporter TEXT,
    first_seen INTEGER, last_seen INTEGER, PRIMARY KEY (source, type, value)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS otx_domain_info (     -- OTX indicator lookup of a published domain: pulse count + top 3 pulses (JSON)
    domain TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, status TEXT NOT NULL, pulses INTEGER, top TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS otx_pdns_ips (        -- OTX passive-DNS lookup of an IP; status ok|shared|no_other|error
    ip TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, status TEXT NOT NULL, hostnames INTEGER, added INTEGER, seed_domain TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS chainabuse_reports (  -- Chainabuse report (public API); created = report time
    id TEXT PRIMARY KEY, created INTEGER, category TEXT, checked INTEGER, trusted INTEGER, fetched_at INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS chainabuse_addrs (    -- (domain, chain, address) pairs of a report; '' when absent
    report_id TEXT NOT NULL, domain TEXT NOT NULL, chain TEXT NOT NULL, address TEXT NOT NULL, PRIMARY KEY (report_id, domain, chain, address)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_caddr_dom ON chainabuse_addrs(domain);
-- the project's own research seeds (research.py; loaded from data/research_iocs.json, content signature in meta)
CREATE TABLE IF NOT EXISTS research_domains (
    domain TEXT PRIMARY KEY, campaign TEXT NOT NULL, role TEXT, confidence TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS research_ips (ip TEXT PRIMARY KEY, campaign TEXT NOT NULL, role TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS research_pids (id TEXT PRIMARY KEY, campaign TEXT NOT NULL) WITHOUT ROWID;
-- brand watch (brandwatch.py): one row per (host, brand, signal) seen on urlscan, and the decision per (host, brand)
CREATE TABLE IF NOT EXISTS brand_evidence (
    domain TEXT NOT NULL, brand TEXT NOT NULL, signal TEXT NOT NULL, uuid TEXT, scanned_at INTEGER, title TEXT, apex_age INTEGER,
    seen_at INTEGER, PRIMARY KEY (domain, brand, signal)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS brand_hosts (          -- decision added | listed (already known) | evidence | aged
    domain TEXT NOT NULL, brand TEXT NOT NULL, decision TEXT NOT NULL, via TEXT, seen_at INTEGER, PRIMARY KEY (domain, brand)
) WITHOUT ROWID;
-- PhishDestroy (intel_phishdestroy.py): /v1/intel of our own finds, /v1/check/bulk of them, /v1/similar seeds already searched
CREATE TABLE IF NOT EXISTS pd_intel (
    domain TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, found INTEGER NOT NULL, brand TEXT, drainer TEXT, kit TEXT, scam TEXT, vt INTEGER,
    vt_vendors INTEGER, gsb INTEGER, bl_hits INTEGER, created TEXT, detected TEXT, status TEXT, favicon TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pd_check (            -- does PhishDestroy list a domain of ours (any of its lists)
    domain TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, threat INTEGER NOT NULL, severity TEXT, listed_in TEXT, since TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pd_similar_seeds (    -- status ok|unknown|error; found = same-actor rows seen, added = new domains taken
    domain TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, status TEXT NOT NULL, found INTEGER, added INTEGER
) WITHOUT ROWID;
-- registrant grouping (intel_registrant.py): grp = salted hash of the registrant e-mail (the e-mail itself is never stored or published)
CREATE TABLE IF NOT EXISTS registrant_domains (
    grp TEXT NOT NULL, domain TEXT NOT NULL, size INTEGER NOT NULL, PRIMARY KEY (grp, domain)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_regd_domain ON registrant_domains(domain);
CREATE TABLE IF NOT EXISTS registrant_pending (  -- candidate in no list: must resolve before it is taken; state pending|dead|added
    domain TEXT PRIMARY KEY, grp TEXT NOT NULL, seed TEXT NOT NULL, size INTEGER NOT NULL, state TEXT NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
    checked_at INTEGER
) WITHOUT ROWID;
-- RDAP (rdap.py): registrar / registry status of a domain; status ok|notfound|error; statuses = JSON list of the RDAP status values
CREATE TABLE IF NOT EXISTS domain_rdap (
    domain TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, status TEXT NOT NULL, statuses TEXT, registered INTEGER, tries INTEGER NOT NULL DEFAULT 1
) WITHOUT ROWID;
-- fresh urlscan captures (urlscan_submit.py): our own unlisted submissions; status pending|ready|gone|rejected|error
-- (rejected = urlscan refused the submit, uuid NULL); scanned_at = urlscan task time of a ready scan
CREATE TABLE IF NOT EXISTS urlscan_submits (
    id INTEGER PRIMARY KEY, domain TEXT NOT NULL, uuid TEXT UNIQUE, submitted_at INTEGER NOT NULL, status TEXT NOT NULL,
    checked_at INTEGER, tries INTEGER NOT NULL DEFAULT 0, scanned_at INTEGER, note TEXT
);
CREATE INDEX IF NOT EXISTS ix_usub_domain ON urlscan_submits(domain, submitted_at);
CREATE INDEX IF NOT EXISTS ix_usub_status ON urlscan_submits(status, submitted_at);
CREATE TABLE IF NOT EXISTS alerted (chain TEXT NOT NULL, address TEXT NOT NULL, tier TEXT, sent_at INTEGER,
    PRIMARY KEY (chain, address));
"""


def connect(path=None):
    p = path or DB_PATH
    if str(p) != ":memory:":
        p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=DELETE")   # single-file db: it is published as-is
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    for ddl in ("ALTER TABLE contract_deployer ADD COLUMN block INTEGER",   # migrations for older databases
                "ALTER TABLE contracts ADD COLUMN cluster TEXT",
                "ALTER TABLE contracts ADD COLUMN contract_name TEXT",
                "ALTER TABLE contracts ADD COLUMN category TEXT",          # 'poisoning' (policy.py) or NULL
                "ALTER TABLE contracts ADD COLUMN code_class TEXT",        # codeclass.classify()
                "ALTER TABLE tron_contracts ADD COLUMN abi TEXT",          # ABI function names (getcontract)
                "ALTER TABLE scan_resources ADD COLUMN path TEXT",         # kit IOCs: path part of the file URL (no host)
                "ALTER TABLE scan_harvest ADD COLUMN scanned_at INTEGER",  # urlscan scan time of the harvested scan
                "ALTER TABLE kit_hashes ADD COLUMN path TEXT",
                "ALTER TABLE kit_hashes ADD COLUMN first_seen INTEGER",    # oldest / newest urlscan scan time seen with the file
                "ALTER TABLE kit_hashes ADD COLUMN last_seen INTEGER",
                "ALTER TABLE domain_projectids ADD COLUMN first_seen INTEGER",
                "ALTER TABLE domain_dns ADD COLUMN nx_checks INTEGER",       # consecutive nxdomain / noanswer answers (NULL = not counted yet)
                "ALTER TABLE domain_dns ADD COLUMN nx_since INTEGER",        # time of the first of them
                "ALTER TABLE scan_harvest ADD COLUMN malicious INTEGER",     # urlscan verdicts.overall.malicious of the harvested scan (0|1)
                "ALTER TABLE scan_harvest ADD COLUMN vscore INTEGER",        # urlscan verdicts.overall.score
                "ALTER TABLE scan_harvest ADD COLUMN web3 INTEGER",          # the scan has requests to a wallet-connect host (0|1)
                "ALTER TABLE domain_links ADD COLUMN src TEXT",            # NULL = address on the urlscan page; 'chainabuse' = in a report
                "ALTER TABLE payouts ADD COLUMN affiliate_txs INTEGER DEFAULT 0",   # splits in which the wallet took the larger share
                "ALTER TABLE payouts ADD COLUMN operator_txs INTEGER DEFAULT 0"):   # ... the smaller share
        try:
            conn.execute(ddl)
        except sqlite3.OperationalError:
            pass
    repair_payout_roles(conn)
    conn.commit()
    return conn


# split recipients: affiliate = larger share of one split, operator = the smaller one(s); split = a split payout whose
# side is not known (rows written before roles were kept per split, with no split evidence left and a mixed share)
SPLIT_ROLES = ("affiliate", "operator", "split")
PULL_RECIPIENT_EVIDENCE = ("kit_pull", "eoa_spender_pull", "tron_eoa_pull", "tron_contract_pull")
_SPLIT_FROM_SHARE = (0.6, 0.4)     # every split detector gives the larger share >= 0.60, so the others are <= 0.40


def repair_payout_roles(conn):
    """One-off (meta payout_roles_v2). Until 2026-12-02 update_payouts re-ranked every affiliate / operator row of a
    drainer together (only the largest share stayed affiliate), so most per-split affiliates were stored as operators.
    Roles are re-derived per row: (1) from the stored split evidence (split_pull / split_xtx recipients carry the role of
    their own split): majority role, counters affiliate_txs / operator_txs; (2) without such evidence (retention pruned
    it) from the stored share, which is the mean over the wallet's splits: >= 0.60 only ever the larger share
    (affiliate), <= 0.40 only ever the smaller (operator); (3) anything else is marked `split` (side unknown), never
    guessed. Also removes the double count of a pull leg that a split then recorded again (kit pull + split of one tx).
    Returns the number of rows whose role changed."""
    if meta_get(conn, "payout_roles_v2"):
        return 0
    from collections import defaultdict
    rows = conn.execute("SELECT chain,drainer,wallet,role,share,txs FROM payouts WHERE role IN ('affiliate','operator')").fetchall()
    if not rows:
        meta_set(conn, "payout_roles_v2", "1")
        return 0
    obs = defaultdict(lambda: [0, 0])           # (chain, drainer, wallet) -> [affiliate splits, operator splits]
    split_txs = defaultdict(set)                # (chain, drainer, wallet) -> txs of its splits
    for r in conn.execute("SELECT chain,address,tx,detail FROM evidence WHERE type IN ('split_pull','split_xtx')"):
        try:
            d = json.loads(r["detail"] or "{}")
        except ValueError:
            continue
        if d.get("spoof"):
            continue                            # spoofed token: payouts were never written for it
        txs = set(d.get("txs") or [r["tx"]])
        for x in d.get("recipients") or []:
            k = (r["chain"], r["address"], x.get("wallet"))
            if x.get("role") == "affiliate":
                obs[k][0] += 1
            elif x.get("role") == "operator":
                obs[k][1] += 1
            split_txs[k] |= txs
    dup = defaultdict(int)                      # pull legs counted twice (as collector, then again by the split)
    if split_txs:
        for r in conn.execute("SELECT chain,address,tx,detail FROM evidence WHERE type IN (%s)"
                              % ",".join("?" * len(PULL_RECIPIENT_EVIDENCE)), PULL_RECIPIENT_EVIDENCE):
            try:
                w = json.loads(r["detail"] or "{}").get("recipient")
            except ValueError:
                continue
            k = (r["chain"], r["address"], w)
            if w and r["tx"] in split_txs.get(k, ()):
                dup[k] += 1
    changed = 0
    for r in rows:
        k = (r["chain"], r["drainer"], r["wallet"])
        a, o = obs.get(k, (0, 0))
        if a or o:
            role = "affiliate" if a > o else "operator" if o > a else ("affiliate" if (r["share"] or 0) >= 0.5 else "operator")
        else:
            s = r["share"]
            if s is not None and s >= _SPLIT_FROM_SHARE[0] - 1e-9:
                role, a = "affiliate", 1
            elif s is not None and s <= _SPLIT_FROM_SHARE[1] + 1e-9:
                role, o = "operator", 1
            else:
                role = "split"
        txs = max(1, (r["txs"] or 0) - dup.get(k, 0), a + o)
        changed += role != r["role"]
        conn.execute("UPDATE payouts SET role=?, affiliate_txs=?, operator_txs=?, txs=? WHERE chain=? AND drainer=? AND wallet=?",
                     (role, a, o, txs, *k))
    meta_set(conn, "payout_roles_v2", str(changed))
    return changed


def meta_get(conn, k, default=None):
    r = conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return r["v"] if r else default


def meta_set(conn, k, v):
    conn.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


def add_evidence(conn, chain, address, type_, tx, block, ts, detail):
    """Insert-or-ignore. Returns True if new."""
    cur = conn.execute("INSERT OR IGNORE INTO evidence(chain,address,type,tx,block,ts,detail) VALUES(?,?,?,?,?,?,?)",
                       (chain, address, type_, tx, block, ts, json.dumps(detail, ensure_ascii=False, sort_keys=True)))
    return cur.rowcount > 0


