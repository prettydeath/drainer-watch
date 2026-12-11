"""Deployer + VASP links.

Labels come from the public wallet-attribution dataset. Everything here is passive: transfers already scanned, the
local db and best-effort Etherscan V2 calls. A deployer is never guessed: unresolved stays NULL / via='unknown'."""
import csv
import json
import io
import logging
import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

from .constants import (ALLOWLIST, CHAINS, ETHERSCAN_V2, EVM_CHAINS, LABELS_REFRESH_SEC, STABLES, SWEEP_WINDOW,
                        TOPIC_TRANSFER, VASP_CATEGORIES, WA_LOCAL_DEFAULT, WA_RAW, WRAPPED_NATIVE, ZERO)
from .db import meta_get, meta_set
from .tokens import fmt_amount
from .util import HttpError, env, http_json, http_text, iso, key_pool, looks_rate_limited, norm_addr, now_ts, redact

EVM_SQL = ",".join(f"'{c}'" for c in EVM_CHAINS)     # Etherscan / eth_getCode enrichment: EVM chains only
log = logging.getLogger("drainerwatch.enrich")

MAX_DEPLOYER_LOOKUPS = 50
MAX_BLOCK_SEARCH = 10          # keyless archive fallback, per chain per run
MAX_FLOWS_PER_CHUNK = 300


# ---------- labels ----------
def _wa_text(chain):
    name = CHAINS[chain]["wa"]
    local = os.environ.get("WA_DATA_DIR")
    if local and (Path(local) / f"{name}.csv").exists():
        return (Path(local) / f"{name}.csv").read_text(encoding="utf-8", errors="replace")
    try:
        return http_text(WA_RAW.format(name=name), timeout=120)
    except HttpError as e:
        fb = Path(WA_LOCAL_DEFAULT) / f"{name}.csv"
        if fb.exists():
            log.warning("labels %s: remote failed (%s); using local %s", chain, e, fb)
            return fb.read_text(encoding="utf-8", errors="replace")
        raise


def parse_labels(text, chain):
    rows = []
    for r in csv.DictReader(io.StringIO(text)):
        a = norm_addr(r.get("address"), chain if chain == "tron" else "evm")
        cat = (r.get("category") or "").strip().lower()
        if not a or not cat:
            continue
        entity = (r.get("entity") or r.get("label") or "").strip()
        rows.append((chain, a, entity, (r.get("label") or "").strip(), cat))
    return rows


def refresh_labels(conn, chains=None, force=False):
    """Reload labels at most once per 24 h per chain. Failure keeps the previous labels."""
    now = now_ts()
    for chain in chains or CHAINS:
        if not force and now - int(meta_get(conn, f"labels_at:{chain}", "0") or 0) < LABELS_REFRESH_SEC:
            continue
        try:
            rows = parse_labels(_wa_text(chain), chain)
        except Exception as e:  # noqa: BLE001
            log.warning("labels %s: refresh failed: %s", chain, redact(e))
            continue
        conn.execute("DELETE FROM labels WHERE chain=?", (chain,))
        conn.executemany("INSERT OR REPLACE INTO labels(chain,address,entity,label,category) VALUES(?,?,?,?,?)", rows)
        meta_set(conn, f"labels_at:{chain}", now)
        conn.commit()
        log.info("labels %s: %d rows", chain, len(rows))


def load_labels(conn):
    return {(r["chain"], r["address"]): (r["entity"], r["category"], r["label"])
            for r in conn.execute("SELECT chain,address,entity,label,category FROM labels")}


def vasp_label(labels, chain, addr):
    """(entity, category) if addr is a VASP-class label, else None."""
    lb = labels.get((chain, addr))
    if lb and lb[1] in VASP_CATEGORIES:
        return lb[0], lb[1]
    return None


# ---------- subjects ----------
def load_subjects(conn, chain):
    """addr -> role for T1/T2 drainers, their payout wallets and resolved deployers (drainer wins over payout over deployer)."""
    subj = {}
    for r in conn.execute("SELECT address FROM contracts WHERE chain=? AND tier IN ('T1','T2')", (chain,)):
        subj[r["address"]] = "drainer"
    for r in conn.execute("SELECT p.wallet FROM payouts p JOIN contracts c ON c.chain=p.chain AND c.address=p.drainer "
                          "WHERE p.chain=? AND c.tier IN ('T1','T2')", (chain,)):
        subj.setdefault(r["wallet"], "payout")
    for r in conn.execute("SELECT d.deployer FROM contract_deployer d JOIN contracts c ON c.chain=d.chain AND "
                          "c.address=d.address WHERE d.chain=? AND d.deployer IS NOT NULL AND c.tier IN ('T1','T2')",
                          (chain,)):
        subj.setdefault(r["deployer"], "deployer")
    return subj


def add_link(conn, chain, subject, role, counterparty, kind, entity, category, tx, ts, amount=None, symbol=None,
             usd=None, confidence="high", tx_in=None):
    cur = conn.execute(
        "INSERT OR IGNORE INTO vasp_links(chain,subject,subject_role,counterparty,kind,entity,category,tx,tx_in,ts,"
        "amount,symbol,usd,confidence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (chain, subject, role, counterparty, kind, entity, category, tx, tx_in, ts, amount, symbol, usd, confidence))
    return cur.rowcount > 0


def vasp_scan_chunk(ctx, transfers):
    """Direct links (subject -> labelled VASP wallet), candidate deposit addresses, and 72 h forward sweeps."""
    conn, chain, labels = ctx.conn, ctx.chain, ctx.labels
    ctx.subjects = load_subjects(conn, chain)
    subj = ctx.subjects
    if not subj and not conn.execute("SELECT 1 FROM flows WHERE chain=? LIMIT 1", (chain,)).fetchone():
        return
    pending = {}
    for r in conn.execute("SELECT subject,role,x,tx,block,ts FROM flows WHERE chain=?", (chain,)):
        pending.setdefault(r["x"], []).append(dict(r))
    hits_direct, new_flows, hits_sweep = [], [], []
    for t in transfers:
        v = vasp_label(labels, chain, t["to"]) if t["value"] > 0 else None
        if t["frm"] in subj and v:
            hits_direct.append((t, v))
        elif t["frm"] in subj and subj[t["frm"]] in ("drainer", "payout") and t["to"] != ZERO and t["value"] > 0 \
                and t["to"] not in subj and (chain, t["to"]) not in labels and not ctx.is_allowed(t["to"]) \
                and len(new_flows) < MAX_FLOWS_PER_CHUNK:
            new_flows.append(t)
        if v and t["frm"] in pending and t["frm"] not in subj:
            hits_sweep.append((t, v))
    if not (hits_direct or new_flows or hits_sweep):
        return
    blocks = {t["block"] for t, _ in hits_direct + hits_sweep} | {t["block"] for t in new_flows}
    ts = ctx.ts_of(sorted(blocks))
    ctx.tokens.ensure([t["token"] for t, _ in hits_direct + hits_sweep] + [t["token"] for t in new_flows])

    def fmt(t):
        sym, dec = ctx.tokens.get(t["token"])
        return fmt_amount(t["value"], dec), sym, ctx.prices.usd(chain, t["token"], t["value"], dec)

    for t, (ent, cat) in hits_direct:
        am, sym, usd = fmt(t)
        add_link(conn, chain, t["frm"], subj[t["frm"]], t["to"], "direct", ent, cat, t["tx"], ts.get(t["block"]), am,
                 sym, usd, "high")
        ctx.stats["links_direct"] += 1
    for t in new_flows:
        am, sym, usd = fmt(t)
        conn.execute("INSERT OR IGNORE INTO flows(chain,subject,role,x,tx,block,ts,token,amount,usd) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?)", (chain, t["frm"], subj[t["frm"]], t["to"], t["tx"], t["block"],
                                                    ts.get(t["block"]), t["token"], am, usd))
        pending.setdefault(t["to"], []).append(dict(subject=t["frm"], role=subj[t["frm"]], x=t["to"], tx=t["tx"],
                                                    block=t["block"], ts=ts.get(t["block"])))
    for t, (ent, cat) in hits_sweep:
        am, sym, usd = fmt(t)
        tts = ts.get(t["block"])
        for f in pending.get(t["frm"], []):
            if f["block"] <= t["block"] and f["tx"] != t["tx"] and (
                    tts is None or f["ts"] is None or 0 <= tts - f["ts"] <= SWEEP_WINDOW):
                add_link(conn, chain, f["subject"], f["role"], t["frm"], "deposit_sweep", ent, cat, t["tx"], tts, am,
                         sym, usd, "medium", tx_in=f["tx"])
                ctx.stats["links_sweep"] += 1
    conn.execute("DELETE FROM flows WHERE ts < ?", (now_ts() - 7 * 86400,))
    conn.commit()


def is_deposit_sweep(inflow_ts, outflow_ts, to_labelled, window=SWEEP_WINDOW):
    """Heuristic core: X received from a subject, then forwarded to an exchange-labelled wallet within 72 h."""
    return bool(to_labelled) and inflow_ts is not None and outflow_ts is not None and 0 <= outflow_ts - inflow_ts <= window


# ---------- Etherscan V2 (best effort) ----------
MAX_XCHAIN_CODES = 40


def cross_chain_check(conn, rpcs=None, cap=MAX_XCHAIN_CODES):
    """K14 / S6: for T1/T2 contracts, eth_getCode of the same address on the other configured chains (<= cap per run;
    a (chain, address) already in `codes` is not fetched again). Same opcode skeleton -> `cross_chain` evidence on both
    sides (detail: linked chain and its tier). Returns the number of links."""
    from . import bytecode
    from .db import add_evidence
    from .rpc import Rpc
    have = {(r["chain"], r["address"]) for r in conn.execute("SELECT chain,address FROM codes")}
    src = [r for r in conn.execute("SELECT c.chain,c.address,c.tier,k.skeleton FROM contracts c JOIN codes k ON "
                                   "k.chain=c.chain AND k.address=c.address WHERE c.tier IN ('T1','T2') AND "
                                   "k.skeleton IS NOT NULL AND k.size>=100") if r["chain"] in EVM_CHAINS]
    todo = defaultdict(list)
    n = 0
    for r in src:
        for ch in EVM_CHAINS:
            if ch != r["chain"] and (ch, r["address"]) not in have and n < cap:
                todo[ch].append(r)
                n += 1
    links, now = 0, now_ts()
    for ch, rows in todo.items():
        rpc = (rpcs or {}).get(ch) or Rpc(ch)
        try:
            codes = rpc.get_code_many([r["address"] for r in rows])
        except Exception as e:  # noqa: BLE001 - best effort
            log.warning("cross-chain check %s failed: %s", ch, redact(e))
            continue
        for r in rows:
            c = codes.get(r["address"])
            if c is None:
                continue
            info = bytecode.analyze(c)
            conn.execute("INSERT OR REPLACE INTO codes(chain,address,code_hash,size,skeleton,selectors) VALUES(?,?,?,?,?,?)",
                         (ch, r["address"], info["code_hash"], info["size"], info["skeleton"], json.dumps(info["selectors"])))
            if info["skeleton"] and info["skeleton"] == r["skeleton"]:
                add_evidence(conn, ch, r["address"], "cross_chain", f"xchain:{r['chain']}:{r['address']}", None, now,
                             dict(linked_chain=r["chain"], linked_tier=r["tier"], skeleton=r["skeleton"]))
                add_evidence(conn, r["chain"], r["address"], "cross_chain", f"xchain:{ch}:{r['address']}", None, now,
                             dict(linked_chain=ch, linked_tier=None, skeleton=r["skeleton"]))
                links += 1
    conn.commit()
    return links


class Etherscan:
    def __init__(self, calls_cap=200):
        self.pool = key_pool("ETHERSCAN_API_KEYS")
        self.unsupported = set()
        self.calls = 0
        self.cap = calls_cap

    @property
    def enabled(self):
        return len(self.pool) > 0

    def call(self, chain, params):
        """Returns the `result` list, [] for 'no records', or None on any failure (never raises, never logs keys)."""
        if not self.enabled or chain in self.unsupported or self.calls >= self.cap:
            return None
        for _ in range(min(3, len(self.pool))):
            key = self.pool.next()
            self.calls += 1
            try:
                r = http_json("GET", ETHERSCAN_V2, params=dict(params, chainid=CHAINS[chain]["id"], apikey=key),
                              interval=0.25, retries=2, timeout=40, validate=lambda o: isinstance(o, dict))
            except Exception as e:  # noqa: BLE001
                log.debug("etherscan %s: %s", chain, redact(e))
                return None
            res = r.get("result")
            if str(r.get("status")) == "1" and isinstance(res, list):
                return res
            text = f"{r.get('message')} {res}" if not isinstance(res, list) else str(r.get("message"))
            if isinstance(res, list) or "no transactions found" in text.lower() or "no records" in text.lower():
                return []
            if "not supported" in text.lower() or "upgrade" in text.lower() or "free api access" in text.lower():
                self.unsupported.add(chain)
                log.info("etherscan: %s not covered by this plan", chain)
                return None
            if looks_rate_limited(text):
                self.pool.mark_bad(key)
                continue
            log.debug("etherscan %s %s: %s", chain, params.get("action"), redact(text[:120]))
            return None
        return None


VERIFY_MAX_LOOKUPS = 30                 # Etherscan getsourcecode calls per run (a proxy costs two)
VERIFY_RECHECK_SEC = 3 * 86400          # unverified / unresolved results are re-checked after this long


def parse_source(res):
    """Etherscan getsourcecode result -> dict(verified, name, proxy, impl) or None if the shape is unexpected."""
    if not res or not isinstance(res, list) or not isinstance(res[0], dict):
        return None
    r = res[0]
    ver = bool(r.get("SourceCode")) and "not verified" not in str(r.get("ABI") or "").lower()
    return dict(verified=ver, name=(r.get("ContractName") or None) if ver else None,
                proxy=str(r.get("Proxy") or "0") == "1", impl=norm_addr(r.get("Implementation")))


def lookup_verified(conn, es, rows, cap=VERIFY_MAX_LOOKUPS, now=None):
    """Fill verified_cache for T1/T2 ETH contract candidates (best effort, cached, <= `cap` API calls). Proxies
    (Proxy=1) get a second lookup on the implementation. Failed calls are not cached. Returns the number of calls."""
    now = now or now_ts()
    if not es.enabled:
        return 0
    cached = {r["address"]: r for r in conn.execute("SELECT * FROM verified_cache WHERE chain='eth'")}

    def fresh(c):
        if c is None:
            return False
        if c["proxy"] and c["impl_verified"] is None:
            return now - (c["checked_at"] or 0) < VERIFY_RECHECK_SEC
        return bool(c["verified"] and (not c["proxy"] or c["impl_verified"])) or now - (c["checked_at"] or 0) < VERIFY_RECHECK_SEC

    todo = sorted((r for r in rows if r["chain"] == "eth" and r["tier"] in ("T1", "T2") and r["is_contract"] != 0
                   and not fresh(cached.get(r["address"]))), key=lambda r: (r["tier"], -(r["score"] or 0)))
    calls = 0
    for r in todo:
        if calls >= cap:
            break
        addr = r["address"]
        calls += 1
        info = parse_source(es.call("eth", dict(module="contract", action="getsourcecode", address=addr)))
        if info is None:
            continue
        iv = iname = None
        if info["proxy"] and info["impl"]:
            if calls < cap:
                calls += 1
                ii = parse_source(es.call("eth", dict(module="contract", action="getsourcecode", address=info["impl"])))
                if ii:
                    iv, iname = int(ii["verified"]), ii["name"]
        conn.execute("INSERT OR REPLACE INTO verified_cache(chain,address,verified,name,proxy,impl,impl_verified,impl_name,"
                     "checked_at) VALUES('eth',?,?,?,?,?,?,?,?)",
                     (addr, int(info["verified"]), info["name"], int(info["proxy"]), info["impl"], iv, iname, now))
    conn.commit()
    return calls


def pick_funder(deployer, normal, internal):
    """Earliest incoming native transfer to `deployer` (value>0, successful) among normal and internal txs."""
    best = None
    for rows in (normal or [], internal or []):
        for r in rows:
            try:
                if (r.get("to") or "").lower() != deployer or int(r.get("value") or 0) <= 0 or r.get("isError") == "1":
                    continue
                ts = int(r.get("timeStamp"))
            except (TypeError, ValueError):
                continue
            frm = norm_addr(r.get("from"))
            if frm and frm != deployer and (best is None or ts < best[2]):
                best = (frm, r.get("hash") or r.get("transactionHash"), ts)
    return best


FUNDER_PAGE = 20
FUNDER_MAX_PAGES = 3


def fetch_earliest_rows(es, chain, addr, action):
    """Oldest-first txlist/txlistinternal rows of `addr`, up to FUNDER_MAX_PAGES pages; stops at the first page that
    holds an incoming native transfer. No endblock cap: chain heads keep growing (BSC passed 100M blocks in 2026).
    Returns None if the first call fails, else the rows collected so far."""
    rows = None
    for page in range(1, FUNDER_MAX_PAGES + 1):
        got = es.call(chain, dict(address=addr, startblock=0, page=page, offset=FUNDER_PAGE, sort="asc",
                                  module="account", action=action))
        if got is None:
            break
        rows = (rows or []) + got
        if len(got) < FUNDER_PAGE or pick_funder(addr, got, None):
            break
    return rows


class NoArchive(RuntimeError):
    """The node refuses historical state (eth_getCode at an old block)."""


def find_creation_block(rpc, addr):
    """First block where `addr` has code (binary search over eth_getCode at historical blocks). Returns None if the
    address has no code now; raises NoArchive if the node cannot serve historical state."""
    def has(b):
        try:
            c = rpc.call("eth_getCode", [addr, hex(b)], retries=2)
        except HttpError as e:
            raise NoArchive(redact(e)) from e
        return c not in ("0x", "", None)

    head = rpc.block_number()
    has(max(1, head // 2))                    # probe: a non-archive node errors out here
    if not has(head):
        return None
    lo, hi = 0, head
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if has(mid):
            hi = mid
        else:
            lo = mid
    return hi


def creation_from_block(rpc, addr, block):
    """(creator_tx_hash, tx.from) if `addr` was created by a top-level tx in `block` (receipt.contractAddress), else
    (None, None): an internal (factory/CREATE2) creation, whose creator is not visible without traces."""
    try:
        rcs = rpc.call("eth_getBlockReceipts", [hex(block)], retries=2) or []
    except HttpError:
        return None, None
    for r in rcs:
        if (r.get("contractAddress") or "").lower() == addr:
            return r.get("transactionHash"), (r.get("from") or "").lower() or None
    return None, None


def resolve_deployers(conn, es, rpcs, labels, budget=MAX_DEPLOYER_LOOKUPS):
    """Deployer for every T1/T2 contract (<= budget lookups per run). 1) creations table, 2) Etherscan
    getcontractcreation (+ tx.from from RPC), 3) unknown. Then the deployer's funder and a funding link."""
    now = now_ts()
    todo = conn.execute(
        "SELECT c.chain,c.address FROM contracts c LEFT JOIN contract_deployer d ON d.chain=c.chain AND "
        "d.address=c.address WHERE c.tier IN ('T1','T2') AND c.chain IN (%s) AND (d.address IS NULL OR (d.via='unknown' AND d.resolved_at<?)) "
        "ORDER BY c.tier, c.last_seen DESC LIMIT ?" % EVM_SQL, (now - 86400, budget)).fetchall()
    searches = {}
    for r in todo:
        chain, addr = r["chain"], r["address"]
        cr = conn.execute("SELECT deployer,tx FROM creations WHERE chain=? AND address=?", (chain, addr)).fetchone()
        dep = tx = factory = block = None
        via = "unknown"
        if cr:
            dep, tx, via = cr["deployer"], cr["tx"], "toplevel"
        else:
            res = es.call(chain, dict(module="contract", action="getcontractcreation", contractaddresses=addr))
            if res:
                row = res[0]
                creator, tx = norm_addr(row.get("contractCreator")), row.get("txHash")
                dep = creator
                fac = norm_addr(row.get("contractFactory"))
                if tx and chain in rpcs:
                    try:
                        t = rpcs[chain].txs_by_hash([tx]).get(tx)
                    except Exception:  # noqa: BLE001
                        t = None
                    if t:
                        dep = t["from"].lower()
                        if creator and creator != dep:
                            factory = creator
                if not factory and fac and fac != dep:
                    factory = fac
                if dep:
                    via = "etherscan"
        if via == "unknown" and not cr and chain in rpcs and searches.get(chain, 0) < MAX_BLOCK_SEARCH \
                and not getattr(rpcs[chain], "no_archive", False):
            searches[chain] = searches.get(chain, 0) + 1
            try:
                block = find_creation_block(rpcs[chain], addr)
            except NoArchive as e:
                rpcs[chain].no_archive = True
                log.info("deployer block-search %s: node has no archive state (%s); skipping", chain, e)
            except Exception as e:  # noqa: BLE001
                log.debug("block-search %s: %s", chain, redact(e))
            if block:
                tx, dep = creation_from_block(rpcs[chain], addr, block)
                via = "block-search"      # internal creation: only the block is known, creator/factory stay unknown
        conn.execute("INSERT OR REPLACE INTO contract_deployer(chain,address,deployer,tx,via,factory,resolved_at,block) "
                     "VALUES(?,?,?,?,?,?,?,?)", (chain, addr, dep, tx, via, factory, now, block))
    conn.commit()
    # funders
    deps = conn.execute(
        "SELECT DISTINCT d.chain,d.deployer FROM contract_deployer d LEFT JOIN deployer_info i ON i.chain=d.chain AND "
        "i.address=d.deployer WHERE d.deployer IS NOT NULL AND d.chain IN (%s) AND (i.address IS NULL OR (i.funder IS NULL AND i.resolved_at<?)) "
        "LIMIT ?" % EVM_SQL, (now - 86400, budget)).fetchall()
    for r in deps:
        chain, dep = r["chain"], r["deployer"]
        normal = fetch_earliest_rows(es, chain, dep, "txlist")
        internal = fetch_earliest_rows(es, chain, dep, "txlistinternal") if normal is not None else None
        if normal is None and internal is None:
            continue    # API unavailable: retry on a later run
        f = pick_funder(dep, normal, internal)
        conn.execute("INSERT OR REPLACE INTO deployer_info(chain,address,funder,funder_tx,funder_ts,resolved_at) "
                     "VALUES(?,?,?,?,?,?)", (chain, dep, f[0] if f else None, f[1] if f else None,
                                            f[2] if f else None, now))
        v = vasp_label(labels, chain, f[0]) if f else None
        if f and v:
            add_link(conn, chain, dep, "deployer", f[0], "funding", v[0], v[1], f[1], f[2], confidence="high")
    conn.commit()


# ---------- forward walk of payout wallets ----------
def _env_int(name, default):
    try:
        return int(env(name) or default)
    except ValueError:
        return default


WALK_CALLS = _env_int("DW_WALK_CALLS", 80)              # Etherscan calls per run (budget shared by all EVM chains)
WALK_TRON_CALLS = _env_int("DW_WALK_TRON_CALLS", 80)    # TronGrid calls per run
WALK_RPC_CALLS = _env_int("DW_WALK_RPC_CALLS", 40)      # eth_getLogs calls per run (chains Etherscan does not cover)
WALK_HOP2 = _env_int("DW_WALK_HOP2", 5)                 # recipients per wallet followed to hop 2, largest USD first
MAX_WALK_CALLS = WALK_CALLS                             # backwards-compatible name
WALK_PAGE = 100                                         # rows per call (Etherscan offset / TronGrid limit)
WALK_RECHECK_SEC = 86400                                # a wallet walked to its head is walked again after this long
WALK_ERROR_BACKOFF_SEC = 6 * 3600                       # a wallet whose lookup failed (budget left) waits this long
WALK_TIME_BOX = 240                                     # seconds per run for the whole walk
WALK_INFLOWS = 20                                       # inflows kept per hop-2 recipient (the tx_in candidates)
WALK_RPC_LOOKBACK_SEC = 2 * 86400                       # first RPC walk of a wallet: this far back from the head
WALK_RPC_SPAN = 50_000                                  # blocks per eth_getLogs call (address-filtered; /4 on refusal)
WALK_SKIP_ROLES = ("deployer", "worker", "submitter", "funder")


def _native_usd(prices, chain, raw, dec):
    p = (getattr(prices, "native", None) or {}).get(CHAINS[chain].get("native"))
    return None if p is None or dec is None else round(raw / 10 ** dec * p, 2)


def _xfer(chain, prices, frm, to, tx, ts, block, raw, token, dec, sym):
    """One normalised transfer. token None = the chain's native coin."""
    usd = _native_usd(prices, chain, raw, dec) if token is None else prices.usd(chain, token, raw, dec)
    return dict(frm=frm, to=to, tx=tx, ts=ts, block=block, raw=raw, token=token, dec=dec, sym=sym, usd=usd)


class _EsSource:
    """Outgoing transfers of an EVM address through Etherscan V2: tokentx + txlist + txlistinternal (native ETH/BNB,
    successful, value > 0). Cursor = block, oldest first, one page per action."""
    ACTIONS = ("tokentx", "txlist", "txlistinternal")

    def __init__(self, es, chain, prices, cap, deadline=None):
        self.es, self.chain, self.prices, self.cap = es, chain, prices, cap
        self.used = 0
        self.deadline = deadline                     # time.monotonic() of the walk's time box: no new call after it

    def ok(self):
        return self.es.enabled and self.chain not in self.es.unsupported and self.cap[0] >= len(self.ACTIONS)             and _before(self.deadline)

    def outflows(self, addr, cursors):
        """-> (transfers out of addr, new cursors, full page seen) or None (budget / API failure)."""
        if not self.ok():
            return None
        out, new, full = [], dict(cursors), False
        for action in self.ACTIONS:
            start = int(cursors.get(action) or 0)
            self.used += 1
            self.cap[0] -= 1
            rows = self.es.call(self.chain, dict(module="account", action=action, address=addr, startblock=start,
                                                 page=1, offset=WALK_PAGE, sort="asc"))
            if rows is None:
                return None
            top = start
            for r in rows:
                try:
                    blk, ts, raw = int(r.get("blockNumber") or 0), int(r.get("timeStamp") or 0), int(r.get("value") or 0)
                except (TypeError, ValueError):
                    continue
                top = max(top, blk)
                if (r.get("from") or "").lower() != addr or raw <= 0 or r.get("isError") == "1":
                    continue
                to = (r.get("to") or "").lower()
                if not to:
                    continue
                if action == "tokentx":
                    d = str(r.get("tokenDecimal") or "")
                    out.append(_xfer(self.chain, self.prices, addr, to, r.get("hash"), ts, blk, raw,
                                     (r.get("contractAddress") or "").lower(), int(d) if d.isdigit() else None,
                                     r.get("tokenSymbol")))
                else:
                    out.append(_xfer(self.chain, self.prices, addr, to, r.get("hash"), ts, blk, raw, None, 18,
                                     CHAINS[self.chain].get("native")))
            if len(rows) >= WALK_PAGE:
                full = True
                new[action] = top if top > start else start + 1      # a block fuller than a page is skipped past
            elif rows:
                new[action] = top + 1
        return out, new, full


class _TronSource:
    """Outgoing TRC-20 and TRX transfers of a TRON account through TronGrid v1 (only_from). Cursor = block_timestamp
    in ms, oldest first."""
    ACTIONS = ("trc20", "trx")

    def __init__(self, tg, prices, cap):
        self.tg, self.prices, self.cap = tg, prices, cap
        self.chain = "tron"
        self.used = 0

    def ok(self):
        return not self.tg.limited and self.cap[0] >= len(self.ACTIONS) and _before(getattr(self.tg, "deadline", None))

    def outflows(self, addr, cursors):
        from .tron import to_base58
        if not self.ok():
            return None
        out, new, full = [], dict(cursors), False
        for action in self.ACTIONS:
            start = int(cursors.get(action) or 0)
            path = f"/v1/accounts/{addr}/transactions" + ("/trc20" if action == "trc20" else "")
            p = dict(only_confirmed="true", only_from="true", order_by="block_timestamp,asc", limit=WALK_PAGE)
            if start:
                p["min_timestamp"] = start
            self.used += 1
            self.cap[0] -= 1
            rows = self.tg.get(path, p)
            if rows is None:
                return None
            top = start
            for r in rows:
                ms = int(r.get("block_timestamp") or 0)
                top = max(top, ms)
                if action == "trc20":
                    ti = r.get("token_info") or {}
                    try:
                        raw = int(r.get("value") or 0)
                        dec = int(ti.get("decimals")) if ti.get("decimals") is not None else None
                    except (TypeError, ValueError):
                        continue
                    if r.get("from") != addr or not r.get("to") or raw <= 0:
                        continue
                    out.append(_xfer("tron", self.prices, addr, r["to"], r.get("transaction_id"), ms // 1000, ms, raw,
                                     ti.get("address"), dec, ti.get("symbol")))
                else:
                    try:
                        c = r["raw_data"]["contract"][0]
                        v = c["parameter"]["value"]
                        raw = int(v.get("amount") or 0)
                    except (KeyError, IndexError, TypeError, ValueError):
                        continue
                    ok = all((x.get("contractRet") or "SUCCESS") == "SUCCESS" for x in r.get("ret") or [])
                    if c.get("type") != "TransferContract" or raw <= 0 or not ok or to_base58(v.get("owner_address")) != addr:
                        continue
                    to = to_base58(v.get("to_address"))
                    if to:
                        out.append(_xfer("tron", self.prices, addr, to, r.get("txID"), ms // 1000, ms, raw, None, 6, "TRX"))
            if len(rows) >= WALK_PAGE:
                full = True
                new[action] = top if top > start else start + 1
            elif rows:
                new[action] = top + 1
        return out, new, full


def _before(deadline):
    return deadline is None or time.monotonic() < deadline


class _RpcSource:
    """Fallback for EVM chains Etherscan does not serve (BSC / Base on the free plan): eth_getLogs of Transfer events
    FROM the address, filtered to the chain's stablecoins and wrapped native (priced tokens only; no native coin, no
    unpriced tokens). Cursor = next block; one WALK_RPC_SPAN range per call."""
    ACTIONS = ("logs",)

    def __init__(self, rpc, chain, prices, cap, deadline=None):
        self.rpc, self.chain, self.prices, self.cap = rpc, chain, prices, cap
        self.used = 0
        self.deadline = deadline                     # time.monotonic() of the walk's time box: no new call after it
        self.head = None
        self.tokens = sorted(set(STABLES.get(chain, ())) | set(WRAPPED_NATIVE.get(chain, {})))
        self.dec = {}

    def ok(self):
        return bool(self.tokens) and self.cap[0] >= 2 and _before(self.deadline)

    def _call(self, fn, *a, **kw):
        self.used += 1
        self.cap[0] -= 1
        return fn(*a, **kw)

    def outflows(self, addr, cursors):
        from .util import hx
        if not self.ok():
            return None
        try:
            if self.head is None:
                self.head = self._call(self.rpc.block_number)
            back = int(WALK_RPC_LOOKBACK_SEC / max(CHAINS[self.chain].get("block_sec") or 1, 0.1))
            start = int(cursors.get("logs") or max(0, self.head - back))
            span = WALK_RPC_SPAN
            while True:                                         # range too heavy for the node: halve it
                end = min(self.head, start + span - 1)
                if end < start:
                    return [], dict(cursors), False
                try:
                    logs = self._call(self.rpc.call, "eth_getLogs", [{
                        "fromBlock": hex(start), "toBlock": hex(end), "address": self.tokens,
                        "topics": [TOPIC_TRANSFER, "0x" + "0" * 24 + addr[2:]]}], retries=2)
                    break
                except HttpError:
                    if span <= 500 or not self.ok():   # also stops halving once the time box is over
                        raise
                    span //= 4
            ts = self._call(self.rpc.block_times, sorted({hx(lg.get("blockNumber")) for lg in logs})) if logs else {}
        except Exception as e:  # noqa: BLE001 - best effort
            log.debug("walk rpc %s: %s", self.chain, redact(e))
            return None
        out = []
        for lg in logs or []:
            t = lg.get("topics") or []
            if len(t) < 3 or (lg.get("data") or "0x") == "0x":
                continue
            token, blk, raw = (lg.get("address") or "").lower(), hx(lg.get("blockNumber")), int(lg["data"][:66], 16)
            if raw <= 0:
                continue
            sym = WRAPPED_NATIVE.get(self.chain, {}).get(token)
            dec = 18 if sym else self._decimals(token)
            out.append(_xfer(self.chain, self.prices, addr, "0x" + t[2][-40:].lower(), lg.get("transactionHash"),
                             ts.get(blk), blk, raw, token, dec, sym or "USD"))
        return out, dict(cursors, logs=end + 1), end < self.head

    def _decimals(self, token):
        if token not in self.dec:
            try:
                self.dec[token] = int(self._call(self.rpc.call, "eth_call", [{"to": token, "data": "0x313ce567"}, "latest"],
                                                 retries=2), 16)
            except Exception:  # noqa: BLE001
                self.dec[token] = None
        return self.dec[token]


def walk_candidates(conn, labels, now=None, chains=None):
    """[(chain, wallet, usd, state)] payout wallets of T1/T2 subjects that are due: never walked, walked more than
    WALK_RECHECK_SEC ago, or with work left over from the previous run (a full page, pending hop-2 recipients).
    Largest USD first (the subject's USD times the wallet's share), pending work before new work at equal USD."""
    now = now or now_ts()
    rows = conn.execute(
        "SELECT p.chain,p.wallet,SUM(COALESCE(c.usd,0)*COALESCE(p.share,1.0)) usd,MIN(c.tier) tier FROM payouts p "
        "JOIN contracts c ON c.chain=p.chain AND c.address=p.drainer WHERE c.tier IN ('T1','T2') AND "
        "COALESCE(p.role,'') NOT IN (%s) GROUP BY p.chain,p.wallet" % ",".join("?" * len(WALK_SKIP_ROLES)),
        WALK_SKIP_ROLES).fetchall()
    out = []
    for r in rows:
        ch, w = r["chain"], r["wallet"]
        if (chains and ch not in chains) or (ch, w) in labels:
            continue
        st = _walk_state(conn, ch, w)
        if now - int(meta_get(conn, f"walkerr:{ch}:{w}", "0") or 0) < WALK_ERROR_BACKOFF_SEC:
            continue
        if st["todo"] or st["more"] or now - st["at"] >= WALK_RECHECK_SEC:
            out.append((ch, w, r["usd"] or 0.0, st))
    out.sort(key=lambda x: (-x[2], not (x[3]["todo"] or x[3]["more"]), x[0], x[1]))
    return out


def _walk_state(conn, chain, w):
    st = dict(at=0, c={}, todo=[], more=False)
    try:
        st["at"] = int(meta_get(conn, f"walked:{chain}:{w}", "0") or 0)
    except ValueError:
        pass
    raw = meta_get(conn, f"walkcur:{chain}:{w}")
    if raw:
        try:
            st.update({k: v for k, v in json.loads(raw).items() if k in ("c", "todo", "more")})
        except (ValueError, AttributeError):
            pass
    return st


def _walk_save(conn, chain, w, st, now, done=True):
    meta_set(conn, f"walkcur:{chain}:{w}", json.dumps(dict(c=st["c"], todo=st["todo"], more=st["more"]), sort_keys=True))
    if done and not st["todo"] and not st["more"]:
        meta_set(conn, f"walked:{chain}:{w}", now)


def _walk_link(conn, chain, w, cp, kind, v, t, conf, tx_in=None):
    return add_link(conn, chain, w, "payout", cp, kind, v[0], v[1], t["tx"], t["ts"], fmt_amount(t["raw"], t["dec"]),
                    t["sym"], t["usd"], conf, tx_in=tx_in)


def _walk_wallet(conn, src, chain, w, st, labels, skip, stats):
    """One wallet: hop 1 from its cursor (if not only finishing old hop-2 work), then pending hop-2 recipients while the
    source has budget. Returns False when the source ran out of budget / failed before the wallet was done."""
    if not st["todo"] or st["more"]:
        res = src.outflows(w, st["c"])
        if res is None:
            return False
        outs, st["c"], st["more"] = res
        agg = {}
        for t in outs:
            v = vasp_label(labels, chain, t["to"])
            if v:
                stats["direct"] += _walk_link(conn, chain, w, t["to"], "direct", v, t, "high")
            elif t["to"] != w and t["to"] != ZERO and (chain, t["to"]) not in labels and t["to"] not in skip:
                a = agg.setdefault(t["to"], dict(usd=0.0, n=0, ins=[]))
                a["usd"] += t["usd"] or 0.0
                a["n"] += 1
                a["ins"].append([t["ts"], t["block"], t["tx"]])
        have = {x[0] for x in st["todo"]}
        for x, a in sorted(agg.items(), key=lambda kv: (-kv[1]["usd"], -kv[1]["n"], kv[0]))[:WALK_HOP2]:
            if x not in have:
                st["todo"].append([x, sorted(a["ins"], key=lambda i: (i[0] or 0))[-WALK_INFLOWS:]])
    while st["todo"]:
        x, ins = st["todo"][0]
        first = min((i[1] for i in ins if i[1] is not None), default=0)
        res = src.outflows(x, {k: first for k in src.ACTIONS})
        if res is None:
            return False
        for t2 in res[0]:
            v = vasp_label(labels, chain, t2["to"])
            if not v:
                continue
            prior = [i for i in ins if i[2] != t2["tx"] and is_deposit_sweep(i[0], t2["ts"], True)]
            if prior:
                stats["sweep"] += _walk_link(conn, chain, w, x, "deposit_sweep", v, t2, "medium",
                                             tx_in=max(prior, key=lambda i: i[0])[2])
        st["todo"].pop(0)
    return True


def walk_payouts(conn, es, labels, prices, budget=None, rpcs=None, tg=None, tron_budget=None, rpc_budget=None,
                 now=None, time_box=WALK_TIME_BOX):
    """Forward walk (1-2 hops) of the payout wallets of T1/T2 subjects, largest USD first, within per-run call budgets
    (Etherscan / TronGrid / RPC). hop 1: wallet -> labelled VASP = direct (high); hop 2: the WALK_HOP2 largest
    non-labelled recipients, forwarding to a labelled VASP within 72 h of the inflow = deposit_sweep (medium). EVM through
    Etherscan V2 (tokens + native txlist / txlistinternal), EVM chains outside the Etherscan plan through eth_getLogs
    (priced tokens), TRON through TronGrid v1 (TRC-20 + TRX). Cursors and pending hop-2 work persist in meta, so a wallet
    too large for one run continues on the next. Returns the number of API calls."""
    now = now or now_ts()
    t_end = time.monotonic() + time_box
    cands = walk_candidates(conn, labels, now)
    if not cands:
        return 0
    es_cap = [WALK_CALLS if budget is None else budget]
    tron_cap = [WALK_TRON_CALLS if tron_budget is None else tron_budget]
    rpc_cap = [WALK_RPC_CALLS if rpc_budget is None else rpc_budget]
    srcs, skip_of = {}, {}
    stats = Counter()

    def source(chain):
        if chain in srcs:
            return srcs[chain]
        s = None
        if CHAINS.get(chain, {}).get("kind") == "tron":
            if tg is not None or len(key_pool("TRONGRID_API_KEYS")):
                from .fpguard import TronGrid
                s = _TronSource(tg or TronGrid(cap=tron_cap[0]), prices, tron_cap)
                s.tg.deadline = t_end
        elif chain in EVM_CHAINS:
            if es is not None and es.enabled and chain not in es.unsupported:
                s = _EsSource(es, chain, prices, es_cap, t_end)
            elif rpcs and chain in rpcs:
                s = _RpcSource(rpcs[chain], chain, prices, rpc_cap, t_end)
        srcs[chain] = s
        return s

    walked, retired = 0, []
    for chain, w, _, st in cands:
        if time.monotonic() > t_end:
            break
        s = source(chain)
        if isinstance(s, _EsSource) and chain in es.unsupported:       # the plan refused this chain mid-run
            retired.append(s)
            s = srcs[chain] = _RpcSource(rpcs[chain], chain, prices, rpc_cap, t_end) if rpcs and chain in rpcs else None
        if s is None:
            continue
        if not s.ok():
            continue
        if chain not in skip_of:
            sk = set(load_subjects(conn, chain)) | set(ALLOWLIST)
            try:
                from .seeds import load_allowlist
                sk |= load_allowlist(chain)
            except Exception:  # noqa: BLE001 - allowlist file unreadable: walk without it
                pass
            skip_of[chain] = sk
        done = _walk_wallet(conn, s, chain, w, st, labels, skip_of[chain] - {w}, stats)
        _walk_save(conn, chain, w, st, now, done)
        if not done and s.ok():                     # API failure with budget and time left: back off instead of retrying first
            meta_set(conn, f"walkerr:{chain}:{w}", now)
        conn.commit()
        walked += done
    calls = sum(s.used for s in set(srcs.values()) | set(retired) if s is not None)
    log.info("walk payouts: %d wallets done of %d due, %d calls, links direct %d / deposit_sweep %d", walked, len(cands),
             calls, stats["direct"], stats["sweep"])
    return calls


VICTIM_FUNDING_MAX_LOOKUPS = 20


def victim_funding(conn, es, rows, labels, cap=VICTIM_FUNDING_MAX_LOOKUPS, now=None):
    """CEX deposit-sweep guard (public false-positive lists): for T1/T2 subjects whose drains all went to an
    exchange-labelled sink, look up the victims' first incoming native and token transfers (Etherscan, cached in
    victim_funding). cex_only = 1 when every sender seen is exchange-labelled (a custodial deposit address being swept).
    Returns the number of API calls."""
    now = now or now_ts()
    conn.execute("CREATE TABLE IF NOT EXISTS victim_funding(chain TEXT, victim TEXT, cex_only INTEGER, checked_at INTEGER, "
                 "PRIMARY KEY(chain, victim))")
    if not es or not es.enabled:
        return 0
    have = {(r["chain"], r["victim"]) for r in conn.execute("SELECT chain,victim FROM victim_funding")}
    todo = []
    for r in rows:
        if r["tier"] not in ("T1", "T2") or r["chain"] == "tron":
            continue
        legs = conn.execute("SELECT DISTINCT victim,recipient FROM drains WHERE chain=? AND drainer=?",
                            (r["chain"], r["address"])).fetchall()
        if legs and all((labels.get((r["chain"], x["recipient"])) or (None, None))[1] == "exchange" for x in legs):
            todo += [(r["chain"], x["victim"]) for x in legs if (r["chain"], x["victim"]) not in have]
    calls = 0
    for chain, v in list(dict.fromkeys(todo)):
        if calls + 2 > cap:
            break
        senders = set()
        for action in ("txlist", "tokentx"):
            calls += 1
            res = es.call(chain, dict(module="account", action=action, address=v, sort="asc", page=1, offset=10))
            for t in res or []:
                if (t.get("to") or "").lower() == v and int(t.get("value") or 0) > 0:
                    senders.add((t.get("from") or "").lower())
        if not senders:
            continue
        cex = all((labels.get((chain, s)) or (None, None))[1] == "exchange" for s in senders)
        conn.execute("INSERT OR REPLACE INTO victim_funding(chain,victim,cex_only,checked_at) VALUES(?,?,?,?)",
                     (chain, v, int(cex), now))
    conn.commit()
    return calls
