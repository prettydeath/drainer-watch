"""Parallel gap fill. On the keyless public RPC the Base head scan needs its whole time budget (0.2 s blocks), so the
in-job backfill (gaps.run_backfill) never gets time and pending gaps only grow (Dec 2026: +45-55k blocks a day). A
second job (own runner = own public-RPC quota) fills them. Two CI jobs cannot write one file, so the fill job writes
its own FILL SHARD data/drainerwatch-<chain>-fill.sqlite and the chain's next scan job applies it:

  fill job   reads the pending gaps from a read-only copy of the live shard, subtracts the ranges this fill shard
             already scanned that the live shard has not applied yet, and spends its budget on the newest of the rest
             with the same machinery as the in-job backfill (gaps.run_backfill on the fill shard: same receipts
             source and fallbacks, probe / bisect / lost logic, retries; a transient error never marks lost). The
             ranges it scanned (filled or lost) are appended to the fill shard's list (meta fill_ranges, rising ids).
  scan job   before its head scan, applies the fill shard in ONE transaction (apply()): rows above the live shard's
             per-table rowid watermarks (INSERT OR IGNORE), then settles the listed ranges above the applied range
             id, then stores the new watermarks (meta fillapply:<chain>). Applying the same fill shard twice adds
             nothing; an unreadable fill shard is skipped with a warning (the head scan never depends on it).

The fill shard starts as a copy of the live shard (scanner context: approvals, codes, tokens, g_funds, ...); its
rows at the copy are the per-table base watermarks and are never applied back. It carries meta shard_role=fill, so
shards.merge skips it. Rows are never pruned from it (deleting scanner context could change what later fill slices
detect); instead a fill shard whose ranges and rows are all applied is re-copied from the live shard after
FILL_REFRESH_SEC, which bounds its size and refreshes its context. Each copy gets a new fill_id, so watermarks of an
older copy are never compared with the rowids of a newer one."""
import json
import logging
import os
import sqlite3
import time
import uuid
from pathlib import Path

from . import gaps
from .constants import CHAINS, FILL_REFRESH_SEC, FILL_SLICE, GAP_HORIZON_SEC
from .db import connect, meta_get, meta_set
from .util import now_ts, redact

log = logging.getLogger("drainerwatch.fill")

FILL_ROLE = "fill"
# tables the scanner writes (shards.py REPLACE / UPSERT / UNION / SHARD_ONLY); those missing on a side are skipped
APPLY_TABLES = ("evidence", "drains", "payouts", "creations", "codes", "tokens", "approvals", "g_funds", "flows",
                "contract_deployer", "vasp_links")
HORIZON_MARGIN_SEC = 3600       # gaps this close to GAP_HORIZON_SEC are left alone: the live shard drops them soon


def fill_path(data_dir: Path, chain: str) -> Path:
    return Path(data_dir) / f"drainerwatch-{chain}-fill.sqlite"


def _ro(path):
    """Read-only connection (the live copy in the fill job, the fill shard in the scan job are never written)."""
    c = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    return c


def _tables(conn, schema="main"):
    out = []
    for t in APPLY_TABLES:
        r = conn.execute(f"SELECT sql FROM {schema}.sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
        if r and r[0] and "WITHOUT ROWID" not in r[0].upper():         # watermarks are rowids
            out.append(t)
    return out


def _tops(conn, schema="main"):
    return {t: conn.execute(f"SELECT COALESCE(MAX(rowid), 0) FROM {schema}.{t}").fetchone()[0] for t in _tables(conn, schema)}


def _cols(conn, schema, t):
    return [r[1] for r in conn.execute(f"PRAGMA {schema}.table_info({t})")]


def _json(conn, k, default):
    v = meta_get(conn, k)
    return json.loads(v) if v else default


def applied_state(conn, chain):
    """What the live shard has applied: {fill_id, wm: {table: rowid}, range_id} (empty before the first apply)."""
    try:
        st = _json(conn, f"fillapply:{chain}", {})
        return st if isinstance(st, dict) else {}
    except ValueError:
        return {}


def _minus(gs, cuts):
    """Intervals `gs` (dicts with from / to) minus the block ranges `cuts` [(a, b)]; other fields are kept per piece."""
    out = []
    for g in gs:
        pieces = [(g["from"], g["to"])]
        for a, b in cuts:
            pieces = [p for lo, hi in pieces for p in
                      ([(lo, hi)] if b < lo or a > hi else [x for x in ((lo, a - 1), (b + 1, hi)) if x[0] <= x[1]])]
        out += [dict(g, **{"from": lo, "to": hi}) for lo, hi in pieces]
    return out


# ---------- fill job ----------
def init(fill_db, live_db, chain, now=None):
    """New fill shard: a copy of the live shard, its current rows as base watermarks (never applied back)."""
    fill_db = Path(fill_db)
    tmp = fill_db.with_name(fill_db.name + ".tmp")
    tmp.unlink(missing_ok=True)
    src, dst = _ro(live_db), sqlite3.connect(str(tmp))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.replace(tmp, fill_db)
    conn = connect(fill_db)
    conn.execute("DELETE FROM meta WHERE k LIKE 'fillapply:%'")     # the live shard's apply state, not ours
    meta_set(conn, "shard_role", FILL_ROLE)
    meta_set(conn, "shard_chain", chain)
    meta_set(conn, "fill_id", f"{now or now_ts()}-{uuid.uuid4().hex[:8]}")
    meta_set(conn, "fill_base", json.dumps(_tops(conn)))
    meta_set(conn, "fill_ranges", "[]")
    meta_set(conn, "fill_next_id", 1)
    meta_set(conn, "fill_init_at", now or now_ts())
    conn.commit()
    log.info("%s: fill shard initialised from the live shard", chain)
    return conn


def _open(fill_db, live_db, chain, now=None):
    """The fill shard, or a new one when it is missing or not a fill shard of `chain` (unreadable = start over:
    its unapplied ranges simply stay pending in the live shard)."""
    p = Path(fill_db)
    if p.exists():
        conn = None
        try:
            conn = connect(p)
            if meta_get(conn, "shard_role") == FILL_ROLE and meta_get(conn, "shard_chain") == chain and meta_get(conn, "fill_id"):
                return conn
            log.warning("%s: %s is not a fill shard of this chain; starting a new one", chain, p.name)
        except sqlite3.Error as e:
            log.warning("%s: fill shard %s unreadable (%s); starting a new one", chain, p.name, e)
        if conn is not None:
            conn.close()
        p.unlink()
    return init(p, live_db, chain, now)


def _trim(conn, st, now):
    """Drop the ranges the live shard has applied. True when everything (ranges and rows) is applied and the shard
    is older than FILL_REFRESH_SEC: then it is re-copied."""
    same = st.get("fill_id") == meta_get(conn, "fill_id")
    ranges = _json(conn, "fill_ranges", [])
    if same:
        ranges = [r for r in ranges if r["id"] > int(st.get("range_id", 0))]
        meta_set(conn, "fill_ranges", json.dumps(ranges))
        conn.commit()
    base = _json(conn, "fill_base", {})
    wm = st.get("wm", {}) if same else {}
    rows_done = all(top <= max(int(base.get(t, 0)), int(wm.get(t, 0))) for t, top in _tops(conn).items())
    old = now - int(meta_get(conn, "fill_init_at", 0) or 0) >= FILL_REFRESH_SEC
    return not ranges and rows_done and old


def _rpc(chain):
    if CHAINS[chain].get("kind") == "tron":
        from .tron import TronRpc
        return TronRpc()
    from .rpc import Rpc
    return Rpc(chain)


def run(fill_db, live_db, chain, budget_sec, rpc=None, sd=None, labels=None, prices=None, now=None):
    """Scan pending gaps of the live shard (minus this fill shard's unapplied ranges) into the fill shard, newest
    first, until the budget (minus gaps' reserve for the commit) is spent. Returns a summary dict."""
    t0 = time.monotonic()
    now = now or now_ts()
    live = _ro(live_db)
    try:
        pend = [g for g in gaps.load_gaps(live, chain) if g["state"] == gaps.PENDING]
        st = applied_state(live, chain)
        head = int(meta_get(live, f"head:{chain}", 0) or 0)
    finally:
        live.close()
    conn = _open(fill_db, live_db, chain, now)
    if _trim(conn, st, now):
        conn.close()
        Path(fill_db).unlink()
        log.info("%s: fill shard fully applied and older than %d h: re-copied", chain, FILL_REFRESH_SEC // 3600)
        conn = init(fill_db, live_db, chain, now)
    ranges = _json(conn, "fill_ranges", [])
    todo = _minus([g for g in pend if g["at"] >= now - GAP_HORIZON_SEC + HORIZON_MARGIN_SEC],
                  [(r["from"], r["to"]) for r in ranges])
    old = gaps.load_gaps(conn, chain)            # last run's list: keep the retry counts of intervals still open
    for g in todo:
        g.pop("tries", None)
        t = max((o.get("tries", 0) for o in old if o["state"] == gaps.PENDING and o["from"] <= g["to"] <= o["to"]),
                default=0)
        if t:
            g["tries"] = t
    meta_set(conn, f"gaps:{chain}", json.dumps(gaps._norm(todo)))
    conn.commit()
    out = dict(pending=gaps.blocks(pend), unapplied=sum(r["to"] - r["from"] + 1 for r in ranges), filled=0, lost=0)
    if todo:
        if sd is None:
            from . import enrich, seeds as seedmod
            from .prices import Prices
            sd, labels = seedmod.refresh(conn), enrich.load_labels(conn)
            prices = Prices(conn)
            prices.refresh()
        rpc = rpc or _rpc(chain)
        stats = dict(lag=0, head=head, rpc_errors=getattr(rpc, "errors", 0))     # sec 0: slices of FILL_SLICE blocks
        try:
            gaps.run_backfill(conn, chain, stats, 0.0, rpc, sd, labels or {}, prices, t0 + budget_sec, FILL_SLICE)
        except Exception as e:  # noqa: BLE001 - keep what was settled so far
            log.warning("%s: fill stopped: %s", chain, redact(e))
        conn.commit()
        after = gaps.load_gaps(conn, chain)
        filled = _minus(todo, [(g["from"], g["to"]) for g in after])
        lost = [g for g in after if g["state"] == gaps.LOST]
        nid = int(meta_get(conn, "fill_next_id", 1))
        for state, gs in (("filled", filled), ("lost", lost)):
            for g in gaps._norm(gs):
                ranges.append({"id": nid, "from": g["from"], "to": g["to"], "state": state})
                nid += 1
        meta_set(conn, "fill_ranges", json.dumps(ranges))
        meta_set(conn, "fill_next_id", nid)
        out.update(filled=sum(gaps.size(g) for g in filled), lost=sum(gaps.size(g) for g in lost))
    conn.commit()
    conn.close()
    out["waiting"] = len(ranges)
    log.info("%s: fill: live pending %d blocks (%d already in this fill shard), scanned %d, lost %d, %d ranges wait "
             "for the next scan job", chain, out["pending"], out["unapplied"], out["filled"], out["lost"], out["waiting"])
    return out


# ---------- scan job ----------
def apply(conn, fill_db, chain, now=None):
    """Apply the fill shard to the live shard `conn` (see the module doc). Returns {rows, filled, lost} or None
    when there is no usable fill shard."""
    p = Path(fill_db)
    if not p.exists():
        return None
    try:
        f = _ro(p)
        try:
            if meta_get(f, "shard_role") != FILL_ROLE or meta_get(f, "shard_chain") != chain:
                log.warning("%s: %s is not a fill shard of this chain; ignored", chain, p.name)
                return None
            fid = meta_get(f, "fill_id")
            base = _json(f, "fill_base", {})
            ranges = _json(f, "fill_ranges", [])
            tops = _tops(f)
        finally:
            f.close()
    except (sqlite3.Error, ValueError, TypeError) as e:
        log.warning("%s: fill shard %s unreadable, scanning without it: %s", chain, p.name, e)
        return None
    st = applied_state(conn, chain)
    same = bool(fid) and st.get("fill_id") == fid
    wm = {t: max(int(base.get(t, 0)), int(st.get("wm", {}).get(t, 0)) if same else 0) for t in tops}
    rid = int(st.get("range_id", 0)) if same else 0
    new = [r for r in ranges if int(r["id"]) > rid]
    res = dict(rows={}, filled=0, lost=0)
    if not new and all(tops[t] <= wm[t] for t in tops):
        log.info("%s: fill shard: nothing new to apply", chain)
        return res
    conn.commit()                                  # ATTACH is not allowed inside a transaction
    try:
        conn.execute("ATTACH DATABASE ? AS fill", (str(p),))
    except sqlite3.Error as e:
        log.warning("%s: fill shard %s cannot be attached, scanning without it: %s", chain, p.name, e)
        return None
    try:
        live_tabs = set(_tables(conn, "main"))
        for t, top in tops.items():
            if t not in live_tabs or top <= wm[t]:
                continue
            mc = set(_cols(conn, "main", t))
            cl = ",".join(c for c in _cols(conn, "fill", t) if c in mc and c != "id")   # ids differ
            n = conn.execute(f"INSERT OR IGNORE INTO main.{t}({cl}) SELECT {cl} FROM fill.{t} WHERE rowid > ? AND rowid <= ?",
                             (wm[t], top)).rowcount
            if n > 0:
                res["rows"][t] = n
            wm[t] = top
        for r in new:
            lost = r.get("state") == "lost"
            res["lost" if lost else "filled"] += gaps.settle(conn, chain, int(r["from"]), int(r["to"]),
                                                             gaps.LOST if lost else None, now)
        meta_set(conn, f"fillapply:{chain}", json.dumps(
            {"fill_id": fid, "wm": wm, "range_id": max([rid] + [int(r["id"]) for r in new])}))
        conn.commit()
    except (sqlite3.Error, ValueError, TypeError, KeyError) as e:
        conn.rollback()
        log.warning("%s: applying the fill shard failed, scanning without it: %s", chain, e)
        return None
    finally:
        try:
            conn.execute("DETACH DATABASE fill")
        except sqlite3.Error:
            pass
    log.info("%s: fill shard applied: rows %s, settled %d filled + %d lost blocks from %d ranges", chain,
             res["rows"] or "{}", res["filled"], res["lost"], len(new))
    return res
