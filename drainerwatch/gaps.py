"""Gap log and backfill. Blocks the head-first planner skipped (scan.plan_range) are kept per chain as merged,
non-overlapping intervals {from, to, at, state} in meta gaps:<chain> (state pending | lost); meta gapfill:<chain> keeps
the running totals {filled_blocks, lost_blocks, last_at}. After the head scan a run spends its leftover time budget
on the NEWEST pending interval (backfill), shrinking it as blocks are scanned. An interval becomes lost when the node
no longer has its blocks (pruned history) or it is older than the chain's backfill_max_age_sec; a transient error
(timeout, 429) never marks anything lost, the interval is retried next run."""
import json
import logging
import time

from .constants import BACKFILL_MAX_TRIES, BACKFILL_MIN_SEC, BACKFILL_RESERVE_SEC, CHAINS, GAP_HORIZON_SEC, LOG_TOPICS
from .db import meta_get, meta_set
from .rpc import NULL_TRIES
from .util import HttpError, env, now_ts, redact

log = logging.getLogger("drainerwatch.gaps")

PENDING, LOST = "pending", "lost"
REVIVE_NULL_RECEIPTS = ("eth", "base")      # receipts-source chains hit by the single-null probe (fixed 2026-11-30)
# lower-case error texts of a node that no longer has the data; TRANSIENT markers win over them
MISSING_MARKERS = ("header not found", "block not found", "pruned", "missing trie node", "block range is too old",
                   "too old", "history is not available", "historical state", "data is not available")
TRANSIENT_MARKERS = ("timeout", "timed out", "429", "too many requests", "rate limit", "retries exhausted", "http 5",
                     "connection", "suspended")


def is_missing(msg) -> bool:
    m = str(msg).lower()
    return not any(t in m for t in TRANSIENT_MARKERS) and any(t in m for t in MISSING_MARKERS)


# ---------- interval list ----------
def _norm(gaps):
    """Merge overlapping / adjacent intervals of the same state; old entries without a state are pending."""
    out = []
    for g in sorted(({"from": int(g["from"]), "to": int(g["to"]), "at": int(g.get("at") or 0),
                      "state": g.get("state") or PENDING, **({"tries": g["tries"]} if g.get("tries") else {})}
                     for g in gaps), key=lambda g: (g["from"], g["to"])):
        if g["to"] < g["from"]:
            continue
        p = out[-1] if out else None
        if p and p["state"] == g["state"] and g["from"] <= p["to"] + 1:
            p["to"], p["at"] = max(p["to"], g["to"]), max(p["at"], g["at"])
            if g.get("tries") or p.get("tries"):
                p["tries"] = max(p.get("tries", 0), g.get("tries", 0))
        else:
            out.append(g)
    return out


def load_gaps(conn, chain):
    try:
        return _norm(json.loads(meta_get(conn, f"gaps:{chain}", "[]") or "[]"))
    except (ValueError, TypeError, KeyError):
        return []


def counters(conn, chain):
    try:
        c = json.loads(meta_get(conn, f"gapfill:{chain}", "{}") or "{}")
    except ValueError:
        c = {}
    return dict(filled_blocks=int(c.get("filled_blocks", 0)), lost_blocks=int(c.get("lost_blocks", 0)),
                last_at=c.get("last_at"))


def _bump(conn, chain, filled=0, lost=0, now=None):
    if filled or lost:
        c = counters(conn, chain)
        c["filled_blocks"] += filled
        c["lost_blocks"] += lost
        c["last_at"] = now or now_ts()
        meta_set(conn, f"gapfill:{chain}", json.dumps(c))


def size(g):
    return g["to"] - g["from"] + 1


def blocks(gaps, state=PENDING):
    return sum(size(g) for g in gaps if g["state"] == state)


def save_gaps(conn, chain, gaps, now=None):
    """Store the normalised list; intervals older than GAP_HORIZON_SEC (by `at`) are dropped, a dropped pending one counts as lost."""
    now = now or now_ts()
    gaps = _norm(gaps)
    old = [g for g in gaps if g["at"] < now - GAP_HORIZON_SEC]
    _bump(conn, chain, lost=blocks(old), now=now)
    keep = [g for g in gaps if g not in old]
    meta_set(conn, f"gaps:{chain}", json.dumps(keep))
    return keep


def add_gap(conn, chain, a, b, now=None):
    if b < a:
        return
    save_gaps(conn, chain, load_gaps(conn, chain) + [{"from": a, "to": b, "at": now or now_ts(), "state": PENDING}], now)


def settle(conn, chain, a, b, state=None, now=None):
    """Pending blocks a..b leave the pending list: filled (state None) or kept as a lost interval. Returns blocks hit."""
    out, hit = [], 0
    for g in load_gaps(conn, chain):
        lo, hi = max(g["from"], a), min(g["to"], b)
        if g["state"] != PENDING or lo > hi:
            out.append(g)
            continue
        hit += hi - lo + 1
        out += [dict(g, to=lo - 1)] if g["from"] < lo else []
        out += [dict(g, **{"from": hi + 1})] if hi < g["to"] else []
        out += [{"from": lo, "to": hi, "at": g["at"], "state": LOST}] if state == LOST else []
    save_gaps(conn, chain, out, now)
    _bump(conn, chain, filled=hit if state is None else 0, lost=hit if state == LOST else 0, now=now)
    return hit


def age_out(conn, chain, head, now=None):
    """Pending blocks older than the chain's backfill_max_age_sec (node keeps no history that far) become lost, unprobed."""
    cfg = CHAINS.get(chain, {})
    if cfg.get("backfill_max_age_sec"):
        return settle(conn, chain, 0, head - int(cfg["backfill_max_age_sec"] / cfg.get("block_sec", 12)), LOST, now)
    return 0


def revive_once(conn, chain, tag, now=None):
    """One-time repair `tag`: lost intervals inside the horizon go back to pending and leave the lost counter (they
    were marked lost on a single null answer, see Rpc.receipts_of). Returns the blocks revived."""
    key = f"gaprevive:{chain}:{tag}"
    if meta_get(conn, key):
        return 0
    gaps = load_gaps(conn, chain)
    n = blocks(gaps, LOST)
    if n:
        meta_set(conn, f"gaps:{chain}", json.dumps(_norm([dict(g, state=PENDING, tries=0) if g["state"] == LOST else g
                                                          for g in gaps])))
        c = counters(conn, chain)
        c["lost_blocks"] = max(0, c["lost_blocks"] - n)
        meta_set(conn, f"gapfill:{chain}", json.dumps(c))
        log.info("%s: %d lost gap blocks back to pending (%s)", chain, n, tag)
    meta_set(conn, key, str(now or now_ts()))
    return n


def _retry(conn, chain, b):
    """Count a failed slice on the pending interval holding block b; returns the tries so far."""
    gaps, t = load_gaps(conn, chain), 0
    for g in gaps:
        if g["state"] == PENDING and g["from"] <= b <= g["to"]:
            g["tries"] = t = g.get("tries", 0) + 1
    meta_set(conn, f"gaps:{chain}", json.dumps(gaps))
    return t


# ---------- backfill ----------
def backfill(conn, chain, head, scan, probe, deadline, speed=None, max_blocks=1000, now=None):
    """Scan pending intervals newest first until `deadline` (monotonic). scan(a, b, deadline) -> (done, errors): the
    highest block processed and the RPC errors met; probe(n) -> True when the node can serve block n, False when its
    history is gone, raises on a transient error. Returns the blocks filled."""
    age_out(conn, chain, head, now)
    filled, lo_all, hi_all = 0, None, None
    while deadline - time.monotonic() >= BACKFILL_MIN_SEC:
        pend = [g for g in load_gaps(conn, chain) if g["state"] == PENDING]
        if not pend:
            break
        g = pend[-1]
        n = min(size(g), max_blocks, max(1, int(speed * (deadline - time.monotonic()))) if speed else max_blocks)
        a, b = g["to"] - n + 1, g["to"]
        try:
            if not probe(b):                       # history is pruned oldest first: the newest block gone = all gone
                settle(conn, chain, g["from"], b, LOST, now)
                continue
            if a < b and not probe(a):             # boundary inside the slice: bisect, the older part is lost
                lo, hi = a, b
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    lo, hi = (mid, hi) if not probe(mid) else (lo, mid)
                settle(conn, chain, g["from"], lo, LOST, now)
                a = hi
            done, errs = scan(a, b, deadline)
        except Exception as e:  # noqa: BLE001 - transient: nothing is marked lost, the next run retries
            log.warning("%s: backfill %d-%d paused: %s", chain, a, b, redact(e))
            break
        if done < a:
            break
        if errs and _retry(conn, chain, b) < BACKFILL_MAX_TRIES:
            break                                  # blocks were skipped: keep the interval, retry next run
        filled += settle(conn, chain, a, done, None, now)
        lo_all, hi_all = min(a, lo_all or a), max(done, hi_all or done)
    gaps = load_gaps(conn, chain)
    if filled or blocks(gaps) or blocks(gaps, LOST):
        log.info("%s: backfill %s (%d blocks), pending %d blocks in %d gaps, lost %d", chain,
                 f"{lo_all}-{hi_all}" if filled else "-", filled, blocks(gaps),
                 sum(g["state"] == PENDING for g in gaps), counters(conn, chain)["lost_blocks"])
    return filled


def _guard(fn):
    def probe(n):
        try:
            return fn(n)
        except HttpError as e:
            if is_missing(e):
                log.info("probe %d: history gone (%s)", n, redact(e))
                return False
            raise
    return probe


def run_backfill(conn, chain, st, sec, rpc, sd, labels, prices, deadline, max_blocks=None):
    """After the head scan of `chain` (stats `st`, took `sec` s): backfill with what is left of `deadline` minus the
    reserve for roll-up + commit. Skipped when the head scan is still more than one run behind."""
    cfg = CHAINS[chain]
    tron = cfg.get("kind") == "tron"
    mb = max_blocks or cfg["max_blocks"]
    if tron and getattr(rpc, "keyless", False):
        mb = min(mb, cfg.get("max_blocks_keyless", mb))
    if st.get("lag", 0) > mb:
        log.info("%s: backfill skipped, head scan lag %d > %d", chain, st["lag"], mb)
        return 0
    speed = st["blocks"] / sec if st.get("blocks") and sec > 0 else None
    seen = [st.get("rpc_errors", 0)]

    def errs():
        d, seen[0] = rpc.errors - seen[0], rpc.errors
        return d
    if tron:
        from .tron_scan import scan_tron

        def scan(a, b, dl):
            s = scan_tron(conn, sd, labels, prices, deadline=dl, rpc=rpc, start=a, end=b, persist_cursor=False)
            return s["done"], errs()

        def probe(n):
            r = rpc.post("/wallet/getblockbynum", {"num": n}, retries=3)
            return bool(r and r.get("block_header"))
    else:
        from .scan import scan_chain
        if chain in REVIVE_NULL_RECEIPTS:
            revive_once(conn, chain, "null-receipts-2026-11-30b")
        source = st.get("source") or (env("DRAINERWATCH_SOURCE", "") or cfg.get("source", "logs")).lower()

        def scan(a, b, dl):
            s = scan_chain(conn, chain, sd, labels, prices, deadline=dl, rpc=rpc, start=a, end=b, persist_cursor=False,
                           source=source)
            return s["done"], errs()

        def probe(n):
            if rpc.call("eth_getBlockByNumber", [hex(n), False], retries=3) is None:
                log.info("%s: probe %d: node has no such block, history gone", chain, n)
                return False
            if source == "receipts":
                # null receipts for a block the node has is NOT proof of pruned history: behind publicnode's balancer
                # some backends lack old receipts and a runner can stick to one. Pause (retry next run), never lost.
                if rpc.receipts_of(n) is None:
                    raise HttpError(f"receipts for block {n} came back null {NULL_TRIES} times (transient)")
                return True
            rpc.call("eth_getLogs", [{"fromBlock": hex(n), "toBlock": hex(n), "topics": [LOG_TOPICS]}], retries=3)
            return True
    fb = getattr(rpc, "fallback_hits", 0)
    out = backfill(conn, chain, st["head"], scan, _guard(probe), deadline - BACKFILL_RESERVE_SEC, speed, mb)
    if getattr(rpc, "fallback_hits", 0) > fb:
        log.info("%s: %d blocks' receipts came from a fallback RPC", chain, rpc.fallback_hits - fb)
    return out
