"""Pull re-scan of known spenders (bounded; runs in the chain's scan job after the head scan, before the gap backfill).

Why: the head scan judges every block once, with the rules and the subject list of that moment. Two measured misses
(audit 2026-12-12): (1) a TRON kit contract first seen on 2026-11-30 had pulled 53 000 USDT on 2026-11-13, before the
TRON scan existed (coverage began 2026-11-24); nothing ever looks at a subject's history before its first_seen. (2) a
zero-nonce T2 spender on ETH pulled 21 255 USDT in 7 transferFrom txs into itself (forwarded in a second tx); D8 skipped
self-pulls (fixed in detectors.d8_candidates), and the blocks were never looked at again.

How: per run and chain up to RESCAN_SUBJECTS T1/T2 subjects (never re-scanned first: T1, then the newest; then the
ones with a page left; then the least recently re-scanned, at most once per RESCAN_INTERVAL_SEC). For each one page of
its activity (Etherscan txlist on EVM chains, TronGrid account txs on TRON) from its own cursor (first time: its
first_seen - RESCAN_LOOKBACK_SEC). Candidate pull txs: successful calls INTO the subject (contract or delegated EOA) and
pull calls it SENT (EVM: transferFrom / Permit2 transferFrom; TRON: any contract call but plain transfer / approve). Txs
already in `drains` are skipped. The blocks of the rest (at most RESCAN_MAX_BLOCKS per run) are scanned again through
the normal detectors (scan_chain / scan_tron with `blocks`), so a re-scanned pull meets exactly the same rules and
guards as a live one; evidence and drains are unique per tx, a block scanned twice adds nothing.

State: meta rescan:<chain>:<address> = {"from": next position (EVM block / TRON ms timestamp), "at": last run,
"more": 1 when the page was full or blocks were left}. The cursor never moves past a block that was not scanned.
Writes go to the chain shard (evidence / drains are replaced per chain by the merge), never to the main database."""
import json
import logging
import time

from .constants import (BURN_ADDRESSES, CHAINS, RESCAN_INTERVAL_SEC, RESCAN_LOOKBACK_SEC, RESCAN_MAX_BLOCKS,
                        RESCAN_OFF_SEC, RESCAN_PAGE, RESCAN_SHARE, RESCAN_SUBJECTS, RESCAN_TIME_BOX,
                        SEL_P2_TRANSFER_FROM, SEL_P2_TRANSFER_FROM_BATCH, SEL_TRANSFER_FROM)
from .db import meta_get, meta_set
from .util import now_ts, parse_iso, redact

log = logging.getLogger("drainerwatch.rescan")

EVM_PULL_SELECTORS = {"0x" + s for s in (SEL_TRANSFER_FROM, SEL_P2_TRANSFER_FROM, SEL_P2_TRANSFER_FROM_BATCH)}
# TRON calls a subject SENDS that are never a pull: TRC-20 transfer / approve / increaseApproval (the forward after a
# self-pull, the operator paying out); everything else (transferFrom, kit Verify20 / pullFunds, ...) is a candidate
TRON_NOT_PULL = {"a9059cbb", "095ea7b3", "d73dd623", "39509351"}


def _key(chain, addr):
    return f"rescan:{chain}:{addr}"


def load_state(conn, chain):
    out = {}
    for r in conn.execute("SELECT k,v FROM meta WHERE k LIKE ?", (f"rescan:{chain}:%",)):
        try:
            out[r["k"].split(":", 2)[2]] = json.loads(r["v"])
        except (ValueError, IndexError):
            continue
    return out


def pick_subjects(conn, chain, now, limit, state=None):
    """T1/T2 subjects of `chain` due for a re-scan, in priority order: never re-scanned (T1 first, newest first_seen
    first), a page left over (oldest run first), caught up but older than RESCAN_INTERVAL_SEC (oldest run first)."""
    state = load_state(conn, chain) if state is None else state
    rows = conn.execute("SELECT address,tier,first_seen FROM contracts WHERE chain=? AND tier IN ('T1','T2')",
                        (chain,)).fetchall()
    new, more, due = [], [], []
    for r in rows:
        a = r["address"]
        if a in BURN_ADDRESSES:
            continue
        s = state.get(a)
        if s is None:
            new.append(r)
        elif s.get("more"):
            more.append((s.get("at") or 0, r))
        elif (s.get("at") or 0) <= now - RESCAN_INTERVAL_SEC:
            due.append((s.get("at") or 0, r))
    new.sort(key=lambda r: (r["tier"] != "T1", -(parse_iso(r["first_seen"]) or 0)))
    out = new + [r for _, r in sorted(more, key=lambda x: x[0])] + [r for _, r in sorted(due, key=lambda x: x[0])]
    return out[:limit]


# ---------- activity sources (one page; positions: EVM block number, TRON ms timestamp) ----------
def evm_activity(es, chain, addr, start, end, page=RESCAN_PAGE):
    """Etherscan txlist page -> [dict(tx, block, pos, cand)] or None (not available). cand: successful tx into `addr`
    with calldata, or a transferFrom / Permit2 transferFrom it sent."""
    res = es.call(chain, dict(module="account", action="txlist", address=addr, startblock=int(start), endblock=int(end),
                              page=1, offset=page, sort="asc"))
    if res is None:
        return None
    out = []
    for x in res:
        try:
            bn = int(x.get("blockNumber"))
        except (TypeError, ValueError):
            continue
        frm, to = (x.get("from") or "").lower(), (x.get("to") or "").lower()
        inp = (x.get("input") or "0x").lower()
        ok = str(x.get("isError", "0")) == "0" and str(x.get("txreceipt_status", "1")) != "0"
        cand = ok and len(inp) >= 10 and (to == addr or (frm == addr and inp[:10] in EVM_PULL_SELECTORS))
        out.append(dict(tx=(x.get("hash") or "").lower(), block=bn, pos=bn, cand=cand))
    return out


def tron_activity(rpc, addr, start_ms, page=RESCAN_PAGE):
    """TronGrid account txs page -> [dict(tx, block, pos, cand)] or None. cand: successful contract call into `addr`,
    or one it signed that is not a plain transfer / approve."""
    from .tron import to_base58
    res = rpc.account_txs(addr, start_ms, page)
    if res is None:
        return None
    out = []
    for x in res:
        try:
            bn, ts = int(x.get("blockNumber")), int(x.get("block_timestamp"))
        except (TypeError, ValueError):
            continue
        c = ((x.get("raw_data") or {}).get("contract") or [{}])[0]
        v = (c.get("parameter") or {}).get("value") or {}
        ok = ((x.get("ret") or [{}])[0] or {}).get("contractRet") in (None, "SUCCESS")
        cand = False
        if ok and c.get("type") == "TriggerSmartContract":
            owner, target = to_base58(v.get("owner_address")), to_base58(v.get("contract_address"))
            sel = (v.get("data") or "")[:8].lower()
            cand = target == addr or (owner == addr and len(sel) == 8 and sel not in TRON_NOT_PULL)
        out.append(dict(tx=x.get("txID"), block=bn, pos=ts, cand=cand))
    return out


def _first_pos(row, chain, now, end_block):
    since = (parse_iso(row["first_seen"]) or now) - RESCAN_LOOKBACK_SEC
    if CHAINS[chain].get("kind") == "tron":
        return since * 1000
    return max(0, end_block - int((now - since) / CHAINS[chain].get("block_sec", 12)))   # earlier when blocks were slower


# ---------- one run ----------
def run(conn, chain, fetch, scan_blocks, end_block=None, now=None, subjects=None, max_blocks=None, page=RESCAN_PAGE):
    """fetch(addr, start_pos) -> activity page (see evm_activity / tron_activity) or None; scan_blocks(blocks) -> the
    blocks actually scanned. Returns stats dict(subjects, pages, candidates, blocks, scanned, skipped_known, drains)."""
    now = now or now_ts()
    st = dict(subjects=0, pages=0, candidates=0, blocks=0, scanned=0, skipped_known=0, drains=0, unavailable=0)
    state = load_state(conn, chain)
    picked = pick_subjects(conn, chain, now, subjects or RESCAN_SUBJECTS.get(chain, 8), state)
    cap = max_blocks or RESCAN_MAX_BLOCKS.get(chain, 20)
    plan, take = [], set()                      # plan: (addr, sorted candidate (block, pos), next_from, full)
    for r in picked:
        a = r["address"]
        s = state.get(a) or {}
        start = s.get("from")
        if start is None:
            start = _first_pos(r, chain, now, end_block or 0)
        page_rows = fetch(a, start)
        if page_rows is None:
            st["unavailable"] += 1
            continue
        st["subjects"] += 1
        st["pages"] += 1
        full = len(page_rows) >= page
        if page_rows:
            lo, hi = min(x["pos"] for x in page_rows), max(x["pos"] for x in page_rows)
            nxt = hi + 1 if (not full or lo == hi) else hi      # full page: the last position may continue
        else:
            nxt = start
        cands = {}
        for x in page_rows:
            if not x["cand"] or (end_block and x["block"] > end_block and CHAINS[chain].get("kind") != "tron"):
                continue
            if conn.execute("SELECT 1 FROM drains WHERE chain=? AND tx=? LIMIT 1", (chain, x["tx"])).fetchone():
                st["skipped_known"] += 1
                continue
            cands.setdefault(x["block"], x["pos"])
            cands[x["block"]] = min(cands[x["block"]], x["pos"])
        st["candidates"] += len(cands)
        order = sorted(cands.items())
        mine = []
        for b, pos in order:
            if b not in take and len(take) >= cap:
                nxt, full = pos, True               # out of block budget: continue from here next run
                break
            take.add(b)
            mine.append((b, pos))
        plan.append((a, mine, nxt, full))
    if not plan:
        return st
    st["blocks"] = len(take)
    d0 = conn.execute("SELECT COUNT(*) FROM drains WHERE chain=?", (chain,)).fetchone()[0]
    done = set(scan_blocks(sorted(take))) if take else set()
    st["scanned"] = len(done & take)
    st["drains"] = conn.execute("SELECT COUNT(*) FROM drains WHERE chain=?", (chain,)).fetchone()[0] - d0
    for a, mine, nxt, full in plan:
        left = [pos for b, pos in mine if b not in done]
        if left:
            nxt, full = min(left), True              # never move past a block that was not scanned
        meta_set(conn, _key(chain, a), json.dumps({"from": nxt, "at": now, "more": int(bool(full))}))
    conn.commit()
    return st


def run_chain(conn, chain, st, rpc, sd, labels, prices, deadline, max_blocks=None, es=None, now=None):
    """Glue for cli.scan_chains: re-scan inside min(RESCAN_TIME_BOX, RESCAN_SHARE of what is left of `deadline`).
    Skipped while the head scan is more than one run behind, or without an activity source (no Etherscan key / the
    plan does not cover the chain; TRON without a TronGrid key)."""
    cfg = CHAINS[chain]
    tron = cfg.get("kind") == "tron"
    mb = max_blocks or cfg["max_blocks"]
    if st.get("lag", 0) > mb:
        return None
    now = now or now_ts()
    off = meta_get(conn, f"rescan_off:{chain}")
    if off and now - int(off) < RESCAN_OFF_SEC:
        return None
    left = deadline - time.monotonic()
    box = min(RESCAN_TIME_BOX, RESCAN_SHARE * left)
    if box < 10:
        return None
    dl = time.monotonic() + box
    if tron:
        from .tron_scan import scan_tron
        if not getattr(rpc, "trongrid", False) or not len(getattr(rpc, "pool", ())):
            return None

        def fetch(addr, start):
            return tron_activity(rpc, addr, start) if time.monotonic() < dl else None

        def scan_blocks(blocks):
            return scan_tron(conn, sd, labels, prices, deadline=dl, rpc=rpc, blocks=blocks).get("scanned", [])
    else:
        from . import enrich
        from .scan import scan_chain
        es = es or enrich.Etherscan(calls_cap=RESCAN_SUBJECTS.get(chain, 8) + 2)
        if not es.enabled:
            return None

        def fetch(addr, start):
            if time.monotonic() >= dl:
                return None
            res = evm_activity(es, chain, addr, start, st.get("done") or st.get("head") or 99_999_999)
            if res is None and chain in es.unsupported:
                meta_set(conn, f"rescan_off:{chain}", now)
            return res

        def scan_blocks(blocks):
            return scan_chain(conn, chain, sd, labels, prices, deadline=dl, rpc=rpc, blocks=blocks,
                              source=st.get("source")).get("scanned", [])
    try:
        res = run(conn, chain, fetch, scan_blocks, end_block=None if tron else (st.get("done") or st.get("head")), now=now)
    except Exception as e:  # noqa: BLE001 - best effort, the head scan result stays
        log.warning("%s: pull re-scan failed: %s", chain, redact(e))
        return None
    log.info("%s: pull re-scan %s", chain, res)
    return res
