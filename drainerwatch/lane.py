"""Fast lane: every block, only the txs sent straight to a stablecoin (STABLES) or to Permit2, plus every tx sent from
or to an already flagged spender. Own cursor (meta lane:<chain>), run before the head scan inside its own time box.
Cheap because only those txs' logs reach the rules: the prototype on 300 ETH blocks (2026-12-29) took 55.8 s
(0.19 s/block) and kept 24 894 of 194 766 logs, so an EOA calling transferFrom is seen even when the full scan lags.
NOT seen here (stays with the full scan): pulls made through a contract nobody has flagged yet, EIP-7702 batches,
native ETH, tokens outside STABLES. Kept txs go through the same scan.process_chunk, so the evidence is the rows the
full scan would write for them: the UNIQUE keys make the later full scan of the same block a no-op for them.
One rule is off here: gscan.poison_ext divides a sender's dust transfers by ALL its txs of the chunk, and on the part
the lane holds that ratio comes out too high (measured on 40 real blocks: 28 poison_tiny rows with another ratio and
one address the full scan does not flag; every other table equal row for row after the full scan of the same blocks).
Blocks the node did not serve are kept in meta lane_missed:<chain> = {"<block>": tries} and retried."""
import json
import logging
import time

from . import scan
from .constants import (CHAINS, CONFIRMATIONS, LANE_CHUNK, LANE_INITIAL_BLOCKS, LANE_MISS_RETRY, LANE_MISS_TRIES,
                        LANE_SHARE, LANE_TIME_BOX, PERMIT2, STABLES)
from .db import meta_get, meta_set
from .rpc import Rpc
from .util import env, now_ts, redact

log = logging.getLogger("drainerwatch.lane")


def targets(chain):
    return STABLES.get(chain, set()) | {PERMIT2}


def enabled(chain, source):
    """A chain that opted in (CHAINS[chain]['lane']: only ETH, where the cost was measured; Base has 60 times the blocks),
    EVM, with known stablecoins, read from receipts (the filter needs tx.to of every tx); DRAINERWATCH_LANE=0 switches
    it off. `source` None resolves like scan_chain's. The `lane` command runs it on any EVM chain with stablecoins."""
    cfg = CHAINS[chain]
    source = (source or env("DRAINERWATCH_SOURCE", "") or cfg.get("source", "logs")).lower()
    return bool(cfg.get("lane") and cfg.get("kind") != "tron" and chain in STABLES and source == "receipts"
                and env("DRAINERWATCH_LANE") != "0")


def lane_filter(logs, txmeta, to_set, party_set=()):
    """Whole txs only (the rules judge a tx by all its logs): sent to `to_set`, or from / to an address of `party_set`."""
    keep = {h: m for h, m in txmeta.items()
            if m.get("to") in to_set or m.get("from") in party_set or m.get("to") in party_set}
    return [lg for lg in logs if lg["transactionHash"] in keep], keep


def _load_missed(conn, chain):
    try:
        return {int(n): int(t) for n, t in json.loads(meta_get(conn, f"lane_missed:{chain}", "{}") or "{}").items()}
    except (ValueError, TypeError, AttributeError):
        return {}


def _save_missed(conn, chain, missed):
    meta_set(conn, f"lane_missed:{chain}", json.dumps({str(n): missed[n] for n in sorted(missed)}))


def _process(ctx, a, b, logs, txmeta):
    kept, meta = lane_filter(logs, txmeta, targets(ctx.chain), ctx.flagged_spenders)
    ctx.stats["lane_logs"] += len(logs)
    ctx.stats["lane_kept"] += len(kept)
    scan.process_chunk(ctx, a, b, kept, txmeta=meta)


def run(conn, chain, seeds, labels, prices, rpc=None, deadline=None, start=None, end=None):
    """One pass from the lane cursor to the tip, until `deadline`. An explicit start / end is a manual backfill: it never
    moves the cursor or lane_at. The head scan's own keys (cursor, head, scan_at, gaps) are never touched."""
    t0 = time.monotonic()
    rpc = rpc or Rpc(chain)
    deadline = deadline or (t0 + 600)
    manual = start is not None or end is not None
    tip = rpc.block_number() - CONFIRMATIONS
    if start is None:
        cur = meta_get(conn, f"lane:{chain}")
        start = int(cur) + 1 if cur else max(1, tip - LANE_INITIAL_BLOCKS + 1)
    end = tip if end is None else min(end, tip)
    missed = _load_missed(conn, chain)
    retry = [] if manual else sorted(n for n, t in missed.items() if t < LANE_MISS_TRIES)[:LANE_MISS_RETRY]
    last_id = conn.execute("SELECT COALESCE(MAX(id),0) FROM evidence").fetchone()[0]
    ctx = scan.Ctx(conn, chain, rpc, seeds, labels, prices, deadline)
    ctx.lane = True                         # gscan.g_chunk: no poison_ext on a partial chunk
    done = start - 1
    if retry or end >= start:
        scan.load_state(ctx)
        try:
            ctx.fetch_seed_codes()
        except Exception as e:  # noqa: BLE001
            log.warning("%s: seed code fetch failed: %s", chain, redact(e))
    for n in retry:
        miss = set()
        for a, b, logs, txmeta in rpc.iter_receipts(n, n, deadline, size=1, missing=miss):
            if n in miss:
                missed[n] += 1
            else:
                _process(ctx, a, b, logs, txmeta)
                del missed[n]
            _save_missed(conn, chain, missed)
            conn.commit()
    if end >= start:
        miss = set()                        # filled by the prefetch thread: only membership tests here
        chunks = rpc.iter_receipts(start, end, deadline, size=LANE_CHUNK, missing=miss)
        for a, b, logs, txmeta in scan.prefetch(chunks):
            _process(ctx, a, b, logs, txmeta)
            for n in range(a, b + 1):
                if n in miss:
                    missed.setdefault(n, 1)
                else:
                    missed.pop(n, None)
            done = b
            if not manual:
                meta_set(conn, f"lane:{chain}", done)
                meta_set(conn, f"lane_at:{chain}", now_ts())
            _save_missed(conn, chain, missed)
            conn.commit()
    conn.commit()
    added = conn.execute("SELECT COUNT(*) FROM evidence WHERE id>? AND chain=?", (last_id, chain)).fetchone()[0]
    return dict(lane_start=start, lane_done=done, lane_blocks=max(0, done - start + 1), lane_lag=max(0, tip - done),
                lane_sec=round(time.monotonic() - t0, 1), lane_logs=ctx.stats["lane_logs"],
                lane_kept=ctx.stats["lane_kept"], lane_missed=len(missed), lane_evidence=added,
                lane_d8=ctx.stats["d8_confirmed"])


def run_chain(conn, chain, rpc, seeds, labels, prices, deadline, source=None):
    """Glue for cli.scan_chains: stats or None. The head scan never depends on the lane."""
    if not enabled(chain, source):
        return None
    box = min(LANE_TIME_BOX, LANE_SHARE * (deadline - time.monotonic()))
    if box < 10:
        return None
    try:
        st = run(conn, chain, seeds, labels, prices, rpc=rpc, deadline=time.monotonic() + box)
        log.info("%s: fast lane %s", chain, st)      # the job log's only trace of it: the scan summary is the head scan's
        return st
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("%s: fast lane failed: %s", chain, redact(e))
        return None
