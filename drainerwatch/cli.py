"""CLI: python -m drainerwatch <run|loop|scan|fill|merge|finish|render|domains|seeds|backtest|lane>."""
import argparse
import logging
import sys
import time
from collections import Counter
from pathlib import Path

from . import alerts, domains, enrich, exposure, famname, freeze, gaps, lane, rollup, scan, seeds as seedmod
from .constants import (CHAINS, DATA_DIR, DEFAULT_CHAIN_ORDER, DEPSWEEP_BUDGET_SHARE, DNS_PER_RUN, DOMAINS_BUDGET_SHARE,
                        DOMAINS_MIN_SEC, DOMAINS_TIME_BOX, FINISH_STEP_SHARE, STABLES, URLSCAN_PER_RUN, WA_LOCAL_DEFAULT,
                        WALK_BUDGET_SHARE)
from .db import connect
from .prices import Prices
from .render import WEB_DIST, render_all
from .rpc import Rpc
from .util import env, key_pool, load_env_file, redact

log = logging.getLogger("drainerwatch")
DEFAULT_CHAINS = DEFAULT_CHAIN_ORDER


def parse_chains(s):
    out = [c.strip().lower() for c in (s or DEFAULT_CHAINS).split(",") if c.strip()]
    bad = [c for c in out if c not in CHAINS]
    if bad:
        raise SystemExit(f"unknown chain(s): {', '.join(bad)} (choose from {', '.join(CHAINS)})")
    return out


def summarize(conn, stats):
    lines = []
    for ch, st in stats.items():
        if isinstance(st, Exception):
            lines.append(f"{ch}: FAILED {redact(st)}")
            continue
        lines.append(f"{ch}: blocks {st['start']}-{st['done']} ({st['blocks']}), head {st['head']}, lag {st['lag']}, logs {st['logs']}, "
                     f"rpc calls {st['rpc_calls']}, limit hits {st['rpc_limit_hits']}, errors {st['rpc_errors']}, "
                     f"d2 cand/conf {st['d2_candidates']}/{st['d2_confirmed']}, d3 cand/conf {st['d3_candidates']}/"
                     f"{st['d3_confirmed']}, d4 cand {st['d4_candidates']}, tx lookups {st['tx_lookups']}, code lookups "
                     f"{st['code_lookups']}" + (f", tron: txs {st['txs']}, pull legs {st['pull_legs']}, contract lookups "
                     f"{st['contract_lookups']}, account lookups {st['account_lookups']}, {st['mb']} MB in {st['sec']} s"
                     if st.get("source") == "trongrid" else ""))
    ev = Counter({r["type"]: r["n"] for r in conn.execute("SELECT type,COUNT(*) n FROM evidence GROUP BY type")})
    tiers = Counter({r["tier"]: r["n"] for r in conn.execute("SELECT tier,COUNT(*) n FROM contracts GROUP BY tier")})
    lines.append(f"evidence: {dict(ev)}; tiers: {dict(tiers)}; drains {conn.execute('SELECT COUNT(*) FROM drains').fetchone()[0]}; "
                 f"vasp links {conn.execute('SELECT COUNT(*) FROM vasp_links').fetchone()[0]}")
    return "\n".join(lines)


def scan_chains(conn, chains, max_blocks, budget_sec, source=None, t0=None, share=0.85, backfill=False, rescan=False):
    """Scan `chains` one after another inside `share` of the budget; rescan=True then re-scans the blocks of known T1/T2
    spenders' recent activity (rescan.py, its own small time box); backfill=True spends what is left of a chain's slice
    on its pending gaps (gaps.py). Returns (stats, rpcs, seeds, labels, prices)."""
    t0 = t0 or time.monotonic()
    sd = seedmod.refresh(conn)
    enrich.refresh_labels(conn, chains)
    labels = enrich.load_labels(conn)
    prices = Prices(conn)
    prices.refresh()
    stats, rpcs = {}, {}
    scan_budget = budget_sec * share
    shares = [CHAINS[c].get("share", 1.0) for c in chains]
    for i, ch in enumerate(chains):
        deadline = t0 + scan_budget * sum(shares[:i + 1]) / sum(shares)    # cumulative: unused time rolls forward
        try:
            ts = time.monotonic()
            if CHAINS[ch].get("kind") == "tron":
                from . import tron_scan
                from .tron import TronRpc
                rpc = TronRpc()
                stats[ch] = tron_scan.scan_tron(conn, sd, labels, prices, max_blocks=max_blocks, deadline=deadline, rpc=rpc)
            else:
                rpc = rpcs[ch] = Rpc(ch)
                ls = lane.run_chain(conn, ch, rpc, sd, labels, prices, deadline, source)   # before the head scan, boxed
                ts = time.monotonic()                   # the backfill's speed estimate is the head scan's alone
                stats[ch] = scan.scan_chain(conn, ch, sd, labels, prices, max_blocks=max_blocks, deadline=deadline, rpc=rpc,
                                            source=source)
                if ls:
                    stats[ch].update(ls)
            if rescan:
                from . import rescan as rescan_mod
                rescan_mod.run_chain(conn, ch, stats[ch], rpc, sd, labels, prices, deadline, max_blocks)
            if backfill:
                try:
                    gaps.run_backfill(conn, ch, stats[ch], time.monotonic() - ts, rpc, sd, labels, prices, deadline, max_blocks)
                except Exception as e:  # noqa: BLE001 - the head scan result stays
                    log.warning("%s: backfill failed: %s", ch, redact(e))
        except Exception as e:  # noqa: BLE001 - one chain failing must not stop the others
            log.error("%s: scan failed: %s", ch, redact(e))
            stats[ch] = e
    return stats, rpcs, sd, labels, prices


def _ticker(t0, conn=None):
    """Log the time spent in each finish step (and the total so far); with `conn`, commit after each step, so a finish
    killed at its hard timeout loses only the step it was in (and leaves a small rollback journal, not one of the run)."""
    last = [time.monotonic()]

    def tick(name):
        if conn is not None:
            conn.commit()
        now = time.monotonic()
        log.info("finish: %-16s %6.1f s (total %6.1f s)", name, now - last[0], now - t0)
        last[0] = now
    return tick


def finish(conn, chains, sd, labels, prices, rpcs, budget_sec, t0, render=True):
    """Everything after the scan: roll-up, enrichment, freezable balances, exposure, alerts, render."""
    tick = _ticker(t0, conn)

    def box(cap, share=1.0, floor=0):
        """Time box of a step: its own cap, but never more than `share` of the finish budget that is left."""
        return max(floor, min(cap, share * (budget_sec - (time.monotonic() - t0))))
    try:                                                 # stored pulls of T1/T2 subjects: did the "victim" get value back?
        from . import tradeguard
        from .tokens import Tokens
        toks = {c: Tokens(conn, r, c) for c, r in rpcs.items()}
        tradeguard.recheck(conn, rpcs, prices, tokens_of=toks.get, time_box=box(tradeguard.RECHECK_TIME_BOX, FINISH_STEP_SHARE))
        tick("tradeguard")
    except Exception as e:  # noqa: BLE001 - best effort; rollup works with whatever verdicts are stored
        log.warning("tradeguard recheck failed: %s", redact(e))
    rows = rollup.rollup(conn, sd, labels)
    tick("rollup")
    try:
        es = enrich.Etherscan()
        enrich.resolve_deployers(conn, es, rpcs, labels)
        tick("resolve_deployers")
        enrich.walk_payouts(conn, es, labels, prices, rpcs=rpcs,      # its own call budgets + at most WALK_BUDGET_SHARE of the time left
                            time_box=box(enrich.WALK_TIME_BOX, WALK_BUDGET_SHARE))
        tick("walk_payouts")
        enrich.cross_chain_check(conn, rpcs)
        tick("cross_chain_check")
        enrich.lookup_verified(conn, es, rows)
        tick("lookup_verified")
        enrich.victim_funding(conn, es, rows, labels)
        tick("victim_funding")
        from . import fpguard
        fpguard.lookup_history(conn, es, rows,          # funders / deposit-address history of the largest pulls
                               time_box=box(fpguard.FP_TIME_BOX, FINISH_STEP_SHARE))
        tick("fp history")
        from . import sameparty
        sameparty.lookup(conn, rows, es=es, rpcs=rpcs,  # own-wallet facts (self-tests, gas, permissions) for the policy
                         time_box=box(sameparty.TIME_BOX, FINISH_STEP_SHARE))
        tick("same-party facts")
        from . import depsweep
        left = budget_sec - (time.monotonic() - t0)
        trpc = rpcs.get("tron")
        depsweep.lookup(conn, rows, labels,             # deposit-sweeper signals of owner-gated TRON pullers
                        time_box=max(0, min(depsweep.TIME_BOX, DEPSWEEP_BUDGET_SHARE * left)),
                        limited=lambda: bool(getattr(trpc, "fell_back", False)))
        tick("depsweep history")
        if "tron" in chains:                             # custodial deposit / energy-payment payout wallets (TRON)
            from . import payclass
            left = budget_sec - (time.monotonic() - t0)
            payclass.lookup(conn, time_box=max(0, min(payclass.TIME_BOX, DEPSWEEP_BUDGET_SHARE * left)))
            tick("payout classes")
        fpguard.lookup_arkham(conn, rows)               # Arkham Intel entities (only with ARKHAM_API_KEY)
        tick("arkham")
        rows = rollup.rollup(conn, sd, labels)
        tick("rollup 2")
        famname.resolve(conn, rpcs)                      # family names: token name()/symbol(), signature database
        tick("famname")
    except Exception as e:  # noqa: BLE001 - enrichment is best effort
        log.warning("enrichment failed: %s", redact(e))
    try:                                                 # phishing domains: public blocklists + urlscan, own sub-budget.
        left = budget_sec - (time.monotonic() - t0)      # Before freeze / exposure / rollup 3, with a floor: the roll-ups
        res = domains.run(conn, time_box=max(DOMAINS_MIN_SEC, min(DOMAINS_TIME_BOX, DOMAINS_BUDGET_SHARE * left)))
        tick("domains")                                  # grew with the evidence table and used to leave it 0 s
        log.info("domains: %s", res)
    except Exception as e:  # noqa: BLE001 - best effort
        log.warning("domains failed: %s", redact(e))
    try:                                                 # freezable stablecoin balances of T1/T2 infrastructure
        frpcs = {c: r for c, r in rpcs.items() if c in freeze.FREEZABLE}
        if "tron" in chains:
            from .tron import TronRpc
            frpcs["tron"] = TronRpc()
        left = budget_sec - (time.monotonic() - t0)
        freeze.refresh(conn, frpcs, time_box=max(5, min(freeze.FREEZE_TIME_BOX, left)))
        tick("freeze")
    except Exception as e:  # noqa: BLE001 - best effort
        log.warning("freezable balances failed: %s", redact(e))
    try:                                                 # code status of T1/T2, one-shot spenders, open allowances
        xr = dict(rpcs)
        if "tron" in chains:
            from .tron import TronRpc
            xr["tron"] = TronRpc()
        left = budget_sec - (time.monotonic() - t0)
        exposure.resolve_codes(conn, xr, time_box=max(5, min(exposure.CODE_TIME_BOX, left)))
        tick("exposure codes")
        exposure.resolve_nonces(conn, xr)
        tick("exposure nonces")
        from .tokens import Tokens
        toks = {c: Tokens(conn, xr[c], c) for c in xr}
        left = budget_sec - (time.monotonic() - t0)
        exposure.refresh(conn, xr, tokens_of=toks.get, prices=prices, time_box=max(5, min(exposure.EXPOSURE_TIME_BOX, left)))
        tick("exposure refresh")
        rollup.rollup(conn, sd, labels)
        tick("rollup 3")
    except Exception as e:  # noqa: BLE001 - best effort
        log.warning("exposure checks failed: %s", redact(e))
    try:                                                 # T1/T2 of the merged roll-up: the scan jobs never prune them
        from . import retention
        retention.write_protect(conn)
    except Exception as e:  # noqa: BLE001 - best effort
        log.warning("protect list failed: %s", redact(e))
    try:
        alerts.notify(conn)
        tick("alerts")
    except Exception as e:  # noqa: BLE001
        log.warning("alerts failed: %s", redact(e))
    if render:
        render_all(conn, web_dist=WEB_DIST)
        tick("render")


def do_run(chains, max_blocks, budget_sec, render=True, conn=None, source=None):
    conn = conn or connect()
    t0 = time.monotonic()
    stats, rpcs, sd, labels, prices = scan_chains(conn, chains, max_blocks, budget_sec, source=source, t0=t0)
    finish(conn, chains, sd, labels, prices, rpcs, budget_sec, t0, render=render)
    print(summarize(conn, stats))
    return stats


def cmd_scan(a):
    """One chain into its own shard database (parallel CI jobs): scan + a chain-local roll-up (feeds the next run)."""
    import json
    from . import shards
    from .db import meta_set
    chain = parse_chains(a.chain)[0]
    conn = connect(Path(a.db) if a.db else shards.shard_path(DATA_DIR, chain))
    if shards.init_shard(conn, chain):
        log.info("%s: shard initialised from a full database copy", chain)
    from . import fill                      # gaps scanned by the parallel fill job (if its shard was downloaded)
    try:
        fill.apply(conn, Path(a.fill_db) if a.fill_db else fill.fill_path(DATA_DIR, chain), chain)
    except Exception as e:  # noqa: BLE001 - the head scan never depends on the fill shard
        conn.rollback()
        log.warning("%s: fill shard not applied: %s", chain, redact(e))
    from . import retention                 # bounded retention, before the scan (fewer approvals = fewer D3 lookups)
    t1 = time.monotonic()
    retention.run(conn, chain, seeds=seedmod.refresh(conn), protect=retention.load_protect())
    log.info("%s: retention took %.1f s", chain, time.monotonic() - t1)
    t0 = time.monotonic()
    stats, rpcs, sd, labels, prices = scan_chains(conn, [chain], a.max_blocks, a.budget_sec, source=a.source, t0=t0,
                                                  share=1.0, backfill=not a.no_backfill, rescan=True)
    rollup.rollup(conn, sd, labels)
    st = stats[chain]
    if not isinstance(st, Exception):
        st = {k: v for k, v in st.items() if isinstance(v, (int, float, str))}
        st["sec"] = round(time.monotonic() - t0, 1)
        meta_set(conn, f"stats:{chain}", json.dumps(st))
    conn.commit()
    print(summarize(conn, stats))


def cmd_lane(a):
    """The fast lane alone (lane.py) on one chain's shard, e.g. a manual backfill of a block range; no fill / retention."""
    import json
    from . import shards
    chain = parse_chains(a.chain)[0]
    if CHAINS[chain].get("kind") == "tron" or chain not in STABLES:
        raise SystemExit(f"{chain}: no fast lane (EVM chains with known stablecoins only)")
    conn = connect(Path(a.db) if a.db else shards.shard_path(DATA_DIR, chain))
    if shards.init_shard(conn, chain):
        log.info("%s: shard initialised from a full database copy", chain)
    sd = seedmod.refresh(conn)
    enrich.refresh_labels(conn, [chain])
    labels = enrich.load_labels(conn)
    prices = Prices(conn)
    prices.refresh()
    st = lane.run(conn, chain, sd, labels, prices, deadline=time.monotonic() + a.budget_sec, start=a.start, end=a.end)
    rollup.rollup(conn, sd, labels)
    conn.commit()
    print(json.dumps(st))


def cmd_fill(a):
    from . import fill, shards
    chain = parse_chains(a.chain)[0]
    live = Path(a.live) if a.live else shards.shard_path(DATA_DIR, chain)
    if not live.exists():
        log.warning("%s: no live shard at %s; nothing to fill", chain, live)
        return
    res = fill.run(Path(a.db) if a.db else fill.fill_path(DATA_DIR, chain), live, chain, a.budget_sec)
    print(f"fill {chain}: {res}")


def cmd_merge(a):
    from . import shards
    conn = connect(Path(a.db) if a.db else None)
    res = shards.merge(conn, [Path(x) for x in a.shards])
    print(f"merged: {res}")


def cmd_finish(a):
    chains = parse_chains(a.chains)
    conn = connect(Path(a.db) if a.db else None)
    t0 = time.monotonic()
    sd = seedmod.refresh(conn)
    enrich.refresh_labels(conn, chains)
    labels = enrich.load_labels(conn)
    prices = Prices(conn)
    prices.refresh()
    rpcs = {c: Rpc(c) for c in chains if CHAINS[c].get("kind") != "tron"}
    finish(conn, chains, sd, labels, prices, rpcs, a.budget_sec, t0)
    print(summarize(conn, {}))


def cmd_run(a):
    do_run(parse_chains(a.chains), a.max_blocks, a.budget_sec, source=a.source)


def cmd_loop(a):
    chains = parse_chains(a.chains)
    while True:
        try:
            do_run(chains, a.max_blocks, a.budget_sec, source=a.source)
        except Exception as e:  # noqa: BLE001
            log.error("run failed: %s", redact(e))
        time.sleep(a.interval)


def cmd_stats(a):
    from . import dbstats
    for x in a.dbs:
        if not Path(x).exists():
            continue
        conn = connect(Path(x))
        print(dbstats.report(conn, x), flush=True)
        conn.close()


def cmd_render(a):
    conn = connect()
    render_all(conn, web_dist=WEB_DIST)
    print("rendered site/index.html + site/data.json")


def cmd_domains(a):
    from . import pivot
    conn = connect(Path(a.db) if a.db else None)
    res = domains.run(conn, time_box=a.budget_sec, force=a.force, limit=a.limit or URLSCAN_PER_RUN, dns_limit=a.limit or DNS_PER_RUN)
    n = lambda q: conn.execute(q).fetchone()[0]      # noqa: E731
    arch = n("SELECT COUNT(*) FROM domain_archive WHERE status IN ('archived','exists')")
    print(f"domains: {res}; listed {n('SELECT COUNT(*) FROM domains WHERE listed=1')}, non-baseline "
          f"{n('SELECT COUNT(*) FROM domains WHERE first_seen IS NOT NULL')}, urlscan scans {n('SELECT COUNT(*) FROM domain_scans WHERE uuid IS NOT NULL')}, "
          f"links {n('SELECT COUNT(*) FROM domain_links')}, archived {arch}, pivot {pivot.stats(conn)}")


def cmd_seeds(a):
    conn = connect()
    sd = seedmod.refresh(conn, force=True)
    c = Counter(r["source"] for r in conn.execute("SELECT source FROM seeds"))
    print(f"seeds: {len(sd)} unique addresses; rows by source {dict(c)}")


def cmd_backtest(a):
    if a.incidents:
        return cmd_backtest_incidents(a)
    if a.from_block is None or a.to_block is None:
        raise SystemExit("backtest: give --from-block/--to-block, or --incidents CSV --split dev|holdout")
    conn = connect(DATA_DIR / "backtest.sqlite")
    sd = seedmod.refresh(conn)
    enrich.refresh_labels(conn, [a.chain])
    labels = enrich.load_labels(conn)
    prices = Prices(conn)
    prices.refresh()
    st = scan.scan_chain(conn, a.chain, sd, labels, prices, deadline=time.monotonic() + a.budget_sec, start=a.from_block,
                         end=a.to_block, persist_cursor=False, source=a.source)
    rollup.rollup(conn, sd, labels)
    print(summarize(conn, {a.chain: st}))


def cmd_backtest_incidents(a):
    import json
    from pathlib import Path
    from . import backtest
    res = backtest.run(Path(a.incidents), a.split, blind=a.blind, window=a.window, budget_sec=a.budget_sec,
                       cache_path=DATA_DIR / "backtest_cache.sqlite", max_components=a.max_components)
    out_dir = Path(a.incidents).parent
    tag = a.split + (f"_{a.tag}" if a.tag else "")
    (out_dir / f"results_{tag}.json").write_text(json.dumps(res, indent=1, default=list), encoding="utf-8")
    base = json.loads(Path(a.baseline).read_text(encoding="utf-8")) if a.baseline else None
    md = backtest.report_md(res, baseline=base, title_extra=f" ({a.tag})" if a.tag else "")
    (out_dir / f"report_{tag}.md").write_text(md, encoding="utf-8")
    m = backtest.metrics(res)
    print(f"{a.split}: incidents {m['n']}, recall T1/T2 {backtest.pct(m['recall_t12'])}, any {backtest.pct(m['recall_any'])}, "
          f"TP addrs {m['tp_addrs']}, FP candidates {m['fp_addrs']} (likely TP {m['fp_likely_tp']}), "
          f"precision {backtest.pct(m['precision'])} / adj {backtest.pct(m['precision_adj'])}; per detector {m['per_det']}")


def cmd_incidents(a):
    from pathlib import Path
    from . import incidents
    conn = connect(DATA_DIR / "incidents_cache.sqlite")
    wa = Path(env("WA_DATA_DIR", WA_LOCAL_DEFAULT)) / "ethereum.csv"
    rows = incidents.build(conn, Path(a.out), wa_path=wa if wa.exists() else None, target_seeds=a.target_seeds,
                           per_seed=a.per_seed, max_seeds_scanned=a.max_scan, budget_sec=a.budget_sec)
    c = Counter(r["split"] for r in rows)
    print(f"incidents: {len(rows)} rows, seeds {len({r['seed_address'] for r in rows})}, splits {dict(c)}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="drainerwatch")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("run", cmd_run), ("loop", cmd_loop)):
        s = sub.add_parser(name)
        s.add_argument("--chains", default=env("DRAINERWATCH_CHAINS", DEFAULT_CHAINS))
        s.add_argument("--source", choices=["logs", "receipts"], default=None,
                       help="block source for all chains: eth_getLogs or eth_getBlockReceipts (env DRAINERWATCH_SOURCE); "
                            "default per chain: receipts on eth/base (D8, R-A1 active), logs on bsc")
        s.add_argument("--max-blocks", type=int, default=None, help="blocks per chain per run (default eth 100, base 450, tron 300, bsc 2000)")
        s.add_argument("--budget-sec", type=int, default=int(env("DRAINERWATCH_BUDGET_SEC", "300")))
        s.add_argument("--env-file", default=None, help="KEY=VALUE file with API keys (loaded into the process only)")
        if name == "loop":
            s.add_argument("--interval", type=int, default=60)
        s.set_defaults(fn=fn)
    s = sub.add_parser("scan", help="scan ONE chain into its shard database (parallel jobs)")
    s.add_argument("--chain", required=True)
    s.add_argument("--db", default=None, help="shard path (default data/drainerwatch-<chain>.sqlite)")
    s.add_argument("--source", choices=["logs", "receipts"], default=None)
    s.add_argument("--max-blocks", type=int, default=None)
    s.add_argument("--budget-sec", type=int, default=int(env("DRAINERWATCH_BUDGET_SEC", "300")))
    s.add_argument("--env-file", default=None)
    s.add_argument("--fill-db", default=None, help="gap-fill shard to apply first (default data/drainerwatch-<chain>-fill.sqlite, "
                                                   "skipped when absent)")
    s.add_argument("--no-backfill", action="store_true", help="no in-job backfill (a parallel fill job owns the gaps)")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("lane", help="fast lane only: txs sent straight to a stablecoin / Permit2 (see lane.py)")
    s.add_argument("--chain", required=True)
    s.add_argument("--db", default=None, help="shard path (default data/drainerwatch-<chain>.sqlite)")
    s.add_argument("--start", type=int, default=None, help="backfill from this block (the lane cursor is not moved)")
    s.add_argument("--end", type=int, default=None, help="last block of the backfill (default: the tip)")
    s.add_argument("--budget-sec", type=int, default=600)
    s.add_argument("--env-file", default=None)
    s.set_defaults(fn=cmd_lane)
    s = sub.add_parser("fill", help="scan pending gaps of a chain into its gap-fill shard (parallel job, see fill.py)")
    s.add_argument("--chain", required=True)
    s.add_argument("--db", default=None, help="fill shard (default data/drainerwatch-<chain>-fill.sqlite; created from --live)")
    s.add_argument("--live", default=None, help="read-only copy of the live shard (default data/drainerwatch-<chain>.sqlite)")
    s.add_argument("--budget-sec", type=int, default=int(env("DRAINERWATCH_BUDGET_SEC", "300")))
    s.add_argument("--env-file", default=None)
    s.set_defaults(fn=cmd_fill)
    s = sub.add_parser("merge", help="merge chain shards into the main database")
    s.add_argument("shards", nargs="+")
    s.add_argument("--db", default=None)
    s.set_defaults(fn=cmd_merge)
    s = sub.add_parser("finish", help="roll-up, enrichment, exposure, alerts and render on the main database")
    s.add_argument("--chains", default=env("DRAINERWATCH_CHAINS", DEFAULT_CHAINS))
    s.add_argument("--db", default=None)
    s.add_argument("--budget-sec", type=int, default=240)
    s.add_argument("--env-file", default=None)
    s.set_defaults(fn=cmd_finish)
    s = sub.add_parser("stats", help="rows and bytes per table of the given databases")
    s.add_argument("dbs", nargs="+")
    s.set_defaults(fn=cmd_stats)
    sub.add_parser("render").set_defaults(fn=cmd_render)
    s = sub.add_parser("domains", help="phishing-domain feeds + urlscan lookups (the same step `finish` runs)")
    s.add_argument("--db", default=None)
    s.add_argument("--budget-sec", type=int, default=DOMAINS_TIME_BOX)
    s.add_argument("--limit", type=int, default=None, help="urlscan lookups (default URLSCAN_PER_RUN)")
    s.add_argument("--force", action="store_true", help="ignore the 6 h feed interval")
    s.set_defaults(fn=cmd_domains)
    sub.add_parser("seeds").set_defaults(fn=cmd_seeds)
    s = sub.add_parser("backtest")
    s.add_argument("--chain", default="eth", choices=list(CHAINS))
    s.add_argument("--from-block", type=int, default=None)
    s.add_argument("--to-block", type=int, default=None)
    s.add_argument("--budget-sec", type=int, default=600)
    s.add_argument("--source", choices=["logs", "receipts"], default=None, help="block source (default env, else per-chain default)")
    s.add_argument("--incidents", default=None, help="incident csv: run the blind incident backtest instead")
    s.add_argument("--split", choices=["dev", "holdout"], default="dev")
    s.add_argument("--blind", action="store_true", help="disable seeds for detection (family lib = dev targets only)")
    s.add_argument("--window", type=int, default=1, help="blocks scanned before/after each incident block")
    s.add_argument("--max-components", type=int, default=None)
    s.add_argument("--tag", default="", help="suffix for results_<split>_<tag>.json / report_<split>_<tag>.md")
    s.add_argument("--baseline", default=None, help="results json to compare against in the report")
    s.add_argument("--env-file", default=None)
    s.set_defaults(fn=cmd_backtest)
    s = sub.add_parser("incidents", help="build the ground-truth incident csv (Etherscan + receipts)")
    s.add_argument("--out", default="tests/backtest/incidents.csv")
    s.add_argument("--target-seeds", type=int, default=60)
    s.add_argument("--per-seed", type=int, default=4)
    s.add_argument("--max-scan", type=int, default=1500)
    s.add_argument("--budget-sec", type=int, default=3600)
    s.add_argument("--env-file", default=None)
    s.set_defaults(fn=cmd_incidents)
    from . import kitarchive                        # private kit-file archive (local use only, never in CI)
    kitarchive.register(sub)
    args = p.parse_args(argv)
    if getattr(args, "env_file", None):
        loaded = load_env_file(args.env_file, names={"ETHERSCAN_API_KEYS", "ETH_RPC_URL", "TRONGRID_API_KEYS"})
        log.info("env file: loaded %s", ", ".join(loaded) or "nothing")
    key_pool("ETHERSCAN_API_KEYS")
    args.fn(args)


if __name__ == "__main__":
    main()
