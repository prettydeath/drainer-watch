"""Fast lane (lane.py): only txs sent straight to a stablecoin / Permit2 or by / to a flagged spender, own cursor, missed
blocks retried. Synthetic data only, no network."""
import time
from types import SimpleNamespace

import pytest

from drainerwatch import cli, lane, rpc as rpc_mod, scan
from drainerwatch.constants import (CHAINS, CONFIRMATIONS, LANE_INITIAL_BLOCKS, LANE_MISS_TRIES, PERMIT2)
from drainerwatch.db import connect, meta_get, meta_set
from drainerwatch.prices import Prices
from drainerwatch.rpc import Rpc, split_receipts
from drainerwatch.seeds import SeedSet
from tests.helpers import FakeRpc, a, make_ctx, transfer_log, tx_hash

USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
OP, OP2, OP3, COLLECT, ROUTER, FLAGGED = a(0x0B), a(0x0C), a(0x0D), a(0x0E), a(0x0F), a(0x10)
V = lambda i: a(0xABC000 + i)  # noqa: E731
HEAD = 10_000
TIP = HEAD - CONFIRMATIONS


class LaneRpc(FakeRpc):
    """FakeRpc plus blocks: the real Rpc.iter_receipts runs over fake receipts; `down` blocks are never served."""
    iter_receipts = Rpc.iter_receipts

    def __init__(self, receipts=None, down=(), head=HEAD, **kw):
        kw.setdefault("symbols", {USDT: ("USDT", 6)})
        super().__init__(**kw)
        self.receipts, self.down, self.head, self.asked = receipts or {}, set(down), head, []

    def block_number(self):
        return self.head

    def block_receipts(self, nums):
        self.asked += nums
        return [None if n in self.down else self.receipts.get(n, []) for n in nums]

    def receipts_of(self, n):
        return None if n in self.down else self.receipts.get(n, [])


def rc(n, frm, to, legs, block=100):
    """Receipt of tx n; legs = [(holder, recipient, value)] USDT transfers."""
    hh = tx_hash(n)
    logs = [transfer_log(hh, USDT, f, t, v, block=block, li=n * 10 + i) for i, (f, t, v) in enumerate(legs)]
    return {"transactionHash": hh, "from": frm, "to": to, "blockNumber": hex(block), "contractAddress": None,
            "status": "0x1", "logs": logs}


def pull(n, spender, victim, recipient=COLLECT, value=5_123_456, to=USDT, block=100):
    return rc(n, spender, to, [(victim, recipient, value)], block=block)


def run(conn, rpc, **kw):
    return lane.run(conn, "eth", SeedSet(), {}, Prices(None, {"ETH": 2000.0}), rpc=rpc, **kw)


def rows(conn):
    out = {}
    for table, skip in (("evidence", {"id", "ts"}), ("drains", {"ts"}), ("payouts", set())):
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})") if r[1] not in skip]
        out[table] = sorted(tuple(r) for r in conn.execute(f"SELECT {','.join(cols)} FROM {table}"))
    return out


def missed(conn):
    return lane._load_missed(conn, "eth")


@pytest.fixture
def seen(monkeypatch):
    """Recorder instead of the detectors: what reaches process_chunk."""
    calls = []
    monkeypatch.setattr(scan, "process_chunk", lambda ctx, a_, b_, logs, txmeta=None: calls.append((a_, b_, logs, txmeta)))
    return calls


def test_targets_and_filter_keep_whole_txs():
    assert USDT in lane.targets("eth") and PERMIT2 in lane.targets("eth")
    rcs = [rc(1, OP, USDT, [(V(1), OP, 1), (V(1), OP2, 2)]), rc(2, OP, PERMIT2, [(V(2), OP, 1)]),
           rc(3, FLAGGED, ROUTER, [(V(3), OP, 1)]), rc(4, OP, FLAGGED, [(V(4), OP, 1)]),
           rc(5, OP, ROUTER, [(V(5), OP, 1)])]
    logs, meta = split_receipts(rcs)
    got, gm = lane.lane_filter(logs, meta, lane.targets("eth"), {FLAGGED})
    assert set(gm) == {tx_hash(i) for i in (1, 2, 3, 4)}
    assert [lg["transactionHash"] for lg in got] == [tx_hash(i) for i in (1, 1, 2, 3, 4)]
    assert len(meta) == 5 and len(logs) == 6                                # inputs untouched


def test_direct_pull_is_found_and_the_one_through_an_unknown_contract_is_not():
    conn = connect(":memory:")
    rpc = LaneRpc({TIP: [pull(1, OP, V(1), block=TIP), pull(2, OP2, V(2), to=ROUTER, block=TIP)]},
                  codes={ROUTER: "0x" + "60806040" * 40})
    st = run(conn, rpc, start=TIP)
    assert [tuple(r) for r in conn.execute("SELECT address,type,tx FROM evidence")] == [(OP, "eoa_spender_pull", tx_hash(1))]
    assert [tuple(r) for r in conn.execute("SELECT victim,drainer,recipient FROM drains")] == [(V(1), OP, COLLECT)]
    assert (st["lane_evidence"], st["lane_d8"], st["lane_logs"], st["lane_kept"]) == (1, 1, 2, 1)


def test_flagged_spender_txs_reach_the_rules_wherever_they_are_sent(seen):
    conn = connect(":memory:")
    conn.execute("INSERT INTO contracts(chain,address,tier) VALUES('eth',?,'T2')", (FLAGGED,))
    rpc = LaneRpc({TIP: [rc(1, FLAGGED, ROUTER, [(V(1), OP, 1)], TIP), rc(2, OP, ROUTER, [(V(2), OP, 1)], TIP)]})
    run(conn, rpc, start=TIP)
    ((_, _, logs, meta),) = seen
    assert set(meta) == {tx_hash(1)} and [lg["transactionHash"] for lg in logs] == [tx_hash(1)]


def test_cursor_first_run_then_continues_and_head_scan_keys_stay_unwritten(seen):
    conn = connect(":memory:")
    rpc = LaneRpc()
    st = run(conn, rpc)
    assert (st["lane_start"], st["lane_done"], st["lane_lag"]) == (TIP - LANE_INITIAL_BLOCKS + 1, TIP, 0)
    assert st["lane_blocks"] == LANE_INITIAL_BLOCKS
    assert meta_get(conn, "lane:eth") == str(TIP) and meta_get(conn, "lane_at:eth")
    rpc.head, rpc.asked = HEAD + 25, []
    st = run(conn, rpc)
    assert (st["lane_start"], st["lane_done"], rpc.asked[0]) == (TIP + 1, TIP + 25, TIP + 1)
    assert meta_get(conn, "lane:eth") == str(TIP + 25)
    for k in ("cursor:eth", "head:eth", "scan_at:eth", "chunk:eth", "gaps:eth"):
        assert meta_get(conn, k) is None


def test_deadline_leaves_the_cursor_at_the_last_processed_chunk(seen, monkeypatch):
    conn = connect(":memory:")
    meta_set(conn, "lane:eth", TIP - 50)
    st = run(conn, LaneRpc(), deadline=time.monotonic() - 1)
    assert (st["lane_done"], st["lane_blocks"], st["lane_lag"], seen) == (TIP - 50, 0, 50, [])
    assert meta_get(conn, "lane:eth") == str(TIP - 50) and meta_get(conn, "lane_at:eth") is None
    clock = [0.0]                                             # rpc.py's clock: each batch takes 60 s of 100
    monkeypatch.setattr(rpc_mod, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda s: None))

    class Slow(LaneRpc):
        def block_receipts(self, nums):
            clock[0] += 60
            return super().block_receipts(nums)
    st = run(conn, Slow(), deadline=100)
    assert (st["lane_done"], st["lane_blocks"], st["lane_lag"]) == (TIP - 30, 20, 30)
    assert meta_get(conn, "lane:eth") == str(TIP - 30)


def test_explicit_range_is_clamped_and_never_moves_the_cursor(seen):
    conn = connect(":memory:")
    meta_set(conn, "lane:eth", 500)
    rpc = LaneRpc(down={TIP - 2})
    st = run(conn, rpc, start=TIP - 14, end=TIP + 100)
    assert (st["lane_start"], st["lane_done"], st["lane_blocks"]) == (TIP - 14, TIP, 15)
    assert [(c[0], c[1]) for c in seen] == [(TIP - 14, TIP - 5), (TIP - 4, TIP)]
    assert meta_get(conn, "lane:eth") == "500" and meta_get(conn, "lane_at:eth") is None
    assert missed(conn) == {TIP - 2: 1}


def test_missed_block_is_retried_first_then_only_reported(seen):
    conn = connect(":memory:")
    meta_set(conn, "lane:eth", TIP - 10)
    bad, worse = TIP - 7, TIP - 3
    rpc = LaneRpc({bad: [pull(1, OP, V(1), block=bad)]}, down={bad, worse})
    st = run(conn, rpc)
    assert meta_get(conn, "lane:eth") == str(TIP) and st["lane_missed"] == 2
    assert missed(conn) == {bad: 1, worse: 1}
    rpc.down, rpc.asked = {worse}, []
    seen.clear()
    st = run(conn, rpc)
    assert rpc.asked[0] == bad and missed(conn) == {worse: 2} and st["lane_missed"] == 1
    ((a_, b_, logs, _),) = seen                               # only the served block reaches the rules
    assert (a_, b_, len(logs)) == (bad, bad, 1)
    for _ in range(LANE_MISS_TRIES):
        run(conn, rpc)
    assert missed(conn) == {worse: LANE_MISS_TRIES}
    rpc.asked = []
    assert run(conn, rpc)["lane_missed"] == 1
    assert rpc.asked == []                                    # given up, still reported


def test_full_scan_after_the_lane_adds_the_same_rows_as_the_full_scan_alone():
    big, small = 800_000_000, 200_000_000
    rcs = [pull(1, OP, V(1), block=TIP),                                                       # D8 + collector
           pull(2, OP2, V(2), recipient=COLLECT, value=big, block=TIP),                        # split over two txs
           pull(3, OP2, V(2), recipient=a(0x22), value=small, block=TIP),
           *[pull(10 + i, OP3, V(10 + i), recipient=OP3, block=TIP) for i in range(3)],        # self-pulls
           pull(20, a(0x33), V(20), recipient=a(0x34), to=ROUTER, block=TIP)]                  # not for the lane
    logs, meta = split_receipts(rcs)

    def rpc():
        return LaneRpc({TIP: rcs}, codes={ROUTER: "0x" + "60806040" * 40})

    def full(conn):
        ctx = make_ctx(rpc())
        ctx.conn, ctx.tokens.conn = conn, conn
        scan.load_state(ctx)
        scan.process_chunk(ctx, TIP, TIP, logs, txmeta=meta)

    alone, both = connect(":memory:"), connect(":memory:")
    full(alone)
    run(both, rpc(), start=TIP)
    assert rows(both)["evidence"]                              # the lane did find things before the full pass
    full(both)
    assert rows(both) == rows(alone)
    assert {"eoa_spender_pull", "split_xtx"} <= {r[2] for r in rows(alone)["evidence"]} and rows(alone)["payouts"]


def test_enabled(monkeypatch):
    monkeypatch.delenv("DRAINERWATCH_SOURCE", raising=False)
    monkeypatch.delenv("DRAINERWATCH_LANE", raising=False)
    monkeypatch.setitem(CHAINS, "nostable", dict(CHAINS["eth"]))
    assert lane.enabled("eth", None) and lane.enabled("eth", "receipts")
    off = [("tron", "receipts"), ("nostable", "receipts"), ("eth", "logs"), ("bsc", None), ("base", "receipts")]   # base: not opted in
    assert not any(lane.enabled(c, s) for c, s in off)
    monkeypatch.setenv("DRAINERWATCH_SOURCE", "logs")
    assert not lane.enabled("eth", None) and lane.enabled("eth", "receipts")
    monkeypatch.setenv("DRAINERWATCH_LANE", "0")
    assert not lane.enabled("eth", "receipts")


def test_run_chain_box_and_failures(monkeypatch):
    monkeypatch.delenv("DRAINERWATCH_LANE", raising=False)
    conn = connect(":memory:")
    boxes = []

    def ok(conn_, chain, seeds, labels, prices, rpc=None, deadline=None):
        boxes.append(deadline - time.monotonic())
        return {"lane_blocks": 1}
    monkeypatch.setattr(lane, "run", ok)

    def call(left, source="receipts"):
        return lane.run_chain(conn, "eth", None, SeedSet(), {}, None, time.monotonic() + left, source)
    assert call(100) == {"lane_blocks": 1} and 24 < boxes[-1] <= 25
    assert call(100_000) and lane.LANE_TIME_BOX - 1 < boxes[-1] <= lane.LANE_TIME_BOX
    assert call(30) is None and call(100, "logs") is None and len(boxes) == 2

    def boom(conn_, *a_, **kw):
        meta_set(conn_, "lane:eth", 1)
        raise RuntimeError("node broke")
    monkeypatch.setattr(lane, "run", boom)
    assert call(100) is None
    assert meta_get(conn, "lane:eth") is None                  # rolled back, connection usable


def test_scan_chains_runs_the_lane_before_the_head_scan_and_merges_its_stats(monkeypatch):
    order = []
    monkeypatch.setattr(cli.seedmod, "refresh", lambda conn: SeedSet())
    monkeypatch.setattr(cli.enrich, "refresh_labels", lambda conn, chains: None)
    monkeypatch.setattr(cli.enrich, "load_labels", lambda conn: {})
    monkeypatch.setattr(cli, "Prices", lambda conn: SimpleNamespace(refresh=lambda: None))
    monkeypatch.setattr(cli, "Rpc", lambda ch: ch)
    monkeypatch.setattr(cli.lane, "run_chain", lambda *a_: order.append("lane") or {"lane_blocks": 7})
    monkeypatch.setattr(cli.scan, "scan_chain", lambda *a_, **kw: order.append("head") or {"blocks": 3})
    stats = cli.scan_chains(connect(":memory:"), ["eth"], None, 100)[0]
    assert order == ["lane", "head"] and stats["eth"] == {"blocks": 3, "lane_blocks": 7}
    monkeypatch.setattr(cli.lane, "run_chain", lambda *a_: None)
    assert cli.scan_chains(connect(":memory:"), ["eth"], None, 100)[0]["eth"] == {"blocks": 3}


def test_lane_command_passes_the_range_and_budget(monkeypatch, tmp_path, capsys):
    got = {}
    monkeypatch.setattr(cli.seedmod, "refresh", lambda conn: SeedSet())
    monkeypatch.setattr(cli.enrich, "refresh_labels", lambda conn, chains: None)
    monkeypatch.setattr(cli.enrich, "load_labels", lambda conn: {})
    monkeypatch.setattr(cli, "Prices", lambda conn: SimpleNamespace(refresh=lambda: None))
    monkeypatch.setattr(cli.lane, "run", lambda conn, chain, sd, labels, prices, **kw: got.update(kw, chain=chain)
                        or {"lane_blocks": 2})
    cli.main(["lane", "--chain", "eth", "--db", str(tmp_path / "x.sqlite"), "--start", "5", "--budget-sec", "60"])
    assert (got["chain"], got["start"], got["end"]) == ("eth", 5, None)
    assert 50 < got["deadline"] - time.monotonic() <= 60 and '"lane_blocks": 2' in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["lane", "--chain", "tron"])


def test_the_dust_poisoning_rule_runs_in_the_full_scan_only(monkeypatch):
    """Its attack ratio is a sender's dust txs over ALL its txs of the chunk: on the lane's part of a chunk it is wrong."""
    from drainerwatch import gscan
    calls = []
    monkeypatch.setattr(gscan, "poison_ext", lambda ctx, *a_: calls.append(getattr(ctx, "lane", False)))
    rcs = [pull(1, OP, V(1), block=TIP)]
    run(connect(":memory:"), LaneRpc({TIP: rcs}), start=TIP)
    assert calls == []
    ctx = make_ctx(LaneRpc({TIP: rcs}))
    logs, meta = split_receipts(rcs)
    scan.process_chunk(ctx, TIP, TIP, logs, txmeta=meta)
    assert calls == [False]


def test_run_chain_logs_what_the_lane_did(monkeypatch, caplog):
    """Seen 2026-12-29 in the public job log: the scan summary shows the head scan only, the lane left no line."""
    import logging
    monkeypatch.delenv("DRAINERWATCH_SOURCE", raising=False)
    monkeypatch.delenv("DRAINERWATCH_LANE", raising=False)
    conn = connect(":memory:")
    meta_set(conn, "lane:eth", TIP - 1)
    with caplog.at_level(logging.INFO, logger="drainerwatch.lane"):
        st = lane.run_chain(conn, "eth", LaneRpc({TIP: [pull(1, OP, V(1), block=TIP)]}), SeedSet(), {}, make_ctx(FakeRpc()).prices,
                            time.monotonic() + 600)
    assert st["lane_blocks"] == 1
    assert any("fast lane" in r.getMessage() and "'lane_blocks': 1" in r.getMessage() for r in caplog.records)

