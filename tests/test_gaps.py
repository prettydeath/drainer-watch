"""Gap log (intervals, migration, horizon) and backfill with the leftover scan budget (offline)."""
import json
import time

import pytest

from drainerwatch import gaps as G, render, scan, tron_scan
from drainerwatch.constants import BACKFILL_RESERVE_SEC, CHAINS, GAP_HORIZON_SEC
from drainerwatch.db import connect, meta_get, meta_set
from drainerwatch.prices import Prices
from drainerwatch.seeds import SeedSet
from drainerwatch.util import HttpError

NOW = 1_800_000_000


def pend(conn, chain="eth"):
    return [(g["from"], g["to"]) for g in G.load_gaps(conn, chain) if g["state"] == "pending"]


def boom(msg):
    def f(n):
        raise HttpError(msg)
    return f


def test_merge_and_shrink():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 200, NOW)
    G.add_gap(conn, "eth", 150, 300, NOW + 5)          # overlap
    G.add_gap(conn, "eth", 301, 400, NOW)               # adjacent
    G.add_gap(conn, "eth", 600, 700, NOW)
    assert pend(conn) == [(100, 400), (600, 700)]
    assert G.load_gaps(conn, "eth")[0]["at"] == NOW + 5
    assert G.settle(conn, "eth", 350, 650, None, NOW) == 51 + 51             # trims both, splits nothing
    assert pend(conn) == [(100, 349), (651, 700)]
    assert G.counters(conn, "eth")["filled_blocks"] == 102
    assert G.settle(conn, "eth", 200, 250, None, NOW) == 51                  # splits one interval in two
    assert pend(conn) == [(100, 199), (251, 349), (651, 700)]
    assert G.settle(conn, "eth", 0, 120, G.LOST, NOW) == 21
    assert [(g["from"], g["to"], g["state"]) for g in G.load_gaps(conn, "eth")][:2] == [(100, 120, "lost"), (121, 199, "pending")]
    assert G.counters(conn, "eth")["lost_blocks"] == 21
    G.add_gap(conn, "eth", 10, 5)                                            # empty range ignored
    assert len(G.load_gaps(conn, "eth")) == 4


def test_migrates_old_list_without_state():
    conn = connect(":memory:")
    meta_set(conn, "gaps:eth", json.dumps([{"from": 10, "to": 20, "at": NOW}, {"from": 30, "to": 40, "at": NOW}]))
    gaps = G.load_gaps(conn, "eth")
    assert [g["state"] for g in gaps] == ["pending", "pending"] and G.blocks(gaps) == 22
    assert G.counters(conn, "eth") == dict(filled_blocks=0, lost_blocks=0, last_at=None)
    meta_set(conn, "gaps:eth", "not json")
    assert G.load_gaps(conn, "eth") == []


def test_horizon_drops_old_and_counts_pending_as_lost():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 1, 100, NOW - GAP_HORIZON_SEC - 10)
    G.add_gap(conn, "eth", 500, 600, NOW)               # saving at NOW drops the first one
    assert pend(conn) == [(500, 600)]
    assert G.counters(conn, "eth")["lost_blocks"] == 100


class Scan:
    """Fake slice scanner: records calls, processes up to `cap` blocks per call from the slice start."""
    def __init__(self, cap=10 ** 9, errs=0):
        self.calls, self.cap, self.errs = [], cap, errs

    def __call__(self, a, b, dl):
        self.calls.append((a, b))
        return min(b, a + self.cap - 1), self.errs


def run(conn, scan_, probe=lambda n: True, speed=None, max_blocks=1000, head=10_000, secs=100, chain="eth"):
    return G.backfill(conn, chain, head, scan_, probe, time.monotonic() + secs, speed, max_blocks, NOW)


def test_backfill_newest_first_and_slice_sized_by_speed():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 199, NOW)
    G.add_gap(conn, "eth", 500, 999, NOW)
    s = Scan()
    assert run(conn, s, max_blocks=200) == 600 and s.calls[0] == (800, 999)   # newest end of the newest interval first
    assert s.calls[1] == (600, 799) and s.calls[-1] == (100, 199) and pend(conn) == []
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 0, 9999, NOW)
    s = Scan()
    run(conn, s, speed=2.0, secs=40, max_blocks=10 ** 6)                      # ~2 blocks/s * 40 s: at most ~80 per slice
    assert 1 <= s.calls[0][1] - s.calls[0][0] + 1 <= 80


def test_backfill_budget_and_deadline_cut():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 999, NOW)
    s = Scan()
    assert run(conn, s, secs=5) == 0 and s.calls == []                        # less than BACKFILL_MIN_SEC left: never starts
    s = Scan(cap=300)                                                         # the deadline cut the slice: oldest 300 of it done
    assert run(conn, s, max_blocks=500, secs=100) >= 300
    assert s.calls[:2] == [(500, 999), (800, 999)]                            # only 500-799 was shrunk away, the rest stays


def test_run_backfill_reserve_and_lag_skip(monkeypatch):
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 999, NOW)
    seen = {}
    monkeypatch.setattr(G, "backfill", lambda conn_, chain, head, scan_, probe, deadline, speed, mb, now=None:
                        seen.update(deadline=deadline, speed=speed, mb=mb) or 0)
    rpc = type("R", (), {"errors": 0})()
    dl = time.monotonic() + 400
    st = dict(lag=5, blocks=50, head=1000, source="logs", rpc_errors=0)
    G.run_backfill(conn, "eth", st, 25.0, rpc, SeedSet(), {}, Prices(None, {}), dl)
    assert seen["deadline"] == pytest.approx(dl - BACKFILL_RESERVE_SEC, abs=1) and seen["speed"] == 2.0
    seen.clear()
    G.run_backfill(conn, "eth", dict(st, lag=CHAINS["eth"]["max_blocks"] + 1), 25.0, rpc, SeedSet(), {}, Prices(None, {}), dl)
    assert not seen                                                           # head scan still a run behind: no backfill


def test_cursor_head_scan_at_never_move():
    class R:
        errors = calls = limit_hits = 0
        last_size = None

        def block_number(self):
            return 5000

        def iter_logs(self, a, b, deadline, size):
            return iter(())
    conn = connect(":memory:")
    for k, v in (("cursor:bsc", 4000), ("head:bsc", 4900), ("scan_at:bsc", 111)):
        meta_set(conn, k, v)
    st = scan.scan_chain(conn, "bsc", SeedSet(), {}, Prices(None, {}), rpc=R(), start=100, end=130, persist_cursor=False)
    assert st["start"] == 100
    assert [meta_get(conn, k) for k in ("cursor:bsc", "head:bsc", "scan_at:bsc")] == ["4000", "4900", "111"]


def test_pruned_error_marks_lost_but_timeout_does_not():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 999, NOW)
    s = Scan()
    probe = G._guard(boom("RPC error: {'code': -32000, 'message': 'missing trie node abc'}"))
    assert run(conn, s, probe=probe) == 0 and pend(conn) == [] and s.calls == []
    assert G.counters(conn, "eth")["lost_blocks"] == 900 and G.load_gaps(conn, "eth")[0]["state"] == "lost"
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 999, NOW)
    for msg in ("https://x: retries exhausted (HTTP 429)", "timeout reading", "RPC error: header not found (timed out)"):
        assert run(conn, Scan(), probe=G._guard(boom(msg))) == 0 and pend(conn) == [(100, 999)]
    assert G.counters(conn, "eth")["lost_blocks"] == 0
    assert G.is_missing("History has been pruned") and not G.is_missing("HTTP 429 too old")
    assert run(conn, Scan(), probe=boom("not an http error")) == 0 and pend(conn) == [(100, 999)]   # unknown: paused, not lost


def test_bisect_boundary_inside_slice():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 999, NOW)
    s = Scan()
    run(conn, s, probe=lambda n: n >= 700)                                   # node keeps blocks >= 700
    assert s.calls == [(700, 999)] and pend(conn) == []
    assert [(g["from"], g["to"], g["state"]) for g in G.load_gaps(conn, "eth")] == [(100, 699, "lost")]


def test_rpc_errors_in_slice_keep_interval_until_max_tries():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 199, NOW)
    s = Scan(errs=1)
    run(conn, s)
    assert pend(conn) == [(100, 199)] and G.load_gaps(conn, "eth")[0]["tries"] == 1
    run(conn, s)
    run(conn, s)                                                              # third failure: accepted like the head scan does
    assert pend(conn) == [] and len(s.calls) == 3


def test_bsc_max_age_marks_old_lost_without_probing():
    conn = connect(":memory:")
    head = 200_000
    edge = head - int(CHAINS["bsc"]["backfill_max_age_sec"] / CHAINS["bsc"]["block_sec"])
    G.add_gap(conn, "bsc", 1, edge + 49, NOW)                                 # 50 blocks of it are inside the window
    probed, s = [], Scan()
    run(conn, s, probe=lambda n: probed.append(n) or True, head=head, chain="bsc")
    assert (1, edge, "lost") in [(g["from"], g["to"], g["state"]) for g in G.load_gaps(conn, "bsc")]
    assert s.calls == [(edge + 1, edge + 49)] and min(probed) > edge and pend(conn, "bsc") == []
    other = connect(":memory:")                                               # ETH / Base / TRON: no max age
    G.add_gap(other, "eth", 1, 50, NOW)
    assert G.age_out(other, "eth", 10 ** 9, NOW) == 0


def test_tron_backfill_uses_scan_tron_without_moving_the_cursor(monkeypatch):
    conn = connect(":memory:")
    meta_set(conn, "cursor:tron", 9000)
    meta_set(conn, "head:tron", 9100)
    G.add_gap(conn, "tron", 1000, 1999, NOW)
    calls = []

    def fake(conn_, seeds, labels, prices, deadline=None, rpc=None, start=None, end=None, persist_cursor=True, **kw):
        calls.append((start, end, persist_cursor))
        return dict(done=end)
    monkeypatch.setattr(tron_scan, "scan_tron", fake)

    class Rpc:
        errors = 0
        keyless = False

        def post(self, path, body, retries=6):
            return {"block_header": {"raw_data": {"number": 1}}}
    st = dict(lag=3, blocks=100, head=9100, rpc_errors=0)
    G.run_backfill(conn, "tron", st, 10.0, Rpc(), SeedSet(), {}, Prices(None, {}), time.monotonic() + 200)
    assert calls and all(c[2] is False for c in calls) and calls[0][1] == 1999
    assert meta_get(conn, "cursor:tron") == "9000" and meta_get(conn, "head:tron") == "9100"
    assert G.counters(conn, "tron")["filled_blocks"] == sum(c[1] - c[0] + 1 for c in calls)
    conn2 = connect(":memory:")                                               # the node answers with no block at all: lost
    G.add_gap(conn2, "tron", 1000, 1999, NOW)
    Rpc.post = lambda self, path, body, retries=6: {}
    G.run_backfill(conn2, "tron", st, 10.0, Rpc(), SeedSet(), {}, Prices(None, {}), time.monotonic() + 200)
    assert G.load_gaps(conn2, "tron")[0]["state"] == "lost"


def test_render_fields():
    conn = connect(":memory:")
    meta_set(conn, "cursor:eth", 900)
    meta_set(conn, "head:eth", 905)
    now = int(time.time())
    for i in range(25):
        G.add_gap(conn, "eth", 10 + i * 10, 14 + i * 10, now)
    G.settle(conn, "eth", 10, 14, None)
    G.settle(conn, "eth", 20, 21, G.LOST)
    c = render.build_payload(conn)["chains"]["eth"]
    assert len(c["gaps"]) == 20 and c["gaps"][-1]["state"] == "pending" and set(c["gaps"][0]) == {"from", "to", "at", "state"}
    assert c["gap_blocks"] == 24 * 5 - 2 and c["gap_filled_blocks"] == 5 and c["gap_lost_blocks"] == 2


def test_shard_merge_copies_gapfill_meta():
    from drainerwatch import shards
    assert "gapfill" in shards.META_PREFIXES and "gaps" in shards.META_PREFIXES


# ---------- null receipts from a load-balanced public node (2026-11-30: 5,568 ETH blocks falsely lost) ----------
class NullRpc:
    """eth_getBlockReceipts answers null `nulls` times per block before the real (non-null) result."""
    def __init__(self, nulls, receipts=()):
        from drainerwatch.rpc import Rpc
        self.rpc = Rpc("eth", url="http://x")
        self.left, self.receipts = {}, list(receipts)
        self.nulls = nulls

        def call(method, params, retries=5):
            n = int(params[0], 16)
            self.left.setdefault(n, nulls)
            if self.left[n] > 0:
                self.left[n] -= 1
                return None
            return self.receipts
        self.rpc.call = call
        self.rpc.block_receipts = lambda nums, chunk=5: [None] * len(nums)


def test_receipts_of_retries_null_then_fallbacks(monkeypatch):
    from drainerwatch import rpc as R
    monkeypatch.setattr(R, "NULL_PAUSE_SEC", 0)
    asked = []

    def fake_http(method, url, **kw):
        asked.append(url)
        if "bad" in url:
            raise HttpError("HTTP 403")
        return {"result": None} if "null" in url else {"result": [{"transactionHash": "0x1"}]}
    monkeypatch.setattr(R, "http_json", fake_http)
    assert NullRpc(R.NULL_TRIES - 1).rpc.receipts_of(5) == [] and asked == []
    monkeypatch.setitem(CHAINS["eth"], "receipts_fallback", ("https://bad", "https://null", "https://good"))
    r = NullRpc(R.NULL_TRIES).rpc
    assert r.receipts_of(5) == [{"transactionHash": "0x1"}] and r.fallback_hits == 1
    assert asked == ["https://bad", "https://null", "https://good"]
    monkeypatch.setitem(CHAINS["eth"], "receipts_fallback", ("https://null",))
    assert NullRpc(R.NULL_TRIES).rpc.receipts_of(5) is None


def test_iter_receipts_null_is_an_error_never_an_empty_block(monkeypatch):
    from drainerwatch import rpc as R
    monkeypatch.setattr(R, "NULL_PAUSE_SEC", 0)
    monkeypatch.setitem(CHAINS["eth"], "receipts_fallback", ())
    r = NullRpc(10 ** 6).rpc
    out = list(r.iter_receipts(1, 3, time.monotonic() + 30, size=3))
    assert out == [(1, 3, [], {})] and r.errors == 3            # skipped AND counted, so backfill keeps the interval
    r = NullRpc(2).rpc
    list(r.iter_receipts(1, 3, time.monotonic() + 30, size=3))
    assert r.errors == 0


def test_revive_once_returns_lost_to_pending_and_runs_once():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 999, NOW)
    G.add_gap(conn, "eth", 2000, 2099, NOW)
    G.settle(conn, "eth", 100, 999, G.LOST, NOW)
    assert G.counters(conn, "eth")["lost_blocks"] == 900
    assert G.revive_once(conn, "eth", "t", NOW) == 900
    assert pend(conn) == [(100, 999), (2000, 2099)] and G.counters(conn, "eth")["lost_blocks"] == 0
    G.settle(conn, "eth", 100, 199, G.LOST, NOW)
    assert G.revive_once(conn, "eth", "t", NOW) == 0 and G.counters(conn, "eth")["lost_blocks"] == 100


def test_null_receipts_probe_pauses_never_lost():
    conn = connect(":memory:")
    G.add_gap(conn, "eth", 100, 999, NOW)
    msg = "receipts for block 999 came back null 5 times (transient)"
    assert not G.is_missing(msg)
    assert run(conn, Scan(), probe=G._guard(boom(msg))) == 0 and pend(conn) == [(100, 999)]
    assert G.counters(conn, "eth")["lost_blocks"] == 0
