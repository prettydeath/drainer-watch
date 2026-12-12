"""Missed pulls (audit 2026-12-12): D8 self-pulls of flagged spenders, single-block scans and the bounded pull re-scan
of known T1/T2 spenders (rescan.py). Synthetic data only."""
import json
import time

from drainerwatch import detectors, rescan, rollup, scan, tron_scan
from drainerwatch.constants import RESCAN_INTERVAL_SEC, RESCAN_LOOKBACK_SEC, TRON_USDT
from drainerwatch.db import add_evidence, connect, meta_get, meta_set
from drainerwatch.prices import Prices
from drainerwatch.rpc import parse_logs, split_receipts
from drainerwatch.seeds import SeedSet
from drainerwatch.tron import to_hex
from drainerwatch.util import iso
from tests.helpers import FakeRpc, a, make_ctx, transfer_log, tx_hash
from tests.test_tron import (CONTRACT, OPERATOR, FakeTronRpc, T, blk, fixture, h, info, tlog, trig, trx, verify20)

USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
OP, OTHER = a(0x0B), a(0x0C)
V = lambda i: a(0xABC000 + i)  # noqa: E731
NOW = 1_800_000_000


def rc(hh, frm, to, logs, block=100):
    return {"transactionHash": hh, "from": frm, "to": to, "blockNumber": hex(block), "contractAddress": None,
            "status": "0x1", "logs": logs}


def self_pull(victims, spender=OP, block=100, value=3_858_000_000, base=1000):
    """transferFrom(victim -> spender) sent by the spender itself (recipient == tx.from)."""
    logs, rcs = [], []
    for i, v in enumerate(victims):
        hh = tx_hash(base + i)
        lg = [transfer_log(hh, USDT, v, spender, value, block=block, li=i)]
        logs += lg
        rcs.append(rc(hh, spender, USDT, lg, block))
    return logs, rcs


def add_subject(conn, chain, addr, tier="T2", first_seen=NOW - 86400, labels=("zero_nonce_multi",)):
    conn.execute("INSERT INTO contracts(chain,address,tier,first_seen,labels) VALUES(?,?,?,?,?)",
                 (chain, addr, tier, iso(first_seen), json.dumps(list(labels))))


# ---------- D8 self-pull ----------
def test_d8_self_pull_only_for_flagged_or_zero_nonce_approved_spender():
    logs, rcs = self_pull([V(1)])
    tr, _ = parse_logs(logs)
    meta = split_receipts(rcs)[1]
    assert detectors.d8_candidates(tr, meta, lambda x: False) == []              # custodial sweep shape: default skip
    (c,) = detectors.d8_candidates(tr, meta, lambda x: False, lambda sp, v: sp == OP and v == V(1))
    assert (c["spender"], c["frm"], c["to"]) == (OP, V(1), OP)
    assert detectors.d8_candidates(tr, meta, lambda x: False, lambda sp, v: False) == []


def run_chunk(ctx, victims, base=1000):
    logs, rcs = self_pull(victims, base=base)
    scan.process_chunk(ctx, 100, 100, logs, txmeta=split_receipts(rcs)[1])


def test_d8_self_pull_of_t2_spender_is_a_drain_without_collector_payout():
    ctx = make_ctx(FakeRpc(symbols={USDT: ("USDT", 6)}))
    run_chunk(ctx, [V(1)])
    assert ctx.conn.execute("SELECT COUNT(*) FROM drains").fetchone()[0] == 0     # unknown spender: nothing
    add_subject(ctx.conn, "eth", OP)
    scan.refresh_known(ctx)
    run_chunk(ctx, [V(2)], base=2000)
    d = ctx.conn.execute("SELECT victim,drainer,recipient,usd FROM drains").fetchone()
    assert tuple(d) == (V(2), OP, OP, 3858.0)
    assert ctx.conn.execute("SELECT type FROM evidence WHERE address=?", (OP,)).fetchone()[0] == "eoa_spender_pull"
    assert ctx.conn.execute("SELECT COUNT(*) FROM payouts").fetchone()[0] == 0     # no self "collector" wallet


def test_d8_self_pull_after_zero_nonce_approval_of_the_same_victim():
    ctx = make_ctx(FakeRpc(symbols={USDT: ("USDT", 6)}))
    add_evidence(ctx.conn, "eth", OP, "zero_nonce_spender", tx_hash(1), 90, NOW, dict(victim=V(1), token=USDT))
    scan.refresh_known(ctx)
    run_chunk(ctx, [V(2)])                                    # another victim: no zero-nonce approval on record
    assert ctx.conn.execute("SELECT COUNT(*) FROM drains").fetchone()[0] == 0
    run_chunk(ctx, [V(1)], base=3000)
    assert ctx.conn.execute("SELECT victim FROM drains").fetchone()[0] == V(1)
    rows = {r["address"]: r for r in rollup.rollup(ctx.conn, SeedSet(), {})}
    assert {"eoa_spender_pull", "zero_nonce_pull"} <= set(rows[OP]["labels"])


def test_refresh_known_reads_zero_nonce_pairs_incrementally():
    ctx = make_ctx()
    add_evidence(ctx.conn, "eth", OP, "zero_nonce_spender", tx_hash(1), 90, NOW, dict(victim=V(1)))
    scan.refresh_known(ctx)
    add_evidence(ctx.conn, "eth", OP, "zero_nonce_spender", tx_hash(2), 91, NOW, dict(victim=V(2)))
    add_evidence(ctx.conn, "base", OP, "zero_nonce_spender", tx_hash(3), 91, NOW, dict(victim=V(3)))
    scan.refresh_known(ctx)
    assert ctx.zn_pairs == {(OP, V(1)), (OP, V(2))}


# ---------- single-block scans ----------
class BlockRpc(FakeRpc):
    def __init__(self, receipts, fail=()):
        super().__init__(symbols={USDT: ("USDT", 6)})
        self.receipts, self.fail, self.asked = receipts, set(fail), []
        self.last_size = None

    def block_number(self):
        return 10_000

    def iter_receipts(self, a_, b_, deadline, size=10):
        for n in range(a_, b_ + 1):
            self.asked.append(n)
            if n in self.fail:
                self.errors += 1
                yield n, n, [], {}
                continue
            logs, meta = split_receipts(self.receipts.get(n, []))
            yield n, n, logs, meta


def test_scan_chain_blocks_scans_only_the_listed_blocks_and_never_moves_the_cursor():
    conn = connect(":memory:")
    meta_set(conn, "cursor:eth", 9000)
    _, rcs = self_pull([V(1)], block=500)
    rpc = BlockRpc({500: rcs}, fail={700})
    st = scan.scan_chain(conn, "eth", SeedSet(), {}, Prices(None, {"ETH": 2000.0}), rpc=rpc, blocks=[700, 500, 500],
                         source="receipts")
    assert rpc.asked == [500, 700] and st["scanned"] == [500]                  # 700 not served: not scanned
    assert meta_get(conn, "cursor:eth") == "9000" and meta_get(conn, "head:eth") is None


def test_scan_tron_blocks_scans_only_the_listed_blocks():
    asked = []

    class R(FakeTronRpc):
        def block_number(self):
            return 5000

        def blocks(self, a_, b_):
            asked.append((a_, b_))
            return [blk(n, []) for n in range(a_, b_ + 1)]

        def tx_infos(self, ns, deadline=None):
            return {n: [] for n in ns}
    conn = connect(":memory:")
    meta_set(conn, "cursor:tron", 4000)
    st = tron_scan.scan_tron(conn, SeedSet(), {}, Prices(native={}), rpc=R(), blocks=[30, 10])
    assert asked == [(10, 10), (30, 30)] and st["scanned"] == [10, 30]
    assert meta_get(conn, "cursor:tron") == "4000"


# ---------- activity parsing ----------
class FakeEs:
    def __init__(self, rows):
        self.rows, self.params, self.unsupported, self.enabled = rows, [], set(), True

    def call(self, chain, params):
        self.params.append(params)
        return [r for r in self.rows if params["startblock"] <= int(r["blockNumber"]) <= params["endblock"]]


def es_tx(hh, block, frm, to, inp, err="0"):
    return dict(hash=hh, blockNumber=str(block), timeStamp=str(NOW), **{"from": frm}, to=to, input=inp, isError=err,
                txreceipt_status="1" if err == "0" else "0")


def tf_input(frm, to, value=1):
    return "0x23b872dd" + "0" * 24 + frm[2:] + "0" * 24 + to[2:] + f"{value:064x}"


def test_evm_activity_marks_pull_calls_and_calls_into_the_subject():
    rows = [es_tx(tx_hash(1), 10, OP, USDT, tf_input(V(1), OP)),                # pull it sent (self-pull)
            es_tx(tx_hash(2), 11, OP, USDT, "0xa9059cbb" + "00" * 64),          # forward: not a pull
            es_tx(tx_hash(3), 12, OP, OTHER, "0x"),                             # plain ETH
            es_tx(tx_hash(4), 13, OTHER, OP, "0x12345678"),                     # call into the subject (7702 / contract)
            es_tx(tx_hash(5), 14, OP, USDT, tf_input(V(2), OP), err="1")]       # reverted
    got = rescan.evm_activity(FakeEs(rows), "eth", OP, 0, 100)
    assert [(x["block"], x["cand"]) for x in got] == [(10, True), (11, False), (12, False), (13, True), (14, False)]


def test_tron_activity_marks_calls_into_contract_and_signed_non_transfers():
    def tg(txid, n, owner, target, data, ok=True, typ="TriggerSmartContract"):
        return {"txID": txid, "blockNumber": n, "block_timestamp": (NOW + n) * 1000,
                "raw_data": {"contract": [{"type": typ, "parameter": {"value": {
                    "owner_address": to_hex(owner), "contract_address": to_hex(target), "data": data}}}]},
                "ret": [{"contractRet": "SUCCESS" if ok else "REVERT"}]}

    class R:
        def account_txs(self, addr, start, limit):
            return [tg(h(1), 1, OPERATOR, CONTRACT, verify20(TRON_USDT, T(0xB1), T(0xD1), 5)),
                    tg(h(2), 2, OPERATOR, CONTRACT, verify20(TRON_USDT, T(0xB1), T(0xD1), 5), ok=False),
                    tg(h(3), 3, CONTRACT, TRON_USDT, "a9059cbb" + "00" * 64)]
    got = rescan.tron_activity(R(), CONTRACT, 0)
    assert [(x["block"], x["cand"]) for x in got] == [(1, True), (2, False), (3, False)]
    assert got[0]["pos"] == (NOW + 1) * 1000


# ---------- the re-scan run ----------
def page(*items):
    return [dict(tx=t, block=b, pos=b, cand=c) for t, b, c in items]


def test_rescan_picks_never_scanned_first_then_page_left_then_due():
    conn = connect(":memory:")
    for addr, tier, fs in ((a(1), "T2", NOW - 10), (a(2), "T1", NOW - 99), (a(3), "T2", NOW - 5), (a(4), "T2", NOW),
                           (a(5), "T2", NOW), (a(6), "T3", NOW)):
        add_subject(conn, "eth", addr, tier, fs)
    meta_set(conn, "rescan:eth:" + a(4), json.dumps({"from": 1, "at": NOW - 100, "more": 1}))
    meta_set(conn, "rescan:eth:" + a(5), json.dumps({"from": 1, "at": NOW - 100, "more": 0}))      # caught up, recent
    got = [r["address"] for r in rescan.pick_subjects(conn, "eth", NOW, 10)]
    assert got == [a(2), a(3), a(1), a(4)]
    later = [r["address"] for r in rescan.pick_subjects(conn, "eth", NOW + RESCAN_INTERVAL_SEC, 10)]
    assert later[-1] == a(5)


def test_rescan_run_cursor_caps_and_known_drains():
    conn = connect(":memory:")
    add_subject(conn, "eth", OP, first_seen=NOW - 86400)
    conn.execute("INSERT INTO drains(chain,tx,log_index,drainer) VALUES('eth',?,0,?)", (tx_hash(1), OP))
    meta_set(conn, "rescan:eth:" + OP, json.dumps({"from": 0, "at": 0, "more": 1}))
    pages, scanned = [], []
    data = page((tx_hash(1), 10, True), (tx_hash(2), 20, True), (tx_hash(3), 20, False), (tx_hash(4), 30, True),
                (tx_hash(5), 40, True), (tx_hash(6), 50, False))

    def fetch(addr, start):
        pages.append(start)
        return [x for x in data if x["pos"] >= start]

    def scan_blocks(blocks):
        scanned.append(list(blocks))
        return [b for b in blocks if b != 30]               # block 30: the node failed it
    st = rescan.run(conn, "eth", fetch, scan_blocks, end_block=1_000_000, now=NOW, max_blocks=3)
    assert st["skipped_known"] == 1 and st["candidates"] == 3 and scanned == [[20, 30, 40]] and pages == [0]
    s = json.loads(meta_get(conn, "rescan:eth:" + OP))
    assert s == {"from": 30, "at": NOW, "more": 1}            # never past the unscanned block
    rescan.run(conn, "eth", fetch, lambda bl: scanned.append(list(bl)) or list(bl), end_block=1_000_000, now=NOW + 1)
    assert pages[-1] == 30 and scanned[-1] == [30, 40]
    assert json.loads(meta_get(conn, "rescan:eth:" + OP)) == {"from": 51, "at": NOW + 1, "more": 0}


def test_rescan_block_budget_leaves_the_rest_for_next_run():
    conn = connect(":memory:")
    add_subject(conn, "eth", OP)
    base = 10 ** 6 - (86400 + RESCAN_LOOKBACK_SEC) // 12     # first start: first_seen - lookback, in blocks
    data = page(*[(tx_hash(i), base + i, True) for i in range(5)])
    starts = []
    st = rescan.run(conn, "eth", lambda ad, s: starts.append(s) or [x for x in data if x["pos"] >= s], lambda bl: bl,
                    end_block=10 ** 6, now=NOW, max_blocks=2)
    assert starts == [base] and st["blocks"] == 2
    assert json.loads(meta_get(conn, "rescan:eth:" + OP)) == {"from": base + 2, "at": NOW, "more": 1}


def test_rescan_unavailable_source_keeps_state():
    conn = connect(":memory:")
    add_subject(conn, "eth", OP)
    st = rescan.run(conn, "eth", lambda ad, s: None, lambda bl: bl, end_block=100, now=NOW)
    assert st["unavailable"] == 1 and meta_get(conn, "rescan:eth:" + OP) is None


def test_full_page_continues_at_its_last_block():
    conn = connect(":memory:")
    add_subject(conn, "eth", OP)
    data = page((tx_hash(1), 10, False), (tx_hash(2), 12, False))
    rescan.run(conn, "eth", lambda ad, s: data, lambda bl: bl, end_block=10 ** 6, now=NOW, page=2)
    assert json.loads(meta_get(conn, "rescan:eth:" + OP))["from"] == 12          # the last block may hold more txs


# ---------- end to end ----------
def test_end_to_end_evm_missed_self_pulls_are_recovered():
    """A T2 zero-nonce spender pulled into itself in blocks the head scan already passed (old D8 rule)."""
    conn = connect(":memory:")
    add_subject(conn, "eth", OP)
    _, r1 = self_pull([V(1)], block=500, base=100)
    _, r2 = self_pull([V(2)], block=600, base=200)
    rpc = BlockRpc({500: r1, 600: r2})
    es = FakeEs([es_tx(tx_hash(100), 500, OP, USDT, tf_input(V(1), OP)),
                 es_tx(tx_hash(101), 501, OP, USDT, "0xa9059cbb" + "00" * 64),
                 es_tx(tx_hash(200), 600, OP, USDT, tf_input(V(2), OP))])
    st = {"head": 10_000, "done": 9_000, "lag": 0, "source": "receipts"}
    res = rescan.run_chain(conn, "eth", st, rpc, SeedSet(), {}, Prices(None, {"ETH": 2000.0}),
                           time.monotonic() + 300, es=es, now=NOW)
    assert res["blocks"] == 2 and res["drains"] == 2 and rpc.asked == [500, 600]
    assert {r["victim"] for r in conn.execute("SELECT victim FROM drains WHERE drainer=?", (OP,))} == {V(1), V(2)}
    again = rescan.run_chain(conn, "eth", st, rpc, SeedSet(), {}, Prices(None, {"ETH": 2000.0}),
                             time.monotonic() + 300, es=es, now=NOW + RESCAN_INTERVAL_SEC)
    assert again["blocks"] == 0 and conn.execute("SELECT COUNT(*) FROM drains").fetchone()[0] == 2
    meta_set(conn, "rescan:eth:" + OP, json.dumps({"from": 0, "at": 0, "more": 1}))    # page read again from the start
    again = rescan.run_chain(conn, "eth", st, rpc, SeedSet(), {}, Prices(None, {"ETH": 2000.0}),
                             time.monotonic() + 300, es=es, now=NOW + 2 * RESCAN_INTERVAL_SEC)
    assert again["skipped_known"] == 2 and again["blocks"] == 0       # pulls already in drains: no block re-scanned


def test_end_to_end_tron_kit_pull_before_first_seen_is_recovered():
    """A kit contract first seen today had pulled in an old block (before the scanner existed)."""
    victim, big = T(0xB7), T(0xD7)
    old = 1_000
    blocks = {old: (blk(old, [trig(h(77), OPERATOR, CONTRACT, verify20(TRON_USDT, victim, big, 53_000 * 10 ** 6))]),
                    [info(h(77), [tlog(TRON_USDT, victim, big, 53_000 * 10 ** 6)])]),
              old + 1: (blk(old + 1, [trx(h(78), OPERATOR, big, 1)]), [info(h(78))])}

    class R(FakeTronRpc):
        trongrid, pool = True, ["k"]

        def block_number(self):
            return 90_000

        def blocks(self, a_, b_):
            return [blocks[n][0] for n in range(a_, b_ + 1) if n in blocks]

        def tx_infos(self, ns, deadline=None):
            return {n: blocks[n][1] for n in ns if n in blocks}

        def account_txs(self, addr, start, limit):
            ts = (3 * old + 1_800_000_000) * 1000
            return [{"txID": h(77), "blockNumber": old, "block_timestamp": ts, "ret": [{"contractRet": "SUCCESS"}],
                     "raw_data": {"contract": [{"type": "TriggerSmartContract", "parameter": {"value": {
                         "owner_address": to_hex(OPERATOR), "contract_address": to_hex(CONTRACT),
                         "data": verify20(TRON_USDT, victim, big, 1)}}}]}}] if addr == CONTRACT else []
    rpc = R({CONTRACT: dict(runtime=fixture(1), origin=OPERATOR, name="VerifyAccount")})
    conn = connect(":memory:")
    add_subject(conn, "tron", CONTRACT, "T1", NOW)
    res = rescan.run_chain(conn, "tron", {"head": 90_000, "lag": 0}, rpc, SeedSet(), {}, Prices(native={"TRX": 0.3}),
                           time.monotonic() + 300, now=NOW)
    assert res["drains"] == 1
    d = conn.execute("SELECT victim,drainer,usd FROM drains").fetchone()
    assert tuple(d) == (victim, CONTRACT, 53_000.0)
    assert conn.execute("SELECT detail FROM evidence WHERE type='kit_pull'").fetchone() is not None
