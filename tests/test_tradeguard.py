"""tradeguard: victim-harm / value-return test, settlement recognition, 7702 spender attribution and the roll-up caps.

Fixtures are synthetic receipts shaped after public mainnet txs of case DW-ETH-C555 (a market maker / order solver,
EIP-7702 EOA 0xbeef02961503351625926ea9a11ae13b29f5c555, rated "Likely" before the guard):
  0x70b608328473551094da155e7b1bc648ed7acf1761c71bda7e181dccf4b7d2ad  1994 USDC (+6 USDC fee) in, SOPH back
  0x158a24060cbe5cbbaec7905e580250893686112a0db64601d17826ef6292dfe8  2110.83 USDT in, 16 575.95 0x52a8... back
  0x0859d511cb35d413937b356043354c796847afc0f4629447167c65418c2b2958  batch: two counterparties, token 0x99cd... back
  0x349ead794397d02ff9eb56c44419f079f3be2e360a7f1157aee9490fb9587e9b  order wallet (CREATE2 child) 142.008 WETH out,
                                                                      1inch limit-order fill pays its owner
"""
import json

from drainerwatch import detectors, freeze, policy, rollup, scan, tradeguard
from drainerwatch.constants import TOPIC_TRANSFER
from drainerwatch.db import add_evidence
from drainerwatch.detectors import assign_tier
from drainerwatch.prices import Prices
from drainerwatch.render import describe
from drainerwatch.rpc import parse_logs, split_receipts
from drainerwatch.seeds import SeedSet
from drainerwatch.tokens import Tokens
from tests.helpers import FakeRpc, a, make_ctx, pad, transfer_log

BEEF = "0xbeef02961503351625926ea9a11ae13b29f5c555"
EXEC = "0xbeeecce7f1b0f2040f40d746f2412ef46d3af508"          # one of the 30 vanity executor EOAs
DSLO = "0xcab2fa2eeab7065b45cbcf6e3936dde2506b4f6c"
BEBOP = "0xbbbbbbb520d69a9775e85b458c58c648259fad5f"
ONEINCH = "0x111111125421ca6dc452d289314280a0f8842a65"
FEE1 = "0x1111110f0f73c0b2ef09ec012eae758b3e03a902"          # fee collector (7702 EOA)
FEE2 = "0x1111115af63bfbcc151e5753e2ea1a29c79d2f01"
MM = "0xb7131fc8cdc43060a6210257f537dba5fcae6aed"             # hedge counterparty
SET2 = "0x8f10b468b06c6fd214b65f87778827f7d113f996"           # the maker's own settlement contract
USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
SOPH = "0x6b7774cb12ed7573a7586e7d0e62a2a563ddd3f0"
TOK52 = "0x52a8845df664d76c69d2eea607cd793565af42b8"
TOK99 = "0x99cd4ec3f88a45940936f469e4bb72a2a701eeb9"
V70 = "0x6150f95596d49890179ef7c16efe2e871dfdbc4a"
V158 = "0xdaf9a5464df8b90a4a04c2dc0978dfaa982bb8af"
V0859A, V0859B = "0x972b0caf4421302ceeeceefb30ca5a8b13111106", "0xb18f4044a14f48dbe1dd152132c3914385735ed5"
CHILD = "0xf9087ae5716d75e8bee131d218251cb3e71d4daf"
OWNER = "0xda279ff1693bac46105afbd7580bae56522280c5"
H70 = "0x70b608328473551094da155e7b1bc648ed7acf1761c71bda7e181dccf4b7d2ad"
H158 = "0x158a24060cbe5cbbaec7905e580250893686112a0db64601d17826ef6292dfe8"
H0859 = "0x0859d511cb35d413937b356043354c796847afc0f4629447167c65418c2b2958"
H349 = "0x349ead794397d02ff9eb56c44419f079f3be2e360a7f1157aee9490fb9587e9b"
DELEGATED = "0xef0100" + "5f3cbfbd7b449ac8bcdb7c9caaf8096a6a055624"   # 7702 delegation of 0xBEEf
E6, E18 = 10 ** 6, 10 ** 18
TS = 1_800_000_000


def ev_log(h, addr, topic0="0x" + "da67fd5e" + "00" * 28, li=0, block=100):
    """A non-Transfer event (protocol log) of a contract."""
    return dict(transactionHash=h, logIndex=hex(li), blockNumber=hex(block), address=addr, topics=[topic0], data="0x")


def weth_log(h, kind, who, wad, li=0, block=100):
    t = tradeguard.TOPIC_WETH_DEPOSIT if kind == "deposit" else tradeguard.TOPIC_WETH_WITHDRAWAL
    return dict(transactionHash=h, logIndex=hex(li), blockNumber=hex(block), address=WETH, topics=[t, pad(who)],
                data="0x" + f"{wad:064x}")


def rc(h, frm, to, logs, block=100):
    for i, lg in enumerate(logs):
        lg["logIndex"] = hex(i)
    return {"transactionHash": h, "from": frm, "to": to, "blockNumber": hex(block), "contractAddress": None,
            "status": "0x1", "logs": logs}


def r70(dslo=True, bebop=True, back=True):
    """0x70b6...: victim -> FEE1 6 USDC, victim -> 0xBEEf 1994 USDC, 0xBEEf hedges at MM, SOPH -> victim."""
    h = H70
    lg = ([ev_log(h, DSLO)] if dslo else []) + [transfer_log(h, USDC, V70, FEE1, 6 * E6),
                                                 transfer_log(h, USDC, V70, BEEF, 1994 * E6),
                                                 transfer_log(h, USDC, BEEF, MM, 1994 * E6),
                                                 transfer_log(h, SOPH, MM, BEEF, 2_438_671 * E18)]
    lg += [ev_log(h, BEBOP, "0x" + "add7095b" + "00" * 28)] if bebop else []
    lg += [transfer_log(h, SOPH, BEEF, V70, 2_424_660 * E18)] if back else []
    return rc(h, EXEC, BEEF, lg)


def price_stables(tok, raw):
    return {USDC: raw / E6, USDT: raw / E6, WETH: raw / E18 * 2000}.get(tok)


def legs(receipt):
    return parse_logs(receipt["logs"])[0]


# ---------- verdict ----------
def test_verdict_unpriced_return_counts_as_trade_with_swap_shape_or_settlement():
    r = r70()
    ex = tradeguard.receipt_extras("eth", r["logs"])
    assert ex["settle"] == ["BebopSettlement", "DSLOProtocol"] and DSLO in ex["others"]
    v = tradeguard.verdict(V70, legs(r), price_stables, ex)
    assert v["kind"] == "trade" and v["taken_usd"] == 2000.0 and v["back_unpriced"] == [SOPH]
    # no settlement logs: SOPH came from 0xBEEf, which received the victim's USDC in the same tx -> bilateral swap
    r = r70(dslo=False, bebop=False)
    v = tradeguard.verdict(V70, legs(r), price_stables, tradeguard.receipt_extras("eth", r["logs"]))
    assert (v["kind"], v["reason"]) == ("trade", "returned_unpriced_swap")
    # nothing came back and no protocol: a drain shape
    r = r70(dslo=False, bebop=False, back=False)
    assert tradeguard.verdict(V70, legs(r), price_stables, {})["kind"] is None
    # nothing came back but an order protocol settled the tx: settlement
    r = r70(back=False)
    assert tradeguard.verdict(V70, legs(r), price_stables, tradeguard.receipt_extras("eth", r["logs"]))["kind"] == "settlement"


def test_verdict_unpriced_token_alone_is_not_a_return():
    h = H158
    tr = legs(rc(h, EXEC, BEEF, [transfer_log(h, USDT, V158, a(0xC0), 2110 * E6),
                                 transfer_log(h, TOK52, a(0xD0), V158, 16_575 * E18),      # third party, no swap shape
                                 transfer_log(h, TOK99, "0x" + "0" * 40, V158, 5 * E18)]))   # a mint to the victim
    assert tradeguard.verdict(V158, tr, price_stables, {})["kind"] is None
    # a spoofed token is never a return either
    tr = legs(rc(h, EXEC, BEEF, [transfer_log(h, USDT, V158, a(0xC0), 2110 * E6),
                                 transfer_log(h, TOK52, a(0xC0), V158, 16_575 * E18)]))
    assert tradeguard.verdict(V158, tr, price_stables, {}, is_spoof=lambda t: t == TOK52)["kind"] is None
    assert tradeguard.verdict(V158, tr, price_stables, {})["kind"] == "trade"


def test_verdict_priced_return_threshold_weth_deposit_and_native():
    h = H158
    base = [transfer_log(h, USDT, V158, a(0xC0), 1000 * E6)]
    half = base + [transfer_log(h, USDC, a(0xC0), V158, 500 * E6)]
    third = base + [transfer_log(h, USDC, a(0xC0), V158, 300 * E6)]
    assert tradeguard.verdict(V158, legs(rc(h, EXEC, BEEF, half)), price_stables)["kind"] == "trade"
    assert tradeguard.verdict(V158, legs(rc(h, EXEC, BEEF, third)), price_stables)["kind"] is None
    # WETH minted to the party by Deposit(dst) (no Transfer log on WETH9 deposits)
    lg = base + [weth_log(h, "deposit", V158, E18 // 2)]
    r = rc(h, EXEC, BEEF, lg)
    assert tradeguard.verdict(V158, legs(r), price_stables, tradeguard.receipt_extras("eth", r["logs"]))["kind"] == "trade"
    # native ETH measured by the caller (balance diff)
    assert tradeguard.verdict(V158, legs(rc(h, EXEC, BEEF, list(base))), price_stables, {},
                              native_in_usd=900.0)["kind"] == "trade"
    # unpriced token taken, priced value back
    lg = [transfer_log(h, SOPH, V158, a(0xC0), E18), transfer_log(h, USDC, a(0xC0), V158, 50 * E6)]
    assert tradeguard.verdict(V158, legs(rc(h, EXEC, BEEF, lg)), price_stables)["kind"] == "trade"
    # nothing left the party: nothing to judge
    assert tradeguard.verdict(a(0x99), legs(rc(h, EXEC, BEEF, list(base))), price_stables) is None


def test_batch_0859_both_counterparties_traded():
    h = H0859
    r = rc(h, EXEC, BEEF, [ev_log(h, DSLO), transfer_log(h, USDT, V0859A, FEE2, 67_598_216),
                           transfer_log(h, USDT, V0859A, SET2, 22_465 * E6), transfer_log(h, TOK99, SET2, V0859A, 23_920 * E18),
                           ev_log(h, DSLO), transfer_log(h, USDC, V0859B, FEE2, 137_525_620),
                           transfer_log(h, USDC, V0859B, SET2, 45_704 * E6), transfer_log(h, TOK99, SET2, V0859B, 49_768 * E18),
                           ev_log(h, "0x00000011f84b9aa48e5f8aa8b9897600006289be", "0x" + "78ad7ec0" + "00" * 28)])
    ex = tradeguard.receipt_extras("eth", r["logs"])
    assert "UniswapX V2DutchOrderReactor" in ex["settle"]
    for v in (V0859A, V0859B):
        assert tradeguard.verdict(v, legs(r), price_stables, ex)["kind"] == "trade"


def test_order_wallet_child_349_is_settlement_and_split_receipts_carries_it():
    h = H349
    r = rc(h, a(0xEEE), BEEF, [transfer_log(h, WETH, CHILD, BEEF, 142 * E18), transfer_log(h, WETH, BEEF, SET2, 142 * E18),
                               transfer_log(h, USDT, SET2, BEEF, 232_150 * E6), transfer_log(h, USDT, BEEF, a(0x3997), 232_118 * E6),
                               transfer_log(h, USDT, a(0x3997), OWNER, 231_886 * E6),
                               ev_log(h, ONEINCH, "0x" + "fec33135" + "00" * 28)])
    _, meta = split_receipts([r], "eth")
    assert meta[h]["tg"]["settle"] == ["1inch AggregationRouterV6 (limit orders)"]
    v = tradeguard.verdict(CHILD, legs(r), price_stables, meta[h]["tg"])
    assert v["kind"] == "settlement" and v["taken_usd"] == 284000.0
    # the same shape without the protocol log stays a candidate (a drain through a counterfactual address)
    assert tradeguard.verdict(CHILD, legs(r)[:5], price_stables, {})["kind"] is None
    # base: only the addresses verified there count (CoW / UniswapX / DSLO are eth-only in the table)
    assert tradeguard.receipt_extras("base", [ev_log(h, DSLO)]) == {"others": [DSLO]}
    assert tradeguard.receipt_extras("base", [ev_log(h, BEBOP)])["settle"] == ["BebopSettlement"]


# ---------- D8: 7702 spender attribution + the return guard in the scan ----------
def test_d8_7702_spender_ok():
    c = dict(spender=BEEF, frm=V70, token=USDC)
    ap = lambda sp: [dict(owner=V70, token=USDC, spender=sp, kind="approval")]   # noqa: E731
    assert detectors.d8_7702_spender_ok(c, ap(BEEF), {}, [DSLO])            # allowance decrease names tx.to
    assert not detectors.d8_7702_spender_ok(c, ap(DSLO), {}, [])            # ... names the protocol: not tx.to
    assert detectors.d8_7702_spender_ok(c, [], {V70: {BEEF}}, [DSLO])       # recorded approval to tx.to
    assert not detectors.d8_7702_spender_ok(c, [], {V70: {DSLO}}, [DSLO])   # another contract took part
    assert detectors.d8_7702_spender_ok(c, [], {}, [])                      # nothing else ran: tx.to pulled


def _ctx():
    codes = {BEEF: DELEGATED, FEE1: DELEGATED.replace("5f3c", "eb28"), V70: "0x", EXEC: "0x"}
    ctx = make_ctx(FakeRpc(codes=codes, symbols={USDC: ("USDC", 6), SOPH: ("SOPH", 18)}))
    return ctx


def test_scan_d8_drops_the_market_maker_pull():
    for kw in (dict(), dict(dslo=False, bebop=False)):      # protocol present (attribution) / absent (return guard)
        r = r70(**kw)
        logs, meta = split_receipts([r], "eth")
        ctx = _ctx()
        scan.process_chunk(ctx, 100, 100, logs, txmeta=meta)
        assert ctx.conn.execute("SELECT COUNT(*) FROM evidence WHERE type='eoa_spender_pull'").fetchone()[0] == 0, kw
        assert ctx.conn.execute("SELECT COUNT(*) FROM drains").fetchone()[0] == 0
    assert ctx.stats["tg_trade"] == 1
    # control: a 7702 operator batch that pulls and returns nothing still fires
    r = r70(dslo=False, bebop=False, back=False)
    logs, meta = split_receipts([r], "eth")
    ctx = _ctx()
    scan.process_chunk(ctx, 100, 100, logs, txmeta=meta)
    got = ctx.conn.execute("SELECT address,detail FROM evidence WHERE type='eoa_spender_pull'").fetchall()
    assert [g["address"] for g in got] == [BEEF] and json.loads(got[0]["detail"])["victim"] == V70


# ---------- roll-up: stored evidence + verdicts ----------
def _store_pulls(conn, subject, victims, amount="123.456789", recipient=FEE1):
    for i, v in enumerate(victims):
        h = "0x" + f"{0xF000 + i:064x}"
        add_evidence(conn, "eth", subject, "eoa_spender_pull", h, 100 + i, TS + i * 60,
                     dict(victim=v, recipient=recipient, token=USDT, via="7702"))
        conn.execute("INSERT INTO drains(chain,tx,log_index,ts,victim,drainer,token,symbol,decimals,amount,usd,recipient)"
                     " VALUES('eth',?,0,?,?,?,?,'USDT',6,?,123.46,?)", (h, TS + i * 60, v, subject, USDT, amount, recipient))
    conn.commit()
    return ["0x" + f"{0xF000 + i:064x}" for i in range(len(victims))]


def _mark(conn, txs, victims, kind="trade"):
    tradeguard.ensure_table(conn)
    for h, v in zip(txs, victims):
        conn.execute("INSERT INTO trade_checks VALUES('eth',?,?,?,'{}',?)", (h, v, kind, TS))
    conn.commit()


def test_rollup_caps_a_subject_whose_pulls_were_trades_and_drops_its_drains():
    vs = [a(0xA1), a(0xA2), a(0xA3)]
    ctx = make_ctx()
    txs = _store_pulls(ctx.conn, BEEF, vs)
    (r,) = rollup.rollup(ctx.conn, SeedSet(), {})
    assert r["tier"] == "T2" and "eoa_spender_multi" in r["labels"]      # harm test passes: looks like a drainer
    _mark(ctx.conn, txs, vs)
    assert rollup.rollup(ctx.conn, SeedSet(), {}) == []                   # all its "victims" traded: a market maker, dropped
    assert ctx.conn.execute("SELECT COUNT(*) FROM drains").fetchone()[0] == 0
    # settlement-only verdicts: dropped too
    ctx = make_ctx()
    txs = _store_pulls(ctx.conn, BEEF, vs)
    _mark(ctx.conn, txs, vs, "settlement")
    assert rollup.rollup(ctx.conn, SeedSet(), {}) == []
    # mostly trades with one unexplained pull: kept as a lead (T3) with the cap label
    vs5 = [a(0xB1), a(0xB2), a(0xB3), a(0xB4), a(0xB5)]
    ctx = make_ctx()
    txs = _store_pulls(ctx.conn, BEEF, vs5)
    _mark(ctx.conn, txs[:4], vs5[:4])
    (r,) = rollup.rollup(ctx.conn, SeedSet(), {})
    assert r["tier"] == "T3" and tradeguard.CAP_TRADE in r["labels"] and r["victims"] == 1


def test_rollup_partial_trades_only_drop_those_pulls():
    vs = [a(0xA1), a(0xA2), a(0xA3), a(0xA4), a(0xA5)]
    ctx = make_ctx()
    txs = _store_pulls(ctx.conn, BEEF, vs)
    _mark(ctx.conn, txs[:1], vs[:1])                     # 1 of 5 = 20 %: no subject cap
    (r,) = rollup.rollup(ctx.conn, SeedSet(), {})
    assert not set(r["labels"]) & {tradeguard.CAP_TRADE, tradeguard.CAP_SETTLE}
    assert r["victims"] == 4 and r["drains"] == 4
    # a None verdict (checked, a drain shape) never drops anything
    ctx = make_ctx()
    txs = _store_pulls(ctx.conn, BEEF, vs[:3])
    _mark(ctx.conn, txs, vs[:3], None)
    (r,) = rollup.rollup(ctx.conn, SeedSet(), {})
    assert r["tier"] == "T2" and r["victims"] == 3


def test_trade_cap_never_hides_kit_evidence_and_settlement_funder_is_weak():
    p = dict(g_pulls=4, g_trade=4, g_settle=0)
    assert rollup.trade_cap(p, {"eoa_spender_pull"}) == tradeguard.CAP_TRADE
    assert rollup.trade_cap(p, {"eoa_spender_pull", "approval_fingerprint"}) is None
    assert rollup.trade_cap(dict(g_pulls=10, g_trade=1, g_settle=0), {"x"}) is None
    assert rollup.trade_cap(dict(g_pulls=10, g_trade=1, g_settle=0), {"x"}, funded_by_settlement=True) == tradeguard.CAP_TRADE
    assert rollup.trade_cap(dict(g_pulls=10, g_trade=0, g_settle=0), {"x"}, funded_by_settlement=True) is None


def test_settlement_funded_reads_first_funder():
    ctx = make_ctx()
    ctx.conn.execute("CREATE TABLE IF NOT EXISTS addr_history (chain TEXT, address TEXT, funders TEXT, out_n INT, "
                     "out_sinks INT, in_n INT, checked_at INT, in_senders INT, out_usd REAL, created_at INT, contract_name TEXT)")
    ctx.conn.execute("INSERT INTO addr_history(chain,address,funders) VALUES('eth',?,?)", (BEEF, json.dumps([BEBOP, a(1)])))
    ctx.conn.execute("INSERT INTO addr_history(chain,address,funders) VALUES('eth',?,?)", (a(2), json.dumps([a(1), BEBOP])))
    assert tradeguard.settlement_funded(ctx.conn) == {("eth", BEEF)}


# ---------- G8 / W1c ----------
def test_counterfactual_multi_never_t2_alone_and_needs_one_shot_children():
    assert assign_tier({"counterfactual_multi", "counterfactual_forward"}, 5, True) == "T3"
    assert "counterfactual_multi" in policy.WEAK
    ctx = make_ctx()
    kids = [a(0xC1), a(0xC2)]
    for i, (h, kid) in enumerate((("0x" + "1" * 64, kids[0]), ("0x" + "2" * 64, kids[1]), ("0x" + "3" * 64, kids[0]))):
        add_evidence(ctx.conn, "eth", BEEF, "counterfactual_forward", h, 100 + i, TS + i,
                     dict(child=kid, caller=EXEC, recipients=[BEEF], tokens=[WETH]))
    ctx.conn.commit()
    rows = {r["address"]: r for r in rollup.rollup(ctx.conn, SeedSet(), {})}
    # kids[0] was paid out in two txs: not one-shot, so only one one-shot child -> no counterfactual_multi
    assert "counterfactual_multi" not in rows[BEEF]["labels"] and "counterfactual_forward" in rows[BEEF]["labels"]


# ---------- clusters / W12-W13 / freeze ----------
def _payout(conn, drainer, wallet, txs=3):
    conn.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs) VALUES('eth',?,?,'collector',NULL,?)", (drainer, wallet, txs))


def _row(addr, tier, labels):
    return dict(chain="eth", address=addr, tier=tier, labels=sorted(labels), victims=3, usd=10.0, score=10)


def test_capped_member_lends_no_tier_to_its_cluster():
    for cap_label, expect in (("service_shape_capped", "T3"), (None, "T2")):
        ctx = make_ctx()
        src, mem = a(0x5C), BEEF
        for d in (src, mem):
            _payout(ctx.conn, d, FEE1)
            _payout(ctx.conn, d, FEE2)
        rows = [_row(src, "T2", ["eoa_spender_multi", "eoa_spender_pull"] + ([cap_label] if cap_label else [])),
                _row(mem, "T3", ["eoa_spender_pull", "ghost_forward"])]
        rollup.clusters(ctx.conn, rows, {}, {})
        assert rows[1]["tier"] == expect, cap_label


def test_w12_w13_do_not_reraise_a_capped_row():
    r = _row(a(0x5C), "T3", ["eoa_spender_multi", "eoa_spender_pull", "service_shape_capped"])
    by_key = {("eth", r["address"]): r}
    rollup._add_subject([r], by_key, "eth", r["address"], {"serial_deployer"}, "T3", {})
    assert r["tier"] == "T3" and "serial_deployer" in r["labels"]
    r = _row(a(0x5D), "T3", ["eoa_spender_multi", "eoa_spender_pull"])           # uncapped: unchanged behaviour
    rollup._add_subject([r], {("eth", r["address"]): r}, "eth", r["address"], {"serial_deployer"}, "T3", {})
    assert r["tier"] == "T2"


def test_freeze_only_lists_wallets_of_subjects_still_t1_t2():
    for tier, listed in (("T2", True), ("T3", False)):
        c = make_ctx().conn
        freeze.ensure_table(c)
        c.execute("INSERT INTO contracts(chain,address,tier,score,source,labels,last_seen) VALUES('eth',?,?,50,'detector',?,?)",
                  (BEEF, tier, json.dumps(["eoa_spender_pull"]), "2026-11-30T00:00:00Z"))
        _payout(c, BEEF, FEE1)
        c.execute("INSERT INTO freeze_cache VALUES('eth',?,?,?,0,?)", (FEE1, USDT, str(269_000 * E6), TS))
        c.commit()
        out, total = freeze.payload(c)
        assert bool(out) == listed and (total.get("Tether", 0) == 269_000.0) == listed


# ---------- re-check of stored evidence ----------
class ReceiptRpc(FakeRpc):
    def __init__(self, receipts, balances=None, **kw):
        super().__init__(**kw)
        self.rcs, self.bal = receipts, balances or {}

    def receipts(self, hashes):
        return {h: self.rcs[h] for h in hashes if h in self.rcs}

    def batch(self, calls, chunk=50, strict=True):
        return [hex(self.bal.get((p[0], int(p[1], 16)), 0)) for _, p in calls]


def test_recheck_writes_verdicts_for_t1_t2_subjects_only():
    ctx = make_ctx()
    c = ctx.conn
    add_evidence(c, "eth", BEEF, "eoa_spender_pull", H70, 100, TS, dict(victim=V70, recipient=FEE1, token=USDC, via="7702"))
    add_evidence(c, "eth", a(0x77), "eoa_spender_pull", H158, 100, TS, dict(victim=V158, recipient=FEE1, token=USDT))
    for addr, tier in ((BEEF, "T2"), (a(0x77), "T3")):
        c.execute("INSERT INTO contracts(chain,address,tier,score,source,labels) VALUES('eth',?,?,50,'detector','[]')",
                  (addr, tier))
    c.commit()
    rpc = ReceiptRpc({H70: r70()}, symbols={USDC: ("USDC", 6), SOPH: ("SOPH", 18)})
    assert tradeguard.recheck(c, {"eth": rpc}, Prices(None, {"ETH": 2000.0}), tokens_of={"eth": Tokens(c, rpc, "eth")}.get) == 1
    assert tradeguard.load_verdicts(c) == {("eth", H70, V70): "trade"}
    assert tradeguard.recheck(c, {"eth": rpc}, Prices(None, {"ETH": 2000.0})) == 0          # cached: nothing pending


def test_recheck_native_return_after_weth_withdrawal():
    h = H158
    r = rc(h, EXEC, BEEF, [transfer_log(h, USDT, V158, BEEF, 2000 * E6), weth_log(h, "withdrawal", BEEF, E18)], block=200)
    ctx = make_ctx()
    c = ctx.conn
    add_evidence(c, "eth", BEEF, "eoa_spender_pull", h, 200, TS, dict(victim=V158, recipient=a(0xC0), token=USDT))
    c.execute("INSERT INTO contracts(chain,address,tier,score,source,labels) VALUES('eth',?,'T2',50,'detector','[]')", (BEEF,))
    c.commit()
    rpc = ReceiptRpc({h: r}, balances={(V158, 199): 0, (V158, 200): E18}, symbols={USDT: ("USDT", 6)})
    tradeguard.recheck(c, {"eth": rpc}, Prices(None, {"ETH": 2000.0}), tokens_of={"eth": Tokens(c, rpc, "eth")}.get)
    row = c.execute("SELECT kind,detail FROM trade_checks").fetchone()
    assert row["kind"] == "trade" and json.loads(row["detail"])["native_in_wei"] == str(E18)


# ---------- evidence text ----------
def test_eoa_spender_pull_detail_names_the_token_apart_from_the_spender():
    s = describe("eoa_spender_pull", dict(token=USDC, victim=V70, recipient=FEE1, via="7702"))
    assert s == f"pulled token {USDC} from victim {V70} to {FEE1}; spender: this EOA (via 7702)"
    assert not s.startswith("EOA spender pulled")


def test_topic_constants():
    from drainerwatch.constants import topic
    assert topic("Deposit(address,uint256)") == tradeguard.TOPIC_WETH_DEPOSIT
    assert topic("Withdrawal(address,uint256)") == tradeguard.TOPIC_WETH_WITHDRAWAL
    assert TOPIC_TRANSFER != tradeguard.TOPIC_WETH_DEPOSIT


def test_rollup_drops_drains_of_other_victims_of_a_judged_tx():
    ctx = make_ctx()
    c = ctx.conn
    (h,) = _store_pulls(c, BEEF, [V0859A])
    c.execute("INSERT INTO drains(chain,tx,log_index,ts,victim,drainer,token,symbol,decimals,amount,usd,recipient)"
              " VALUES('eth',?,1,?,?,?,?,'USDC',6,'137.52562',137.53,?)", (h, TS, V0859B, BEEF, USDC, FEE2))
    c.commit()
    _mark(c, [h, h], [V0859A, V0859B])
    assert rollup.rollup(c, SeedSet(), {}) == []                          # every pull a trade: not published at all
    assert c.execute("SELECT COUNT(*) FROM drains").fetchone()[0] == 0
