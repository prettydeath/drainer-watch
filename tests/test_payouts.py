"""Payout roles per split, one count per tx, the one-off role repair, custodial-deposit / energy-payment wallets
(payclass.py) and what they change downstream (W12 labels, freeze targets, render)."""
import json

from drainerwatch import freeze, payclass, rollup
from drainerwatch.db import add_evidence, meta_set, repair_payout_roles
from drainerwatch.render import build_payload, payout_roles_text
from drainerwatch.scan import add_payout, update_payouts
from drainerwatch.seeds import SeedSet
from drainerwatch.tron import to_base58, to_hex
from tests.helpers import a, make_ctx, tx_hash

USDT_T = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"


def T(n):
    """A TRON base58 address from a number."""
    return to_base58("41" + f"{n:040x}")


def _row(c, chain, d, w):
    return c.execute("SELECT * FROM payouts WHERE chain=? AND drainer=? AND wallet=?", (chain, d, w)).fetchone()


def _split(aff, op, sa=0.7):
    return [dict(wallet=aff, share=sa, role="affiliate"), dict(wallet=op, share=round(1 - sa, 4), role="operator")]


# ---------- roles per split ----------
def test_two_splits_keep_two_affiliates():
    """Every split has its own affiliate (larger share): a second split must not demote the first affiliate
    (TRi2GGCW...: 13 affiliates were stored as operators with share 0.7)."""
    c = make_ctx(chain="tron").conn
    d, aff1, aff2, op = T(0xD1), T(0xA1), T(0xA2), T(0x0B)
    update_payouts(c, "tron", d, _split(aff1, op), {aff1: {"t1"}, op: {"t2"}})
    update_payouts(c, "tron", d, _split(aff2, op), {aff2: {"t3"}, op: {"t4"}})
    assert _row(c, "tron", d, aff1)["role"] == "affiliate" and _row(c, "tron", d, aff2)["role"] == "affiliate"
    o = _row(c, "tron", d, op)
    assert o["role"] == "operator" and o["operator_txs"] == 2 and o["affiliate_txs"] == 0 and o["txs"] == 2
    assert abs(o["share"] - 0.3) < 1e-9 and abs(_row(c, "tron", d, aff1)["share"] - 0.7) < 1e-9


def test_mixed_roles_publish_majority_and_both_counts():
    c = make_ctx(chain="tron").conn
    d, w, x, y = T(0xD1), T(0x77), T(0x78), T(0x79)
    update_payouts(c, "tron", d, _split(w, x), {w: {"t1"}})            # w affiliate once
    update_payouts(c, "tron", d, _split(y, w), {w: {"t2"}})            # ... operator twice
    update_payouts(c, "tron", d, _split(x, w), {w: {"t3"}})
    r = _row(c, "tron", d, w)
    assert (r["role"], r["affiliate_txs"], r["operator_txs"], r["txs"]) == ("operator", 1, 2, 3)
    c.execute("INSERT INTO contracts(chain,address,tier,score,source,labels,last_seen) VALUES('tron',?,?,50,'detector',?,?)",
              (d, "T1", json.dumps(["split_xtx"]), "2026-12-01T00:00:00Z"))
    (p,) = [p for p in build_payload(c)["contracts"][0]["payouts"] if p["wallet"] == w]
    assert p["role"] == "operator" and p["affiliate_txs"] == 1 and p["operator_txs"] == 2
    (q,) = [p for p in build_payload(c)["contracts"][0]["payouts"] if p["wallet"] == y]
    assert "affiliate_txs" not in q                                       # not mixed: role only


def test_kit_pull_then_split_counts_the_tx_once():
    """A kit pull records the leg's recipient as collector, then the split of the same tx makes it affiliate:
    one tx, txs = 1 (was 2)."""
    c = make_ctx(chain="tron").conn
    d, aff, op = T(0xD1), T(0xA1), T(0x0B)
    seen = set()
    add_payout(c, "tron", d, aff, "collector", "tx1", seen)
    add_payout(c, "tron", d, op, "collector", "tx2", seen)
    update_payouts(c, "tron", d, _split(aff, op), {aff: {"tx1"}, op: {"tx2"}}, seen)
    assert (_row(c, "tron", d, aff)["role"], _row(c, "tron", d, aff)["txs"]) == ("affiliate", 1)
    assert (_row(c, "tron", d, op)["role"], _row(c, "tron", d, op)["txs"]) == ("operator", 1)
    add_payout(c, "tron", d, aff, "collector", "tx1", seen)               # same leg again (re-scan): no count
    add_payout(c, "tron", d, aff, "collector", "tx9", seen)               # a later pull: counted
    assert (_row(c, "tron", d, aff)["role"], _row(c, "tron", d, aff)["txs"]) == ("affiliate", 2)


def test_split_then_pull_of_same_tx_counts_once():
    c = make_ctx(chain="tron").conn
    d, aff, op = T(0xD1), T(0xA1), T(0x0B)
    seen = set()
    update_payouts(c, "tron", d, _split(aff, op), {aff: {"tx1"}, op: {"tx1"}}, seen)
    add_payout(c, "tron", d, aff, "collector", "tx1", seen)
    assert _row(c, "tron", d, aff)["txs"] == 1


# ---------- one-off repair of rows written by the old re-ranking ----------
def test_repair_rederives_roles_from_split_evidence_then_share_then_unknown():
    c = make_ctx(chain="tron").conn
    d, d2 = T(0xD1), T(0xD2)
    aff1, aff2, op, old_aff, old_op, mixed = T(0xA1), T(0xA2), T(0x0B), T(0xA9), T(0x09), T(0x55)
    rows = [(d, aff1, "operator", 0.7, 2), (d, aff2, "affiliate", 0.7, 1), (d, op, "operator", 0.3, 4),
            (d2, old_aff, "operator", 0.7, 3), (d2, old_op, "operator", 0.3, 3), (d2, mixed, "operator", 0.5, 2),
            (d2, T(0xC0), "collector", None, 5)]
    for dr, w, role, share, txs in rows:
        c.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs) VALUES('tron',?,?,?,?,?)", (dr, w, role, share, txs))
    for i, aff in enumerate((aff1, aff2)):           # two split_xtx of drainer d; aff1's leg was also a kit pull
        txs = [tx_hash(10 + 2 * i), tx_hash(11 + 2 * i)]
        add_evidence(c, "tron", d, "split_xtx", txs[0], 1, 1, dict(txs=txs, recipients=_split(aff, op)))
        add_evidence(c, "tron", d, "kit_pull", txs[0], 1, 1, dict(recipient=aff, victim=T(0x5)))
        add_evidence(c, "tron", d, "kit_pull", txs[1], 1, 1, dict(recipient=op, victim=T(0x5)))
    c.execute("DELETE FROM meta WHERE k='payout_roles_v2'")
    assert repair_payout_roles(c) == 3               # aff1 (evidence), old_aff (share), mixed (unknown)
    got = {r["wallet"]: (r["role"], r["affiliate_txs"], r["operator_txs"], r["txs"]) for r in c.execute("SELECT * FROM payouts")}
    assert got[aff1] == ("affiliate", 1, 0, 1)       # 2 txs = kit pull + split of one tx -> 1
    assert got[aff2] == ("affiliate", 1, 0, 1)
    assert got[op] == ("operator", 0, 2, 2)          # 4 -> 2: both its legs were kit pulls too
    assert got[old_aff] == ("affiliate", 1, 0, 3)    # no evidence left: share 0.7 is only ever the larger share
    assert got[old_op] == ("operator", 0, 1, 3)
    assert got[mixed][0] == "split"                  # 0.5: both sides seen, which one is unknown: not guessed
    assert got[T(0xC0)] == ("collector", 0, 0, 5)    # other roles untouched
    assert repair_payout_roles(c) == 0               # one-off


def test_repair_marker_set_on_new_database():
    c = make_ctx().conn
    assert c.execute("SELECT v FROM meta WHERE k='payout_roles_v2'").fetchone() is not None


# ---------- custodial deposit / energy payment ----------
def _t20(frm, to, usd, ts=1_800_000_000_000):
    return dict(**{"from": frm, "to": to}, value=str(int(usd * 10 ** 6)), block_timestamp=ts,
                token_info=dict(address=USDT_T, decimals=6, symbol="USDT"))


def _trx(frm, to, sun, ts):
    return dict(block_timestamp=ts * 1000, raw_data=dict(contract=[dict(type="TransferContract", parameter=dict(
        value=dict(owner_address=to_hex(frm), to_address=to_hex(to), amount=sun)))]))


def _delegate(owner, receiver, ts):
    return dict(block_timestamp=ts * 1000, raw_data=dict(contract=[dict(type="DelegateResourceContract", parameter=dict(
        value=dict(owner_address=to_hex(owner), receiver_address=to_hex(receiver), resource="ENERGY", balance=7_000_000_000)))]))


def _hot_wallet_inflow(n=200, senders=180, span=3600):
    return [(T(0x10000 + i % senders), 1_800_000_000 + i * span // n) for i in range(n)]


def test_custodial_deposit_like_ttkt63():
    """Few txs, every withdrawal to one hot wallet with a huge inflow, sweep energy delegated by a third address."""
    w, hot, energy = T(0x63), T(0xF0), T(0xE1)
    t20 = [_t20(T(0xD0 + i), w, 300 + i) for i in range(9)] + [_t20(w, hot, 990) for _ in range(4)]
    txs = [_delegate(energy, w, 1_800_000_000)]
    res = payclass.classify(w, t20, txs, sink_incoming=_hot_wallet_inflow())
    assert res["kind"] == "custodial_deposit" and res["sink"] == hot and res["service"] is None
    assert res["detail"]["energy_from"] == [energy]
    lab = payclass.classify(w, t20, txs, sink_incoming=None, sink_label=("OKX (OKEx)", "exchange"))
    assert lab["kind"] == "custodial_deposit" and lab["service"] == "OKX (OKEx)"   # named only from our own label
    assert payclass.classify(w, t20, txs, sink_incoming=_hot_wallet_inflow(span=30 * 86400))["kind"] == "none"  # slow sink
    assert payclass.classify(w, t20, txs, sink_incoming=_hot_wallet_inflow(senders=20))["kind"] == "none"     # few senders


def test_energy_payment_like_tr9lr22():
    """Self-run energy-rental payment address: many 0.8 TRX payments, each followed by an ENERGY delegation to the payer
    from a pool; its 7 withdrawals go to the owner's personal wallet (no aggregator): energy_payment, never custodial."""
    w, personal = T(0x9), T(0x99)
    pools = [T(0xB1), T(0xB2)]
    payers = [T(0x2000 + i) for i in range(48)]
    txs, payer_txs = [], {}
    for i in range(160):
        p, ts = payers[i % 48], 1_800_000_000 + i * 600
        txs.append(_trx(p, w, 800_000 * (2 if i % 7 == 0 else 1), ts))
        payer_txs.setdefault(p, [_delegate(pools[i % 2], p, ts + 3)])
    t20 = [_t20(T(0xD0), w, 5649.72), _t20(T(0xD1), w, 1338.92)] + [_t20(w, personal, 1000 + i) for i in range(7)]
    personal_in = [(T(0x3000 + i), 1_800_000_000 + i * 86400) for i in range(11)]
    res = payclass.classify(w, t20, txs, sink_incoming=personal_in, payer_txs=payer_txs)
    assert res["kind"] == "energy_payment" and res["detail"]["delegations"] == "3/3"
    varied = t20[:2] + [_t20(w, T(0x4000 + i), 1000) for i in range(7)]          # 7 withdrawals to varied addresses
    assert payclass.classify(w, varied, [], sink_incoming=None)["kind"] == "none"
    assert payclass.sink_check_needed(w, varied) is None


def test_energy_renter_with_poisoning_dust_like_tdm8vx_is_none():
    """Personal wallet: 1.5 TRX and 0.1 TRX / 1 sun dust from many senders with no delegation after them; 85 % of its
    value to TX58... which receives almost nothing (no aggregator): an ordinary payout wallet."""
    w, big, other = T(0xDE), T(0x58), T(0xCF)
    txs = []
    for i in range(57):
        txs.append(_trx(T(0x5000 + i % 23), w, 1_500_000, 1_800_000_000 + i * 60))
    for i in range(53):
        txs.append(_trx(T(0x6000 + i), w, 1, 1_800_000_000 + i * 60))
    for i in range(40):
        txs.append(_trx(T(0x7000 + i), w, 100_000, 1_800_000_000 + i * 60))
    payer_txs = {T(0x5000 + i): [_trx(T(0x5000 + i), T(0x1), 5, 1_800_000_000 + i * 60 + 10)] for i in range(3)}
    t20 = [_t20(T(0xD0), w, 9000), _t20(w, big, 12240.58), _t20(w, other, 1210), _t20(w, T(0xCE), 88)]
    assert payclass.sink_check_needed(w, t20) is None                              # 85 % by value, 1 of 3 transfers
    res = payclass.classify(w, t20, txs, sink_incoming=[(w, 1_800_000_000)], payer_txs=payer_txs)
    assert res["kind"] == "none" and res["detail"]["delegations"] == "0/3"


# ---------- downstream: W12 note, freeze, render ----------
def _w12_db(kind="custodial_deposit", service=None):
    c = make_ctx(chain="tron").conn
    w = T(0x63)
    for i in range(3):
        d = T(0xD00 + i)
        add_evidence(c, "tron", d, "split_xtx", tx_hash(50 + i), 1, 1_800_000_000, dict(
            victims=[T(0x900 + j) for j in range(3)], txs=[tx_hash(50 + i)], recipients=_split(w, T(0x0B))))
        c.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs,affiliate_txs,operator_txs) "
                  "VALUES('tron',?,?,?,?,1,?,?)", (d, w, "affiliate" if i < 2 else "collector", 0.7 if i < 2 else None,
                                                   int(i < 2), 0))
    c.execute("INSERT INTO payout_class VALUES('tron',?,?,?,?,?,?)", (w, kind, T(0xF0), service, "{}", 1_800_000_000))
    c.commit()
    return c, w


def _strong(c):
    """rollup, then the drainers as T1 (the synthetic splits alone are capped weak-only)."""
    rollup.rollup(c, SeedSet(), {})
    c.execute("UPDATE contracts SET tier='T1' WHERE labels LIKE '%split_xtx%'")
    c.commit()


def test_custodial_note_never_changes_the_tier():
    c, w = _w12_db()
    with_kind = {r["address"]: r for r in rollup.rollup(c, SeedSet(), {})}
    c.execute("DELETE FROM payout_class")
    without = {r["address"]: r for r in rollup.rollup(c, SeedSet(), {})}
    assert "custodial_deposit" in with_kind[w]["labels"] and "custodial_deposit" not in without[w]["labels"]
    assert with_kind[w]["tier"] == without[w]["tier"] == "T3"
    assert "operator_wallet" not in with_kind[w]["labels"] and with_kind[w]["score"] <= without[w]["score"]   # P9
    assert {k: r["tier"] for k, r in with_kind.items()} == {k: r["tier"] for k, r in without.items()}


def test_freeze_excludes_custodial_deposit_and_lists_a_service_request():
    c, w = _w12_db(service="OKX (OKEx)")
    _strong(c)
    assert w not in {t[1] for t in freeze.targets(c)}
    c.execute("UPDATE contracts SET tier='T2' WHERE address=?", (w,))          # the W12 subject row itself, T2
    assert w not in {t[1] for t in freeze.targets(c)}
    (req,) = freeze.service_requests(c)
    assert req["address"] == w and req["service"] == "OKX (OKEx)" and len(req["drainers"]) == 3
    c.execute("DELETE FROM payout_class")
    assert w in {t[1] for t in freeze.targets(c)}


def test_render_publishes_kind_and_role_breakdown():
    c, w = _w12_db()
    _strong(c)
    p = build_payload(c)
    (sub,) = [x for x in p["contracts"] if x["address"] == w]
    ev = sub["evidence"][0]
    assert ev["type"] == "payout_roles" and ev["tx"] is None
    assert ev["detail"].startswith("Payout wallet of 3 flagged drainers: affiliate 2 / operator 0 / collector 1")
    assert "custodial service" in ev["detail"]
    pays = [q for x in p["contracts"] for q in x["payouts"] if q["wallet"] == w]
    assert pays and all(q["kind"] == "custodial_deposit" for q in pays)
    assert p["service_requests"][0]["address"] == w
    assert p["wallets"].get("tron:" + w, {}).get("kind") in (None, "custodial_deposit")


def test_payout_roles_text():
    assert payout_roles_text({"affiliate": {"a", "b"}, "collector": {"c"}}) == \
        "Payout wallet of 3 flagged drainers: affiliate 2 / operator 0 / collector 1"
    t = payout_roles_text({"operator": {"a"}, "split": {"b"}}, dict(kind="custodial_deposit", service="OKX (OKEx)"))
    assert t.endswith("split 1; deposit address at a custodial service (OKX (OKEx)): a request to the service identifies the account")


def test_payclass_candidates_skip_labelled_and_fresh():
    c, w = _w12_db()
    _strong(c)
    meta_set(c, "x", "1")
    assert payclass.candidates(c, 1_800_000_000 + 1) == []                  # fresh
    assert w in payclass.candidates(c, 1_800_000_000 + payclass.RECHECK_SEC + 1)
    c.execute("INSERT INTO labels VALUES('tron',?,'Some exchange','x','exchange')", (w,))
    assert w not in payclass.candidates(c, 1_800_000_000 + payclass.RECHECK_SEC + 1)
