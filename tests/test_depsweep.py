"""depsweep: owner-gated TRON pullers that sweep deposit addresses of their own service are capped (or dropped).

Synthetic fixtures shaped after the two live false positives of 2026-12-02:
  TCxgGkBqidNBdS3pzcwJnP1wydm15ZPSmo "Distributor": creator-gassed deposit addresses swept again and again, 99.5 / 0.5 %
      split on every sweep (e.g. c85eb3d1ac3034c860c5983a1268282d04b15ff94985722c491b5ace1b8f2c95);
  TNQpjX5iKHWRSbnsQ1miYsN6LwfZ9NjFTH: creator-gassed fresh addresses, one exchange withdrawal each, swept minutes later
      (e.g. 13b576b285e9ac46c9d9d555ad41d33ba245dbd0dafa057690ed3afb6a8ce73e).
"""
import json
import time

from drainerwatch import depsweep, fpguard, freeze, rollup
from drainerwatch.db import add_evidence, connect
from drainerwatch.seeds import SeedSet
from tests.helpers import tx_hash
from tests.test_tron import T, T0, TRON_USDT

DAY = 86400
SUBJ, CREATOR, SINK, FEE, CEX = T(0x5B), T(0xC4), T(0x51), T(0xFE), T(0xCE)


def _db(name=None, kit=None):
    c = connect(":memory:")
    c.execute("INSERT INTO tron_contracts(address,is_contract,size,kit,puller,origin,name,selectors,checked_at) "
              "VALUES(?,1,2000,?,1,?,?,'[]',?)", (SUBJ, kit, CREATOR, name, T0))
    add_evidence(c, "tron", SUBJ, "bytecode", tx_hash(9999), 1, T0, dict(owner_gated_puller=True, size=2000,
                                                                         **({"kit": kit} if kit else {})))
    return c


_n = [0]


def _pull(c, victim, ts, usd=1000.0, fee_share=None, recipient=SINK, chain="tron", subj=SUBJ):
    """One kit_pull through the owner-gated contract (optionally split off a fee to FEE)."""
    _n[0] += 1
    tx = tx_hash(_n[0])
    add_evidence(c, chain, subj, "kit_pull", tx, 1, ts, dict(victim=victim, caller=CREATOR, recipient=recipient,
                                                             token=TRON_USDT, kit="owner_gated_puller",
                                                             caller_is_creator=True))
    legs = [(recipient, usd)] if fee_share is None else [(FEE, usd * fee_share), (recipient, usd * (1 - fee_share))]
    for i, (rc, u) in enumerate(legs):
        c.execute("INSERT INTO drains(chain,tx,log_index,ts,victim,drainer,token,symbol,decimals,amount,usd,recipient) "
                  "VALUES(?,?,?,?,?,?,?,'USDT',6,?,?,?)", (chain, tx, i, ts, victim, subj, TRON_USDT, f"{u:.6f}", u, rc))
    return tx


def _gas(c, victim, ts, funder=CREATOR):
    """T-4 prefund evidence: the funder paid the victim's gas before its approval of SUBJ."""
    _n[0] += 1
    add_evidence(c, "tron", funder, "prefund_approve", tx_hash(50_000 + _n[0]), 1, ts - 30,
                 dict(victim=victim, spender=SUBJ, amount_trx=15, fund_tx=tx_hash(60_000 + _n[0]), sec_before=30,
                      spender_creator=funder == CREATOR))


def _hist(c, addr, created_at, funders=(), in_from=(), out_to=()):
    fpguard.ensure_schema(c)
    c.execute("INSERT OR REPLACE INTO addr_history(chain,address,funders,out_n,out_sinks,in_n,checked_at,created_at,"
              "in_from,out_to) VALUES('tron',?,?,?,?,?,?,?,?,?)",
              (addr, json.dumps(list(funders)), len(out_to), len(out_to), len(in_from), T0, created_at,
               json.dumps(list(in_from)), json.dumps(list(out_to))))


def _row(c, labels=None, addr=SUBJ):
    rows = {r["address"]: r for r in rollup.rollup(c, SeedSet(), labels or {})}
    return rows.get(addr)


# ---------- pure helpers ----------
def test_fee_split_constant_small_share_only():
    assert depsweep.fee_split([0.005] * 8)
    assert depsweep.fee_split([0.005, 0.0051, 0.005, 0.0049])
    assert not depsweep.fee_split([0.005, 0.005])                       # too few split pulls
    assert not depsweep.fee_split([0.30] * 8)                           # 70/30 drainer split
    assert not depsweep.fee_split([0.02] * 8)                           # 98/2 drainer split
    assert not depsweep.fee_split([0.005, 0.03, 0.012, 0.04])           # not constant
    assert depsweep.drainer_split([0.30, 0.30, 0.20]) and depsweep.drainer_split([0.1, 0.15])
    assert not depsweep.drainer_split([0.005] * 4) and not depsweep.drainer_split([])


def test_repeat_victims_need_a_gap():
    legs = [dict(tx="a", ts=T0, victim="v1"), dict(tx="b", ts=T0 + 2 * 3600, victim="v1"),
            dict(tx="c", ts=T0, victim="v2"), dict(tx="d", ts=T0 + 60, victim="v2"),          # same top-up, minutes apart
            dict(tx="e", ts=T0, victim="v3"), dict(tx="e", ts=T0, victim="v3")]               # one tx, two legs
    assert depsweep.repeat_victims(legs) == {"v1"}


def test_established_and_exchange_deposit():
    known = {SUBJ, SINK, CREATOR}
    old = dict(created_at=T0 - 90 * DAY, in_from=[], out_to=[])
    assert depsweep.established(old, T0, known) is True
    spender = dict(created_at=T0 - DAY, in_from=["x"], out_to=[SINK, "a", "b"])           # pays other places
    assert depsweep.established(spender, T0, known) is True
    fresh = dict(created_at=T0 - 600, in_from=[CEX], out_to=[SINK])
    assert depsweep.established(fresh, T0, known) is False
    assert depsweep.established(None, T0, known) is None
    assert depsweep.established(dict(created_at=T0, in_from=None, out_to=None), T0, known) is None  # fpguard-only row
    cex = {CEX}.__contains__
    assert depsweep.exchange_deposit(fresh, T0, known, cex)
    assert not depsweep.exchange_deposit(dict(fresh, in_from=[CEX, "p"]), T0, known, cex)   # a private sender too
    assert not depsweep.exchange_deposit(dict(fresh, created_at=T0 - 30 * DAY), T0, known, cex)
    assert not depsweep.exchange_deposit(dict(fresh, out_to=[SINK, "a", "b"]), T0, known, cex)


# ---------- (a) operator gas ----------
def test_operator_gas_alone_caps_at_t3_and_leaves_freeze_targets():
    c = _db()
    for k in range(3):
        v = T(0xA00 + k)
        _gas(c, v, T0 + k * DAY)
        _pull(c, v, T0 + k * DAY, usd=40_000)
    r = _row(c)
    assert r["tier"] == "T3" and {depsweep.CAP, depsweep.SIG_GAS} <= set(r["labels"])
    stored = c.execute("SELECT tier FROM contracts WHERE address=?", (SUBJ,)).fetchone()
    assert stored["tier"] == "T3"
    assert all(t[1] != SUBJ and t[3] != SUBJ for t in freeze.targets(c))      # no freeze suggestion for a sweeper


def test_one_gassed_victim_is_the_gas_then_approval_drainer_shape():
    c = _db()
    _gas(c, T(0xA00), T0)
    _pull(c, T(0xA00), T0, usd=3_000_000)
    _pull(c, T(0xA01), T0 + DAY)
    _pull(c, T(0xA02), T0 + 2 * DAY)
    r = _row(c)
    assert r["tier"] == "T2" and depsweep.CAP not in r["labels"]
    assert any(t[1] == SUBJ for t in freeze.targets(c))


def test_gassed_established_wallets_do_not_count():
    c = _db()
    for k in range(3):                                   # the operator gassed personal wallets with months of history
        v = T(0xA00 + k)
        _gas(c, v, T0 + k * DAY)
        _pull(c, v, T0 + k * DAY)
        _hist(c, v, T0 - 200 * DAY, funders=[T(0x99), CREATOR], in_from=[T(0x98)], out_to=[T(0x97), T(0x96)])
    assert _row(c)["tier"] == "T2"


def test_operator_gas_from_looked_up_funders():
    c = _db()
    for k in range(3):
        v = T(0xA00 + k)
        _pull(c, v, T0 + k * DAY)
        _hist(c, v, T0 + k * DAY - 600, funders=[CREATOR] if k < 2 else [T(0x99)], in_from=[T(0x98)], out_to=[SINK])
    r = _row(c)
    assert r["tier"] == "T3" and depsweep.SIG_GAS in r["labels"]


# ---------- (b) / (c) / (d): two of them ----------
def test_repeat_sweep_plus_fee_split_caps_and_either_alone_does_not():
    c = _db()
    for k in range(2):
        for d in range(3):                               # each deposit address topped up and swept on 3 days, 0.5 % fee
            _pull(c, T(0xA00 + k), T0 + d * DAY + k, usd=40_000, fee_share=0.005)
    r = _row(c)
    assert r["tier"] == "T3" and {depsweep.CAP, depsweep.SIG_REPEAT, depsweep.SIG_FEE} <= set(r["labels"])
    c = _db()
    for k in range(2):
        for d in range(3):
            _pull(c, T(0xA00 + k), T0 + d * DAY + k, usd=40_000)   # repeat only (a drainer with a standing allowance)
    assert _row(c)["tier"] == "T2"
    c = _db()
    for k in range(4):
        _pull(c, T(0xA00 + k), T0 + k * DAY, usd=40_000, fee_share=0.005)   # fee only
    assert _row(c)["tier"] == "T2"


def test_drainer_split_vetoes_the_guard():
    c = _db()
    for k in range(3):
        v = T(0xA00 + k)
        _gas(c, v, T0 + k * DAY)
        for d in range(2):
            _pull(c, v, T0 + k * DAY + d * 7200, fee_share=0.30)   # 70/30 DaaS split
    r = _row(c)
    assert r["tier"] in ("T1", "T2") and depsweep.CAP not in r["labels"]


def test_exchange_deposit_plus_repeat_caps():
    c = _db()
    for k in range(3):
        v = T(0xA00 + k)
        _pull(c, v, T0 + k * DAY)
        _pull(c, v, T0 + k * DAY + 7200)
        _hist(c, v, T0 + k * DAY - 900, funders=[T(0x99)], in_from=[CEX], out_to=[SINK])
    labels = {("tron", CEX): ("Bybit", "exchange", "Bybit: hot wallet")}
    assert _row(c, labels) is None                       # every victim a fresh exchange deposit address: dropped
    old = T(0xB00)                                       # plus one established personal wallet: capped, kept as a lead
    _pull(c, old, T0 + 5 * DAY)
    _hist(c, old, T0 - 400 * DAY, funders=[T(0x97)], in_from=[T(0x96)], out_to=[T(0x95), T(0x94)])
    r = _row(c, labels)
    assert r["tier"] == "T3" and {depsweep.SIG_EXCH, depsweep.SIG_REPEAT} <= set(r["labels"])
    assert _row(c)["tier"] == "T2"                       # the same sender without an exchange label: repeat only


# ---------- drop: every pull swept a fresh deposit address ----------
def test_all_victims_fresh_deposit_addresses_drops_the_subject():
    c = _db()
    for k in range(3):
        v = T(0xA00 + k)
        _gas(c, v, T0 + k * DAY)
        _pull(c, v, T0 + k * DAY)
        _hist(c, v, T0 + k * DAY - 900, funders=[CREATOR], in_from=[T(0x98)], out_to=[SINK])
    assert _row(c) is None
    assert c.execute("SELECT COUNT(*) FROM contracts WHERE address=?", (SUBJ,)).fetchone()[0] == 0


def test_one_established_victim_keeps_the_capped_row():
    c = _db()
    for k in range(3):
        v = T(0xA00 + k)
        _gas(c, v, T0 + k * DAY)
        _pull(c, v, T0 + k * DAY)
        _hist(c, v, T0 + k * DAY - 900, funders=[CREATOR], in_from=[T(0x98)], out_to=[SINK])
    old = T(0xB00)
    _pull(c, old, T0 + 5 * DAY)
    _hist(c, old, T0 - 400 * DAY, funders=[T(0x97)], in_from=[T(0x96)], out_to=[T(0x95), T(0x94)])
    r = _row(c)
    assert r is not None and r["tier"] == "T3" and depsweep.CAP in r["labels"]


def test_unlooked_victim_never_drops():
    c = _db()
    for k in range(3):
        v = T(0xA00 + k)
        _gas(c, v, T0 + k * DAY)
        _pull(c, v, T0 + k * DAY)
        if k:
            _hist(c, v, T0 + k * DAY - 900, funders=[CREATOR], in_from=[T(0x98)], out_to=[SINK])
    r = _row(c)
    assert r is not None and r["tier"] == "T3"


# ---------- exemptions ----------
def _gassed_sweeps(c):
    for k in range(3):
        v = T(0xA00 + k)
        _gas(c, v, T0 + k * DAY)
        _pull(c, v, T0 + k * DAY)


def test_kit_evidence_is_never_capped():
    c = _db(kit="verify_account")                        # a kit dispatcher: kit_signature
    _gassed_sweeps(c)
    r = _row(c)
    assert r["tier"] == "T1" and depsweep.CAP not in r["labels"]


def test_self_named_drainer_is_not_guarded():
    c = _db(name="TronDrainer")
    _gassed_sweeps(c)
    assert _row(c)["tier"] == "T2"


def test_capped_row_is_not_reraised_by_clusters():
    assert depsweep.CAP in rollup.CAPPED_LABELS and depsweep.CAP in rollup.ANY_CAP


def test_evm_subjects_are_not_guarded():
    data = depsweep.Data(connect(":memory:"))
    assert depsweep.exempt("eth", "0xabc", {"owner_gated_puller", "owner_collect"}, data)
    assert depsweep.verdict("eth", "0xabc", {"owner_gated_puller"}, {"0x1", "0x2"}, data) is None


# ---------- lookups ----------
class FakeTg:
    def __init__(self, cap=100):
        self.calls, self.cap, self.seen = 0, cap, []

    def history(self, a):
        self.calls += 2
        self.seen.append(a)
        return dict(funders=[CREATOR], out_n=1, out_sinks=1, in_n=1, in_senders=1, out_usd=10.0,
                    created_at=T0 - 600, in_from=[CEX], out_to=[SINK])


def test_lookup_caches_victims_of_guarded_subjects_within_the_cap():
    c = _db()
    for k in range(3):
        _pull(c, T(0xA00 + k), T0 + k * DAY)
    rows = rollup.rollup(c, SeedSet(), {})
    tg = FakeTg(cap=4)
    assert depsweep.lookup(c, rows, tg=tg, now=T0) == 2        # 2 calls per address
    h = depsweep.load_history(c)[("tron", tg.seen[0])]
    assert h["in_from"] == [CEX] and h["out_to"] == [SINK] and h["funders"] == [CREATOR]
    tg2 = FakeTg(cap=100)
    depsweep.lookup(c, rows, tg=tg2, now=T0)
    assert set(tg2.seen).isdisjoint(tg.seen) and SUBJ in tg2.seen   # cached addresses are not looked up again
    # kit subjects are never candidates
    k = _db(kit="verify_account")
    _pull(k, T(0xA00), T0)
    assert depsweep.candidates(k, rollup.rollup(k, SeedSet(), {})) == []


def test_lookup_stops_when_trongrid_fell_back_or_the_box_is_spent():
    c = _db()
    for k in range(3):
        _pull(c, T(0xB00 + k), T0 + k * DAY)
    rows = rollup.rollup(c, SeedSet(), {})
    tg = FakeTg()
    assert depsweep.lookup(c, rows, tg=tg, now=T0, limited=lambda: True) == 0 and tg.seen == []      # publicnode fallback: no history
    assert depsweep.lookup(c, rows, tg=tg, now=T0, time_box=0) == 0 and tg.seen == []
    assert depsweep.TIME_BOX <= 15
    flip = iter([False, False, True, True, True, True, True, True])
    tg = FakeTg()
    assert depsweep.lookup(c, rows, tg=tg, now=T0, limited=lambda: next(flip)) == 1             # limit hit mid-run: stops early
    assert len(tg.seen) == 1 and tg.deadline is not None


def test_trongrid_client_gives_up_after_credit_limit_and_honours_deadline(monkeypatch):
    from drainerwatch import fpguard, util
    from drainerwatch.util import HttpError
    n = []

    def boom(*a, **k):
        n.append(1)
        raise HttpError("https://x: retries exhausted (HTTP 429)")
    monkeypatch.setattr(fpguard, "http_json", boom)
    tg = fpguard.TronGrid()
    assert tg.history("T" + "1" * 33) is None and tg.limited          # two failed calls of the one history() -> limited
    k = len(n)
    assert tg.get("/x", {}) is None and len(n) == k                    # no more traffic
    tg2 = fpguard.TronGrid()
    tg2.deadline = time.monotonic() - 1
    assert tg2.get("/x", {}) is None and len(n) == k


def test_trongrid_history_counterparties_count_real_stablecoins_only():
    class Tg(fpguard.TronGrid):
        def get(self, path, params):
            self.calls += 1
            if path.endswith("/trc20"):
                return [dict(token_info=dict(symbol="USDT", decimals=6, address=TRON_USDT), value="5000000",
                             **{"from": CEX, "to": V}, block_timestamp=(T0 - 100) * 1000),
                        dict(token_info=dict(symbol="USDT", decimals=6, address=T(0xFA4E)), value="1",
                             **{"from": T(0x666), "to": V}, block_timestamp=(T0 - 50) * 1000),   # counterfeit airdrop
                        dict(token_info=dict(symbol="USDT", decimals=6, address=TRON_USDT), value="5000000",
                             **{"from": V, "to": SINK}, block_timestamp=T0 * 1000)]
            return []
    V = T(0xA00)
    h = Tg(cap=10).history(V)
    assert h["in_from"] == [CEX] and h["out_to"] == [SINK] and h["created_at"] == T0 - 100
