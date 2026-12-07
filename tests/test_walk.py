"""Forward walk of payout wallets (enrich.walk_payouts): T1+T2, > 2 recipients, native coin, USD priority, call budgets
with persisted cursors / pending hop-2 work, TRON through TronGrid, Etherscan-less EVM chains through eth_getLogs.
Fake API clients only (no network); synthetic addresses."""
import json

from drainerwatch import enrich
from drainerwatch.db import connect, meta_get, meta_set
from drainerwatch.prices import Prices
from drainerwatch.tron import to_base58, to_hex
from tests.helpers import a, pad, tx_hash

USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
USDT_BSC = "0x55d398326f99059ff775485246999027b3197955"
USDT_T = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
H = 3600
T0 = 1_790_000_000
PRICES = Prices(None, {"ETH": 2000.0, "BNB": 600.0, "TRX": 0.25})


def T(n):
    return to_base58("41" + f"{n:040x}")


class FakeEs:
    """Etherscan V2 stand-in: rows[(action, address)] = [row, ...]; honours startblock / offset, sort asc."""

    def __init__(self, rows, unsupported=()):
        self.rows, self.unsupported, self.enabled, self.log = rows, set(unsupported), True, []

    def call(self, chain, p):
        if chain in self.unsupported:
            return None
        self.log.append((chain, p["action"], p["address"], p["startblock"]))
        got = [r for r in self.rows.get((p["action"], p["address"]), []) if int(r["blockNumber"]) >= p["startblock"]]
        return sorted(got, key=lambda r: int(r["blockNumber"]))[:p["offset"]]


def tok(frm, to, value, block, n, token=USDT, dec=6, sym="USDT"):
    return dict(blockNumber=str(block), timeStamp=str(T0 + block * 12), hash=tx_hash(n), **{"from": frm}, to=to,
                value=str(value), contractAddress=token, tokenDecimal=str(dec), tokenSymbol=sym)


def nat(frm, to, wei, block, n, err="0"):
    return dict(blockNumber=str(block), timeStamp=str(T0 + block * 12), hash=tx_hash(n), **{"from": frm}, to=to,
                value=str(wei), isError=err)


def db(*subjects):
    """subjects: (chain, drainer, tier, usd, [(wallet, role, share)])"""
    c = connect(":memory:")
    for chain, d, tier, usd, pays in subjects:
        c.execute("INSERT INTO contracts(chain,address,tier,score,source,labels,usd,last_seen) VALUES(?,?,?,50,'detector',"
                  "'[]',?,'2026-12-01T00:00:00Z')", (chain, d, tier, usd))
        for w, role, share in pays:
            c.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs) VALUES(?,?,?,?,?,1)", (chain, d, w, role, share))
    c.commit()
    return c


def links(c):
    return {(r["chain"], r["subject"], r["counterparty"], r["kind"], r["tx"]): dict(r)
            for r in c.execute("SELECT * FROM vasp_links")}


D, W, EX = a(0xD1), a(0xA1), a(0xE1)
X = [a(0x100 + i) for i in range(6)]
LABELS = {("eth", EX): ("Kraken", "exchange", "Kraken 4")}


def evm_rows():
    rows = {
        ("tokentx", W): [tok(W, EX, 5_000 * 10**6, 10, 1)] +                    # direct (token)
                        [tok(W, X[i], (i + 1) * 100 * 10**6, 11 + i, 10 + i) for i in range(6)] +
                        [tok(a(0x999), W, 10**6, 9, 99)],                        # incoming: ignored
        ("txlist", W): [nat(W, X[0], 10**18, 20, 30), nat(W, EX, 10**18, 21, 31, err="1")],   # failed tx ignored
        ("txlistinternal", W): [nat(W, EX, 2 * 10**18, 22, 40)],                 # direct (native, internal)
        # X5 (largest) sweeps its USDT to the exchange 1 h later: deposit_sweep; X0 sweeps 4 days later: too late
        ("tokentx", X[5]): [tok(X[5], EX, 600 * 10**6, 16 + 300, 50)],
        ("txlist", X[0]): [nat(X[0], EX, 10**18, 11 + 4 * 86400 // 12, 51)],
    }
    return rows


def test_walk_t2_native_many_recipients_and_sweep():
    """T2 payouts are walked (T1-only before), hop 1 reads tokens AND native coin (txlist + txlistinternal), hop 2
    follows up to WALK_HOP2 recipients by USD (not only the top 2 by count) and finds the deposit sweep."""
    c = db(("eth", D, "T2", 50_000, [(W, "operator", 1.0)]))
    es = FakeEs(evm_rows())
    calls = enrich.walk_payouts(c, es, LABELS, PRICES, budget=100, now=T0 + 10**7)
    lk = links(c)
    assert lk[("eth", W, EX, "direct", tx_hash(1))]["usd"] == 5000.0
    nat_link = lk[("eth", W, EX, "direct", tx_hash(40))]
    assert nat_link["symbol"] == "ETH" and nat_link["usd"] == 4000.0 and nat_link["subject_role"] == "payout"
    assert ("eth", W, EX, "direct", tx_hash(31)) not in lk                   # isError=1
    sw = lk[("eth", W, X[5], "deposit_sweep", tx_hash(50))]
    assert sw["tx_in"] == tx_hash(15) and sw["confidence"] == "medium" and sw["entity"] == "Kraken"
    assert not any(k[3] == "deposit_sweep" and k[2] == X[0] for k in lk)      # 4 days later: no sweep
    hop2 = {addr for _, act, addr, _ in es.log if addr != W}
    assert hop2 == {X[0], X[5], X[4], X[3], X[2]}        # by USD: X0 = 100 USDT + 1 ETH ($2100) first, X1 ($200) out
    assert calls == len(es.log) == 3 + 3 * enrich.WALK_HOP2
    assert int(meta_get(c, f"walked:eth:{W}")) == T0 + 10**7


def test_hop2_ranked_by_usd_not_count():
    c = db(("eth", D, "T1", 1_000, [(W, "collector", 1.0)]))
    many = [tok(W, X[0], 10**6, 10 + i, 100 + i) for i in range(5)]              # 5 x 1 USDT
    big = [tok(W, X[1], 9_000 * 10**6, 30, 200)]                                 # 1 x 9000 USDT
    es = FakeEs({("tokentx", W): many + big})
    old = enrich.WALK_HOP2
    try:
        enrich.WALK_HOP2 = 1
        enrich.walk_payouts(c, es, LABELS, PRICES, budget=100, now=T0)
    finally:
        enrich.WALK_HOP2 = old
    assert {addr for _, _, addr, _ in es.log} == {W, X[1]}


def test_budget_spreads_work_across_runs():
    """Out of budget after hop 1: the pending hop-2 recipients persist and the wallet is not marked walked; the next run
    finishes them first (no new hop-1 call) and only then marks it."""
    c = db(("eth", D, "T2", 50_000, [(W, "operator", 1.0)]))
    es = FakeEs(evm_rows())
    assert enrich.walk_payouts(c, es, LABELS, PRICES, budget=4, now=T0) == 3
    assert meta_get(c, f"walked:eth:{W}") is None
    st = json.loads(meta_get(c, f"walkcur:eth:{W}"))
    assert len(st["todo"]) == enrich.WALK_HOP2 and st["c"]["tokentx"] > 0 and not st["more"]
    es.log.clear()
    enrich.walk_payouts(c, es, LABELS, PRICES, budget=100, now=T0 + 60)
    assert W not in {addr for _, _, addr, _ in es.log}                       # hop 1 not repeated
    assert ("eth", W, X[5], "deposit_sweep", tx_hash(50)) in links(c)
    assert int(meta_get(c, f"walked:eth:{W}")) == T0 + 60
    es.log.clear()
    enrich.walk_payouts(c, es, LABELS, PRICES, budget=100, now=T0 + 120)    # walked < 24 h ago: not due
    assert es.log == []


def test_full_page_continues_from_cursor(monkeypatch):
    monkeypatch.setattr(enrich, "WALK_PAGE", 2)
    monkeypatch.setattr(enrich, "WALK_HOP2", 0)
    c = db(("eth", D, "T1", 1_000, [(W, "collector", 1.0)]))
    es = FakeEs({("tokentx", W): [tok(W, EX, 10**6, b, b) for b in (10, 11, 12, 13)]})
    enrich.walk_payouts(c, es, LABELS, PRICES, budget=3, now=T0)
    assert len(links(c)) == 2 and meta_get(c, f"walked:eth:{W}") is None
    assert json.loads(meta_get(c, f"walkcur:eth:{W}"))["more"] is True
    enrich.walk_payouts(c, es, LABELS, PRICES, budget=3, now=T0 + 1)
    assert ("tokentx", W, 11) in {(act, addr, sb) for _, act, addr, sb in es.log}   # last block re-read (may hold more)
    assert len(links(c)) == 3 and meta_get(c, f"walked:eth:{W}") is None
    enrich.walk_payouts(c, es, LABELS, PRICES, budget=3, now=T0 + 2)
    assert len(links(c)) == 4
    enrich.walk_payouts(c, es, LABELS, PRICES, budget=3, now=T0 + 3)
    assert int(meta_get(c, f"walked:eth:{W}")) == T0 + 3                     # short page: head reached


def test_priority_by_usd_and_tier_filter():
    w1, w2, w3 = a(0xB1), a(0xB2), a(0xB3)
    c = db(("eth", a(0xD1), "T2", 100, [(w1, "operator", 1.0)]),
           ("eth", a(0xD2), "T1", 90_000, [(w2, "affiliate", 0.8), (a(0xB9), "deployer", 1.0)]),
           ("eth", a(0xD3), "T3", 10**9, [(w3, "operator", 1.0)]))
    cands = enrich.walk_candidates(c, {}, T0)
    assert [w for _, w, _, _ in cands] == [w2, w1]                            # T3 and deployer roles never walked
    es = FakeEs({})
    enrich.walk_payouts(c, es, {}, PRICES, budget=3, now=T0)                  # budget for one wallet: the larger
    assert {addr for _, _, addr, _ in es.log} == {w2}


def test_no_keys_no_calls(monkeypatch):
    monkeypatch.delenv("TRONGRID_API_KEYS", raising=False)
    c = db(("eth", D, "T1", 1_000, [(W, "collector", 1.0)]), ("tron", T(1), "T1", 1_000, [(T(2), "collector", 1.0)]))
    es = FakeEs({})
    es.enabled = False
    assert enrich.walk_payouts(c, es, LABELS, PRICES, now=T0) == 0


# ---------- TRON ----------
class FakeTg:
    def __init__(self, rows):
        self.rows, self.calls, self.limited, self.deadline, self.log = rows, 0, False, None, []

    def get(self, path, params):
        self.calls += 1
        addr = path.split("/")[3]
        kind = "trc20" if path.endswith("/trc20") else "trx"
        self.log.append((kind, addr, params.get("min_timestamp")))
        got = [r for r in self.rows.get((kind, addr), []) if r["block_timestamp"] >= (params.get("min_timestamp") or 0)]
        return sorted(got, key=lambda r: r["block_timestamp"])[:params["limit"]]


def t20(frm, to, value, sec, n):
    return dict(transaction_id=f"{n:064x}", block_timestamp=(T0 + sec) * 1000, value=str(value), to=to,
                token_info=dict(address=USDT_T, decimals=6, symbol="USDT"), **{"from": frm})


def trx(frm, to, sun, sec, n, ret="SUCCESS"):
    return dict(txID=f"{n:064x}", block_timestamp=(T0 + sec) * 1000, ret=[dict(contractRet=ret)],
                raw_data=dict(contract=[dict(type="TransferContract", parameter=dict(value=dict(
                    owner_address=to_hex(frm), to_address=to_hex(to), amount=sun)))]))


def test_tron_walk_trc20_trx_and_sweep():
    d, w, ex, x = T(0xD1), T(0xA1), T(0xE1), T(0xC1)
    lab = {("tron", ex): ("WhiteBIT", "exchange", "WhiteBIT hot")}
    c = db(("tron", d, "T2", 20_000, [(w, "collector", 1.0)]))
    tg = FakeTg({("trc20", w): [t20(w, ex, 700 * 10**6, 0, 1), t20(w, x, 3_000 * 10**6, 10, 2)],
                 ("trx", w): [trx(w, ex, 4_000 * 10**6, 20, 3), trx(w, ex, 10**6, 30, 4, ret="REVERT")],
                 ("trc20", x): [t20(x, ex, 2_990 * 10**6, 2 * H, 5)]})
    calls = enrich.walk_payouts(c, None, lab, PRICES, tg=tg, tron_budget=50, now=T0 + 10**6)
    lk = links(c)
    assert lk[("tron", w, ex, "direct", f"{1:064x}")]["usd"] == 700.0
    assert lk[("tron", w, ex, "direct", f"{3:064x}")]["symbol"] == "TRX"
    assert lk[("tron", w, ex, "direct", f"{3:064x}")]["usd"] == 1000.0
    assert ("tron", w, ex, "direct", f"{4:064x}") not in lk
    sw = lk[("tron", w, x, "deposit_sweep", f"{5:064x}")]
    assert sw["tx_in"] == f"{2:064x}" and sw["entity"] == "WhiteBIT"
    assert calls == tg.calls == 4
    st = json.loads(meta_get(c, f"walkcur:tron:{w}"))
    assert st["c"]["trc20"] == (T0 + 10) * 1000 + 1                           # next run starts after the last row


# ---------- EVM chain outside the Etherscan plan: eth_getLogs ----------
class FakeRpc:
    def __init__(self, logs, head=1_000_000):
        self.logs, self.head, self.calls = logs, head, []

    def block_number(self):
        return self.head

    def call(self, method, params, retries=5):
        self.calls.append((method, params))
        if method == "eth_call":
            return "0x12"
        f = params[0]
        lo, hi = int(f["fromBlock"], 16), int(f["toBlock"], 16)
        frm = f["topics"][1]
        return [lg for lg in self.logs if lo <= int(lg["blockNumber"], 16) <= hi and lg["topics"][1] == frm
                and lg["address"] in f["address"]]

    def block_times(self, numbers):
        return {n: T0 + n for n in numbers}


def log_(token, frm, to, value, block, n):
    from drainerwatch.constants import TOPIC_TRANSFER
    return dict(address=token, blockNumber=hex(block), transactionHash=tx_hash(n),
                topics=[TOPIC_TRANSFER, pad(frm), pad(to)], data="0x" + f"{value:064x}")


def test_bsc_falls_back_to_rpc_logs(monkeypatch):
    monkeypatch.setattr(enrich, "WALK_HOP2", 0)
    monkeypatch.setattr(enrich, "WALK_RPC_LOOKBACK_SEC", 450)                 # 1000 BSC blocks back from the head
    lab = {("bsc", EX): ("Binance", "exchange", "Binance 14")}
    c = db(("bsc", D, "T2", 5_000, [(W, "operator", 1.0)]))
    head = 1_000_000
    rpc = FakeRpc([log_(USDT_BSC, W, EX, 250 * 10**18, head - 100, 1), log_(a(0x77), W, EX, 10**18, head - 90, 2)], head)
    es = FakeEs({}, unsupported={"bsc"})
    enrich.walk_payouts(c, es, lab, PRICES, rpcs={"bsc": rpc}, rpc_budget=20, now=T0)
    lk = links(c)
    assert lk[("bsc", W, EX, "direct", tx_hash(1))]["usd"] == 250.0          # decimals from eth_call (0x12 = 18)
    assert ("bsc", W, EX, "direct", tx_hash(2)) not in lk                    # unlisted token: not queried
    assert es.log == []


def test_existing_scan_links_not_duplicated():
    """The walk writes the same vasp_links rows as the scan (UNIQUE chain, subject, counterparty, kind, tx)."""
    c = db(("eth", D, "T1", 1_000, [(W, "collector", 1.0)]))
    enrich.add_link(c, "eth", W, "payout", EX, "direct", "Kraken", "exchange", tx_hash(1), T0)
    meta_set(c, f"walked:eth:{W}", 0)
    enrich.walk_payouts(c, FakeEs({("tokentx", W): [tok(W, EX, 10**6, 10, 1)]}), LABELS, PRICES, budget=10, now=T0)
    assert c.execute("SELECT COUNT(*) FROM vasp_links").fetchone()[0] == 1


def test_api_failure_backs_off():
    """A lookup that fails while budget is left does not keep the wallet at the head of the queue every run."""
    c = db(("eth", D, "T1", 1_000, [(W, "collector", 1.0)]))

    class Broken(FakeEs):
        def call(self, chain, p):
            self.log.append(p["action"])
            return None
    es = Broken({})
    enrich.walk_payouts(c, es, LABELS, PRICES, budget=100, now=T0)
    assert es.log == ["tokentx"] and meta_get(c, f"walked:eth:{W}") is None
    assert enrich.walk_candidates(c, LABELS, T0 + 60) == []
    assert len(enrich.walk_candidates(c, LABELS, T0 + enrich.WALK_ERROR_BACKOFF_SEC)) == 1
