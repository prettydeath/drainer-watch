"""The roll-up does less work and answers the same. Synthetic addresses only."""
from drainerwatch import policy, rollup, sameparty
from drainerwatch.db import add_evidence
from drainerwatch.seeds import SeedSet
from tests.helpers import a, make_ctx, tx_hash

TS = 1_800_000_000
TUSDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"


def T(ch):
    return "T" + ch * 33


def _drain(c, tx, victim, drainer, recipient, chain="tron", token=TUSDT, amount="1.7", usd=1.7, ts=TS, li=0):
    c.execute("INSERT INTO drains(chain,tx,log_index,ts,victim,drainer,token,symbol,decimals,amount,usd,recipient) "
              "VALUES(?,?,?,?,?,?,?,'USDT',6,?,?,?)", (chain, tx, li, ts, victim, drainer, token, amount, usd, recipient))


def _hist(c, victim, frm, chain="tron"):
    sameparty.ensure_schema(c)
    sameparty._put(c, "hist", chain, victim, [(TS - 3600, frm, victim, "token", TUSDT, 1.72)], TS)


# ---------- self_test answers from the drains in memory ----------
def _self_test_db():
    """case -> (row, expected self_test)."""
    c = make_ctx(chain="tron").conn
    creator, outsider, collector = T("C"), T("X"), T("L")
    cases = {}

    def subject(name, ch, expected, wallets=(), pulls=(), labels=(), chain="tron", funder=creator, cached=True):
        k = T(ch)
        for i, w in enumerate(wallets):
            add_evidence(c, chain, k, "kit_pull", tx_hash(ord(ch) * 100 + i), 1, TS, dict(victim=w, caller=creator))
            if cached is True or w in cached:
                _hist(c, w, funder, chain="tron")
        for i, (w, ts) in enumerate(pulls):
            _drain(c, tx_hash(ord(ch) * 100 + i), w, k, collector, chain=chain, ts=ts)
        cases[name] = (dict(chain=chain, address=k, labels=list(labels)), expected)

    def v(ch, n):
        return [T(ch)[:-1] + str(i) for i in range(1, n + 1)]

    subject("a_evidence_only", "A", True, wallets=v("a", 2))
    subject("b_pulls_true", "B", True, wallets=v("b", 3), pulls=[(w, TS) for w in v("b", 3)])
    subject("b_five_pulls", "H", True, wallets=v("h", 5), pulls=[(w, TS) for w in v("h", 5)])
    subject("c_outside_money", "D", False, wallets=v("d", 2), pulls=[(w, TS) for w in v("d", 2)], funder=outsider)
    subject("d_one_not_cached", "E", False, wallets=v("e", 2), pulls=[(w, TS) for w in v("e", 2)], cached=v("e", 1))
    subject("e_six_pulls", "F", False, wallets=v("f", 6), pulls=[(w, TS) for w in v("f", 6)])
    subject("f_unusable_drains", "G", True, wallets=v("g", 1),
            pulls=[(T("Z"), None), (T("Y"), 0), (None, TS), ("", TS)])
    subject("g_chain_without_history", "J", False, wallets=v("j", 1), pulls=[(w, TS) for w in v("j", 1)], chain="eth")
    subject("h_kept_label", "K", False, wallets=v("k", 1), pulls=[(w, TS) for w in v("k", 1)], labels=["seed"])
    c.commit()
    return c, cases


def test_self_test_with_legs_answers_like_without():
    c, cases = _self_test_db()
    legs = policy.Context(c).legs
    for name, (row, expected) in cases.items():
        assert sameparty.Judge(c).self_test(row) is expected, name
        assert sameparty.Judge(c, legs=legs).self_test(row) is expected, name


def test_self_test_with_legs_reads_nothing_when_pulled_wallets_decide():
    c, cases = _self_test_db()
    legs = policy.Context(c).legs
    for name in ("d_one_not_cached", "e_six_pulls"):
        for judge, reads in ((sameparty.Judge(c, legs=legs), False), (sameparty.Judge(c), True)):
            seen = []
            c.set_trace_callback(seen.append)
            assert judge.self_test(cases[name][0]) is False
            c.set_trace_callback(None)
            assert bool(seen) is reads, (name, seen)


def test_context_hands_its_legs_to_the_judge():
    ctx = policy.Context(make_ctx().conn)
    assert ctx.party.legs is ctx.legs


# ---------- poison keys ----------
def test_poison_keys_of_every_row_of_an_address_are_collected():
    """The clusters come from the keys (tx / lookalike) of all poison rows of an address, repeated or missing."""
    c = make_ctx().conn
    evidence = [(1, "poison_tiny", dict(txs=["t1", "t2"], lookalikes=["L1"])),
                (1, "poison_tiny", dict(txs=["t2", "t3"], lookalikes=["L1", "L2"])),
                (1, "poison_batch", {}),                                  # neither txs nor lookalikes
                (2, "poison_counterfeit", dict(txs=["t3"])),              # shares a tx with 1 (its second row)
                (3, "poison_tiny", dict(lookalikes=["L2"])),              # shares a lookalike with 1
                (4, "poison_batch", dict(txs=["t9"], lookalikes=["L9"])),
                (4, "poison_tiny", dict(txs=["t9"])),
                (5, "poison_tiny", dict(lookalikes=["L9"])),
                (6, "poison_tiny", dict(txs=["t7"])),                     # keys nobody shares
                (7, "poison_tiny", {})]                                   # no keys at all
    for i, (x, kind, detail) in enumerate(evidence):
        add_evidence(c, "eth", a(0x900 + x), kind, tx_hash(i + 1), 1, TS, detail)
    c.commit()
    got = {r["address"]: r.get("cluster") for r in rollup.rollup(c, SeedSet(), {})}
    one, four, six = "px_8ef01852c7", "px_fac5ba168c", "px_317eca15cc"
    assert got == {a(0x901): one, a(0x902): one, a(0x903): one, a(0x904): four, a(0x905): four, a(0x906): six,
                   a(0x907): None}


# ---------- trade legs ----------
def _old_drop(conn, trade_legs):
    for (chain, addr), legs in trade_legs.items():
        conn.executemany("DELETE FROM drains WHERE chain=? AND drainer=? AND tx=? AND victim=?",
                         [(chain, addr, tx, v) for tx, v in legs])


def _trade_db():
    c = make_ctx().conn
    d, other = a(0xD1), a(0xD2)
    for tx, victim, drainer, chain, li in [("t1", "v1", d, "eth", 0), ("t1", "v1", d, "eth", 1),   # one leg, two rows
                                           ("t1", "v2", d, "eth", 2),                              # not a leg
                                           ("t1", "v1", other, "eth", 3),                          # another drainer
                                           ("t1", "v1", d, "bsc", 0),                              # another chain
                                           ("t2", None, d, "eth", 0),                              # NULL never matches
                                           ("t3", "5", d, "eth", 0),                               # matches the number 5
                                           ("t4", "v4", d, "eth", 0), ("t5", "v5", other, "eth", 0)]:
        _drain(c, tx, victim, drainer, a(0xEE), chain=chain, li=li)
    c.commit()
    return c, {("eth", d): {("t1", "v1"), ("t9", "v9"), ("t2", None), ("t3", 5)},
               ("eth", other): {("t5", "v5")}, ("eth", a(0xD3)): {("t4", "v4")}}


def test_trade_legs_deletes_the_same_rows():
    d, other = a(0xD1), a(0xD2)
    left = []
    for drop in (_old_drop, rollup.drop_trade_legs):
        c, legs = _trade_db()
        drop(c, legs)
        left.append([tuple(r) for r in c.execute("SELECT chain,tx,log_index,victim,drainer FROM drains ORDER BY 1,2,3")])
    assert left[0] == left[1] == [("bsc", "t1", 0, "v1", d), ("eth", "t1", 2, "v2", d), ("eth", "t1", 3, "v1", other),
                                  ("eth", "t2", 0, None, d), ("eth", "t4", 0, "v4", d)]
