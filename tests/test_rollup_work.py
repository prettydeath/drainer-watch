"""The roll-up does less work and answers the same. Synthetic addresses only."""
from drainerwatch import policy, sameparty
from drainerwatch.db import add_evidence
from tests.helpers import make_ctx, tx_hash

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
