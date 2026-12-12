"""Same-party guard (sameparty.py) and the precision-audit D policy rules (policy.py). Synthetic addresses only."""
from drainerwatch import policy, rollup, sameparty
from drainerwatch.db import add_evidence
from drainerwatch.seeds import SeedSet
from tests.helpers import a, make_ctx, tx_hash

TS = 1_800_000_000
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
TUSDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"


def T(ch):
    return "T" + ch * 33


def _drain(c, tx, victim, drainer, recipient, chain="eth", token=USDT, amount="20", usd=20.0, ts=TS, li=0):
    c.execute("INSERT INTO drains(chain,tx,log_index,ts,victim,drainer,token,symbol,decimals,amount,usd,recipient) "
              "VALUES(?,?,?,?,?,?,?,'USDT',6,?,?,?)", (chain, tx, li, ts, victim, drainer, token, amount, usd, recipient))


def _cache(c, kind, chain, key, value):
    sameparty.ensure_schema(c)
    sameparty._put(c, kind, chain, key, value, TS)


def _rows(c):
    c.commit()
    return {r["address"]: r for r in rollup.rollup(c, SeedSet(), {})}


# ---------- 1. operator self-test / wash loop ----------
def _tron_kit(c, kit, creator, victim, collector):
    add_evidence(c, "tron", kit, "bytecode", tx_hash(1), 1, TS, dict(kit="verify_account", owner_gated_puller=True))
    add_evidence(c, "tron", kit, "kit_pull", tx_hash(2), 2, TS, dict(victim=victim, caller=creator, kit="verify_account",
                                                                     caller_is_creator=True, recipient=collector))
    c.execute("INSERT INTO contract_deployer(chain,address,deployer,via) VALUES('tron',?,?,'getcontract')", (kit, creator))
    _drain(c, tx_hash(2), victim, kit, collector, chain="tron", token=TUSDT, amount="1.7", usd=1.7)


def test_self_test_caps_kit_that_only_pulled_the_operators_own_money():
    ctx = make_ctx(chain="tron")
    c = ctx.conn
    kit, creator, victim, collector = T("K"), T("C"), T("V"), T("L")
    _tron_kit(c, kit, creator, victim, collector)
    assert _rows(c)[kit]["tier"] == "T1"                         # nothing looked up: fail open
    _cache(c, "hist", "tron", victim, [(TS - 86400 * 5, T("Y"), victim, "native", None, 5.0),
                                       (TS - 600, creator, victim, "native", None, 30.0),
                                       (TS - 300, T("X"), victim, "token", TUSDT, 1.7)])
    assert _rows(c)[kit]["tier"] == "T1"                         # gas from the operator, tokens from outside: real
    _cache(c, "hist", "tron", victim, [(TS - 600, creator, victim, "native", None, 1.0),
                                       (TS - 300, T("X"), victim, "token", TUSDT, 1.7)])
    assert _rows(c)[kit]["tier"] == "T3"                         # ... unless the operator created the wallet
    _cache(c, "hist", "tron", victim, [(TS - 900, T("X"), victim, "token", TUSDT, 1.7),
                                       (TS - 600, creator, victim, "native", None, 1.0)])
    assert _rows(c)[kit]["tier"] == "T1"                         # tokens first, gas later: an existing wallet
    _cache(c, "hist", "tron", victim, [(TS - 3600, creator, victim, "token", TUSDT, 1.72)])
    r = _rows(c)[kit]
    assert r["tier"] == "T3" and "self_test_capped" in r["labels"] and r["rule_tier"] == "T1"


def test_self_test_second_hop_and_amounts():
    ctx = make_ctx(chain="tron")
    c = ctx.conn
    kit, creator, victim, collector, hop = T("K"), T("C"), T("V"), T("L"), T("H")
    _tron_kit(c, kit, creator, victim, collector)
    _cache(c, "hist", "tron", victim, [(TS - 86400 * 2, hop, victim, "token", TUSDT, 1.7)])
    assert _rows(c)[kit]["tier"] == "T1"                         # hop not known as paid by the side yet
    _cache(c, "hist", "tron", collector, [(TS - 86400 * 3, collector, hop, "native", None, 29.1)])
    assert _rows(c)[kit]["tier"] == "T1"                         # the side only gassed the hop: no
    _cache(c, "hist", "tron", collector, [(TS - 86400 * 3, collector, hop, "token", TUSDT, 29.1)])
    assert _rows(c)[kit]["tier"] == "T3"                         # the collector paid the hop, the hop paid the victim
    _cache(c, "hist", "tron", victim, [(TS - 86400 * 9, hop, victim, "token", TUSDT, 1.7)])
    assert _rows(c)[kit]["tier"] == "T1"                         # funded long before the pull: no


def test_self_test_returned_funds_and_pure_function():
    ctx = make_ctx()
    c = ctx.conn
    x, owner, victim = a(0xC011), a(0x0A), a(0x51)
    add_evidence(c, "eth", x, "bytecode", tx_hash(1), 1, TS, dict(owner_gated_puller=True))
    for i in range(3):
        add_evidence(c, "eth", x, "owner_collect", tx_hash(10 + i), 1, TS + i, dict(victim=victim, caller=owner,
                                                                               collector=owner))
        _drain(c, tx_hash(10 + i), victim, x, owner, ts=TS + i * 600, amount=f"20.{37 + i}")
    assert _rows(c)[x]["tier"] in ("T1", "T2")
    _cache(c, "hist", "eth", victim, [(TS + 300, owner, victim, "token", USDT, 30.0)])
    assert _rows(c)[x]["tier"] in ("T1", "T2")                   # only half came back: a loss
    _cache(c, "hist", "eth", victim, [(TS + 300, owner, victim, "token", USDT, 61.2)])   # the pulled money went back
    assert _rows(c)[x]["tier"] == "T3"
    late = [(TS + 9 * 86400, owner, victim, "token", USDT, 20.0)]
    assert not sameparty.victim_inside(late, victim, TS, {USDT: 20.0}, {owner}, set())
    own = [(TS - 60, owner, victim, "token", USDT, 5.0)]
    assert sameparty.victim_inside(own, victim, TS, None, {owner}, set())      # approval only, only the side's money
    born = [(TS - 60, owner, victim, "native", None, 0.01)]
    assert sameparty.victim_inside(born, victim, TS, {USDT: 5.0}, {owner}, set())   # pulled from a wallet it created
    assert not sameparty.victim_inside(born, victim, TS, None, {owner}, set())      # gassing new wallets: no
    rent = born + [(TS - 60, a(0x77), victim, "delegate", None, 0)]                 # energy rental in the same block
    assert sameparty.victim_inside(rent, victim, TS, {USDT: 5.0}, {owner}, set())
    assert not sameparty.victim_inside(own + [(TS - 30, a(0x99), victim, "token", USDT, 1.0)], victim, TS, None,
                                       {owner}, set())


def test_self_test_never_caps_seeds_or_service_side():
    ctx = make_ctx(chain="tron")
    c = ctx.conn
    kit, creator, victim, collector = T("K"), T("C"), T("V"), T("L")
    _tron_kit(c, kit, creator, victim, collector)
    c.execute("INSERT INTO labels(chain,address,entity,label,category) VALUES('tron',?,'Exchange','hot','exchange')",
              (creator,))
    _cache(c, "hist", "tron", victim, [(TS - 600, creator, victim, "token", TUSDT, 1.7)])
    assert _rows(c)[kit]["tier"] == "T1"                         # an exchange is never the operator's side


# ---------- 2. TRON permission-hijack crews ----------
def _crew(c, legs, perm_txs=True):
    for i, (k, victim, rc, token, amount) in enumerate(legs):
        add_evidence(c, "tron", k, "perm_hijack", tx_hash(10 + i), 1, TS, dict(victim=victim, controllers=[k]))
        add_evidence(c, "tron", k, "perm_hijack_drain", tx_hash(20 + i), 1, TS + 60, dict(victim=victim, signer=k))
        _drain(c, tx_hash(20 + i), victim, k, rc, chain="tron", token=token, amount=amount, ts=TS + 60)


def test_perm_crew_rejects_resource_only_fee_money_and_old_payees():
    ctx = make_ctx(chain="tron")
    c = ctx.conn
    k1, k2, v1, v2, col = T("A"), T("B"), T("1"), T("2"), T("D")
    _crew(c, [(k1, v1, col, TUSDT, "500"), (k2, v2, col, TUSDT, "700")])
    rows = _rows(c)
    assert rows[k1]["tier"] == "T2" and rows[k2]["tier"] == "T2"        # a crew (control)
    # resource-only permission (energy rental) for k1: no crew left
    _cache(c, "perm", "tron", tx_hash(10), dict(ops=[57, 58], resource_only=True))
    rows = _rows(c)
    assert rows[k1]["tier"] == "T3" and rows[k2]["tier"] == "T3"
    c.execute("DELETE FROM party_cache")
    # v2 had paid the collector before the change: its leg does not count
    _cache(c, "hist", "tron", v2, [(TS - 86400, v2, col, "token", TUSDT, 300.0)])
    assert _rows(c)[k1]["tier"] == "T3"


def test_perm_crew_fee_money_and_service_label():
    ctx = make_ctx(chain="tron")
    c = ctx.conn
    k1, k2, v1, v2, col = T("A"), T("B"), T("1"), T("2"), T("D")
    trx = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
    _crew(c, [(k1, v1, col, trx, "5.09"), (k2, v2, col, TUSDT, "700")])
    assert _rows(c)[k1]["tier"] == "T2"
    _cache(c, "hist", "tron", v1, [(TS - 600, T("F"), v1, "native", None, 560.0)])   # a deposit, not a fee
    assert _rows(c)[k2]["tier"] == "T2"
    _cache(c, "hist", "tron", v1, [(TS - 600, T("F"), v1, "native", None, 106.0)])   # fee money paid in
    assert _rows(c)[k2]["tier"] == "T3"
    c.execute("DELETE FROM party_cache")
    c.execute("INSERT INTO labels(chain,address,entity,label,category) VALUES('tron',?,'Rental','hot','entity')", (col,))
    assert _rows(c)[k2]["tier"] == "T3"                          # a service-labelled recipient is no crew collector


# ---------- 3. emergency gas from a co-approver ----------
def test_emergency_gas_from_an_approver_of_the_same_spender():
    ctx = make_ctx()
    c = ctx.conn
    x, v, s, tok = a(0xE6), a(0x52), a(0x5BE), USDT
    add_evidence(c, "eth", x, "emergency_gas", tx_hash(1), 1, TS, dict(victim=v, spender=s, token=tok, kit=None,
                                                                       self_approval=False))
    assert _rows(c)[x]["tier"] == "T2"
    _cache(c, "allow", "eth", f"{x}|{s}", True)
    r = _rows(c)[x]
    assert r["tier"] == "T3" and "emergency_gas_own" in r["labels"]
    c.execute("DELETE FROM party_cache")
    _drain(c, tx_hash(5), x, s, a(0xC0))                         # the sender was itself pulled by the spender
    assert _rows(c)[x]["tier"] == "T3"


# ---------- 4. NFT operator pull of own assets ----------
def test_nft_operator_pull_of_own_collection():
    ctx = make_ctx(chain="base")
    c = ctx.conn
    x, v, nft = a(0xF00), a(0x53), a(0x7F7)
    add_evidence(c, "base", x, "nft_operator_pull", tx_hash(1), 1, TS, dict(victim=v, approval_tx=tx_hash(9),
                                                                            nfts=[dict(token=nft, ident="1", to=x)]))
    assert _rows(c)[x]["tier"] == "T2"
    _cache(c, "mint", "base", f"{nft}|{v}", x)                   # the subject minted it to the approver
    r = _rows(c)[x]
    assert r["tier"] == "T3" and "nft_own_pull" in r["labels"]
    c.execute("DELETE FROM party_cache")
    _cache(c, "tx", "base", tx_hash(9), dict(frm=x, block=1))   # the subject sent the approval itself
    assert _rows(c)[x]["tier"] == "T3"


# ---------- 5. token-shaped spender pulling from contracts ----------
def test_token_spender_with_contract_victims_only():
    ctx = make_ctx(chain="base")
    c = ctx.conn
    x = a(0x9A9)
    for i in range(2):
        add_evidence(c, "base", x, "token_spender_pull", tx_hash(1 + i), 1, TS, dict(victim=a(0x60 + i), caller=a(0x70),
                                                                                    recipient=a(0x80), token=USDT))
        _drain(c, tx_hash(1 + i), a(0x60 + i), x, a(0x80), chain="base")
    assert _rows(c)[x]["tier"] == "T2"
    _cache(c, "code", "base", a(0x60), True)
    assert _rows(c)[x]["tier"] == "T2"                           # one victim is still an account
    _cache(c, "code", "base", a(0x61), True)
    r = _rows(c)[x]
    assert r["tier"] == "T3" and "contract_victim_pull" in r["labels"]


# ---------- 6. per-intent permit proxy ----------
def test_deploy_drain_that_keeps_the_payment_is_an_intent_proxy():
    ctx = make_ctx(chain="base")
    c = ctx.conn
    x, v = a(0xD0D), a(0x54)
    add_evidence(c, "base", x, "deploy_drain", tx_hash(1), 1, TS, dict(victims=[v], via="factory", strong=True))
    _drain(c, tx_hash(1), v, x, x, chain="base", amount="2", usd=2.0)
    assert _rows(c)[x]["tier"] == "T2"                           # everything stayed, no fee leg: not the shape
    _drain(c, tx_hash(1), v, x, a(0xFEE), chain="base", amount="0.002225", usd=0.0, li=1)
    r = _rows(c)[x]
    assert r["tier"] == "T3" and "intent_proxy" in r["labels"]


# ---------- 7. scheduled batch sweep ----------
def test_batch_sweep_caps_generic_kit_pull_but_not_a_named_kit():
    ctx = make_ctx(chain="tron")
    c = ctx.conn
    x, col, creator = T("S"), T("L"), T("C")
    add_evidence(c, "tron", x, "bytecode", tx_hash(1), 1, TS, dict(owner_gated_puller=True))
    c.execute("INSERT INTO codes VALUES('tron',?,'0x5e',3617,'sk','[]')", (x,))
    for t in range(2):
        for i in range(policy.BATCH_VICTIMS):
            v = "T" + f"{t}{i}".rjust(33, "9")
            add_evidence(c, "tron", x, "kit_pull", tx_hash(100 + t), 1, TS + t * 120,
                         dict(victim=v, caller=creator, kit="owner_gated_puller", recipient=col))
            _drain(c, tx_hash(100 + t), v, x, col, chain="tron", token=TUSDT, ts=TS + t * 120, li=i)
    r = _rows(c)[x]
    assert r["tier"] == "T3" and "service_shape_capped" in r["labels"]
    add_evidence(c, "tron", x, "bytecode", tx_hash(2), 1, TS, dict(kit="verify_account"))
    assert _rows(c)[x]["tier"] == "T1"                           # a named kit fingerprint wins


# ---------- 8. / 9. approval-only and never-used spenders ----------
def test_policy_tier_approval_only_and_zero_nonce():
    def row(lb, victims=1, drains=0):
        return dict(labels=sorted(lb), victims=victims, drains=drains)
    assert policy.policy_tier(row({"approval_fingerprint"}), "eoa", set(), False, False)[0] == "T2"
    assert policy.policy_tier(row({"approval_fingerprint"}, drains=1), "eoa", set(), False, False)[0] == "T1"
    assert policy.policy_tier(row({"approval_fingerprint", "oneshot_spender"}), "eoa", set(), False, False)[0] == "T2"
    assert policy.policy_tier(row({"zero_nonce_spender", "zero_nonce_multi"}, 3), "eoa", set(), False, False)[0] == "T3"


# ---------- online lookup ----------
class FakeTronGrid:
    url = "https://example.invalid"

    def __init__(self, data):
        self.data, self.calls, self.cap, self.limited, self.deadline = data, 0, 100, False, None

    def get(self, path, params):
        self.calls += 1
        return self.data.get(path)


class FakeCallRpc:
    def __init__(self, allowance):
        self.allowance = allowance

    def eth_call_many(self, calls):
        return ["0x" + f"{self.allowance:064x}" for _ in calls]

    def get_code_many(self, addrs):
        return {x: "0x" for x in addrs}


def test_lookup_stores_history_and_allowances_and_fails_open():
    ctx = make_ctx(chain="tron")
    c = ctx.conn
    kit, creator, victim, collector = T("K"), T("C"), T("V"), T("L")
    _tron_kit(c, kit, creator, victim, collector)
    x, s = a(0xE6), a(0x5BE)
    add_evidence(c, "eth", x, "emergency_gas", tx_hash(7), 1, TS, dict(victim=a(0x52), spender=s, token=USDT, kit=None,
                                                                       self_approval=False))
    rows = list(_rows(c).values())
    tg = FakeTronGrid({f"/v1/accounts/{victim}/transactions": [dict(block_timestamp=(TS - 600) * 1000, raw_data=dict(
        contract=[dict(type="TransferContract", parameter=dict(value=dict(
            owner_address=creator, to_address=victim, amount=1_000_000)))]))],
        f"/v1/accounts/{victim}/transactions/trc20": []})
    n = sameparty.lookup(c, rows, tg=tg, rpcs={"eth": FakeCallRpc(10 ** 30)}, now=TS)
    d = sameparty.Data(c)
    assert n >= 2 and d.hist[("tron", victim)] == [(TS - 600, creator, victim, "native", None, 1.0)]
    assert ("tron", creator) not in d.hist                    # the fake answered nothing for it: nothing stored
    assert d.allow[("eth", f"{x}|{s}")] is True
    rows = _rows(c)
    assert rows[kit]["tier"] == "T3" and rows[x]["tier"] == "T3"     # the creator activated the only victim
