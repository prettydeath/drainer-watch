"""D8 self-pulls of a spender nobody has flagged yet (measured 2026-12-29 on the incident set: 5 of the 7 missed USDT
thefts are a wallet that pulls the victims' USDT straight into itself). One such pull is the custodial-sweep shape and
stays silent; the pulls are remembered, and SELF_PULL_MIN_VICTIMS distinct victims inside SELF_PULL_WINDOW_SEC turn
all of them into ordinary eoa_spender_pull evidence. Synthetic data only."""
from drainerwatch import rollup, scan
from drainerwatch.constants import (CHAINS, D8_MAX_SPENDER_NONCE, SELF_PULL_KEEP_SEC, SELF_PULL_MIN_VICTIMS,
                                    SELF_PULL_WINDOW_SEC)
from drainerwatch.rpc import split_receipts
from drainerwatch.seeds import SeedSet
from tests.helpers import FakeRpc, a, make_ctx, transfer_log, tx_hash

USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
OP, OTHER = a(0x0B), a(0x0C)
V = lambda i: a(0xABC000 + i)  # noqa: E731
K = SELF_PULL_MIN_VICTIMS
WINDOW_BLOCKS = SELF_PULL_WINDOW_SEC // CHAINS["eth"]["block_sec"]


def rc(hh, frm, to, logs, block):
    return {"transactionHash": hh, "from": frm, "to": to, "blockNumber": hex(block), "contractAddress": None,
            "status": "0x1", "logs": logs}


def pull(ctx, victims, block=100, spender=OP, value=3_858_000_000, to=None, base=None):
    """One chunk: transferFrom(victim -> spender) sent by the spender itself, one tx per victim."""
    logs, rcs = [], []
    base = block * 1000 if base is None else base
    for i, v in enumerate(victims):
        hh = tx_hash(base + i)
        lg = [transfer_log(hh, USDT, v, spender, value, block=block, li=i)]
        logs += lg
        rcs.append(rc(hh, spender, to or USDT, lg, block))
    scan.process_chunk(ctx, block, block, logs, txmeta=split_receipts(rcs)[1])


def new_ctx(**kw):
    return make_ctx(FakeRpc(symbols={USDT: ("USDT", 6)}, **kw))


def count(ctx, table):
    return ctx.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_fewer_victims_than_the_threshold_stay_silent_but_are_remembered():
    ctx = new_ctx()
    pull(ctx, [V(i) for i in range(K - 1)])
    assert (count(ctx, "evidence"), count(ctx, "drains")) == (0, 0)
    assert count(ctx, "self_pulls") == K - 1


def test_threshold_reached_across_chunks_emits_every_remembered_pull():
    ctx = new_ctx()
    for i in range(K):
        pull(ctx, [V(i)], block=100 + 10 * i)
    ev = ctx.conn.execute("SELECT address,type,block FROM evidence ORDER BY block").fetchall()
    assert [tuple(e) for e in ev] == [(OP, "eoa_spender_pull", 100 + 10 * i) for i in range(K)]
    d = ctx.conn.execute("SELECT victim,drainer,recipient,usd FROM drains ORDER BY victim").fetchall()
    assert [tuple(x) for x in d] == [(V(i), OP, OP, 3858.0) for i in range(K)]
    assert count(ctx, "payouts") == 0                       # a self-pull has no separate collector wallet
    assert count(ctx, "self_pulls") == 0                    # emitted pulls leave the memory


def test_three_victims_in_a_day_roll_up_as_a_multi_victim_spender():
    ctx = new_ctx()
    pull(ctx, [V(i) for i in range(3)])
    (r,) = rollup.rollup(ctx.conn, SeedSet(), {})
    assert r["address"] == OP and {"eoa_spender_pull", "eoa_spender_multi"} <= set(r["labels"])
    assert r["victims"] == 3


def test_the_same_victim_pulled_again_is_one_victim():
    ctx = new_ctx()
    for i in range(K + 2):
        pull(ctx, [V(1)], block=100 + i)
    assert (count(ctx, "evidence"), count(ctx, "drains")) == (0, 0)


def test_victims_outside_the_window_do_not_count():
    ctx = new_ctx()
    pull(ctx, [V(i) for i in range(K - 1)], block=100)
    pull(ctx, [V(50)], block=100 + WINDOW_BLOCKS + 5)
    assert count(ctx, "evidence") == 0
    assert count(ctx, "self_pulls") == K                    # all remembered (a gap backfill may still join them)


def test_remembered_pulls_are_dropped_after_the_keep_time():
    ctx = new_ctx()
    pull(ctx, [V(1)])
    ctx.conn.execute("UPDATE self_pulls SET at = at - ?", (SELF_PULL_KEEP_SEC + 60,))
    pull(ctx, [V(2)], block=101)
    scan.load_state(ctx)
    assert [r[0] for r in ctx.conn.execute("SELECT victim FROM self_pulls")] == [V(2)]


def test_blocks_scanned_out_of_order_still_join():
    ctx = new_ctx()                                         # gap backfill / address check: newest block first
    for i, block in enumerate((5000, 3000, 4000)[:K] + tuple(range(100, 100 + max(0, K - 3)))):
        pull(ctx, [V(i)], block=block)
    assert count(ctx, "drains") == (K if K <= 3 else 0)


def test_after_the_first_hit_a_single_new_victim_is_evidence_at_once():
    ctx = new_ctx()
    pull(ctx, [V(i) for i in range(K)])
    scan.refresh_known(ctx)
    pull(ctx, [V(90)], block=200)
    assert ctx.conn.execute("SELECT COUNT(*) FROM drains WHERE victim=?", (V(90),)).fetchone()[0] == 1
    # also for a scanner started later on the same database (the hit is read back from the stored evidence)
    ctx2 = make_ctx(FakeRpc(symbols={USDT: ("USDT", 6)}))
    ctx2.conn = ctx.conn
    scan.refresh_known(ctx2)
    assert scan.self_pull_ok(ctx2, OP, V(91))


def test_custodial_shapes_never_count():
    # deposit addresses (victim nonce below the D8 minimum)
    ctx = new_ctx(nonces={V(i): 1 for i in range(K)})
    pull(ctx, [V(i) for i in range(K)])
    assert count(ctx, "evidence") == 0
    # a high-volume sweeper
    ctx = new_ctx(nonces={OP: D8_MAX_SPENDER_NONCE + 1})
    pull(ctx, [V(i) for i in range(K)])
    assert count(ctx, "evidence") == 0
    # a contract "victim" (vault / smart wallet)
    ctx = new_ctx(codes={V(0): "0x" + "60806040" * 40})
    pull(ctx, [V(i) for i in range(K)])
    assert count(ctx, "evidence") == 0
    # an allowlisted (labelled, legitimate) spender
    ctx = make_ctx(FakeRpc(symbols={USDT: ("USDT", 6)}), labels={("eth", OP): ("Some Exchange", "cex", "Hot Wallet")})
    pull(ctx, [V(i) for i in range(K)])
    assert (count(ctx, "evidence"), count(ctx, "self_pulls")) == (0, 0)


def test_pull_through_another_contract_is_not_remembered():
    ctx = new_ctx()
    pull(ctx, [V(i) for i in range(K)], to=a(0xDEAD))       # tx.to is neither the token nor Permit2
    assert (count(ctx, "evidence"), count(ctx, "self_pulls")) == (0, 0)


def test_dust_pulls_do_not_count():
    ctx = new_ctx()
    pull(ctx, [V(i) for i in range(K)], value=100)          # 0.0001 USDT each
    assert count(ctx, "evidence") == 0


def test_unpriced_tokens_do_not_count():
    """One day of ETH blocks: 87 of the 88 spenders that pass the guards move unpriced tokens (counterfeits among them)."""
    other = a(0xAAA)                                        # no price for this token
    ctx = new_ctx()
    logs, rcs = [], []
    for i in range(K):
        hh = tx_hash(7000 + i)
        lg = [transfer_log(hh, other, V(i), OP, 5 * 10 ** 18, block=100, li=i)]
        logs += lg
        rcs.append(rc(hh, OP, other, lg, 100))
    scan.process_chunk(ctx, 100, 100, logs, txmeta=split_receipts(rcs)[1])
    assert count(ctx, "evidence") == 0
    assert count(ctx, "self_pulls") == K                    # remembered, never emitted
