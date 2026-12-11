"""Regressions from the analyst review of 08.12.2026 (public package part)."""
from drainerwatch import scan
from drainerwatch.rpc import parse_logs
from tests.helpers import a, approval_log, make_ctx, transfer_log, tx_hash

TOKEN, OWNER, SPENDER, OUT = a(0x70), a(0x10), a(0x5B), a(0x99)


# ---------- П18: approvals table, Approval after Transfer in the same tx ----------
def _rows(ctx):
    return [tuple(r) for r in ctx.conn.execute("SELECT owner,spender,tx,block,ts FROM approvals ORDER BY ts")]


def test_spend_approval_after_transfer_does_not_replace_real_approval():
    ctx = make_ctx()
    ctx.known_spenders = {SPENDER}
    # chunk 1: the owner approves the spender (block 100)
    tr, ap = parse_logs([approval_log(tx_hash(1), TOKEN, OWNER, SPENDER, 10 ** 30, block=100, li=3)])
    scan.store_approvals(ctx, ap, 9, tr)
    # chunk 2: transferFrom by the spender: Transfer, then the allowance update Approval (OZ < 4.5) at block 500
    tr, ap = parse_logs([transfer_log(tx_hash(2), TOKEN, OWNER, OUT, 5, block=500, li=7),
                         approval_log(tx_hash(2), TOKEN, OWNER, SPENDER, 10 ** 30 - 5, block=500, li=8)])
    assert scan.spend_approvals(ap, tr) == {id(ap[0])}
    scan.store_approvals(ctx, ap, 9, tr)
    rows = _rows(ctx)
    assert [r[2] for r in rows] == [tx_hash(1)]                 # the real approval tx is kept, not the drain tx
    assert rows[0][4] == 1_800_000_000 + 100                     # its own block time, not the chunk fallback
    assert SPENDER in ctx.owner_spenders[OWNER]


def test_spend_approval_kept_when_no_earlier_row_and_permit_before_transfer_is_real():
    ctx = make_ctx()
    ctx.known_spenders = {SPENDER}
    # permit executed then used in the same tx: Approval BEFORE Transfer -> a real approval
    tr, ap = parse_logs([approval_log(tx_hash(3), TOKEN, OWNER, SPENDER, 50, block=200, li=1),
                         transfer_log(tx_hash(3), TOKEN, OWNER, OUT, 5, block=200, li=2)])
    assert scan.spend_approvals(ap, tr) == set()
    scan.store_approvals(ctx, ap, 9, tr)
    assert [r[2] for r in _rows(ctx)] == [tx_hash(3)]
    # an allowance update for an owner/spender we never saw approve (approval older than the window): still stored
    o2 = a(0x11)
    tr, ap = parse_logs([transfer_log(tx_hash(4), TOKEN, o2, OUT, 5, block=300, li=0),
                         approval_log(tx_hash(4), TOKEN, o2, SPENDER, 7, block=300, li=1)])
    scan.store_approvals(ctx, ap, 9, tr)
    assert (o2, SPENDER, tx_hash(4), 300, 1_800_000_300) in _rows(ctx)


def test_k7_ignores_max_approvals_emitted_after_the_pull():
    from drainerwatch.constants import UINT256_MAX
    ctx = make_ctx()
    h = tx_hash(5)
    after = [transfer_log(h, TOKEN, OWNER, OUT, 10 ** 20, li=0),
             approval_log(h, TOKEN, OWNER, a(0x5C), UINT256_MAX, li=1),
             approval_log(h, TOKEN, OWNER, a(0x5D), UINT256_MAX, li=2)]
    ctx.chunk_tr, ctx.chunk_ap = parse_logs(after)
    scan.k7k8(ctx, {})
    assert not any(e["type"] == "batch_approval_drain" for e in ctx.pev)
    before = [dict(x, logIndex=hex(2 - i)) for i, x in enumerate(after)]        # same logs, approvals first
    ctx.chunk_tr, ctx.chunk_ap = parse_logs(before)
    scan.k7k8(ctx, {})
    assert any(e["type"] == "batch_approval_drain" for e in ctx.pev)


# ---------- П9: a custodial deposit address is never promoted to operator_wallet ----------
def _w12(custodial):
    from drainerwatch import rollup
    from drainerwatch.db import add_evidence
    from drainerwatch.seeds import SeedSet
    ctx = make_ctx()
    c, w = ctx.conn, a(0x77)
    for i in range(3):
        d = a(0xD000 + i)
        add_evidence(c, "eth", d, "deploy_drain", tx_hash(200 + i), 1, 1_800_000_000,
                     dict(victims=[a(0x900 + i)], via="toplevel", deployer=a(0xDEB)))
        c.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs) VALUES('eth',?,?,'collector',NULL,1)", (d, w))
    if custodial:
        c.execute("INSERT INTO payout_class VALUES('eth',?,'custodial_deposit',?,NULL,'{}',1)", (w, a(0xF0)))
    c.commit()
    return {r["address"]: r for r in rollup.rollup(c, SeedSet(), {})}[w]


def test_custodial_deposit_is_not_an_operator_wallet():
    plain = _w12(False)
    assert plain["tier"] == "T2" and "operator_wallet_multi" in plain["labels"]       # control: W12 as before
    r = _w12(True)
    assert r["tier"] == "T3" and r["labels"] == ["custodial_deposit"]                  # kept as a VASP lead, lowest tier


# ---------- П11: an idle K14 twin keeps its labels, not a Likely / Confirmed tier ----------
def test_idle_cross_chain_twin_is_capped_at_t3():
    from drainerwatch import rollup
    from drainerwatch.db import add_evidence
    from drainerwatch.seeds import SeedSet
    trusty = "0x0007039b77d22042afc1a9c3b3da11837b730000"        # MS Drainer public contract (KIT_PUBLIC_CONTRACTS)
    other = a(0xABC)
    ctx = make_ctx()
    c = ctx.conn
    for addr in (trusty, other):
        add_evidence(c, "bsc", addr, "cross_chain", f"xchain:eth:{addr}", None, 1_800_000_000,
                     dict(linked_chain="eth", linked_tier="T1", skeleton="s"))
    add_evidence(c, "arb", trusty, "cross_chain", f"xchain:eth:{trusty}", None, 1_800_000_000,
                 dict(linked_chain="eth", linked_tier="T1", skeleton="s"))
    add_evidence(c, "arb", trusty, "bait_payable", tx_hash(9), 5, 1_800_000_000, dict(victim=a(0x901), public=True))
    c.commit()
    rows = {(r["chain"], r["address"]): r for r in rollup.rollup(c, SeedSet(), {})}
    idle = rows[("bsc", trusty)]
    assert idle["tier"] == "T3" and {"kit_public", "cross_chain_t1", "twin_idle_capped"} <= set(idle["labels"])
    assert rows[("arb", trusty)]["tier"] in ("T1", "T2")                  # own activity on that chain: not capped
    assert "twin_idle_capped" not in rows[("arb", trusty)]["labels"]
    assert rows.get(("bsc", other), {"tier": "T3"})["tier"] == "T3"


# ---------- П1: burn addresses are never a subject, hub, payout wallet or freeze target ----------
DEAD = "0x000000000000000000000000000000000000dead"


def test_burn_constant_matches_tron_zero():
    from drainerwatch.constants import BURN_ADDRESSES, ZERO
    from drainerwatch.tron import TRON_ZERO
    assert {ZERO, DEAD, TRON_ZERO} == set(BURN_ADDRESSES)


def test_burn_address_is_never_subject_payout_or_cluster_link():
    from drainerwatch import freeze, rollup, wallets
    from drainerwatch.db import add_evidence
    from drainerwatch.seeds import SeedSet
    ctx = make_ctx()
    c = ctx.conn
    add_evidence(c, "base", DEAD, "deploy_drain", tx_hash(300), 1, 1_800_000_000,
                 dict(victims=[a(0x901), a(0x902)], via="toplevel", deployer=a(0xDEB)))
    for i in range(3):                                   # three drainers "paying" the burn address
        d = a(0xD000 + i)
        add_evidence(c, "eth", d, "deploy_drain", tx_hash(310 + i), 1, 1_800_000_000,
                     dict(victims=[a(0x900 + i)], via="toplevel", deployer=a(0xDEB)))
        c.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs) VALUES('eth',?,?,'collector',NULL,1)", (d, DEAD))
    scan.add_payout(c, "eth", a(0xD000), DEAD, "collector")
    scan.update_payouts(c, "eth", a(0xD001), [dict(wallet=DEAD, role="operator", share=0.1)])
    c.commit()
    assert c.execute("SELECT txs FROM payouts WHERE drainer=? AND wallet=?", (a(0xD000), DEAD)).fetchone()[0] == 1
    rows = rollup.rollup(c, SeedSet(), {})
    assert not [r for r in rows if r["address"] == DEAD]                      # neither the base subject nor W12
    assert not [r for r in rows if r.get("cluster")]                           # no R-A4 cluster through the burn
    c.execute("UPDATE contracts SET tier='T1'")
    assert all(t[1] != DEAD for t in freeze.targets(c))
    contracts = [dict(chain="eth", address=a(0xD000), tier="T1", usd=1, payouts=[dict(wallet=DEAD, role="collector")])]
    assert ("eth:" + DEAD) not in wallets.payload(c, contracts, [], [])


# ---------- П3: very common shared code pulling into itself / stablecoins is capped at T3 ----------
def _shared(n_hash, recipient_self=True, token=TOKEN):
    from drainerwatch import rollup
    from drainerwatch.db import add_evidence
    from drainerwatch.seeds import SeedSet
    ctx = make_ctx()
    c, subj = ctx.conn, a(0x5AFE)
    h = "0x" + "ab" * 32
    c.executemany("INSERT INTO codes(chain,address,code_hash,size,skeleton,selectors) VALUES('base',?,?,171,'k','[]')",
                  [(a(0x100000 + i), h) for i in range(n_hash - 1)] + [(subj, h)])
    for i in range(3):
        add_evidence(c, "base", subj, "deploy_drain", tx_hash(400 + i), 1, 1_800_000_000,
                     dict(victims=[a(0x900 + i)], via="toplevel", deployer=a(0xDEB)))
        c.execute("INSERT INTO drains(chain,tx,log_index,ts,victim,drainer,token,symbol,decimals,amount,usd,recipient) "
                  "VALUES('base',?,0,1800000000,?,?,?,'X',6,'5',5,?)",
                  (tx_hash(400 + i), a(0x900 + i), subj, token, subj if recipient_self else a(0xBAD)))
    c.commit()
    return {r["address"]: r for r in rollup.rollup(c, SeedSet(), {})}[subj]


def test_shared_code_pulling_into_itself_is_capped():
    assert _shared(199)["tier"] == "T2"                                   # control: not common enough
    r = _shared(200)
    assert r["tier"] == "T3" and "shared_code_capped" in r["labels"]
    assert _shared(200, recipient_self=False)["tier"] == "T2"            # loot leaves to a third wallet: no cap
    usdc_base = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
    assert _shared(200, recipient_self=False, token=usdc_base)["tier"] == "T2"   # all to a third wallet, even in USDC


def test_walk_sources_stop_at_the_time_box():
    """11.12: one slow wallet on a public RPC (eth_getLogs halving, 40 s timeouts) ran walk_payouts for 22 min past its
    240 s box and timed out the merge job. A source past its deadline makes no new call."""
    import time
    from drainerwatch import enrich

    class SlowRpc:
        calls = 0

        def block_number(self):
            self.calls += 1
            return 1_000_000

        def call(self, *a, **kw):
            self.calls += 1
            return []

    rpc = SlowRpc()
    src = enrich._RpcSource(rpc, "base", {}, [40], deadline=time.monotonic() - 1)
    assert src.outflows("0x" + "1" * 40, {}) is None and rpc.calls == 0
    live = enrich._RpcSource(rpc, "base", {}, [40], deadline=time.monotonic() + 60)
    assert live.outflows("0x" + "1" * 40, {}) is not None and rpc.calls > 0
