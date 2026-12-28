"""The roll-up does less work and answers the same. Synthetic addresses only."""
import copy
import hashlib
import random
import sqlite3
from collections import defaultdict

from drainerwatch import policy, rollup, sameparty
from drainerwatch.constants import MALICIOUS_CATEGORIES
from drainerwatch.db import add_evidence
from drainerwatch.rollup import ANY_CAP, CAPPED_LABELS, STATIC_LABELS, TIER_RANK, is_legit_subject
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


# ---------- clusters ----------
def _old_clusters(conn, rows, labels=None, allow=None):
    """R-A4 shared collectors. Flagged subjects (contracts or EOA drainers) that share a payout wallet (split payout,
    D8 collector, MS customer) form one operator cluster: union-find over (chain, payout wallet) with >= 2 flagged
    subjects. cluster id = "op_" + sha256(chain:min shared wallet)[:10] (stable while that wallet stays shared).
    Tier inheritance (label cluster_inherited): a member is raised to the cluster's best OWN tier only if
      * both it and the better-tier member have their own behavioural evidence (labels outside STATIC_LABELS), and
      * the link is not a single weak one: >= 2 shared wallets with better-tier members, or >= 2 payout txs to them,
        and at least one shared wallet is not a customer-only link (multi-tenant MS bait contracts share customers).
    Inheritance is computed from own tiers only (no chaining through inherited tiers). Mutates rows in place."""
    flagged = {(r["chain"], r["address"]): r for r in rows}
    by_wallet = defaultdict(list)
    for p in conn.execute("SELECT chain,drainer,wallet,role,txs FROM payouts"):
        k = (p["chain"], p["drainer"])
        if k in flagged and p["wallet"] != p["drainer"] and not is_legit_subject(p["chain"], p["wallet"], labels or {},
                                                                                  allow=allow):
            by_wallet[(p["chain"], p["wallet"])].append(dict(drainer=p["drainer"], role=p["role"], txs=p["txs"] or 0))
    shared = {w: m for w, m in by_wallet.items() if len({x["drainer"] for x in m}) >= 2}
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for (chain, _), members in shared.items():
        ks = [(chain, x["drainer"]) for x in members]
        for k in ks[1:]:
            parent[find(ks[0])] = find(k)
    groups = defaultdict(list)
    for k in list(parent):
        groups[find(k)].append(k)
    own = {k: r["tier"] for k, r in flagged.items()}
    for root, members in groups.items():
        chain = members[0][0]
        wallets = sorted(w for (c, w), m in shared.items() if c == chain and (c, m[0]["drainer"]) in parent
                         and find((c, m[0]["drainer"])) == root)
        cid = "op_" + hashlib.sha256(f"{chain}:{wallets[0]}".encode()).hexdigest()[:10]
        # a member whose own evidence was capped (service shape, trades, weak-only...) lends no tier, even when a
        # later step (W12 / W13) re-raised it before this ran
        best = min([TIER_RANK[own[k]] for k in members if not set(flagged[k]["labels"]) & ANY_CAP] or [3])
        for k in members:
            r = flagged[k]
            r["cluster"] = cid
            if TIER_RANK[own[k]] <= best or set(r["labels"]) & CAPPED_LABELS:
                continue
            if not (set(r["labels"]) - STATIC_LABELS - {"cluster_inherited"}):
                continue                                   # static-only member: no independent evidence
            better = {m for m in members if TIER_RANK[own[m]] == best
                      and set(flagged[m]["labels"]) - STATIC_LABELS - {"cluster_inherited"}}
            links = [(w, x) for (c, w), ms in shared.items() if c == chain
                     for x in ms if x["drainer"] == k[1] and any((c, y["drainer"]) in better for y in ms)]
            if not links:
                continue
            n_wallets = len({w for w, _ in links})
            n_txs = sum(x["txs"] for _, x in links)
            if n_wallets < 2 and n_txs < 2:
                continue                                   # single weak link
            if all(x["role"] == "customer" for _, x in links):
                continue
            target = max(best, 2)                          # inheritance never grants T1: T1 needs own evidence
            if TIER_RANK[own[k]] <= target:
                continue
            r["tier"] = {2: "T2", 3: "T3"}[target]
            r["labels"] = sorted(set(r["labels"]) | {"cluster_inherited"})


LABEL_POOL = [sorted(STATIC_LABELS)[:4], sorted(CAPPED_LABELS)[:3], sorted(policy.CAP_LABELS)[:3], ["cluster_inherited"],
              ["bait_payable", "split_pull", "owner_collect", "multi_victim_pull"]]


def _cluster_case(seed):
    rnd = random.Random(seed)
    c = make_ctx().conn
    rows = []
    for chain in ("eth", "bsc"):
        subjects = [a(i + 1) for i in range(rnd.randint(5, 40))]
        for s in subjects:
            labels = set()
            for pool, chance in zip(LABEL_POOL, (0.4, 0.07, 0.07, 0.07, 0.7)):
                if rnd.random() < chance:
                    labels.update(rnd.sample(pool, rnd.randint(1, len(pool) if len(pool) < 3 else 2)))
            rows.append(dict(chain=chain, address=s, tier=rnd.choice(["T1", "T2", "T3"]), labels=sorted(labels)))
        for w in range(rnd.randint(1, len(subjects))):
            # mostly fresh wallets; sometimes a subject's own address (wallet == drainer pays nothing to anyone)
            wallet = rnd.choice(subjects) if rnd.random() < 0.1 else a(0x1000 + w)
            for s in rnd.sample(subjects, rnd.randint(1, min(6, len(subjects)))):
                c.execute("INSERT OR IGNORE INTO payouts(chain,drainer,wallet,role,txs) VALUES(?,?,?,?,?)",
                          (chain, s, wallet, rnd.choice(["customer", "customer", "collector", "operator"]),
                           rnd.randint(0, 3)))
    c.commit()
    rnd.shuffle(rows)
    return c, rows


def test_clusters_give_the_same_rows():
    inherited = big = 0
    for seed in range(200):
        c, rows = _cluster_case(seed)
        old, new = copy.deepcopy(rows), copy.deepcopy(rows)
        _old_clusters(c, old)
        rollup.clusters(c, new)
        assert old == new, seed
        inherited += sum("cluster_inherited" in n["labels"] and "cluster_inherited" not in r["labels"]
                         for n, r in zip(new, rows))
        sizes = defaultdict(int)
        for r in new:
            if r.get("cluster"):
                sizes[(r["chain"], r["cluster"])] += 1
        big += any(n >= 3 for n in sizes.values())
    assert inherited and big


# ---------- allowlist purge ----------
def _old_purge(conn, allow):
    n = 0
    for ch, addrs in allow.items():
        for a in addrs:
            for sql, args in (("DELETE FROM evidence WHERE chain=? AND address=?", (ch, a)),
                              ("DELETE FROM drains WHERE chain=? AND drainer=?", (ch, a)),
                              ("DELETE FROM payouts WHERE chain=? AND (drainer=? OR wallet=?)", (ch, a, a))):
                n += max(0, conn.execute(sql, args).rowcount)
    return n


def _purge_db():
    c = make_ctx().conn
    ok, x, y = a(0xA11), a(0xB1), a(0xB2)
    for i, (chain, drainer, wallet) in enumerate([("eth", ok, ok), ("eth", ok, x), ("eth", x, ok), ("eth", x, y),
                                                  ("bsc", ok, ok), ("bsc", x, ok)]):
        c.execute("INSERT INTO payouts(chain,drainer,wallet,role) VALUES(?,?,?,'customer')", (chain, drainer, wallet))
        add_evidence(c, chain, drainer, "split_pull", tx_hash(i), 1, TS, {})
        _drain(c, tx_hash(i), y, drainer, wallet, chain=chain)
    c.commit()
    return c, {"eth": {ok}}


def test_purge_removes_and_counts_the_same_rows():
    got = []
    for purge in (_old_purge, rollup.purge_allowlisted):
        c, allow = _purge_db()
        n = purge(c, allow)
        got.append((n, {t: sorted(tuple(r) for r in c.execute(f"SELECT {cols} FROM {t}"))
                        for t, cols in (("evidence", "chain,address,tx"), ("drains", "chain,tx,drainer"),
                                        ("payouts", "chain,drainer,wallet"))}))
    assert got[0] == got[1]
    n, left = got[1]
    ok, x, y = a(0xA11), a(0xB1), a(0xB2)
    assert n == 7                               # 2 evidence, 2 drains, 3 payouts (drainer == wallet counted once)
    assert left["payouts"] == [("bsc", x, ok), ("bsc", ok, ok), ("eth", x, y)]
    assert len(left["evidence"]) == len(left["drains"]) == 4


# ---------- service labels ----------
def _old_service(judge, chain, a):
    try:
        labels = {(r[0], r[1]): r[2] for r in judge.conn.execute("SELECT chain,address,category FROM labels")}
    except Exception:  # noqa: BLE001
        labels = {}
    cat = labels.get((chain, a))
    return cat is not None and cat not in MALICIOUS_CATEGORIES


def test_service_answers_like_the_full_table():
    c = make_ctx().conn
    ex, bad, blank, unlabelled = a(0x1), a(0x2), a(0x3), a(0x4)
    for chain, addr, cat in [("eth", ex, "exchange"), ("eth", bad, sorted(MALICIOUS_CATEGORIES)[0]),
                             ("eth", blank, None), ("bsc", unlabelled, "bridge")]:
        c.execute("INSERT INTO labels(chain,address,category) VALUES(?,?,?)", (chain, addr, cat))
    c.commit()
    judge = sameparty.Judge(c)
    asked = [(ch, x) for ch in ("eth", "bsc") for x in (ex, bad, blank, unlabelled)]
    for k in asked + asked:                                   # the second round is answered from memory
        assert judge.service(*k) is _old_service(judge, *k), k
    assert [k for k in asked if judge.service(*k)] == [("eth", ex), ("bsc", unlabelled)]
    assert sameparty.Judge(sqlite3.connect(":memory:")).service("eth", ex) is False      # no labels table


def test_service_reads_one_label_once():
    c = make_ctx().conn
    c.execute("INSERT INTO labels(chain,address,category) VALUES('eth',?,'exchange')", (a(0x1),))
    c.commit()
    judge = sameparty.Judge(c)
    seen = []
    c.set_trace_callback(seen.append)
    assert judge.service("eth", a(0x1)) and judge.service("eth", a(0x1))
    assert not judge.service("eth", a(0x2)) and not judge.service("eth", a(0x2))
    c.set_trace_callback(None)
    assert len(seen) == 2 and all("address=" in q for q in seen), seen
