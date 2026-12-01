"""Victim-harm guard for pull evidence: a pull whose "victim" got value back in the SAME transaction is a trade (an
order fill, an OTC / RFQ settlement, a deposit-wallet sweep that pays its owner), not a drain.

Measured on the live site (2026-12-01, case DW-ETH-C555): a market maker / order solver (EIP-7702 EOA, fills signed
orders through DSLOProtocol, hedges through BebopSettlement / 1inch) was rated "Likely" with $1.3M from 11 "victims".
Every one of its 8 checked pulls returned the counterparty's side of the trade in the same tx; real T1 drainers return
0 of 17 checked pulls. Counterparty / token diversity, nonce and age do not separate the two; this test does.

  * `verdict()` - one (tx, party): what left the party, what came back (Transfer logs to it, WETH Deposit(dst=party),
    optionally native ETH measured by the caller), valued with the existing price logic (stables / wrapped native).
      - priced return >= RETURN_MIN_SHARE (50 %) of the priced value taken -> "trade";
      - nothing taken is priced but >= MIN_USD of priced value came back -> "trade";
      - an UNPRICED token came back (not a spoof, not a mint, not one of the tokens taken) -> "trade" only when the
        sender is a counterparty that received the party's funds in the same tx (a bilateral swap) or a known
        settlement protocol emitted logs in the tx. An unpriced token alone is never enough: a drainer can send any
        worthless token, so it needs the swap shape or the settlement context to count;
      - otherwise a known order-settlement protocol emitting logs in the tx -> "settlement";
      - otherwise None (a drain shape stays a drain).
  * Scan time: D2 / D8 / W1c / G8 drop a pull judged "trade" / "settlement" before it is stored (scan.py, wscan.py,
    gscan.py). `SETTLE_TOPICS` data comes from rpc.split_receipts (receipts source: all logs of the tx are known there).
  * Stored evidence (rows written before this guard): `recheck()` fetches the receipts of the pull txs of T1/T2
    subjects (and of their cluster members), capped per run, and stores the verdicts in `trade_checks`; rollup then
    ignores those pulls (no label, no victim, drains rows deleted) and caps a subject whose pulls are >= 80 % trades /
    settlements (`fp_trade_returns` / `fp_settlement`, T3), unless it carries kit evidence (policy.STRONG).
"""
import json
import logging
import time

from .constants import MIN_USD, ZERO
from .util import hx, now_ts

log = logging.getLogger("drainerwatch.tradeguard")

RETURN_MIN_SHARE = 0.5          # priced value back / priced value taken for a trade
SUBJECT_TRADE_SHARE = 0.8       # share of a subject's pulls that are trades / settlements for the subject cap
RECHECK_MAX_TXS = 400           # receipts fetched per finish run (batched by 50)
RECHECK_TIME_BOX = 60           # seconds per finish run
RECHECK_MAX_BALANCES = 100      # native-return balance lookups per run (2 eth_getBalance each)

# Known order-settlement / RFQ / limit-order protocols. Verified on Etherscan (ContractName) 2026-12-01, per chain:
# a CREATE2 address is only listed on the chains where the verified contract was found. 1inch routers only count
# through their own logs (OrderFilled of the limit-order protocol: a plain router swap() emits none), as for all here.
SETTLEMENT = {
    "eth": {
        "0xbbbbbbb520d69a9775e85b458c58c648259fad5f": "BebopSettlement",
        "0xbebebeb035351f58602e0c1c8b59ecbff5d5f47b": "JamSettlement (Bebop)",
        "0x111111125421ca6dc452d289314280a0f8842a65": "1inch AggregationRouterV6 (limit orders)",
        "0x1111111254eeb25477b68fb85ed929f73a960582": "1inch AggregationRouterV5 (limit orders)",
        "0x9008d19f58aabd9ed0d60971565aa8510560ab41": "CoW GPv2Settlement",
        "0x6000da47483062a0d734ba3dc7576ce6a0b645c4": "UniswapX ExclusiveDutchOrderReactor",
        "0x00000011f84b9aa48e5f8aa8b9897600006289be": "UniswapX V2DutchOrderReactor",
        "0xdef1c0ded9bec7f1a1670819833240f027b25eff": "0x Exchange Proxy (ZeroEx)",
        "0xcab2fa2eeab7065b45cbcf6e3936dde2506b4f6c": "DSLOProtocol",
    },
    "base": {
        "0xbbbbbbb520d69a9775e85b458c58c648259fad5f": "BebopSettlement",
        "0xbebebeb035351f58602e0c1c8b59ecbff5d5f47b": "JamSettlement (Bebop)",
        "0x111111125421ca6dc452d289314280a0f8842a65": "1inch AggregationRouterV6 (limit orders)",
        "0x1111111254eeb25477b68fb85ed929f73a960582": "1inch AggregationRouterV5 (limit orders)",
        "0xdef1c0ded9bec7f1a1670819833240f027b25eff": "0x Exchange Proxy (ZeroEx)",
    },
}
# context only (never a settlement verdict by itself): Permit2 moves tokens for drainers and for order protocols alike
SETTLEMENT_CONTEXT = {"0x000000000022d473030f116ddee9f6b43ac78ba3": "Permit2"}
SETTLE_ALL = {a for m in SETTLEMENT.values() for a in m}

TOPIC_WETH_DEPOSIT = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c"      # Deposit(address,uint256)
TOPIC_WETH_WITHDRAWAL = "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65"   # Withdrawal(address,uint256)

# pull evidence the guard judges: type -> how to read the "victim" side (the party whose funds left)
GUARDED = {"eoa_spender_pull", "full_balance_pull", "counterfactual_forward", "ghost_forward", "split_pull",
           "multi_victim_pull", "token_spender_pull"}
CAP_TRADE, CAP_SETTLE, SETTLE_FUNDED = "fp_trade_returns", "fp_settlement", "fp_settlement_funded"

DDL = """CREATE TABLE IF NOT EXISTS trade_checks (chain TEXT NOT NULL, tx TEXT NOT NULL, party TEXT NOT NULL,
    kind TEXT, detail TEXT, checked_at INTEGER, PRIMARY KEY (chain, tx, party));"""


def ensure_table(conn):
    conn.executescript(DDL)


def parties(type_, d):
    """The addresses whose funds a pull evidence row says were taken."""
    if type_ == "counterfactual_forward":
        return [d["child"]] if d.get("child") else []
    if type_ == "ghost_forward":
        return [d["ghost"]] if d.get("ghost") else []
    vs = d.get("victims")
    if isinstance(vs, list) and vs:
        return [v for v in vs if v]
    return [d["victim"]] if d.get("victim") else []


# ---------- receipt side ----------
def _topic_addr(t):
    return "0x" + t[-40:].lower()


def receipt_extras(chain, logs):
    """All logs of ONE tx -> dict(settle=[names of settlement protocols that emitted logs], deposits=[(dst, wad,
    token)] WETH-style Deposit events, withdrawal=bool, others=[contracts that emitted logs but no Transfer / Approval:
    protocols, pools, routers; at most 8]). Kept small: it rides in txmeta for the whole scan."""
    from .constants import TOPIC_APPROVAL, TOPIC_TRANSFER
    sm = SETTLEMENT.get(chain, {})
    settle, deps, wd = set(), [], False
    tokens, emit = set(), set()
    for lg in logs or ():
        a = (lg.get("address") or "").lower()
        if a in sm:
            settle.add(sm[a])
        t = lg.get("topics") or []
        emit.add(a)
        if t and t[0] in (TOPIC_TRANSFER, TOPIC_APPROVAL):
            tokens.add(a)
        if t and t[0] == TOPIC_WETH_DEPOSIT and len(t) == 2:
            deps.append((_topic_addr(t[1]), hx(lg.get("data")), a))
        elif t and t[0] == TOPIC_WETH_WITHDRAWAL and len(t) == 2:
            wd = True
    out = {}
    others = sorted(emit - tokens)[:8]
    if others:
        out["others"] = others
    if settle:
        out["settle"] = sorted(settle)
    if deps:
        out["deposits"] = deps
    if wd:
        out["withdrawal"] = True
    return out


# ---------- the test ----------
def verdict(party, transfers, price, extras=None, is_spoof=lambda t: False, native_in_usd=0.0):
    """party: address whose funds left; transfers: parsed Transfer logs of THAT tx (dict token, frm, to, value);
    price(token, raw) -> USD or None; extras: receipt_extras() of the tx (settlement / WETH deposits).
    Returns dict(kind 'trade' | 'settlement' | None, taken_usd, back_usd, back_unpriced, settlement, reason) or None
    when nothing left the party in the tx (nothing to judge)."""
    ex = extras or {}
    out = [t for t in transfers if t["frm"] == party and t["to"] != party and t["value"] > 0]
    if not out:
        return None
    inn = [t for t in transfers if t["to"] == party and t["frm"] != party and t["value"] > 0
           and not is_spoof(t["token"])]
    inn += [dict(token=tok, frm=tok, to=party, value=wad) for dst, wad, tok in ex.get("deposits") or () if dst == party]
    taken = taken_unpriced = 0
    taken_usd = 0.0
    for t in out:
        u = price(t["token"], t["value"])
        if u is None:
            taken_unpriced += 1
        else:
            taken_usd += u
            taken += 1
    back_usd = float(native_in_usd or 0.0)
    unpriced = []
    out_tokens, counterparties = {t["token"] for t in out}, {t["to"] for t in out}
    for t in inn:
        u = price(t["token"], t["value"])
        if u is not None:
            back_usd += u
        elif t["frm"] != ZERO and t["token"] not in out_tokens:
            unpriced.append(t)
    settle = list(ex.get("settle") or [])
    res = dict(taken_usd=round(taken_usd, 2), back_usd=round(back_usd, 2),
               back_unpriced=sorted({t["token"] for t in unpriced}), settlement=settle, kind=None, reason=None)
    if taken_usd > 0 and back_usd >= RETURN_MIN_SHARE * taken_usd:
        res.update(kind="trade", reason="returned")
    elif taken_usd == 0 and back_usd >= MIN_USD:
        res.update(kind="trade", reason="returned_priced")
    elif unpriced and (settle or any(t["frm"] in counterparties for t in unpriced)):
        res.update(kind="trade", reason="returned_unpriced_settlement" if settle else "returned_unpriced_swap")
    elif settle:
        res.update(kind="settlement", reason="settlement")
    return res


def ctx_price(ctx):
    """price(token, raw) bound to a scan context (Tokens decimals + Prices)."""
    def price(tok, raw):
        try:
            return ctx.prices.usd(ctx.chain, tok, raw, ctx.tokens.get(tok)[1])
        except Exception:  # noqa: BLE001 - unknown token metadata: unpriced
            return None
    return price


def scan_check(ctx, tx, party, transfers):
    """Scan-time guard: True when the pull of `party` in `tx` is a trade / settlement (the caller drops it).
    transfers: parsed Transfer logs of the chunk (filtered here to the tx)."""
    by = getattr(ctx, "_tg_by_tx", None)
    if by is None or by[0] is not transfers:
        idx = {}
        for t in transfers:
            idx.setdefault(t["tx"], []).append(t)
        by = (transfers, idx)
        ctx._tg_by_tx = by
    legs = by[1].get(tx) or []
    try:
        ctx.tokens.ensure({t["token"] for t in legs if t["frm"] == party or t["to"] == party})
    except Exception:  # noqa: BLE001 - metadata is best effort
        pass
    meta = ctx.txs.get(tx) or {}
    v = verdict(party, legs, ctx_price(ctx), meta.get("tg") or {}, ctx.tokens.is_spoof)
    if v and v["kind"]:
        ctx.stats["tg_" + v["kind"]] += 1
        return True
    return False


# ---------- stored evidence: re-check + verdicts ----------
def load_verdicts(conn):
    """(chain, tx, party) -> kind ('trade' | 'settlement' | None = checked, a drain shape)."""
    ensure_table(conn)
    return {(r["chain"], r["tx"], r["party"]): r["kind"] for r in conn.execute("SELECT chain,tx,party,kind FROM trade_checks")}


def pending(conn, chains, limit=RECHECK_MAX_TXS):
    """[(chain, tx, [parties])] of guarded pull evidence not checked yet: T1/T2 subjects first (largest USD first),
    then the members of their payout clusters."""
    ensure_table(conn)
    done = {(r["chain"], r["tx"], r["party"]) for r in conn.execute("SELECT chain,tx,party FROM trade_checks")}
    subj = conn.execute(
        "SELECT chain,address,tier,usd,cluster FROM contracts WHERE chain IN (%s)" % ",".join("?" * len(chains)),
        list(chains)).fetchall()
    top = {(r["chain"], r["address"]): (0 if r["tier"] in ("T1", "T2") else 1, -(r["usd"] or 0)) for r in subj
           if r["tier"] in ("T1", "T2")}
    hot = {(r["chain"], r["cluster"]) for r in subj if r["tier"] in ("T1", "T2") and r["cluster"]}
    for r in subj:
        k = (r["chain"], r["address"])
        if k not in top and r["cluster"] and (r["chain"], r["cluster"]) in hot:
            top[k] = (1, -(r["usd"] or 0))
    if not top:
        return []
    want = {}
    q = "SELECT chain,address,type,tx,detail FROM evidence WHERE type IN (%s)" % ",".join("?" * len(GUARDED))
    seen = set()
    for r in conn.execute(q, sorted(GUARDED)):
        k = (r["chain"], r["address"])
        if k not in top:
            continue
        seen.add((r["chain"], r["address"], r["tx"]))
        ps = [p for p in parties(r["type"], json.loads(r["detail"] or "{}")) if (r["chain"], r["tx"], p) not in done]
        if ps:
            e = want.setdefault((r["chain"], r["tx"]), [top[k], set()])
            e[0] = min(e[0], top[k])
            e[1] |= set(ps)
    # one evidence row per (subject, type, tx): other victims of the same tx are only in `drains`
    for r in conn.execute("SELECT DISTINCT chain,drainer,tx,victim FROM drains"):
        k = (r["chain"], r["drainer"])
        if (r["chain"], r["drainer"], r["tx"]) in seen and r["victim"] and (r["chain"], r["tx"], r["victim"]) not in done:
            e = want.setdefault((r["chain"], r["tx"]), [top[k], set()])
            e[1].add(r["victim"])
    ranked = sorted(want.items(), key=lambda kv: kv[1][0])
    return [(ch, tx, sorted(ps)) for (ch, tx), (_, ps) in ranked[:limit]]


def _native_in(rpc, party, block):
    """Native balance change of `party` across `block` (it is not the tx sender, so no gas): wei or None."""
    try:
        res = rpc.batch([("eth_getBalance", [party, hex(block - 1)]), ("eth_getBalance", [party, hex(block)])],
                        strict=False)
    except Exception:  # noqa: BLE001 - historical state may be unavailable
        return None
    if not res or res[0] is None or res[1] is None:
        return None
    return hx(res[1]) - hx(res[0])


def _receipts(rpc, chain, hashes, singles=20):
    """Receipts by hash. Public nodes answer `null` inside large batches when they throttle (seen on publicnode,
    2026-12-01) although a single call works: missing ones go to the chain's receipts fallbacks, then one by one."""
    from .constants import CHAINS
    from .rpc import Rpc
    got = dict(rpc.receipts(hashes))
    miss = [h for h in hashes if h not in got]
    fallbacks = CHAINS.get(chain, {}).get("receipts_fallback", ()) if miss and getattr(rpc, "url", None) else ()
    for url in fallbacks:
        try:
            got.update(Rpc(chain, url).receipts(miss))
        except Exception as e:  # noqa: BLE001 - next fallback
            log.debug("tradeguard %s: fallback receipts failed: %s", chain, e)
        miss = [h for h in hashes if h not in got]
        if not miss:
            break
    for h in miss[:singles]:
        try:
            r = rpc.call("eth_getTransactionReceipt", [h])
        except Exception:  # noqa: BLE001
            continue
        if r:
            got[h] = r
    return got


def recheck(conn, rpcs, prices, tokens_of=None, max_txs=RECHECK_MAX_TXS, time_box=RECHECK_TIME_BOX, now=None):
    """Fetch the receipts of not-yet-checked pull txs (see pending) and store a verdict per (tx, party).
    rpcs: chain -> Rpc (EVM); tokens_of(chain) -> Tokens or None. Returns the number of verdicts written."""
    from .rpc import parse_logs
    from .constants import WRAPPED_NATIVE
    ensure_table(conn)
    t0 = time.monotonic()
    now = now or now_ts()
    todo = pending(conn, [c for c in rpcs], max_txs)
    n, nbal = 0, 0
    by_chain = {}
    for ch, tx, ps in todo:
        by_chain.setdefault(ch, []).append((tx, ps))
    for ch, items in by_chain.items():
        rpc = rpcs.get(ch)
        toks = tokens_of(ch) if tokens_of else None
        weth = next(iter(WRAPPED_NATIVE.get(ch, {})), None)
        for i in range(0, len(items), 50):
            if time.monotonic() - t0 > time_box:
                log.info("tradeguard: time box reached after %d verdicts", n)
                conn.commit()
                return n
            part = items[i:i + 50]
            try:
                rcs = _receipts(rpc, ch, [tx for tx, _ in part])
            except Exception as e:  # noqa: BLE001 - best effort
                log.warning("tradeguard %s: receipts failed: %s", ch, e)
                break
            for tx, ps in part:
                rc = rcs.get(tx)
                if not rc:
                    continue
                tr, _ = parse_logs(rc.get("logs") or [])
                ex = receipt_extras(ch, rc.get("logs") or [])
                if toks is not None:
                    try:
                        toks.ensure({t["token"] for t in tr})
                    except Exception:  # noqa: BLE001
                        pass

                def price(tok, raw, toks=toks, ch=ch):
                    dec = toks.get(tok)[1] if toks is not None else None
                    return prices.usd(ch, tok, raw, dec)
                spoof = (lambda t, toks=toks: toks.is_spoof(t)) if toks is not None else (lambda t: False)
                for p in ps:
                    v = verdict(p, tr, price, ex, spoof)
                    if v is not None and v["kind"] is None and ex.get("withdrawal") and weth and nbal < RECHECK_MAX_BALANCES:
                        nbal += 1                    # WETH unwrapped in the tx: did native ETH reach the party?
                        wei = _native_in(rpc, p, hx(rc.get("blockNumber")))
                        if wei and wei > 0:
                            v = verdict(p, tr, price, ex, spoof, native_in_usd=prices.usd(ch, weth, wei, 18) or 0.0)
                            v["native_in_wei"] = str(wei)
                    kind = v["kind"] if v else None
                    conn.execute("INSERT OR REPLACE INTO trade_checks VALUES(?,?,?,?,?,?)",
                                 (ch, tx, p, kind, json.dumps(v or {}, sort_keys=True), now))
                    n += 1
        conn.commit()
    log.info("tradeguard: %d verdicts (%d native lookups)", n, nbal)
    return n


def settlement_funded(conn):
    """(chain, address) whose first recorded native funder (fpguard addr_history) is a known settlement contract."""
    out = set()
    try:
        rows = conn.execute("SELECT chain,address,funders FROM addr_history").fetchall()
    except Exception:  # noqa: BLE001 - table created by the fp-history step
        return out
    for r in rows:
        try:
            f = json.loads(r["funders"] or "[]")
        except ValueError:
            continue
        if f and f[0] in SETTLEMENT.get(r["chain"], {}):
            out.add((r["chain"], r["address"]))
    return out
