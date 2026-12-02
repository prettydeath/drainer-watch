"""Deposit-sweeper guard for owner-gated pullers (TRON).

Measured on the live top-20 (2026-12-02): two TRON subjects rated "Likely" were deposit-address sweepers of a payment
gateway / exchanger, not drainers. Both call transferFrom through an owner-gated (CALLER == SLOAD) contract, which
tron_scan.pulls_t1 records as `kit_pull` exactly like a drainer's pull:

  * TCxgGkBqidNBdS3pzcwJnP1wydm15ZPSmo "Distributor": its deposit addresses got 40 TRX of gas from the contract's
    creator (= the pull caller), are topped up and swept again and again, and every sweep splits 99.5 % / 0.5 %
    (setFeeBasisPoint);
  * TNQpjX5iKHWRSbnsQ1miYsN6LwfZ9NjFTH collect/flush service: fresh deposit addresses get 15 TRX of gas from the
    contract creator, ONE withdrawal from an exchange hot wallet, and are swept minutes later.

Signals per subject (own stored data plus the cached addr_history lookups of `lookup()`):
  (a) ds_operator_gas    - pulled "victims" whose gas TRX came from the contract creator or the pull caller (prefund
                           evidence, or the victim's first TRX funders): >= GAS_MIN_VICTIMS of them and >= GAS_SHARE of
                           the victims not known to be established wallets. One gassed victim, or a gassed ESTABLISHED
                           personal wallet, is the gas-then-approval drainer shape and does not count;
  (b) ds_repeat_sweep    - the same "victim" pulled >= 2 times, REPEAT_GAP apart (topped up in between);
  (c) ds_fee_split       - a constant small fee split between two recipients (<= FEE_MAX, e.g. 0.5 %) in most pulls;
                           drainer DaaS shares (70/30, 80/20, 85/15, 90/10, 98/2) are the opposite: they veto the guard;
  (d) ds_exchange_deposit- victims that are fresh addresses whose only stablecoin inflow is from exchange-labelled
                           wallets and whose only outflows are the sweep;
  (e) ds_old_contract    - weak, label only: the contract is older than a year.
Decision: (a) alone, or two of (b) / (c) / (d) -> T3 with `deposit_sweeper_capped`. When every victim is looked up and
none is an established personal wallet (older than EST_AGE before its pull, or paying out to other places), every pull
was a sweep: the subject is dropped (not published), as the trade guard drops market makers.

Never applied to: kit evidence (policy.STRONG other than a generic owner-gated kit_pull, a kit_pull through a real kit
dispatcher), drainer splits (share_grid / kept_share, in-tx grid shares), an independent scam attribution (wa_scam), a
contract that names itself a drainer, and EVM chains (the audited EVM gas-then-approval drainers share (a) and (b)).
"""
import json
import logging
import statistics
import time
from collections import defaultdict

from . import fpguard, policy
from .util import now_ts

log = logging.getLogger("drainerwatch.depsweep")

CAP = "deposit_sweeper_capped"
SIG_GAS, SIG_REPEAT, SIG_FEE, SIG_EXCH, SIG_OLD = ("ds_operator_gas", "ds_repeat_sweep", "ds_fee_split",
                                                   "ds_exchange_deposit", "ds_old_contract")
LABELS = (CAP, SIG_GAS, SIG_REPEAT, SIG_FEE, SIG_EXCH, SIG_OLD)
CHAINS = ("tron",)

GAS_MIN_VICTIMS = 2            # (a) gassed pulled victims, at least ...
GAS_SHARE = 0.5                # ... and this share of the subject's victims
REPEAT_GAP = 3600              # (b) two pulls of one victim this far apart: it was topped up in between
FEE_MAX = 0.05                 # (c) minor share of a two-recipient pull ...
FEE_TOL = 0.0005               # ... constant within this (absolute) ...
FEE_MIN_TXS = 3                # ... over at least this many split pulls ...
FEE_MOST = 0.8                 # ... and this share of them
DRAINER_SHARES = (0.30, 0.20, 0.15, 0.10, 0.02)   # minor shares of the DaaS splits 70/30 ... 98/2
DRAINER_SHARE_TOL = 0.005
EXCH_FRESH_SEC = 7 * 86400     # (d) victim created at most this long before its first pull ...
EXCH_MAX_OTHER_SINKS = 1       # ... paying at most this many addresses besides the subject's recipients
EXCH_SHARE = 0.5               # ... for this share of the looked-up victims
EST_AGE_SEC = 30 * 86400       # established wallet: active this long before its first pull ...
EST_OTHER_SINKS = 2            # ... or paid this many addresses besides the subject's recipients / operators
OLD_CONTRACT_SEC = 365 * 86400  # (e)
KEEP_SPLIT = {"share_grid", "kept_share"}
STRONG_EXEMPT = policy.STRONG - {"kit_pull"}
MAX_CALLS = 120                # TronGrid calls per run (2 per address)
VICTIMS_PER_SUBJECT = 20
TIME_BOX = 15                  # hard time box of one lookup() run (finish step); cli.finish passes less when little budget is left


class Data:
    """Everything the guard reads, loaded once per roll-up."""

    def __init__(self, conn, labels=None):
        self.labels = labels or {}
        self.tc = {}
        try:
            for r in conn.execute("SELECT address,origin,name FROM tron_contracts"):
                self.tc[r["address"]] = (r["origin"], r["name"])
        except Exception:  # noqa: BLE001 - table missing in minimal test databases
            pass
        self.callers, self.kits = defaultdict(set), defaultdict(set)
        for r in conn.execute("SELECT chain,address,detail FROM evidence WHERE type='kit_pull'"):
            d = json.loads(r["detail"] or "{}")
            k = (r["chain"], r["address"])
            if d.get("caller"):
                self.callers[k].add(d["caller"])
            self.kits[k].add(d.get("kit") or "owner_gated_puller")
        self.gassed = defaultdict(set)            # (chain, spender) -> {(funder, victim)} from T-4 prefund evidence
        for r in conn.execute("SELECT chain,address,detail FROM evidence WHERE type='prefund_approve'"):
            d = json.loads(r["detail"] or "{}")
            if d.get("spender") and d.get("victim"):
                self.gassed[(r["chain"], d["spender"])].add((r["address"], d["victim"]))
        self.legs = defaultdict(list)
        for r in conn.execute("SELECT chain,drainer,tx,ts,victim,recipient,amount FROM drains WHERE chain IN (%s)"
                              % ",".join("?" * len(CHAINS)), CHAINS):
            self.legs[(r["chain"], r["drainer"])].append(dict(tx=r["tx"], ts=r["ts"] or 0, victim=r["victim"],
                                                              recipient=r["recipient"], amount=r["amount"]))
        self.hist = load_history(conn)
        self.ark = fpguard.load_arkham(conn)

    def operators(self, chain, addr):
        origin = self.tc.get(addr, (None, None))[0] if chain == "tron" else None
        return {x for x in {origin} | self.callers.get((chain, addr), set()) if x}

    def name(self, chain, addr):
        return self.tc.get(addr, (None, None))[1] if chain == "tron" else None

    def exchange(self, chain, a):
        lb = self.labels.get((chain, a))
        return bool(lb and lb[1] == "exchange") or fpguard.arkham_service(self.ark.get((chain, a)))


# ---------- pure helpers ----------
def _f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return 0.0


def split_shares(legs):
    """Minor share of every pull tx with exactly two recipients."""
    by_tx = defaultdict(lambda: defaultdict(float))
    for d in legs:
        by_tx[d["tx"]][d["recipient"]] += _f(d["amount"])
    out = []
    for rec in by_tx.values():
        if len(rec) == 2:
            tot = sum(rec.values())
            if tot > 0:
                out.append(min(rec.values()) / tot)
    return out


def drainer_share(s):
    return any(abs(s - g) <= DRAINER_SHARE_TOL for g in DRAINER_SHARES)


def fee_split(shares):
    """(c): a constant small non-DaaS fee in most two-recipient pulls."""
    small = [s for s in shares if 0 < s <= FEE_MAX and not drainer_share(s)]
    if len(small) < FEE_MIN_TXS or len(small) < FEE_MOST * len(shares):
        return False
    med = statistics.median(small)
    return sum(1 for s in small if abs(s - med) <= FEE_TOL) >= FEE_MOST * len(shares)


def drainer_split(shares):
    """Most two-recipient pulls carry a DaaS share (70/30 ... 98/2): a drainer, never a sweeper."""
    return bool(shares) and sum(1 for s in shares if drainer_share(s)) * 2 >= len(shares)


def repeat_victims(legs, gap=REPEAT_GAP):
    """(b): victims pulled in >= 2 txs at least `gap` seconds apart."""
    ts = defaultdict(dict)
    for d in legs:
        ts[d["victim"]][d["tx"]] = d["ts"]
    return {v for v, t in ts.items() if len(t) >= 2 and max(t.values()) - min(t.values()) >= gap}


def established(h, first_pull, known):
    """A personal wallet with its own history: active EST_AGE before its first pull, or paying out to other places
    (known: the subject, its recipients and operators). None when not looked up."""
    if not h or h.get("in_from") is None:
        return None
    if h.get("created_at") and first_pull and first_pull - h["created_at"] >= EST_AGE_SEC:
        return True
    return len(set(h.get("out_to") or ()) - known) >= EST_OTHER_SINKS


def exchange_deposit(h, first_pull, known, is_exchange):
    """(d): fresh, its only stablecoin inflow from exchange wallets, its only outflow the sweep."""
    if not h or h.get("in_from") is None:
        return False
    srcs = set(h.get("in_from") or ())
    fresh = bool(h.get("created_at")) and 0 <= (first_pull or 0) - h["created_at"] <= EXCH_FRESH_SEC
    return fresh and bool(srcs) and all(is_exchange(s) for s in srcs) \
        and len(set(h.get("out_to") or ()) - known) <= EXCH_MAX_OTHER_SINKS


def exempt(chain, addr, lb, data):
    """Kit evidence, drainer splits, independent scam attribution, a self-named drainer, EVM: never guarded."""
    if chain not in CHAINS or lb & STRONG_EXEMPT or lb & KEEP_SPLIT or "wa_scam" in lb:
        return True
    if not lb & {"owner_gated_puller", "kit_pull"}:
        return True
    if data.kits.get((chain, addr), set()) - {"owner_gated_puller"}:
        return True                               # a kit_pull through a real kit dispatcher
    return "drain" in (data.name(chain, addr) or "").lower()


def verdict(chain, addr, lb, victims, data):
    """-> (reason labels, drop) when the subject is a deposit sweeper, else None."""
    if exempt(chain, addr, lb, data):
        return None
    legs = data.legs.get((chain, addr), [])
    shares = split_shares(legs)
    if drainer_split(shares):
        return None
    victims = set(victims) | {d["victim"] for d in legs}
    if not victims:
        return None
    ops = data.operators(chain, addr)
    first = {}
    for d in legs:
        first[d["victim"]] = min(first.get(d["victim"], d["ts"]), d["ts"])
    known = {addr} | ops | {d["recipient"] for d in legs if d["recipient"]}
    hist = {v: data.hist.get((chain, v)) for v in victims}
    gassed = {v for f, v in data.gassed.get((chain, addr), ()) if f in ops and v in victims}
    gassed |= {v for v, h in hist.items() if h and set(h.get("funders") or ()) & ops}
    # an established personal wallet gassed by the operator is the gas-then-approval drainer shape, not a deposit address
    est = {v for v in victims if established(hist.get(v), first.get(v), known)}
    gassed -= est
    rep = repeat_victims(legs)
    looked = {v for v, h in hist.items() if h and h.get("in_from") is not None}
    exch = {v for v in looked if exchange_deposit(hist[v], first.get(v), known, lambda s: data.exchange(chain, s))}
    sig = set()
    if len(gassed) >= GAS_MIN_VICTIMS and len(gassed) >= GAS_SHARE * len(victims - est):
        sig.add(SIG_GAS)
    if rep:
        sig.add(SIG_REPEAT)
    if fee_split(shares):
        sig.add(SIG_FEE)
    if exch and len(exch) >= EXCH_SHARE * len(looked):
        sig.add(SIG_EXCH)
    if SIG_GAS not in sig and len(sig & {SIG_REPEAT, SIG_FEE, SIG_EXCH}) < 2:
        return None
    sh = data.hist.get((chain, addr))
    last = max((d["ts"] for d in legs), default=0)
    if sh and sh.get("created_at") and last - sh["created_at"] >= OLD_CONTRACT_SEC:
        sig.add(SIG_OLD)
    # every pull a sweep: each victim looked up, none established, each with its own sweep shape (or a fee split)
    drop = looked == victims and all(
        established(hist[v], first.get(v), known) is False
        and (v in gassed or v in rep or v in exch or SIG_FEE in sig) for v in victims)
    return sig, drop


# ---------- history lookups (addr_history, shared with fpguard) ----------
def load_history(conn):
    fpguard.ensure_schema(conn)
    out = {}
    for r in conn.execute("SELECT chain,address,funders,created_at,in_from,out_to,checked_at FROM addr_history"):
        out[(r["chain"], r["address"])] = dict(
            funders=json.loads(r["funders"] or "[]"), created_at=r["created_at"], checked_at=r["checked_at"],
            in_from=None if r["in_from"] is None else json.loads(r["in_from"]),
            out_to=None if r["out_to"] is None else json.loads(r["out_to"]))
    return out


def candidates(conn, rows, labels=None):
    """Rows worth looking up: guarded T1/T2 subjects (and already capped ones, for the drop decision); those with a
    stored signal first, then by USD."""
    data = Data(conn, labels)
    out = []
    for r in rows:
        lb = set(r["labels"])
        if r["chain"] not in CHAINS or (r["tier"] not in ("T1", "T2") and CAP not in lb):
            continue
        if exempt(r["chain"], r["address"], lb, data):
            continue
        k = (r["chain"], r["address"])
        legs = data.legs.get(k, [])
        ops = data.operators(*k)
        stored = bool(repeat_victims(legs)) or fee_split(split_shares(legs)) or any(
            f in ops for f, _ in data.gassed.get(k, ()))
        out.append((not stored and CAP not in lb, -(r.get("usd") or 0), k))
    return [k for *_, k in sorted(out)]


def lookup(conn, rows, labels=None, tg=None, now=None, max_calls=MAX_CALLS, time_box=TIME_BOX, limited=None):
    """First TRX funders, creation time and stablecoin counterparties of the victims (and the contract) of guarded
    subjects, cached in addr_history (re-checked after fpguard.FP_RECHECK_SEC). Returns the number looked up.
    Hard time box (`time_box` seconds, also handed to the client as a deadline for its calls). `limited()` -> True when TronGrid
    has no credits left (the scan fell back to publicnode): history through the fallback is slow and low value, so none is looked up."""
    now = now or now_ts()
    fpguard.ensure_schema(conn)
    fresh = {(r["chain"], r["address"]) for r in conn.execute(
        "SELECT chain,address FROM addr_history WHERE checked_at>=? AND in_from IS NOT NULL",
        (now - fpguard.FP_RECHECK_SEC,))}
    todo = []
    for ch, addr in candidates(conn, rows, labels):
        vs = [x["victim"] for x in conn.execute(
            "SELECT victim,SUM(usd) u FROM drains WHERE chain=? AND drainer=? GROUP BY victim ORDER BY u DESC LIMIT ?",
            (ch, addr, VICTIMS_PER_SUBJECT))]
        todo += [(ch, a) for a in vs + [addr] if a and (ch, a) not in fresh]
    if time_box <= 0 or (limited and limited()):
        return 0
    tg = tg or fpguard.TronGrid(cap=max_calls)
    t0, n = time.monotonic(), 0
    try:
        tg.deadline = t0 + time_box
    except AttributeError:
        pass
    for ch, a in dict.fromkeys(todo):
        if time.monotonic() - t0 > time_box or tg.calls >= tg.cap or getattr(tg, "limited", False) or (limited and limited()):
            break
        h = tg.history(a)
        if h is None:
            continue
        conn.execute("INSERT INTO addr_history(chain,address,funders,out_n,out_sinks,in_n,checked_at,in_senders,out_usd,"
                     "created_at,in_from,out_to) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(chain,address) DO UPDATE "
                     "SET funders=excluded.funders,out_n=excluded.out_n,out_sinks=excluded.out_sinks,in_n=excluded.in_n,"
                     "checked_at=excluded.checked_at,in_senders=excluded.in_senders,out_usd=excluded.out_usd,"
                     "created_at=excluded.created_at,in_from=excluded.in_from,out_to=excluded.out_to",
                     (ch, a, json.dumps(h["funders"]), h["out_n"], h["out_sinks"], h["in_n"], now, h.get("in_senders"),
                      h.get("out_usd"), h.get("created_at"), json.dumps(h.get("in_from") or []),
                      json.dumps(h.get("out_to") or [])))
        n += 1
    conn.commit()
    if n:
        log.info("deposit-sweeper lookups: %d addresses (%d calls)", n, tg.calls)
    return n
