"""Payout wallet shapes on TRON (finish step, cached in `payout_class`):

* custodial_deposit: a per-user deposit address at a custodial service (exchange, payment service). >= 90 % of its
  outgoing stablecoin value and transfers go to ONE sink, the sink is an aggregator (exchange-labelled in our own
  labels table, or its last 200 incoming stablecoin transfers come from >= 100 senders within 3 days) and the wallet
  itself has few withdrawals. Energy for the sweep delegated by a third address is recorded as a bonus signal only.
  The wallet stays a subject (one account at the service: a request to the service identifies it); it holds no balance
  after the sweeps, so it is no freeze target. The service is named only from our own labels of the sink.
* energy_payment: the payment address of an energy-rental service: many tiny identical TRX payments from many payers,
  each followed within seconds by an ENERGY delegation to the payer from a third address. Self-run (the service owner
  received the affiliate share): it stays an ordinary subject, never allowlisted.
* none: neither shape (personal wallets that RENT energy and wallets full of poisoning dust are `none`).

Neither kind lowers a tier or caps a subject to "service": they are notes on an attributable lead."""
import json
import logging
import time
from collections import Counter, defaultdict

from .fpguard import TRON_STABLE_TOKENS, TronGrid
from .util import now_ts

log = logging.getLogger("drainerwatch.payclass")

CUSTODY_MIN_SHARE = 0.90          # of the wallet's outgoing stablecoin value AND transfers, to one sink
CUSTODY_MAX_OUT = 100             # withdrawals of a deposit address (OKX deposit seen: 49)
AGG_MIN_SENDERS = 100             # sink: distinct senders among its last AGG_PAGE incoming stablecoin transfers ...
AGG_MAX_SPAN_SEC = 3 * 86400      # ... that all arrived within this span (exchange hot wallets: 200 in 1-60 min)
AGG_PAGE = 200
ENERGY_MIN_SUN, ENERGY_MAX_SUN = 200_000, 10_000_000   # 0.2-10 TRX: rental fees (0.1 TRX and below: poisoning dust)
ENERGY_MIN_PAYMENTS = 20          # payments of the modal amount (or its multiples) ...
ENERGY_MIN_PAYERS = 10            # ... by this many distinct payers ...
ENERGY_MIN_SHARE = 0.5            # ... being this share of the non-dust incoming TRX transfers
ENERGY_DELEGATION_SEC = 60        # the payer gets ENERGY delegated by a third address within this time
ENERGY_CHECK_PAYERS, ENERGY_NEED = 3, 2
MAX_WALLETS = 30
TIME_BOX = 40
RECHECK_SEC = 14 * 86400
SKIP_ROLES = ("deployer", "worker", "submitter", "funder")
KINDS = ("custodial_deposit", "energy_payment")


# ---------- pure helpers ----------
def _amount(x):
    ti = x.get("token_info") or {}
    try:
        return int(x.get("value") or 0) / 10 ** int(ti.get("decimals") or 6)
    except (TypeError, ValueError):
        return 0.0


def outflow_sink(addr, t20):
    """(sink, value share, count share, outgoing transfers) of the wallet's outgoing stablecoin transfers (>= 1 unit)."""
    val, cnt = defaultdict(float), Counter()
    for x in t20 or []:
        if x.get("from") != addr or (x.get("token_info") or {}).get("address") not in TRON_STABLE_TOKENS:
            continue
        v = _amount(x)
        if v < 1 or not x.get("to"):
            continue
        val[x["to"]] += v
        cnt[x["to"]] += 1
    n = sum(cnt.values())
    if not n:
        return None, 0.0, 0.0, 0
    sink = max(val, key=val.get)
    return sink, val[sink] / sum(val.values()), cnt[sink] / n, n


def is_aggregator(incoming):
    """incoming: the sink's last incoming stablecoin transfers [(sender, ts seconds)]."""
    if len(incoming) < AGG_PAGE:
        return False
    ts = [t for _, t in incoming if t]
    return len({s for s, _ in incoming}) >= AGG_MIN_SENDERS and bool(ts) and max(ts) - min(ts) <= AGG_MAX_SPAN_SEC


def _contract(t):
    try:
        c = t["raw_data"]["contract"][0]
        return c["type"], c["parameter"]["value"]
    except (KeyError, IndexError, TypeError):
        return None, {}


def _b58(h):
    from .tron import to_base58
    try:
        return to_base58(h) if h else None
    except Exception:  # noqa: BLE001 - malformed address
        return None


def energy_payments(addr, txs):
    """(amount in sun, [(payer, ts seconds)]) when the wallet's incoming TRX transfers have the energy-rental shape
    (one small amount, or its multiples, paid again and again by many payers), else None."""
    pays = []
    for t in txs or []:
        typ, v = _contract(t)
        if typ != "TransferContract" or _b58(v.get("to_address")) != addr:
            continue
        amt = int(v.get("amount") or 0)
        if amt >= ENERGY_MIN_SUN:
            pays.append((amt, _b58(v.get("owner_address")), (t.get("block_timestamp") or 0) // 1000))
    small = Counter(a for a, _, _ in pays if a <= ENERGY_MAX_SUN)
    if not small:
        return None
    unit = small.most_common(1)[0][0]
    hit = [(p, ts) for a, p, ts in pays if a % unit == 0 and a // unit <= 5]
    if len(hit) < ENERGY_MIN_PAYMENTS or len({p for p, _ in hit}) < ENERGY_MIN_PAYERS \
            or len(hit) < ENERGY_MIN_SHARE * len(pays):
        return None
    return unit, hit


def delegated_after(payer_txs, payer, ts, exclude=()):
    """True when the payer got ENERGY delegated by a third address within ENERGY_DELEGATION_SEC after ts."""
    for t in payer_txs or []:
        typ, v = _contract(t)
        if typ != "DelegateResourceContract" or (v.get("resource") or "BANDWIDTH") != "ENERGY":
            continue
        dt = (t.get("block_timestamp") or 0) // 1000 - ts
        owner = _b58(v.get("owner_address"))
        if _b58(v.get("receiver_address")) == payer and owner not in (payer, *exclude) and 0 <= dt <= ENERGY_DELEGATION_SEC:
            return True
    return False


def energy_from(addr, txs):
    """Third addresses that delegated ENERGY to the wallet (sweep energy of a custodial deposit address)."""
    out = []
    for t in txs or []:
        typ, v = _contract(t)
        o = _b58(v.get("owner_address"))
        if typ == "DelegateResourceContract" and _b58(v.get("receiver_address")) == addr and o and o != addr and o not in out:
            out.append(o)
    return out[:3]


def classify(addr, t20, txs, sink_incoming=None, sink_label=None, payer_txs=None):
    """Pure verdict. sink_incoming: the sink's last incoming stablecoin transfers [(sender, ts)] (None = not fetched);
    sink_label: (entity, category) of the sink in our labels table; payer_txs: {payer: transactions around the payment}.
    Returns dict(kind, sink, service, detail)."""
    sink, vshare, cshare, n_out = outflow_sink(addr, t20)
    detail = dict(out_n=n_out)
    if sink and vshare >= CUSTODY_MIN_SHARE and cshare >= CUSTODY_MIN_SHARE and n_out <= CUSTODY_MAX_OUT:
        labelled = bool(sink_label) and (sink_label[1] or "") == "exchange"
        if labelled or (sink_incoming is not None and is_aggregator(sink_incoming)):
            detail.update(sink_share=round(vshare, 3), sink_labelled=labelled, energy_from=energy_from(addr, txs))
            return dict(kind="custodial_deposit", sink=sink, service=sink_label[0] if labelled else None, detail=detail)
    ep = energy_payments(addr, txs)
    if ep:
        unit, hits = ep
        checked = ok = 0
        seen = set()
        for payer, ts in hits:
            if payer in seen or payer not in (payer_txs or {}):
                continue
            seen.add(payer)
            checked += 1
            ok += delegated_after(payer_txs[payer], payer, ts, exclude=(addr,))
            if checked >= ENERGY_CHECK_PAYERS:
                break
        detail.update(unit_trx=unit / 1e6, payments=len(hits), payers=len({p for p, _ in hits}), delegations=f"{ok}/{checked}")
        if ok >= ENERGY_NEED:
            return dict(kind="energy_payment", sink=sink, service=None, detail=detail)
    return dict(kind="none", sink=sink, service=None, detail=detail)


def sink_check_needed(addr, t20):
    sink, vshare, cshare, n_out = outflow_sink(addr, t20)
    return sink if sink and vshare >= CUSTODY_MIN_SHARE and cshare >= CUSTODY_MIN_SHARE and n_out <= CUSTODY_MAX_OUT else None


# ---------- lookups ----------
def candidates(conn, now, limit=MAX_WALLETS):
    """TRON payout wallets of T1/T2 subjects not checked within RECHECK_SEC, wallets of more subjects first."""
    fresh = {r["address"] for r in conn.execute("SELECT address FROM payout_class WHERE chain='tron' AND checked_at>=?",
                                                (now - RECHECK_SEC,))}
    labelled = {r["address"] for r in conn.execute("SELECT address FROM labels WHERE chain='tron'")}
    rows = conn.execute(
        "SELECT p.wallet, COUNT(DISTINCT p.drainer) n, MIN(c.tier) t FROM payouts p JOIN contracts c ON c.chain=p.chain "
        "AND c.address=p.drainer WHERE p.chain='tron' AND c.tier IN ('T1','T2') AND p.role NOT IN (%s) AND p.wallet != p.drainer "
        "GROUP BY p.wallet ORDER BY n DESC, t" % ",".join("?" * len(SKIP_ROLES)), SKIP_ROLES).fetchall()
    return [r["wallet"] for r in rows if r["wallet"] not in fresh and r["wallet"] not in labelled][:limit]


def _sink_incoming(tg, sink):
    page = tg.get(f"/v1/accounts/{sink}/transactions/trc20", dict(only_confirmed="true", only_to="true", limit=AGG_PAGE))
    if page is None:
        return None
    return [(x.get("from"), (x.get("block_timestamp") or 0) // 1000) for x in page
            if (x.get("token_info") or {}).get("address") in TRON_STABLE_TOKENS and x.get("to") == sink]


def classify_wallet(tg, w, labels, sinks):
    """Fetch and classify one wallet; labels {address: (entity, category)}, sinks: per-run cache of sink lookups."""
    t20 = tg.get(f"/v1/accounts/{w}/transactions/trc20", dict(only_confirmed="true", limit=200))
    txs = tg.get(f"/v1/accounts/{w}/transactions", dict(only_confirmed="true", limit=200))
    if t20 is None or txs is None:
        return None
    sink = sink_check_needed(w, t20)
    inc = None
    if sink and sink not in labels:
        if sink not in sinks:
            sinks[sink] = _sink_incoming(tg, sink)
        inc = sinks[sink]
        if inc is None:
            return None
    payer_txs = {}
    ep = energy_payments(w, txs)
    if ep:
        for payer, ts in ep[1]:
            if payer in payer_txs:
                continue
            if len(payer_txs) >= ENERGY_CHECK_PAYERS:
                break
            payer_txs[payer] = tg.get(f"/v1/accounts/{payer}/transactions", dict(
                only_confirmed="true", min_timestamp=ts * 1000, max_timestamp=(ts + ENERGY_DELEGATION_SEC) * 1000,
                limit=20)) or []
    return classify(w, t20, txs, inc, labels.get(sink) if sink else None, payer_txs)


def lookup(conn, tg=None, now=None, max_wallets=MAX_WALLETS, time_box=TIME_BOX):
    """Classify up to max_wallets payout wallets (3-6 TronGrid calls each). Returns the number classified."""
    now = now or now_ts()
    todo = candidates(conn, now, max_wallets)
    if not todo:
        return 0
    tg = tg or TronGrid(cap=max_wallets * 6)
    tg.deadline = time.monotonic() + time_box
    labels = {r["address"]: (r["entity"], r["category"]) for r in conn.execute(
        "SELECT address,entity,category FROM labels WHERE chain='tron'")}
    sinks, n = {}, 0
    for w in todo:
        if tg.limited or time.monotonic() > tg.deadline:
            break
        res = classify_wallet(tg, w, labels, sinks)
        if res is None:
            continue                            # lookup failed: try again next run
        conn.execute("INSERT OR REPLACE INTO payout_class(chain,address,kind,sink,service,detail,checked_at) "
                     "VALUES('tron',?,?,?,?,?,?)", (w, res["kind"], res["sink"], res["service"],
                                                    json.dumps(res["detail"], sort_keys=True), now))
        n += 1
    conn.commit()
    log.info("payout classes: %d wallets checked (%d TronGrid calls)", n, tg.calls)
    return n


def load(conn):
    """{(chain, address): dict(kind, sink, service)} of the custodial / energy-payment wallets."""
    try:
        return {(r["chain"], r["address"]): dict(kind=r["kind"], sink=r["sink"], service=r["service"])
                for r in conn.execute("SELECT chain,address,kind,sink,service FROM payout_class WHERE kind IN (?,?)", KINDS)}
    except Exception:  # noqa: BLE001 - table missing in an old shard copy
        return {}
