"""Chainabuse (optional CHAINABUSE_API_KEY; only api.chainabuse.com is called, the key as the HTTP Basic user name).

A standard key has 10 calls a month (50 reports each), so a read is spread over the month: one call per category in
CHAINABUSE_CATEGORIES, at most CHAINABUSE_CALLS_PER_MONTH calls a calendar month (env CHAINABUSE_CALLS_PER_MONTH for a partner key),
never more often than CHAINABUSE_MIN_SEC. Each call asks for the newest reports of the category since the last one we have.
A report's domains -> `domains` with the `chainabuse` bit (listing source, additive); its (domain, chain, address) pairs ->
chainabuse_addrs. When a reported address is already in our data (flagged contract, payout wallet or deployer on the same chain,
domains.known_addresses) every domain of that report gets a domain_links row (src 'chainabuse'): context on the case only, never a
rating input. Other addresses are stored and shown, nothing is inferred from them. Attribution: data from Chainabuse
(chainabuse.com). Never raises."""
import logging
from datetime import datetime, timezone

from . import domains as dm
from . import intel
from .constants import (CHAINABUSE_API, CHAINABUSE_CALLS_PER_MONTH, CHAINABUSE_CATEGORIES, CHAINABUSE_CHAINS, CHAINABUSE_MIN_SEC)
from .db import meta_get, meta_set
from .util import env

log = logging.getLogger("drainerwatch.intel_chainabuse")
HOST = "api.chainabuse.com"
SINCE_OVERLAP = 86400


def _ts(s):
    try:
        return int(datetime.fromisoformat(str(s).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


def calls_per_month():
    try:
        return max(1, int(env("CHAINABUSE_CALLS_PER_MONTH") or CHAINABUSE_CALLS_PER_MONTH))
    except ValueError:
        return CHAINABUSE_CALLS_PER_MONTH


def interval():
    """Seconds between two reads so that a month's calls are spread over the month."""
    return max(CHAINABUSE_MIN_SEC, int(30 * 86400 * len(CHAINABUSE_CATEGORIES) / calls_per_month()))


def _month(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m")


def calls_left(conn, now):
    if meta_get(conn, "chainabuse:month") != _month(now):
        return calls_per_month()
    return max(0, calls_per_month() - int(meta_get(conn, "chainabuse:calls", "0") or 0))


def _count_call(conn, now):
    if meta_get(conn, "chainabuse:month") != _month(now):
        meta_set(conn, "chainabuse:month", _month(now))
        meta_set(conn, "chainabuse:calls", 0)
    meta_set(conn, "chainabuse:calls", int(meta_get(conn, "chainabuse:calls", "0") or 0) + 1)
    conn.commit()


def _addr(chain, a):
    a = str(a or "").strip()
    return a.lower() if a.startswith(("0x", "0X")) else a


def apply(conn, reports, now, known=None):
    """Store reports. Returns {reports, new, baseline, added_source, seen, pairs, links}."""
    known = known if known is not None else dm.known_addresses(conn)
    items, out = [], dict(reports=0, pairs=0, links=0)
    for r in reports:
        if not isinstance(r, dict) or not r.get("id"):
            continue
        rid, created, cat = str(r["id"])[:64], _ts(r.get("createdAt")), str(r.get("scamCategory") or "")[:40]
        conn.execute("INSERT INTO chainabuse_reports(id,created,category,checked,trusted,fetched_at) VALUES(?,?,?,?,?,?) "
                     "ON CONFLICT(id) DO UPDATE SET checked=excluded.checked,trusted=excluded.trusted",
                     (rid, created, cat, int(bool(r.get("checked"))), int(bool(r.get("trusted"))), now))
        out["reports"] += 1
        doms, addrs = set(), set()
        for e in r.get("addresses") or []:
            if not isinstance(e, dict):
                continue
            d = intel.host_of(e.get("domain")) if e.get("domain") else None
            if d:
                doms.add(d)
                items.append((d, rid, cat, created))
            if e.get("address"):
                addrs.add((str(e.get("chain") or "")[:20], _addr(e.get("chain"), e["address"])[:120]))
        for d in sorted(doms) or [""]:
            for ch, a in sorted(addrs) or [("", "")]:
                if d or a:
                    out["pairs"] += conn.execute("INSERT OR IGNORE INTO chainabuse_addrs(report_id,domain,chain,address) VALUES(?,?,?,?)",
                                                 (rid, d, ch, a)).rowcount
        for ch, a in addrs:
            ours = CHAINABUSE_CHAINS.get(ch.upper())
            for kc, role in known.get(a, []):
                if kc != ours:
                    continue
                for d in doms:
                    out["links"] += conn.execute("INSERT OR IGNORE INTO domain_links(domain,chain,address,role,src) VALUES(?,?,?,?,'chainabuse')",
                                                 (d, kc, a, role)).rowcount
    res = intel.add_domains(conn, "chainabuse", items, now)
    out.update(res)
    return out


def chainabuse_pass(conn, now, deadline, key=None):
    """Counts dict; never raises."""
    st = dict(calls=0, reports=0, new=0, baseline=0, added_source=0, seen=0, pairs=0, links=0, errors=0, stopped=None)
    if not key:
        intel.mark(conn, "chainabuse", now, "no key")
        st["note"] = "Chainabuse needs CHAINABUSE_API_KEY: skipped"
        return st
    if not intel.due(conn, "intel:chainabuse", interval(), now, retry=6 * 3600):
        st["note"] = "not due"
        return st
    if calls_left(conn, now) < len(CHAINABUSE_CATEGORIES):
        st["note"] = "monthly call budget spent"
        return st
    c = intel.Client(HOST, {}, deadline, pace=1.0, auth=(key, ""))
    try:
        reports = []
        for cat in CHAINABUSE_CATEGORIES:
            last = int(meta_get(conn, f"chainabuse:since:{cat}", "0") or 0)
            params = {"category": cat, "orderByField": "CREATED_AT", "perPage": 50, "page": 1}
            if last:
                params["since"] = datetime.fromtimestamp(last - SINCE_OVERLAP, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            _count_call(conn, now)
            j = c.request("GET", f"{CHAINABUSE_API}/reports", params=params, max_bytes=8 * 2 ** 20)
            st["calls"] += 1
            got = [x for x in (j.get("reports") or []) if isinstance(x, dict)]
            reports += got
            newest = max([_ts(x.get("createdAt")) or 0 for x in got] + [last])
            meta_set(conn, f"chainabuse:since:{cat}", newest)
        res = apply(conn, reports, now)
        for k in st:
            if k in res:
                st[k] = res[k]
        conn.commit()
        intel.mark(conn, "chainabuse", now, "ok", ok=True)
    except intel.Stop as e:
        conn.rollback()
        st["stopped"] = str(e)
        intel.mark(conn, "chainabuse", now, "partial")
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        st["errors"] += 1
        st["stopped"] = "failed"
        log.warning("chainabuse pass failed: %s", intel.scrub(e, key))
        intel.mark(conn, "chainabuse", now, "failed", ok=False)
    return st
