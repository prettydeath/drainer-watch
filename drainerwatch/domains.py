"""Phishing-domain layer. Public sources only; a phishing site is never fetched or run, and a domain never changes a rating.

* Feeds (ScamSniffer, MetaMask eth-phishing-detect): downloaded at most once per DOMAIN_FEED_REFRESH_SEC per feed with
  ETag / If-Modified-Since. The first read of a feed is the baseline (first_seen NULL); a domain that appears in a later
  diff gets a real first_seen, so "new" means "new in the blocklists", not "newly registered".
* urlscan.io (keyless search, optional URLSCAN_API_KEY): the newest unchecked domains get their latest public scan (IP, ASN,
  country, title). The DOM text of that scan is read as text only (size-capped) and every EVM / TRON address on it is
  matched against addresses already in our data; only those matches are stored. Keyless, urlscan answers /dom/ with
  403 "not logged in", so links need the API key.
All of it is best effort: run() never raises."""
import json
import logging
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from .constants import (DOMAIN_FEEDS, DOMAIN_FEED_MAX_BYTES, DOMAIN_FEED_REFRESH_SEC, DOMAIN_FEED_RETRY_SEC, DOMAINS_TIME_BOX,
                        MAX_DOMAINS_PUBLISHED, URLSCAN_DOM_MAX_BYTES, URLSCAN_PACE_SEC, URLSCAN_PER_RUN, URLSCAN_TIME_BOX)
from .db import meta_get, meta_set
from .util import env, iso, now_ts, redact

log = logging.getLogger("drainerwatch.domains")

FEED_MIN = 1000                 # a smaller list is a broken download, never a mass delisting
MAX_LINKED_SHOWN = 5            # linked cases per domain in data.json
MAX_CASE_DOMAINS = 10           # domains per case file
RECHECK_SEC = 24 * 3600         # a domain with no scan yet is looked up once more after this
DOM_RETRY_SEC = 24 * 3600       # keyless /dom/ is denied: ask again after this
URLSCAN = "https://urlscan.io"
HOST_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
EVM_RE = re.compile(r"(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])")
TRON_RE = re.compile(r"(?<![0-9A-Za-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![0-9A-Za-z])")
BIT_NAME = {bit: name for name, (bit, _) in DOMAIN_FEEDS.items()}

_clock = time.monotonic         # tests replace these two
_sleep = time.sleep


class _Stop(Exception):
    """urlscan asked us to slow down for longer than the budget allows, or the budget is spent."""


def normalize(raw):
    """Blocklist entry -> bare lower-case ASCII host (no scheme, path, port, `www.`, `*.`; IDNA), or None."""
    d = str(raw or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = re.split(r"[/?#\s]", d, maxsplit=1)[0].rsplit("@", 1)[-1]
    d = re.sub(r":\d+$", "", d).removeprefix("*.").strip(".")
    if not d.isascii():
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    d = d.removeprefix("www.")
    return d if len(d) <= 253 and HOST_RE.fullmatch(d) else None


def _parse_list(j):
    return j if isinstance(j, list) else []


def _parse_metamask(j):
    return j.get("blacklist", []) if isinstance(j, dict) else []


PARSERS = {"scamsniffer": _parse_list, "metamask": _parse_metamask}


def _get(url, headers=None, timeout=(10, 60), max_bytes=None):
    """GET with a size cap -> (status, headers, body bytes). Never follows anything but redirects of requests itself."""
    r = requests.get(url, headers=headers or {}, timeout=timeout, stream=True)
    try:
        if r.status_code != 200:
            return r.status_code, r.headers, b""
        body, n = [], 0
        for chunk in r.iter_content(65536):
            n += len(chunk)
            if max_bytes and n > max_bytes:
                break
            body.append(chunk)
        return r.status_code, r.headers, b"".join(body)
    finally:
        r.close()


# ---------- feeds ----------
def ingest_feed(conn, name, now):
    """Download one feed (conditional GET) and apply the diff. Returns a short status string / counts dict."""
    bit, url = DOMAIN_FEEDS[name]
    k = f"domfeed:{name}:"
    hdr = {}
    if meta_get(conn, k + "etag"):
        hdr["If-None-Match"] = meta_get(conn, k + "etag")
    if meta_get(conn, k + "lm"):
        hdr["If-Modified-Since"] = meta_get(conn, k + "lm")
    status, h, body = _get(url, hdr, timeout=(10, 30), max_bytes=DOMAIN_FEED_MAX_BYTES)
    if status == 304:
        meta_set(conn, k + "at", now)
        conn.commit()
        return "not modified"
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    feed = {d for d in map(normalize, PARSERS[name](json.loads(body))) if d}
    if len(feed) < FEED_MIN:
        raise RuntimeError(f"feed too small ({len(feed)})")
    have = dict(conn.execute("SELECT domain,sources FROM domains").fetchall())
    base_done = meta_get(conn, k + "baseline") == "1"
    new = [(d, bit, now if base_done else None, now) for d in feed if d not in have]
    add = [(bit, now, d) for d in feed if d in have and not have[d] & bit]
    drop = [(~bit, now, d) for d, s in have.items() if s & bit and d not in feed]
    if len(drop) > 0.5 * max(1, sum(1 for s in have.values() if s & bit)):
        raise RuntimeError(f"{len(drop)} domains would be delisted at once; feed ignored")
    conn.executemany("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", new)
    conn.executemany("UPDATE domains SET sources=sources|?, listed=1, last_seen=? WHERE domain=?", add)
    conn.executemany("UPDATE domains SET sources=sources&?, listed=((sources&?)!=0), last_seen=? WHERE domain=?",
                     [(m, m, t, d) for m, t, d in drop])
    meta_set(conn, k + "baseline", 1)
    meta_set(conn, k + "at", now)
    for key, hk in (("etag", "ETag"), ("lm", "Last-Modified")):
        meta_set(conn, k + key, h.get(hk) or "")
    conn.commit()
    return dict(listed=len(feed), new=len(new) if base_done else 0, baseline=0 if base_done else len(new), added_source=len(add),
                delisted=len(drop))


def refresh_feeds(conn, now=None, force=False):
    """Every feed that is due (6 h after the last good check, 1 h after a failure). Returns {feed: result}."""
    now = now or now_ts()
    out = {}
    for name in DOMAIN_FEEDS:
        k = f"domfeed:{name}:"
        if not force and (now - int(meta_get(conn, k + "at", "0") or 0) < DOMAIN_FEED_REFRESH_SEC
                          or now - int(meta_get(conn, k + "try", "0") or 0) < DOMAIN_FEED_RETRY_SEC):
            out[name] = "not due"
            continue
        try:
            out[name] = ingest_feed(conn, name, now)
        except Exception as e:  # noqa: BLE001 - best effort, the feed stays as it was
            conn.rollback()
            log.warning("domain feed %s failed: %s", name, redact(e))
            meta_set(conn, k + "try", now)
            conn.commit()
            out[name] = "failed"
    return out


# ---------- urlscan ----------
def extract_addresses(text):
    """(evm lower-case set, tron set) of the addresses in a DOM text. TRON candidates must pass the base58 checksum."""
    from .tron import is_tron_addr
    return {a.lower() for a in EVM_RE.findall(text)}, {a for a in TRON_RE.findall(text) if is_tron_addr(a)}


def known_addresses(conn):
    """{address: [(chain, role)]} of what is already in our data: flagged contracts, payout wallets and deployers of
    Confirmed / Likely drainers (service sweeps and poisoning are left out)."""
    from .render import _NOT_SERVICE            # lazy: render imports this module
    out = {}

    def put(chain, a, role):
        if a and a != "0x" + "0" * 40:
            out.setdefault(a, {}).setdefault(chain, role)
    for r in conn.execute("SELECT chain,address FROM contracts c WHERE COALESCE(c.category,'') != 'poisoning'"):
        put(r["chain"], r["address"], "contract")
    q = ("FROM {t} x JOIN contracts c ON c.chain=x.chain AND c.address=x.{k} WHERE c.tier IN ('T1','T2') AND " + _NOT_SERVICE)
    for r in conn.execute("SELECT x.chain,x.wallet a " + q.format(t="payouts", k="drainer")):
        put(r["chain"], r["a"], "payout")
    for r in conn.execute("SELECT x.chain,x.deployer a " + q.format(t="contract_deployer", k="address")):
        put(r["chain"], r["a"], "deployer")
    return {a: list(v.items()) for a, v in out.items()}


class _Urlscan:
    """Budgeted urlscan.io client: paced, honours Retry-After once, stops the run when it cannot wait."""

    def __init__(self, deadline, key=None):
        self.deadline, self.key, self.dom_denied, self.calls = deadline, key, False, 0

    def _get(self, url, params=None, max_bytes=None):
        for attempt in (0, 1):
            left = self.deadline - _clock()
            if left < 2:
                raise _Stop("time box reached")
            if self.calls:
                _sleep(URLSCAN_PACE_SEC)
            self.calls += 1
            hdr = {"API-Key": self.key} if self.key and urlparse(url).hostname == "urlscan.io" else {}
            r = requests.get(url, params=params, headers=hdr, timeout=(5, min(20, left)), stream=True)
            try:
                if r.status_code == 429:
                    ra = r.headers.get("Retry-After") or ""
                    wait = min(int(ra), 120) if ra.isdigit() else 10
                    if attempt or wait > self.deadline - _clock() - 2:
                        raise _Stop(f"rate limited (Retry-After {wait} s)")
                    _sleep(wait)
                    continue
                body, n = [], 0
                for chunk in (r.iter_content(65536) if r.status_code == 200 else ()):
                    n += len(chunk)
                    if max_bytes and n > max_bytes:
                        break
                    body.append(chunk)
                return r.status_code, b"".join(body)
            finally:
                r.close()
        raise _Stop("rate limited")

    def search(self, domain):
        """Latest public scan of `domain` as a dict, or None when there is none."""
        st, body = self._get(f"{URLSCAN}/api/v1/search/", params={"q": f"page.domain:{domain}", "size": 1})
        if st != 200:
            raise RuntimeError(f"search HTTP {st}")
        res = (json.loads(body).get("results") or [None])[0]
        return parse_result(res) if res else None

    def dom_text(self, uuid):
        """DOM text of a scan (size-capped, never executed), or None when urlscan does not hand it out."""
        if self.dom_denied or not UUID_RE.fullmatch(uuid):
            return None
        st, body = self._get(f"{URLSCAN}/dom/{uuid}/", max_bytes=URLSCAN_DOM_MAX_BYTES)
        if st in (401, 403):
            self.dom_denied = True
            return None
        return body.decode("utf-8", "replace") if st == 200 else None


def parse_result(res):
    task, page = res.get("task") or {}, res.get("page") or {}
    uuid = task.get("uuid") or res.get("_id") or ""
    if not UUID_RE.fullmatch(uuid):
        return None
    try:
        ts = int(datetime.fromisoformat(task["time"].replace("Z", "+00:00")).astimezone(timezone.utc).timestamp())
    except (KeyError, ValueError, AttributeError):
        ts = None
    cut = lambda v, n: (str(v)[:n] if v else None)      # noqa: E731
    cc = page.get("country") or (re.search(r",\s*([A-Z]{2})$", page.get("asnname") or "") or [None, None])[1]   # asnname ends ", US"
    return dict(uuid=uuid, scanned_at=ts, ip=cut(page.get("ip"), 64), asn=cut(page.get("asn"), 32),
                asnname=cut(page.get("asnname"), 120), country=cut(cc, 8), title=cut(page.get("title"), 200),
                url=cut(page.get("url") or task.get("url"), 300))


def pick(conn, limit, now):
    """Newest non-baseline domains without a scan lookup; then one recheck of the ones urlscan did not know yet."""
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d LEFT JOIN domain_scans s ON s.domain=d.domain WHERE d.first_seen IS NOT NULL AND d.listed=1 "
        "AND (s.domain IS NULL OR (s.uuid IS NULL AND s.tries<2 AND s.checked_at<?)) ORDER BY d.first_seen DESC, d.domain LIMIT ?",
        (now - RECHECK_SEC, limit))]


def store_scan(conn, domain, now, scan, text, known):
    """Write the scan row and the links of the page's known addresses. Returns the number of links."""
    other, n = None, 0
    if text is not None:
        evm, tron = extract_addresses(text)
        page = evm | tron
        hits = {a: known[a] for a in page if a in known}
        for a, chains in hits.items():
            for chain, role in chains:
                conn.execute("INSERT OR IGNORE INTO domain_links(domain,chain,address,role) VALUES(?,?,?,?)", (domain, chain, a, role))
                n += 1
        other = len(page) - len(hits)
    prev = conn.execute("SELECT tries FROM domain_scans WHERE domain=?", (domain,)).fetchone()
    s = scan or {}
    conn.execute("INSERT OR REPLACE INTO domain_scans(domain,checked_at,tries,uuid,scanned_at,ip,asn,asnname,country,title,url,other_addrs) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                 (domain, now, (prev[0] + 1) if prev else 1, s.get("uuid"), s.get("scanned_at"), s.get("ip"), s.get("asn"),
                  s.get("asnname"), s.get("country"), s.get("title"), s.get("url"), other))
    return n


def urlscan_pass(conn, now, deadline, limit=URLSCAN_PER_RUN, key=None):
    """Look up the newest unchecked domains. Returns counts; stops quietly on 429 / the time box / repeated errors."""
    st = dict(checked=0, found=0, dom=0, links=0, errors=0, stopped=None)
    todo = pick(conn, limit, now)
    if not todo:
        return st
    us = _Urlscan(deadline, key)
    if not key and now - int(meta_get(conn, "urlscan:dom_denied", "0") or 0) < DOM_RETRY_SEC:
        us.dom_denied = True                       # keyless /dom/ was refused recently: do not ask on every run
    known = known_addresses(conn)
    for d in todo:
        try:
            scan = us.search(d)
            text = us.dom_text(scan["uuid"]) if scan else None
            if scan and text is not None:
                st["dom"] += 1
            st["links"] += store_scan(conn, d, now, scan, text, known)
            conn.commit()
            st["checked"] += 1
            st["found"] += 1 if scan else 0
        except _Stop as e:
            st["stopped"] = str(e)
            break
        except Exception as e:  # noqa: BLE001 - one bad lookup never breaks the run
            conn.rollback()
            st["errors"] += 1
            log.info("urlscan %s: %s", d, redact(e))
            if st["errors"] >= 3:
                st["stopped"] = "repeated errors"
                break
    if us.dom_denied and not key:
        meta_set(conn, "urlscan:dom_denied", now)
        st["note"] = "urlscan hands out DOM text only with URLSCAN_API_KEY: no address links"
    conn.commit()
    return st


def run(conn, time_box=DOMAINS_TIME_BOX, now=None, force=False, limit=URLSCAN_PER_RUN):
    """Feeds, then urlscan, inside `time_box` seconds. Never raises."""
    now = now or now_ts()
    t_end = _clock() + time_box
    out = {}
    try:
        out["feeds"] = refresh_feeds(conn, now, force)
    except Exception as e:  # noqa: BLE001
        log.warning("domain feeds failed: %s", redact(e))
    try:
        box = min(URLSCAN_TIME_BOX, t_end - _clock())
        if box > 3:
            out["urlscan"] = urlscan_pass(conn, now, _clock() + box, limit or URLSCAN_PER_RUN, env("URLSCAN_API_KEY"))
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("urlscan pass failed: %s", redact(e))
    return out


# ---------- render ----------
def payload(conn, contracts, now):
    """(domains[], domains_total{}, {(chain, address): [domain entries]}) for data.json. `contracts` are the published
    case dicts; an address on a page that is a payout wallet / deployer is shown on the cases it belongs to."""
    d24, d7 = now - 86400, now - 7 * 86400
    one = lambda q, *a: conn.execute(q, a).fetchone()[0]       # noqa: E731
    total = dict(listed=one("SELECT COUNT(*) FROM domains WHERE listed=1"),
                 baseline=one("SELECT COUNT(*) FROM domains WHERE listed=1 AND first_seen IS NULL"),
                 new_24h=one("SELECT COUNT(*) FROM domains WHERE first_seen>=?", d24),
                 new_7d=one("SELECT COUNT(*) FROM domains WHERE first_seen>=?", d7),
                 linked=one("SELECT COUNT(DISTINCT domain) FROM domain_links"))
    pub = {(c["chain"], c["address"]): c for c in contracts}
    tier = lambda k: {"T1": 0, "T2": 1, "T3": 2}.get(pub[k]["tier"], 9)       # noqa: E731
    cases = {}                                  # (chain, page address) -> [(case key, via)]
    for r in conn.execute("SELECT chain,address,role FROM domain_links GROUP BY chain,address,role"):
        k = (r["chain"], r["address"])
        if r["role"] == "contract":
            cases.setdefault(k, []).append((k, "contract"))
        elif r["role"] == "payout":
            for p in conn.execute("SELECT drainer FROM payouts WHERE chain=? AND wallet=?", k):
                cases.setdefault(k, []).append(((k[0], p["drainer"]), "payout"))
        else:
            for p in conn.execute("SELECT address FROM contract_deployer WHERE chain=? AND deployer=?", k):
                cases.setdefault(k, []).append(((k[0], p["address"]), "deployer"))
    links = {}
    for r in conn.execute("SELECT domain,chain,address FROM domain_links"):
        links.setdefault(r["domain"], []).extend((ck, via, r["address"]) for ck, via in cases.get((r["chain"], r["address"]), [])
                                                 if ck in pub)
    rows, by_case = [], {}

    def entry(r):
        lk, seen = [], set()
        for ck, via, page_addr in sorted(links.get(r["domain"], []), key=lambda x: tier(x[0])):
            if ck in seen:
                continue
            seen.add(ck)
            e = dict(chain=ck[0], address=ck[1], tier=pub[ck]["tier"], via=via)
            if via != "contract":
                e["page_address"] = page_addr
            lk.append(e)
        res = f"{URLSCAN}/result/{r['uuid']}/" if r["uuid"] else None
        us = dict(ip=r["ip"], asn=r["asn"], asnname=r["asnname"], country=r["country"], title=r["title"], url=r["url"],
                  result_url=res, scanned_at=iso(r["scanned_at"]) or "") if res else None
        return dict(domain=r["domain"], sources=[BIT_NAME[b] for b in sorted(BIT_NAME) if r["sources"] & b],
                    first_seen=iso(r["first_seen"]) or "", urlscan=us, linked=lk[:MAX_LINKED_SHOWN]), lk, res

    q = ("SELECT d.domain,d.sources,d.first_seen,s.uuid,s.scanned_at,s.ip,s.asn,s.asnname,s.country,s.title,s.url "
         "FROM domains d LEFT JOIN domain_scans s ON s.domain=d.domain WHERE d.listed=1 AND d.first_seen IS NOT NULL")
    for r in conn.execute(q + " ORDER BY d.first_seen DESC, d.domain LIMIT ?", (MAX_DOMAINS_PUBLISHED,)):
        rows.append(entry(r)[0])
    for r in conn.execute(q + " AND d.domain IN (SELECT domain FROM domain_links) ORDER BY d.first_seen DESC, d.domain"):
        e, lk, res = entry(r)
        for x in lk:
            lst = by_case.setdefault((x["chain"], x["address"]), [])
            if len(lst) < MAX_CASE_DOMAINS:
                lst.append(dict(domain=e["domain"], first_seen=e["first_seen"], result_url=res))
    return rows, total, by_case
