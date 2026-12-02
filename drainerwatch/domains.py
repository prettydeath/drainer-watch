"""Phishing-domain layer. Public sources only; a phishing site is never fetched or run, and a domain never changes a rating.

* Feeds (ScamSniffer, MetaMask eth-phishing-detect): downloaded at most once per DOMAIN_FEED_REFRESH_SEC per feed with
  ETag / If-Modified-Since. The first read of a feed is the baseline (first_seen NULL); a domain that appears in a later
  diff gets a real first_seen, so "new" means "new in the blocklists", not "newly registered".
* urlscan.io (keyless search, optional URLSCAN_API_KEY): the newest unchecked domains that are alive (latest DNS answer ok)
  get their latest public scan (IP, ASN, country, title); domains found by the kit pivot already have their scan and only get
  their DOM text read, before any search. With the key, searches stop while urlscan's remaining daily search quota is below
  URLSCAN_SEARCH_RESERVE (kept for the kit pivot). The DOM text of that scan is read as text only (size-capped) and every EVM / TRON address on it is
  matched against addresses already in our data; only those matches are stored. Keyless, urlscan answers /dom/ with
  403 "not logged in", so links need the API key.
* DNS (public DNS-over-HTTPS: Cloudflare, fallback Google): each new domain is resolved to its IPs (history kept), each IP gets
  ASN / AS name / country from Team Cymru's DNS service. The phishing site itself is never contacted.
* Wayback Machine (wayback.py): resolved domains are captured at archive.org before the page disappears.
* Kit pivot (pivot.py, API key only): the kit files of scanned pages are searched on urlscan by sha256; a file shared by
  blocklisted domains adds the other domains that served it (source `urlscan_pivot`, not a feed) and clusters them.
* PhishDestroy (intel_phishdestroy.py): its curated list via the keyless API (listed_since, then delta), brand campaigns, per-domain
  intel for our own finds, same-actor pivot, bulk check; intel_registrant.py groups domains by hashed registrant (no personal data).
All of it is best effort: run() never raises."""
import hashlib
import ipaddress
import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests

from .constants import (ASN_RECHECK_SEC, CHAINABUSE_TIME_BOX, OTX_TIME_BOX, THREATFOX_TIME_BOX, DNS_ERROR_RETRY_SEC, DNS_MAX_TRIES, DNS_PER_RUN, DNS_RECENT_SEC, DNS_RECHECK_SEC,
                        DNS_TIME_BOX, DNS_WORKERS, DOH_URLS, DOMAIN_FEEDS, DOMAIN_FEED_MAX_BYTES, DOMAIN_FEED_REFRESH_SEC,
                        DOMAIN_FEED_MIN, DOMAIN_FEED_RETRY_SEC, DOMAIN_PDNS_SOURCE, DOMAIN_PIVOT_SOURCE, DOMAIN_REGISTRANT_SOURCE, DOMAIN_RESEARCH_SOURCE, DOMAIN_SIMILAR_SOURCE, DOMAINS_TIME_BOX, FEED_BITS, INTEL_SOURCES, MAX_CLUSTERS_PUBLISHED, MAX_DISCOVERED_PUBLISHED,
                        MAX_DOMAINS_PUBLISHED,
                        PD_TIME_BOX, PIVOT_TIME_BOX, DOMAIN_PASS_MIN_SLICE, RDAP_TIME_BOX, REGISTRANT_TIME_BOX, SHARED_HOSTS, URLSCAN_DOM_MAX_BYTES, URLSCAN_PACE_SEC, URLSCAN_PER_RUN,
                        URLSCAN_QUOTA_CACHE_SEC, URLSCAN_SEARCH_RESERVE, URLSCAN_SUBMIT_TIME_BOX, URLSCAN_TIME_BOX,
                        WAYBACK_TIME_BOX)
from . import clnames, wayback
from .db import meta_get, meta_set
from .util import env, iso, now_ts, redact

log = logging.getLogger("drainerwatch.domains")

BRAND_TIME_BOX = 15              # seconds of urlscan.io traffic per run for the brand watch pass
FEED_MIN = 1000                 # a smaller list is a broken download, never a mass delisting
MAX_LINKED_SHOWN = 5            # linked cases per domain in data.json
MAX_CASE_DOMAINS = 10           # domains per case file
RECHECK_SEC = 24 * 3600         # a domain with no scan yet is looked up once more after this
DOM_RETRY_SEC = 24 * 3600       # keyless /dom/ is denied: ask again after this
URLSCAN = "https://urlscan.io"
HOST_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
SHA_RE = re.compile(r"[0-9a-f]{64}")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
EVM_RE = re.compile(r"(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])")
TRON_RE = re.compile(r"(?<![0-9A-Za-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![0-9A-Za-z])")
FEED_MASK = FEED_BITS                                         # sources bits that mean "listed by someone else" (feeds + intel)
PIVOT_BIT = DOMAIN_PIVOT_SOURCE[1]                            # kit pivot: not a feed, never touched by the feed diff
PDNS_BIT = DOMAIN_PDNS_SOURCE[1]                              # OTX passive-DNS pivot: found by us too
RESEARCH_BIT = DOMAIN_RESEARCH_SOURCE[1]                      # our own research seeds (research.py): found by us, never delisted
SIMILAR_BIT = DOMAIN_SIMILAR_SOURCE[1]                        # PhishDestroy same-actor pivot: found by us
REGISTRANT_BIT = DOMAIN_REGISTRANT_SOURCE[1]                  # registrant group of a seed (intel_registrant.py): found by us
OURS_MASK = PIVOT_BIT | PDNS_BIT | RESEARCH_BIT | SIMILAR_BIT | REGISTRANT_BIT
assert not OURS_MASK & FEED_MASK
BIT_NAME = {**{bit: name for name, (bit, _) in DOMAIN_FEEDS.items()}, PIVOT_BIT: DOMAIN_PIVOT_SOURCE[0],
            **{bit: name for name, bit in INTEL_SOURCES.items()}, PDNS_BIT: DOMAIN_PDNS_SOURCE[0],
            RESEARCH_BIT: DOMAIN_RESEARCH_SOURCE[0], SIMILAR_BIT: DOMAIN_SIMILAR_SOURCE[0], REGISTRANT_BIT: DOMAIN_REGISTRANT_SOURCE[0]}
# WalletConnect / Reown projectId: a clustering signal only (most kits fake the modal without one)
PID_URL_RE = re.compile(r"[?&]projectId=([0-9a-f]{32})(?![0-9a-zA-Z])")
PID_TEXT_RE = re.compile(r"""projectId["']?\s*[:=]\s*["']([0-9a-f]{32})["']""")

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


def _parse_text(body):
    """One entry (domain or URL) per line; blank lines and `#` comments skipped."""
    return [x for x in (ln.strip() for ln in body.decode("utf-8", "replace").splitlines()) if x and not x.startswith("#")]


PARSERS = {"scamsniffer": _parse_list, "metamask": _parse_metamask}      # JSON feeds: parsed JSON -> entries
TEXT_PARSERS = {"phishdestroy_crypto": _parse_text}                         # text feeds: body bytes -> entries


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
    feed = {d for d in map(normalize, TEXT_PARSERS[name](body) if name in TEXT_PARSERS else PARSERS[name](json.loads(body))) if d}
    if len(feed) < DOMAIN_FEED_MIN.get(name, FEED_MIN):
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
def extract_project_ids(text, url=False):
    """Sorted WalletConnect projectIds in a request URL (`projectId=<32 hex>`) or in page / script text."""
    return sorted(set((PID_URL_RE if url else PID_TEXT_RE).findall(text or "")))


def store_project_ids(conn, domain, pids, source, now):
    for p in pids:
        conn.execute("INSERT INTO domain_projectids(domain,project_id,source,seen_at,first_seen) VALUES(?,?,?,?,?) "
                     "ON CONFLICT(domain,project_id,source) DO UPDATE SET first_seen=COALESCE(first_seen,seen_at),seen_at=excluded.seen_at",
                     (domain, p, source, now, now))
    return len(pids)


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

    # ---- kit pivot (pivot.py); every call below needs the API key ----
    def quotas(self):
        """{action: {limit, used, remaining, ...}} of the day (GET /user/quotas/, counts against no quota), or None."""
        st, body = self._get(f"{URLSCAN}/user/quotas/", max_bytes=262144)
        if st != 200:
            return None
        lim = json.loads(body).get("limits") or {}
        return {k: v["day"] for k, v in lim.items() if isinstance(v, dict) and isinstance(v.get("day"), dict)}

    def result(self, uuid, max_bytes):
        """(HTTP status, result dict or None) of a scan."""
        if not UUID_RE.fullmatch(uuid or ""):
            return 400, None
        st, body = self._get(f"{URLSCAN}/api/v1/result/{uuid}/", max_bytes=max_bytes)
        if st != 200:
            return st, None
        try:
            return st, json.loads(body)
        except ValueError:                          # cut at max_bytes, or broken
            return 413, None

    def search_hash(self, sha, size, max_bytes):
        """(total hits, [result dicts]) of `hash:<sha256>`, newest first, one page."""
        if not SHA_RE.fullmatch(sha or ""):
            raise ValueError("bad hash")
        st, body = self._get(f"{URLSCAN}/api/v1/search/", params={"q": f"hash:{sha}", "size": size}, max_bytes=max_bytes)
        if st != 200:
            raise RuntimeError(f"hash search HTTP {st}")
        j = json.loads(body)
        res = [r for r in (j.get("results") or []) if isinstance(r, dict)]
        return int(j.get("total") or len(res)), res

    def search_query(self, q, size, max_bytes, after=None):
        """(total, [result dicts], next `search_after` cursor or None) of any urlscan search query, in urlscan's order (newest
        first for these queries); `after` = the cursor of the previous page."""
        params = {"q": q, "size": size}
        if after:
            params["search_after"] = after
        st, body = self._get(f"{URLSCAN}/api/v1/search/", params=params, max_bytes=max_bytes)
        if st != 200:
            raise RuntimeError(f"search HTTP {st}")
        j = json.loads(body)
        res = [r for r in (j.get("results") or []) if isinstance(r, dict)]
        nxt = None
        if res and (j.get("has_more") or len(res) >= size) and isinstance(res[-1].get("sort"), list) and res[-1]["sort"]:       # has_more is not reliable
            nxt = ",".join(str(x) for x in res[-1]["sort"])
        return int(j.get("total") or len(res)), res, nxt

    def response_text(self, sha, max_bytes):
        """Stored body of a file as text (size-capped; never executed, never written to disk), or None."""
        if not SHA_RE.fullmatch(sha or ""):
            return None
        st, body = self._get(f"{URLSCAN}/responses/{sha}/", max_bytes=max_bytes)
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
    """Domains worth a urlscan search: listed, non-baseline, alive (latest DNS answer ok; most blocklist domains are dead by the
    time we see them and a search of a dead one rarely pays off), without a lookup yet; then one recheck of the alive ones
    urlscan did not know yet. Newest first. Domains found by the kit pivot already have their scan and are never searched."""
    mine = pick_research(conn, limit, now)
    return mine + pick_rest(conn, max(0, limit - len(mine)), now)


def pick_research(conn, limit, now):
    """Our own research seeds without a lookup yet, alive or not (the old scans hold their kit files); newest first."""
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d LEFT JOIN domain_scans s ON s.domain=d.domain WHERE (d.sources & ?)!=0 AND d.first_seen IS NOT NULL "
        "AND d.listed=1 AND (s.domain IS NULL OR (s.uuid IS NULL AND s.tries<2 AND s.checked_at<?)) ORDER BY d.first_seen DESC, d.domain LIMIT ?",
        (RESEARCH_BIT, now - RECHECK_SEC, limit))]


def pick_rest(conn, limit, now):
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d JOIN domain_dns n ON n.domain=d.domain AND n.status='ok' LEFT JOIN domain_scans s ON s.domain=d.domain "
        "WHERE d.first_seen IS NOT NULL AND d.listed=1 AND (d.sources & ?)=0 "
        "AND (s.domain IS NULL OR (s.uuid IS NULL AND s.tries<2 AND s.checked_at<?)) ORDER BY d.first_seen DESC, d.domain LIMIT ?",
        (RESEARCH_BIT, now - RECHECK_SEC, limit))]


def quota(conn, us, now):
    """urlscan's remaining daily quotas {search, retrieve} for the key, cached in meta for URLSCAN_QUOTA_CACHE_SEC (the
    cache is lowered by every search we make), or None when unknown. GET /user/quotas/ counts against no quota."""
    try:
        c = json.loads(meta_get(conn, "urlscan:quota", "") or "{}")
    except ValueError:
        c = {}
    if c and now - int(c.get("at", 0)) < URLSCAN_QUOTA_CACHE_SEC:
        return c
    try:
        q = us.quotas()
    except _Stop:
        raise
    except Exception as e:  # noqa: BLE001 - unknown: our own caps still hold
        log.info("urlscan quotas: %s", redact(e).replace(us.key, "***") if us.key else redact(e))
        return None
    if q is None:
        return None
    c = dict(at=now, search=int((q.get("search") or {}).get("remaining") or 0), retrieve=int((q.get("retrieve") or {}).get("remaining") or 0))
    if isinstance(q.get("unlisted"), dict):         # unlisted-scan submissions (urlscan_submit.py)
        c["unlisted"] = int(q["unlisted"].get("remaining") or 0)
    meta_set(conn, "urlscan:quota", json.dumps(c))
    return c


def quota_spent(conn, kind, n=1):
    """Lower the cached remaining quota after `n` calls of `kind` (search | retrieve)."""
    try:
        c = json.loads(meta_get(conn, "urlscan:quota", "") or "{}")
    except ValueError:
        return
    if c:
        c[kind] = max(0, int(c.get(kind, 0)) - n)
        meta_set(conn, "urlscan:quota", json.dumps(c))


def pick_dom(conn, limit):
    """Scans stored by the kit pivot (tries=0: uuid known from a hash search, DOM text not read yet), newest first."""
    return conn.execute("SELECT domain,uuid,scanned_at,ip,asn,asnname,country,title,url FROM domain_scans WHERE tries=0 AND "
                        "uuid IS NOT NULL ORDER BY scanned_at DESC, domain LIMIT ?", (limit,)).fetchall()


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
        store_project_ids(conn, domain, extract_project_ids(text), "dom", now)
    prev = conn.execute("SELECT tries FROM domain_scans WHERE domain=?", (domain,)).fetchone()
    s = scan or {}
    conn.execute("INSERT OR REPLACE INTO domain_scans(domain,checked_at,tries,uuid,scanned_at,ip,asn,asnname,country,title,url,other_addrs) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                 (domain, now, (prev[0] + 1) if prev else 1, s.get("uuid"), s.get("scanned_at"), s.get("ip"), s.get("asn"),
                  s.get("asnname"), s.get("country"), s.get("title"), s.get("url"), other))
    return n


def urlscan_pass(conn, now, deadline, limit=URLSCAN_PER_RUN, key=None):
    """First the DOM text of the scans the kit pivot found (no search needed), then searches for the newest alive unchecked
    domains. With the key the searches stop while urlscan's remaining daily search quota is below URLSCAN_SEARCH_RESERVE (kept
    for the kit pivot). Returns counts; stops quietly on 429 / the time box / repeated errors."""
    st = dict(checked=0, found=0, dom=0, links=0, errors=0, stopped=None)
    mine = pick_research(conn, limit, now)           # our research seeds are searched before anything else (also before DOM reads)
    dom_todo = pick_dom(conn, max(0, limit - len(mine))) if key else []
    todo = mine + pick_rest(conn, max(0, limit - len(mine) - len(dom_todo)), now)
    if not todo and not dom_todo:
        return st
    us = _Urlscan(deadline, key)
    if not key and now - int(meta_get(conn, "urlscan:dom_denied", "0") or 0) < DOM_RETRY_SEC:
        us.dom_denied = True                       # keyless /dom/ was refused recently: do not ask on every run
    known = known_addresses(conn)
    for r in dom_todo:
        try:                                        # scan known from a kit pivot search: no search, only its DOM text
            text = us.dom_text(r["uuid"])
            if text is not None:
                st["dom"] += 1
            st["links"] += store_scan(conn, r["domain"], now, dict(r), text, known)
            conn.commit()
            st["checked"] += 1
        except _Stop as e:
            st["stopped"] = str(e)
            break
        except Exception as e:  # noqa: BLE001
            conn.rollback()
            st["errors"] += 1
            log.info("urlscan dom %s: %s", r["domain"], redact(e))
            if st["errors"] >= 3:
                st["stopped"] = "repeated errors"
                break
    if todo and key and not st["stopped"]:
        try:
            q = quota(conn, us, now)
        except _Stop as e:
            q, st["stopped"] = None, str(e)
        if q is not None:
            st["search_left"] = q["search"]
            room = max(0, q["search"] - URLSCAN_SEARCH_RESERVE)
            if room < len(todo):
                todo = todo[:room]
                st["note"] = "urlscan daily search quota kept for the kit pivot"
    for d in (todo if not st["stopped"] else ()):
        try:
            scan = us.search(d)
            if key:
                quota_spent(conn, "search")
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


# ---------- DNS (DoH) + ASN (Team Cymru over DoH) ----------
MAX_IPS_STORED = 16             # per domain and resolve
MAX_IPS_PUBLISHED = 8
ASN_PER_RUN = 200
_SKIP = object()                # a worker that hit the time box


def _doh_http(url, params, timeout):
    """One DoH JSON query (as Cloudflare and Google serve it) -> dict. Tests replace this."""
    r = requests.get(url, params=params, headers={"accept": "application/dns-json"}, timeout=timeout, stream=True)
    try:
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}")
        body, n = [], 0
        for chunk in r.iter_content(65536):
            n += len(chunk)
            if n > 262144:
                break
            body.append(chunk)
        return json.loads(b"".join(body))
    finally:
        r.close()


class _Doh:
    """DoH client with a deadline: Cloudflare first, Google when Cloudflare errors, times out or answers SERVFAIL & co."""

    def __init__(self, deadline):
        self.deadline = deadline

    def query(self, name, qtype):
        """(rcode 0 | 3, [(answer type, data)]). Raises when no resolver gives a usable answer, _Stop at the deadline."""
        err = None
        for url in DOH_URLS:
            left = self.deadline - _clock()
            if left < 1:
                raise _Stop("time box reached")
            try:
                j = _doh_http(url, {"name": name, "type": qtype}, (3, min(5, left)))
                st = j.get("Status")
                if st in (0, 3):
                    return st, [(a.get("type"), str(a.get("data", ""))) for a in (j.get("Answer") or []) if isinstance(a, dict)]
                err = f"DNS status {st}"
            except _Stop:
                raise
            except Exception as e:  # noqa: BLE001 - try the next resolver
                err = e
        raise RuntimeError(f"no resolver answered: {redact(err)}")


def _ip(v):
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return None


def resolve_domain(doh, d):
    """{status ok|nxdomain|noanswer|error, cname, ips[]} for one domain (A + AAAA; the last CNAME target of the chain)."""
    ips, cname, codes, failed = [], None, [], 0
    for qt, want in (("A", 1), ("AAAA", 28)):
        try:
            st, ans = doh.query(d, qt)
        except _Stop:
            raise
        except Exception:  # noqa: BLE001
            failed += 1
            continue
        codes.append(st)
        for typ, data in ans:
            if typ == 5:
                cname = data.strip().rstrip(".").lower() or cname
            elif typ == want and (ip := _ip(data)) and ip not in ips:
                ips.append(ip)
    status = "ok" if ips else "error" if failed else "nxdomain" if 3 in codes else "noanswer"
    return dict(status=status, cname=cname, ips=ips[:MAX_IPS_STORED])


def _cymru_zone(ip):
    a = ipaddress.ip_address(ip)
    rev = a.reverse_pointer.rsplit(".", 2)[0]               # drop in-addr.arpa / ip6.arpa
    return f"{rev}.origin.asn.cymru.com" if a.version == 4 else f"{rev}.origin6.asn.cymru.com"


def _txt(ans):
    return [data.replace('"', "").strip() for typ, data in ans if typ == 16]


def lookup_asn(doh, ip):
    """Team Cymru origin lookup: {asn, prefix, cc} (asn None = not routed). Several origin ASNs: the first."""
    st, ans = doh.query(_cymru_zone(ip), "TXT")
    for t in _txt(ans):
        f = [x.strip() for x in t.split("|")]
        first = f[0].split()[0] if f and f[0].split() else ""
        if first.isdigit():
            return dict(asn=first, prefix=f[1] if len(f) > 1 else None, cc=(f[2] if len(f) > 2 else None) or None)
    return dict(asn=None, prefix=None, cc=None)


def lookup_asname(doh, asn):
    """Team Cymru AS name: {name, cc}; raw registry text, e.g. 'EDGECAST - Edgecast Inc., US'."""
    st, ans = doh.query(f"AS{asn}.asn.cymru.com", "TXT")
    for t in _txt(ans):
        f = [x.strip() for x in t.split("|", 4)]
        if len(f) == 5 and f[4]:
            return dict(name=f[4][:120], cc=f[1] or None)
    return dict(name=None, cc=None)


def pick_dns(conn, limit, now):
    """Listed non-baseline domains due for a resolve: never resolved, failed ones after an hour (3 tries at most), the last
    week's domains whose answer is older than a day. Domains we discovered (kit pivot, in no feed) first, then feed domains;
    never-resolved before rechecks, newest first."""
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d LEFT JOIN domain_dns n ON n.domain=d.domain WHERE d.listed=1 AND d.first_seen IS NOT NULL AND "
        "(n.domain IS NULL OR (n.status='error' AND n.tries<? AND n.resolved_at<?) OR "
        "(n.status!='error' AND d.first_seen>=? AND n.resolved_at<?)) "
        "ORDER BY (d.sources & ?)!=0, (n.domain IS NOT NULL), d.first_seen DESC, d.domain LIMIT ?",
        (DNS_MAX_TRIES, now - DNS_ERROR_RETRY_SEC, now - DNS_RECENT_SEC, now - DNS_RECHECK_SEC, FEED_MASK, limit))]


def store_dns(conn, domain, now, res):
    prev = conn.execute("SELECT tries,status,nx_checks,nx_since FROM domain_dns WHERE domain=?", (domain,)).fetchone()
    tries = ((prev[0] + 1) if prev else 1) if res["status"] == "error" else 1
    if res["status"] in ("nxdomain", "noanswer"):            # streak of failing answers: dead after DOMAIN_DEAD_MIN_CHECKS of them
        streak = prev is not None and (prev[1] in ("nxdomain", "noanswer") or (prev[1] == "error" and prev[3] is not None))
        nx_checks, nx_since = ((prev[2] or 1) + 1, prev[3] or now) if streak else (1, now)
    elif res["status"] == "error" and prev is not None:       # unknown: the streak is kept
        nx_checks, nx_since = prev[2], prev[3]
    else:
        nx_checks = nx_since = None
    conn.execute("INSERT OR REPLACE INTO domain_dns(domain,resolved_at,tries,status,cname,nx_checks,nx_since) VALUES(?,?,?,?,?,?,?)",
                 (domain, now, tries, res["status"], res["cname"], nx_checks, nx_since))
    for ip in res["ips"]:
        conn.execute("INSERT INTO domain_ips(domain,ip,first_seen,last_seen) VALUES(?,?,?,?) "
                     "ON CONFLICT(domain,ip) DO UPDATE SET last_seen=excluded.last_seen", (domain, ip, now, now))


def _guard(fn, x):
    try:
        return fn(x)
    except _Stop:
        return _SKIP
    except Exception as e:  # noqa: BLE001
        return e


def _pmap(pool, fn, items):
    futs = [(x, pool.submit(_guard, fn, x)) for x in items]
    return [(x, f.result()) for x, f in futs]


def dns_pass(conn, now, deadline, limit=DNS_PER_RUN):
    """Resolve the due domains, then look up the ASN of every recent IP that has none (or a week-old one). HTTP in a small
    pool, every sqlite write on this thread. Returns counts; never raises."""
    st = dict(picked=0, resolved=0, nx=0, noanswer=0, errors=0, asn_lookups=0, stopped=None)
    try:
        todo = pick_dns(conn, limit, now)
        st["picked"] = len(todo)
        doh = _Doh(deadline)
        with ThreadPoolExecutor(DNS_WORKERS) as pool:
            for d, res in _pmap(pool, lambda x: resolve_domain(doh, x), todo):
                if res is _SKIP:
                    st["stopped"] = "time box reached"
                elif isinstance(res, Exception):
                    st["errors"] += 1
                else:
                    store_dns(conn, d, now, res)
                    st[{"ok": "resolved", "nxdomain": "nx", "noanswer": "noanswer", "error": "errors"}[res["status"]]] += 1
            conn.commit()
            ips = [r[0] for r in conn.execute(
                "SELECT DISTINCT i.ip FROM domain_ips i LEFT JOIN ip_asn a ON a.ip=i.ip WHERE i.last_seen>=? AND "
                "(a.ip IS NULL OR a.checked_at<?) LIMIT ?", (now - DNS_RECENT_SEC, now - ASN_RECHECK_SEC, ASN_PER_RUN))]
            for ip, res in _pmap(pool, lambda x: lookup_asn(doh, x), ips):
                if res is _SKIP:
                    st["stopped"] = "time box reached"
                elif isinstance(res, Exception):
                    st["errors"] += 1
                else:
                    conn.execute("INSERT INTO ip_asn(ip,asn,prefix,cc,asname,checked_at) VALUES(?,?,?,?,NULL,?) ON CONFLICT(ip) DO UPDATE SET "
                                 "asn=excluded.asn,prefix=excluded.prefix,cc=excluded.cc,checked_at=excluded.checked_at",
                                 (ip, res["asn"], res["prefix"], res["cc"], now))
                    st["asn_lookups"] += 1
            conn.commit()
            names = [r[0] for r in conn.execute(
                "SELECT DISTINCT a.asn FROM ip_asn a LEFT JOIN asn_names n ON n.asn=a.asn WHERE a.asn IS NOT NULL AND "
                "(n.asn IS NULL OR n.checked_at<?)", (now - ASN_RECHECK_SEC,))]
            for asn, res in _pmap(pool, lambda x: lookup_asname(doh, x), names):
                if res is _SKIP:
                    st["stopped"] = "time box reached"
                elif isinstance(res, Exception):
                    st["errors"] += 1
                else:
                    conn.execute("INSERT OR REPLACE INTO asn_names(asn,name,cc,checked_at) VALUES(?,?,?,?)", (asn, res["name"], res["cc"], now))
                    st["asn_lookups"] += 1
        conn.execute("UPDATE ip_asn SET asname=(SELECT name FROM asn_names n WHERE n.asn=ip_asn.asn) WHERE asn IS NOT NULL")
        conn.commit()
    except Exception as e:  # noqa: BLE001 - best effort
        conn.rollback()
        st["stopped"] = "failed"
        log.warning("dns pass failed: %s", redact(e))
    return st


def shared_platform(domain):
    """The free-hosting platform a domain is a subdomain of (pages.dev, github.io, ...), else None."""
    for h in SHARED_HOSTS:
        if domain.endswith("." + h):
            return h
    return None


def dns_payload(conn, rows, now):
    """{domain: dns dict} for the published rows: current IPs (returned by the latest resolve), then past ones, max 8."""
    out = {}
    names = [r["domain"] for r in rows]
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        qs = ",".join("?" * len(part))
        meta = {r["domain"]: r for r in conn.execute(f"SELECT domain,resolved_at,status,cname FROM domain_dns WHERE domain IN ({qs})", part)}
        ips = {}
        for r in conn.execute(
                f"SELECT i.domain,i.ip,i.first_seen,i.last_seen,a.asn,a.asname,a.cc FROM domain_ips i LEFT JOIN ip_asn a ON a.ip=i.ip "
                f"WHERE i.domain IN ({qs}) ORDER BY i.last_seen DESC, i.first_seen DESC, i.ip", part):
            ips.setdefault(r["domain"], []).append(r)
        for d, m in meta.items():
            lst = []
            for r in ips.get(d, []):
                e = dict(ip=r["ip"], asn=("AS" + r["asn"]) if r["asn"] else None, asname=r["asname"], cc=r["cc"],
                         first_seen=iso(r["first_seen"]) or "", last_seen=iso(r["last_seen"]) or "")
                if r["last_seen"] != m["resolved_at"] or m["status"] != "ok":
                    e["past"] = True
                lst.append(e)
            lst.sort(key=lambda e: bool(e.get("past")))          # stable: current first
            out[d] = dict(status=m["status"], resolved_at=iso(m["resolved_at"]) or "", cname=m["cname"], ips=lst[:MAX_IPS_PUBLISHED])
    return out


def top_asn(conn, since, limit=8):
    """ASNs the last week's domains currently resolve into (distinct domains), shared-hosting subdomains left out."""
    cnt = {}
    q = ("SELECT d.domain,a.asn,n.name,n.cc FROM domains d JOIN domain_dns x ON x.domain=d.domain AND x.status='ok' "
         "JOIN domain_ips i ON i.domain=d.domain AND i.last_seen=x.resolved_at JOIN ip_asn a ON a.ip=i.ip AND a.asn IS NOT NULL "
         "LEFT JOIN asn_names n ON n.asn=a.asn WHERE d.listed=1 AND d.first_seen>=?")
    seen = set()
    for r in conn.execute(q, (since,)):
        if shared_platform(r["domain"]) or (r["domain"], r["asn"]) in seen:
            continue
        seen.add((r["domain"], r["asn"]))
        e = cnt.setdefault(r["asn"], dict(asn="AS" + r["asn"], asname=r["name"], cc=r["cc"], n=0))
        e["n"] += 1
    return sorted(cnt.values(), key=lambda e: (-e["n"], int(e["asn"][2:])))[:limit]


def shared_hosts(conn, since):
    """[{platform, n}]: last week's domains that are subdomains of a free-hosting platform."""
    cnt = {}
    for r in conn.execute("SELECT domain FROM domains WHERE listed=1 AND first_seen>=?", (since,)):
        if p := shared_platform(r[0]):
            cnt[p] = cnt.get(p, 0) + 1
    return [dict(platform=p, n=n) for p, n in sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))]


def run(conn, time_box=DOMAINS_TIME_BOX, now=None, force=False, limit=URLSCAN_PER_RUN, dns_limit=DNS_PER_RUN):
    """Feeds, then DNS, urlscan, kit pivot and Wayback, inside `time_box` seconds. Never raises."""
    now = now or now_ts()
    t_end = _clock() + time_box
    out = {}
    order = ("phishdestroy", "dns", "rdap", "urlscan", "urlscan_submit", "pivot", "brand", "otx", "threatfox", "chainabuse",
             "registrant", "wayback")

    def slot(name, own):
        """Seconds for pass `name`: its own box, but never so much that a later pass is left under DOMAIN_PASS_MIN_SLICE (a squeezed box
        used to feed the first passes and starve pivot / brand / intel / wayback). Unused time rolls on to the next pass."""
        left = t_end - _clock()
        later = len(order) - 1 - order.index(name)
        return min(own, max(left - later * DOMAIN_PASS_MIN_SLICE, DOMAIN_PASS_MIN_SLICE), left)

    try:
        out["feeds"] = refresh_feeds(conn, now, force)
    except Exception as e:  # noqa: BLE001
        log.warning("domain feeds failed: %s", redact(e))
    try:
        from . import research                      # lazy: research imports this module
        res = research.sync(conn, now)
        if res:
            out["research"] = res
    except Exception as e:  # noqa: BLE001
        log.warning("research seeds failed: %s", redact(e))
    try:
        from . import intel_phishdestroy            # lazy: imports this module
        box = slot("phishdestroy", PD_TIME_BOX)
        if box > 3:
            res = intel_phishdestroy.phishdestroy_pass(conn, now, _clock() + box)
            if res:
                out["phishdestroy"] = res
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("phishdestroy pass failed: %s", redact(e))
    try:
        box = slot("dns", DNS_TIME_BOX)
        if box > 3:
            out["dns"] = dns_pass(conn, now, _clock() + box, dns_limit or DNS_PER_RUN)
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("dns pass failed: %s", redact(e))
    try:
        from . import rdap                          # lazy: rdap imports this module
        box = slot("rdap", RDAP_TIME_BOX)
        if box > 3:
            res = rdap.rdap_pass(conn, now, rdap._clock() + box)
            if res["picked"] or res["stopped"]:
                out["rdap"] = res
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("rdap pass failed: %s", redact(e))
    try:
        box = slot("urlscan", URLSCAN_TIME_BOX)
        if box > 3:
            out["urlscan"] = urlscan_pass(conn, now, _clock() + box, limit or URLSCAN_PER_RUN, env("URLSCAN_API_KEY"))
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("urlscan pass failed: %s", redact(e))
    try:
        from . import urlscan_submit                # lazy: imports this module
        box = slot("urlscan_submit", URLSCAN_SUBMIT_TIME_BOX)
        if box > 3:
            res = urlscan_submit.submit_pass(conn, now, _clock() + box, env("URLSCAN_API_KEY"))
            if res.get("polled") or res.get("submitted") or res.get("stopped") or res.get("errors"):
                out["urlscan_submit"] = res
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("urlscan submit pass failed: %s", redact(e))
    try:
        from . import pivot                         # lazy: pivot imports this module
        box = slot("pivot", PIVOT_TIME_BOX)
        if box > 3:
            out["pivot"] = pivot.pivot_pass(conn, now, _clock() + box, env("URLSCAN_API_KEY"))
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("pivot pass failed: %s", redact(e))
    try:
        from . import brandwatch                    # lazy: brandwatch imports this module
        box = slot("brand", BRAND_TIME_BOX)
        if box > 3:
            res = brandwatch.brand_pass(conn, now, _clock() + box, env("URLSCAN_API_KEY"))
            if res.get("searches") or res.get("stopped") or res.get("errors"):
                out["brand"] = res
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("brand watch failed: %s", redact(e))
    from . import intel_chainabuse, intel_otx, intel_threatfox   # other intel sources: own cadence, mostly "not due"
    for name, fn, keyname, tbox in (("otx", intel_otx.otx_pass, "OTX_API_KEY", OTX_TIME_BOX),
                                    ("threatfox", intel_threatfox.threatfox_pass, "ABUSECH_AUTH_KEY", THREATFOX_TIME_BOX),
                                    ("chainabuse", intel_chainabuse.chainabuse_pass, "CHAINABUSE_API_KEY", CHAINABUSE_TIME_BOX)):
        try:
            box = slot(name, tbox)
            if box > 3:
                out[name] = fn(conn, now, _clock() + box, env(keyname))
        except Exception as e:  # noqa: BLE001
            conn.rollback()
            log.warning("%s pass failed: %s", name, redact(e))
    try:
        from . import intel_registrant
        box = slot("registrant", REGISTRANT_TIME_BOX)
        if box > 3:
            res = intel_registrant.registrant_pass(conn, now, _clock() + box)
            if res.get("note") != "not due":
                out["registrant"] = res
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("registrant pass failed: %s", redact(e))
    try:
        box = slot("wayback", WAYBACK_TIME_BOX)
        if box > 3:
            out["wayback"] = wayback.wayback_pass(conn, now, wayback._clock() + box, env("IA_ACCESS_KEY"), env("IA_SECRET_KEY"))
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        log.warning("wayback pass failed: %s", redact(e))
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
                 linked=one("SELECT COUNT(DISTINCT domain) FROM domain_links"),
                 archived=one("SELECT COUNT(*) FROM domain_archive WHERE status IN ('archived','exists')"))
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
    for r in conn.execute("SELECT domain,chain,address,src FROM domain_links"):
        links.setdefault(r["domain"], []).extend((ck, via, r["address"], r["src"]) for ck, via in cases.get((r["chain"], r["address"]), [])
                                                 if ck in pub)
    rows, by_case = [], {}

    def entry(r):
        lk, seen = [], set()
        for ck, via, page_addr, src in sorted(links.get(r["domain"], []), key=lambda x: tier(x[0])):
            if ck in seen:
                continue
            seen.add(ck)
            e = dict(chain=ck[0], address=ck[1], tier=pub[ck]["tier"], via=via)
            if via != "contract":
                e["page_address"] = page_addr
            if src:
                e["src"] = src                      # 'chainabuse': the address is in a Chainabuse report of this domain
            lk.append(e)
        res = f"{URLSCAN}/result/{r['uuid']}/" if r["uuid"] else None
        us = dict(ip=r["ip"], asn=r["asn"], asnname=r["asnname"], country=r["country"], title=r["title"], url=r["url"],
                  result_url=res, scanned_at=iso(r["scanned_at"]) or "") if res else None
        return dict(domain=r["domain"], sources=[BIT_NAME[b] for b in sorted(BIT_NAME) if r["sources"] & b],
                    first_seen=iso(r["first_seen"]) or "", urlscan=us, linked=lk[:MAX_LINKED_SHOWN]), lk, res

    from . import pivot                             # lazy: pivot imports this module
    member, clusters = pivot.clusters(conn)
    cl_by_id = {c["id"]: c for c in clusters}
    q = ("SELECT d.domain,d.sources,d.first_seen,s.uuid,s.scanned_at,s.ip,s.asn,s.asnname,s.country,s.title,s.url "
         "FROM domains d LEFT JOIN domain_scans s ON s.domain=d.domain WHERE d.listed=1 AND d.first_seen IS NOT NULL")
    # order: domains we discovered (kit pivot, in no feed) first, then feed domains; newest first in each. Discovered rows have
    # reserved room (MAX_DISCOVERED_PUBLISHED) and are never cut off by feed rows. No age limit on them: a discovered domain's
    # first_seen is its oldest urlscan scan, often days before we found it.
    seen_ts = {}
    for r in conn.execute(q + " AND (d.sources & ?)=0 ORDER BY d.first_seen DESC, d.domain LIMIT ?",
                          (FEED_MASK, MAX_DISCOVERED_PUBLISHED)):
        rows.append(entry(r)[0])
        seen_ts[r["domain"]] = r["first_seen"]
    n_ours = len(rows)
    for r in conn.execute(q + " AND (d.sources & ?)!=0 ORDER BY d.first_seen DESC, d.domain LIMIT ?",
                          (FEED_MASK, max(0, MAX_DOMAINS_PUBLISHED - len(rows)))):
        rows.append(entry(r)[0])
        seen_ts[r["domain"]] = r["first_seen"]
    dns = dns_payload(conn, rows, now)
    arch = wayback.archive_payload(conn, [e["domain"] for e in rows])
    piv, pids = pivot.row_fields(conn, [e["domain"] for e in rows])
    kits = pivot.row_kits(conn, [e["domain"] for e in rows])
    from . import intel
    also = intel.row_also(conn, [e["domain"] for e in rows])
    from . import research
    from . import brandwatch
    names_ = [e["domain"] for e in rows]
    camp = {**brandwatch.row_info(conn, names_), **research.row_info(conn, names_)}      # a research campaign wins over a brand label
    camp_names = {**brandwatch.labels(), **research.campaign_labels()}
    from . import corroboration, rdap
    rd = rdap.row_info(conn, names_)
    rconf = research.confidences(conn, names_)
    facts = corroboration.facts(conn, names_)
    from . import urlscan_submit
    fresh = urlscan_submit.fresh(conn, names_)
    nxm = {}
    for i in range(0, len(names_), 400):
        part = names_[i:i + 400]
        for r in conn.execute(f"SELECT domain,nx_checks,nx_since FROM domain_dns WHERE domain IN ({','.join('?' * len(part))})", part):
            nxm[r[0]] = (r[1], r[2])
    for e in rows:
        e["dns"] = dns.get(e["domain"])
        e["alive"] = bool(e["dns"] and e["dns"]["status"] == "ok")
        if e["urlscan"] and e["domain"] in fresh and e["urlscan"]["result_url"] == f"{URLSCAN}/result/{fresh[e['domain']]}/":
            e["urlscan"]["fresh"] = True                # urlscan captured it on our submission (unlisted; result page viewable by link)
        e["archive"] = arch.get(e["domain"])
        p = shared_platform(e["domain"])
        e["shared_host"] = bool(p)
        e["shared_platform"] = p
        e["pivot"] = piv.get(e["domain"])
        e["cluster"] = member.get(e["domain"])
        if e["cluster"]:
            e["cluster_label"] = cl_by_id[e["cluster"]]["label"]
        e["project_ids"] = pids.get(e["domain"], [])
        if kits.get(e["domain"]):
            e["kit_hashes"] = kits[e["domain"]]
        if also.get(e["domain"]):
            e["also"] = also[e["domain"]]
        if camp.get(e["domain"]) in camp_names:
            e["campaign"] = camp[e["domain"]]
            e["campaign_label"] = camp_names[e["campaign"]]
        x = rd.get(e["domain"])
        if x and x["status"] == "ok":
            if x["registered"]:
                e["registered"] = iso(x["registered"])[:10]
            if x["statuses"]:
                e["registrar_status"] = x["statuses"][:8]
        corroboration.assess(e, facts[e["domain"]], bool(x and x["status"] == "ok" and rdap.is_hold(x["statuses"])), now,
                             seen_ts.get(e["domain"]), nxm.get(e["domain"], (None, None)), rconf.get(e["domain"]))
    blocks = []
    for part in (rows[:n_ours], rows[n_ours:]):                  # order inside each block: score first, then newest (stable sorts)
        part.sort(key=lambda e: e["domain"])
        part.sort(key=lambda e: e["first_seen"], reverse=True)
        part.sort(key=lambda e: -e["score"])
        blocks += part
    rows[:] = blocks
    total["states"] = {k: sum(1 for e in rows if e["state"] == k) for k in ("alive", "dead", "suspended")}
    total["rdap_checked"] = one("SELECT COUNT(*) FROM domain_rdap WHERE status='ok'")
    total["resolved"] = sum(1 for e in rows if e["dns"] and e["dns"]["status"] == "ok")
    total["alive"] = one("SELECT COUNT(*) FROM domains d JOIN domain_dns n ON n.domain=d.domain AND n.status='ok' WHERE d.listed=1")
    total["discovered"] = one("SELECT COUNT(*) FROM domains WHERE listed=1 AND (sources & ?)=0", FEED_MASK)
    total["urlscan_submitted"] = urlscan_submit.submitted_24h(conn, now)
    total["archive_blocked"] = one("SELECT COUNT(*) FROM domain_archive WHERE status='blocked'")
    total["clusters"] = clusters[:MAX_CLUSTERS_PUBLISHED]
    total["kit_files"], total["project_ids"] = pivot.published(pivot.indicators(conn, member, cl_by_id))
    total["campaigns"] = {k: dict(camp_names[k], domains=n) for k, n in sorted(research.counts(conn).items()) if k in camp_names}
    total["brand_watch"] = brandwatch.summary(conn)
    total["sources_status"] = intel.status(conn)
    total["top_asn"] = top_asn(conn, d7)
    total["shared_hosts"] = shared_hosts(conn, d7)
    for r in conn.execute(q + " AND d.domain IN (SELECT domain FROM domain_links) ORDER BY d.first_seen DESC, d.domain"):
        e, lk, res = entry(r)
        for x in lk:
            lst = by_case.setdefault((x["chain"], x["address"]), [])
            if len(lst) < MAX_CASE_DOMAINS:
                lst.append(dict(domain=e["domain"], first_seen=e["first_seen"], result_url=res))
    return rows, total, by_case


# ---------- full list for the search box ----------
INDEX_FILE = "domains-index.txt"
# one line per domain row (every row is kept: listed, delisted, baseline, found by us), sorted by domain, tab-separated, no
# header. Column order is fixed; new columns are only ever appended, so a parser that reads the first three keeps working:
#   domain, first_seen (ISO or empty = baseline), sources (comma-joined names), listed (1|0), dns (ok|nx|noanswer|error|empty),
#   ips (current IPs, comma-joined, max 4), asn (ASN digits of the first current IP), archive (Wayback snapshot yyyymmddhhmmss,
#   `blocked`, or empty), cluster (kit / projectId cluster id or empty), pivot (1 = found by us: kit pivot or passive DNS, else empty),
#   kits (12-char sha256 prefixes of its qualified kit files, comma-joined, max 5), pids (its WalletConnect projectIds, comma-joined),
#   cluster_name (English cluster label `<Theme>_<hash10>`, empty without a cluster)
INDEX_COLUMNS = ("domain", "first_seen", "sources", "listed", "dns", "ips", "asn", "archive", "cluster", "pivot", "kits", "pids",
                 "cluster_name")
INDEX_MAX_IPS = 4
DNS_CODE = {"ok": "ok", "nxdomain": "nx", "noanswer": "noanswer", "error": "error"}


def _index_sig(conn):
    one = lambda q: "|".join(str(x) for x in conn.execute(q).fetchone())       # noqa: E731
    return ";".join((
        one("SELECT COUNT(*),COALESCE(MAX(last_seen),0),COALESCE(MAX(first_seen),0),COALESCE(SUM(sources),0),"
            "COALESCE(SUM(first_seen),0),COALESCE(SUM(listed),0) FROM domains"),
        one("SELECT COUNT(*),COALESCE(MAX(resolved_at),0) FROM domain_dns"),
        one("SELECT COUNT(*),COALESCE(MAX(last_seen),0) FROM domain_ips"),
        one("SELECT COUNT(*),COALESCE(MAX(checked_at),0) FROM ip_asn"),
        one("SELECT COUNT(*),COALESCE(MAX(checked_at),0) FROM domain_archive"),
        one("SELECT COUNT(*),COALESCE(MAX(seen_at),0) FROM domain_pivots"),
        one("SELECT COUNT(*),COALESCE(MAX(searched_at),0) FROM kit_hashes"),
        one("SELECT COUNT(*),COALESCE(MAX(seen_at),0) FROM domain_projectids"),
        one("SELECT COUNT(*),COALESCE(MAX(harvested_at),0) FROM scan_harvest"),
        one("SELECT COUNT(*),COALESCE(MAX(scanned_at),0) FROM domain_scans"),                     # page titles feed the cluster names
        "cols" + str(len(INDEX_COLUMNS)) + "|" + hashlib.sha256(clnames.override_signature().encode("utf-8")).hexdigest()[:16]))


def write_index(conn, site_dir, now):
    """Write site/domains-index.txt (INDEX_COLUMNS, see above) for every domain row. Rewritten only when one of the domain
    tables changed (signature kept in meta) or the file is missing. The content has no timestamp of its own, so unchanged
    tables give a byte-identical file. Returns {file, count, generated_at, columns} or None."""
    from . import pivot                             # lazy: pivot imports this module
    sig = _index_sig(conn)
    count = conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
    path = Path(site_dir) / INDEX_FILE
    if not count:
        path.unlink(missing_ok=True)
        return None
    info = dict(file=INDEX_FILE, count=count, columns=list(INDEX_COLUMNS))
    if meta_get(conn, "domains_index:sig") == sig and path.exists() and path.stat().st_size:
        return dict(info, generated_at=meta_get(conn, "domains_index:at") or iso(now))
    names = {m: ",".join(BIT_NAME[b] for b in sorted(BIT_NAME) if m & b) for m in range(0, 1 << len(BIT_NAME))}
    dns = {r[0]: (r[1], r[2]) for r in conn.execute("SELECT domain,status,resolved_at FROM domain_dns")}
    ips = {}
    for r in conn.execute("SELECT i.domain,i.ip,a.asn FROM domain_ips i JOIN domain_dns n ON n.domain=i.domain AND n.status='ok' AND "
                          "i.last_seen=n.resolved_at LEFT JOIN ip_asn a ON a.ip=i.ip ORDER BY i.domain, i.first_seen, i.ip"):
        ips.setdefault(r[0], []).append((r[1], r[2]))
    arch = {}
    for r in conn.execute("SELECT domain,status,snapshot_ts FROM domain_archive"):
        if r[1] in ("archived", "exists") and r[2]:
            arch[r[0]] = r[2]
        elif r[1] == "blocked":
            arch[r[0]] = "blocked"
    member, cls = pivot.clusters(conn)
    cname = {c["id"]: c["label"]["en"] for c in cls}
    ioc = pivot.index_fields(conn)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        buf = []
        for d, src, fs, listed in conn.execute("SELECT domain,sources,first_seen,listed FROM domains ORDER BY domain"):
            ip = ips.get(d, [])
            buf.append("\t".join((d, iso(fs) if fs else "", names.get(src) or "", "1" if listed else "0",
                                  DNS_CODE.get((dns.get(d) or ("",))[0], ""), ",".join(x[0] for x in ip[:INDEX_MAX_IPS]),
                                  next((x[1] for x in ip if x[1]), "") or "", arch.get(d, ""), member.get(d, ""),
                                  "1" if src & OURS_MASK else "", *ioc.get(d, ("", "")), cname.get(member.get(d), ""))) + "\n")
            if len(buf) >= 50000:
                f.write("".join(buf))
                buf = []
        f.write("".join(buf))
    tmp.replace(path)
    meta_set(conn, "domains_index:sig", sig)
    meta_set(conn, "domains_index:at", iso(now))
    conn.commit()
    return dict(info, generated_at=iso(now))
