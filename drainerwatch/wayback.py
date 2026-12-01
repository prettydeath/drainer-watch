"""Evidence preservation: ask the Wayback Machine to capture listed phishing domains before they disappear.

Only the blocklisted domain URL (https://<domain>/) is sent, and only to web.archive.org. archive.org fetches the page, our runner
never contacts the site. Candidates (listed, never baseline), in this order:
  a. domains we discovered (kit pivot, in no feed), newest first: DNS ok, or - once - not resolving but scanned by urlscan within
     WAYBACK_SCAN_FRESH_SEC (a fresh scan shows the page was up; DoH answers differ by resolver / edge and cloaked hosts flap);
  b. feed domains (ScamSniffer / MetaMask) with the leftover capacity: DNS ok resolved within WAYBACK_DNS_FRESH_SEC and first seen
     within WAYBACK_FEED_MAX_AGE_SEC (older uncaptured blocklist domains are mostly dead), newest first.
Per candidate:
  1. CDX lookup, anonymous mode only and only for domains older than WAYBACK_CDX_MIN_AGE_SEC (a younger one has no useful prior
     capture): a capture since first_seen exists -> recorded as `exists`, nothing requested. Anonymous saves are scarce (3 a run,
     200 a day), so a ~5 s CDX call that can save one is worth it. Keyed mode skips CDX: SPN2's if_not_archived_within=7d already
     declines a duplicate of a recent capture, and most domains we discover have a first_seen days old (their oldest urlscan
     scan), so CDX would cost ~5 s each and eat the submits of the run.
  2. Save Page Now. With IA_ACCESS_KEY + IA_SECRET_KEY: SPN2 (POST /save, 7 captures a minute). The job is not awaited: it is
     stored as `pending` and its status is asked once at the start of the next run (the status API keeps a job about an hour,
     runs are minutes apart). A "too many concurrent captures" answer ends the submits of this run. Without keys: the anonymous
     GET /save/<url> (3 a minute, 200 a day), capped at WAYBACK_PER_RUN_ANON per run.
"The target server blocks access" (cloaking) is recorded as `blocked`: tried once more after WAYBACK_BLOCKED_RETRY_SEC, then never.
A 429 / 520-523 stops the pass and starts a cool-down. A failed capture is retried after WAYBACK_RETRY_SEC, WAYBACK_MAX_TRIES at most.
The keys are sent to web.archive.org only and never logged. Best effort: wayback_pass() never raises."""
import json
import logging
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from .constants import (DOMAIN_FEEDS, DOMAIN_RESEARCH_SOURCE, FEED_BITS, WAYBACK_BLOCKED_RETRY_SEC, WAYBACK_CDX_MIN_AGE_SEC, WAYBACK_COOLDOWN_SEC, WAYBACK_DNS_FRESH_SEC,
                        WAYBACK_FEED_MAX_AGE_SEC, WAYBACK_MAX_PENDING, WAYBACK_MAX_TRIES, WAYBACK_PACE_ANON_SEC, WAYBACK_PACE_SEC,
                        WAYBACK_PER_RUN, WAYBACK_PER_RUN_ANON, WAYBACK_RETRY_SEC, WAYBACK_SCAN_FRESH_SEC)
from .db import meta_get, meta_set
from .util import iso, redact

log = logging.getLogger("drainerwatch.wayback")

ARCHIVE = "https://web.archive.org"
HOST = "web.archive.org"
TS_PATH_RE = re.compile(r"/web/(\d{14})[a-z_]{0,3}/(https?://[^\s\"'<>]+)")
TS_RE = re.compile(r"\d{14}")
CANDIDATES = 40                 # domains looked at per run (CDX lookups are cheap, saves are capped separately)
PENDING_CHECKS = 20
PENDING_EXPIRE_SEC = 2 * 3600   # the SPN2 status API keeps a job for about an hour
MAX_BODY = 1 << 20
STOP_STATUS = {429, 520, 521, 522, 523}
FEED_MASK = FEED_BITS                       # feeds + intel sources: listed by someone else
RESEARCH_BIT = DOMAIN_RESEARCH_SOURCE[1]    # our own research seeds: first in the queue
BLOCKED_EXT = {"error:blocked", "error:blocked-url", "error:forbidden", "error:no-access"}
BUSY_EXT = {"error:user-session-limit", "error:too-many-requests", "error:concurrent-captures"}
PENDING_RECENT_SEC = 600

_clock = time.monotonic         # tests replace these two
_sleep = time.sleep


class _Stop(Exception):
    """archive.org asks us to slow down (or rejects the keys): nothing more this run."""


def snapshot_url(ts, original):
    return f"{ARCHIVE}/web/{ts}/{original}"


def _ts_iso(ts):
    try:
        return iso(int(datetime.strptime(ts, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp()))
    except (TypeError, ValueError):
        return ""


class _Wb:
    """Budgeted archive.org client. The Authorization header is built only for web.archive.org."""

    def __init__(self, deadline, access=None, secret=None):
        self.deadline, self.access, self.secret = deadline, access, secret
        self.keyed = bool(access and secret)
        self.calls = 0

    def scrub(self, v):
        s = redact(v)
        for k in (self.access, self.secret):
            if k:
                s = s.replace(k, "***")
        return s

    def left(self):
        return self.deadline - _clock()

    def _req(self, method, url, params=None, data=None, auth=False, max_wait=20, redirects=True):
        left = self.left()
        if left < 2:
            raise _Stop("time box reached")
        hdr = {"Accept": "application/json"}
        if auth and self.keyed and urlparse(url).hostname == HOST:
            hdr["Authorization"] = f"LOW {self.access}:{self.secret}"
        self.calls += 1
        fn = requests.post if method == "POST" else requests.get
        kw = dict(params=params, headers=hdr, timeout=(5, max(2, min(max_wait, left))), stream=True)
        if data is not None:
            kw["data"] = data
        if not redirects:
            kw["allow_redirects"] = False
        r = fn(url, **kw)
        try:
            if r.status_code in STOP_STATUS:
                raise _Stop(f"archive.org answered HTTP {r.status_code}")
            body, n = [], 0
            for chunk in r.iter_content(65536):
                n += len(chunk)
                if n > MAX_BODY:
                    break
                body.append(chunk)
            return r.status_code, {str(k).lower(): v for k, v in dict(r.headers).items()}, b"".join(body)
        finally:
            r.close()

    # ---- CDX: is there a capture already? ----
    def cdx(self, domain, since):
        """(timestamp, original url) of the newest capture of the domain's root since `since` (epoch), or None."""
        st, _, body = self._req("GET", f"{ARCHIVE}/cdx/search/cdx", params={
            "url": domain, "output": "json", "limit": -1, "from": datetime.fromtimestamp(since, timezone.utc).strftime("%Y%m%d")})
        if st != 200:
            raise RuntimeError(f"CDX HTTP {st}")
        text = body.decode("utf-8", "replace").strip()
        rows = json.loads(text) if text else []
        for row in reversed([r for r in rows if isinstance(r, list)]):
            if len(row) >= 3 and TS_RE.fullmatch(str(row[1])):
                return str(row[1]), str(row[2])
        return None

    # ---- SPN2 (keyed) ----
    def spn2_submit(self, domain):
        """dict(job_id) or dict(error=...). HTTP 401/403 = bad keys -> _Stop."""
        st, _, body = self._req("POST", f"{ARCHIVE}/save", auth=True, data={
            "url": f"https://{domain}/", "capture_outlinks": "0", "capture_screenshot": "1", "skip_first_archive": "1",
            "if_not_archived_within": "7d"})
        if st in (401, 403):
            raise _Stop(f"archive.org rejected the IA keys (HTTP {st})")
        j = _json(body)
        if st == 200 and j.get("job_id"):
            return dict(job_id=str(j["job_id"]))
        return dict(error=_msg(j) or f"HTTP {st}")

    def spn2_status(self, job_id):
        """dict(status success|pending|error, ts, original, note)."""
        if not re.fullmatch(r"[0-9a-zA-Z-]{8,64}", job_id or ""):
            return dict(status="error", note="bad job id")
        st, _, body = self._req("GET", f"{ARCHIVE}/save/status/{job_id}", auth=True)
        if st in (401, 403):
            raise _Stop(f"archive.org rejected the IA keys (HTTP {st})")
        j = _json(body)
        if st != 200:
            return dict(status="unknown", note=f"status HTTP {st}")
        s = j.get("status")
        if s == "success" and TS_RE.fullmatch(str(j.get("timestamp", ""))):
            return dict(status="success", ts=str(j["timestamp"]), original=str(j.get("original_url") or ""))
        if s == "pending":
            return dict(status="pending")
        return dict(status="error", note=_msg(j) or "capture failed")

    # ---- anonymous Save Page Now ----
    def anon_save(self, domain):
        """dict(status success, ts, original) | dict(status error, note). The snapshot is in the Location / Content-Location header."""
        try:
            st, h, body = self._req("GET", f"{ARCHIVE}/save/https://{domain}/", max_wait=25, redirects=False)
        except requests.Timeout:
            return dict(status="error", note="timeout (archive.org may still have captured it)")
        for k in ("location", "content-location"):
            m = TS_PATH_RE.search(h.get(k, "") or "")
            if m and st < 400:
                return dict(status="success", ts=m.group(1), original=m.group(2))
        m = TS_PATH_RE.search(h.get("link", "") or "")
        if m and st < 400:
            return dict(status="success", ts=m.group(1), original=m.group(2))
        return dict(status="error", note=f"HTTP {st}, no snapshot location" if st < 400 else _msg(_json(body)) or f"HTTP {st}")


def _json(body):
    try:
        j = json.loads(body.decode("utf-8", "replace") or "{}")
        return j if isinstance(j, dict) else {}
    except ValueError:
        return {}


def _msg(j):
    return " ".join(x for x in (str(j.get("status_ext") or "")[:60], str(j.get("message") or "")[:140]) if x)


def is_blocked(note):
    """SPN2 / anonymous save error that says the site refuses archive.org (cloaking), not a transient failure."""
    n = (note or "").lower()
    return "blocks access" in n or any(n.startswith(x) for x in BLOCKED_EXT)


def is_busy(note):
    """SPN2 says we have too many captures running: no more submits this run."""
    n = (note or "").lower()
    return any(n.startswith(x) for x in BUSY_EXT) or "concurrent" in n or "too many" in n


def _put(conn, domain, now, status, tries, job_id=None, ts=None, original=None, note=None, prev=None):
    """Write the archive row. An error that is a block is stored as `blocked`; a second block ends the tries."""
    if status == "error" and is_blocked(note):
        status = "blocked"
        if prev == "blocked":
            tries = max(tries, WAYBACK_MAX_TRIES)
    conn.execute("INSERT OR REPLACE INTO domain_archive(domain,tries,checked_at,status,job_id,snapshot_ts,snapshot_url,note) VALUES(?,?,?,?,?,?,?,?)",
                 (domain, tries, now, status, job_id, ts, snapshot_url(ts, original) if ts and original else None, (note or "")[:200] or None))
    conn.commit()


def candidates(conn, now, limit=CANDIDATES):
    """Domains to capture: ours (kit pivot, in no feed) first, then fresh live feed domains; newest first in each group (see the
    module doc). Not archived yet, or failed / blocked long enough ago."""
    due = ("(a.domain IS NULL OR (a.status='error' AND a.tries<? AND a.checked_at<?) OR "
           "(a.status='blocked' AND a.tries<? AND a.checked_at<?))")
    base = ("SELECT d.domain,d.first_seen,COALESCE(a.tries,0) tries,a.status prev FROM domains d "
            "LEFT JOIN domain_dns n ON n.domain=d.domain LEFT JOIN domain_scans s ON s.domain=d.domain "
            "LEFT JOIN domain_archive a ON a.domain=d.domain WHERE d.listed=1 AND d.first_seen IS NOT NULL AND " + due)
    args = (WAYBACK_MAX_TRIES, now - WAYBACK_RETRY_SEC, WAYBACK_MAX_TRIES, now - WAYBACK_BLOCKED_RETRY_SEC)
    ours = conn.execute(base + " AND (d.sources & ?)=0 AND (n.status='ok' OR (COALESCE(a.tries,0)=0 AND s.scanned_at>=?)) "
                        "ORDER BY (d.sources & ?)=0, d.first_seen DESC, d.domain LIMIT ?",
                        args + (FEED_MASK, now - WAYBACK_SCAN_FRESH_SEC, RESEARCH_BIT, limit)).fetchall()
    feed = conn.execute(base + " AND (d.sources & ?)!=0 AND n.status='ok' AND n.resolved_at>=? AND d.first_seen>=? "
                        "ORDER BY d.first_seen DESC, d.domain LIMIT ?",
                        args + (FEED_MASK, now - WAYBACK_DNS_FRESH_SEC, now - WAYBACK_FEED_MAX_AGE_SEC, max(0, limit - len(ours)))).fetchall()
    return ours + feed


def _poll_pending(conn, wb, now, st):
    for r in conn.execute("SELECT domain,tries,checked_at,job_id,note prev FROM domain_archive WHERE status='pending' "
                          "ORDER BY checked_at LIMIT ?", (PENDING_CHECKS,)).fetchall():
        if not wb.keyed:
            res = dict(status="unknown")
        else:
            res = wb.spn2_status(r["job_id"])
        if res["status"] == "success":
            _put(conn, r["domain"], now, "archived", r["tries"], r["job_id"], res["ts"], res["original"] or f"https://{r['domain']}/")
            st["saved"] += 1
        elif res["status"] == "error":
            _put(conn, r["domain"], now, "error", r["tries"], r["job_id"], note=res.get("note"),
                 prev="blocked" if r["prev"] == "prev:blocked" else None)
            st["blocked" if is_blocked(res.get("note")) else "errors"] += 1
        elif now - r["checked_at"] > PENDING_EXPIRE_SEC:         # job gone from the status API: a later run asks CDX first
            _put(conn, r["domain"], now, "error", r["tries"], r["job_id"], note="job status expired")
            st["errors"] += 1
        else:
            st["pending"] += 1


def _keyed_save(conn, wb, domain, now, tries, prev=None):
    """Submit an SPN2 job and store it as pending (its status is asked next run). Returns the counter to bump, or "busy"."""
    sub = wb.spn2_submit(domain)
    if "error" in sub:
        if is_busy(sub["error"]):
            return "busy"
        _put(conn, domain, now, "error", tries, note=sub["error"], prev=prev)
        return "blocked" if is_blocked(sub["error"]) else "errors"
    _put(conn, domain, now, "pending", tries, sub["job_id"], note="prev:blocked" if prev == "blocked" else None)   # see _poll_pending
    return "pending"


def wayback_pass(conn, now, deadline, access=None, secret=None):
    """Counts dict (checked, existing, saved, pending, submitted, errors, blocked, stopped). Never raises."""
    st = dict(checked=0, existing=0, saved=0, pending=0, errors=0, blocked=0, submitted=0, stopped=None)
    wb = _Wb(deadline, access, secret)
    try:
        if now < int(meta_get(conn, "wayback:cooldown_until", "0") or 0):
            st["stopped"] = "cool-down"
            return st
        try:
            if wb.keyed:
                _poll_pending(conn, wb, now, st)
            saves, cdx_errors, cap = 0, 0, WAYBACK_PER_RUN if wb.keyed else WAYBACK_PER_RUN_ANON
            if wb.keyed:
                busy = conn.execute("SELECT COUNT(*) FROM domain_archive WHERE status='pending' AND checked_at>=?",
                                    (now - PENDING_RECENT_SEC,)).fetchone()[0]
                cap = min(cap, max(0, WAYBACK_MAX_PENDING - busy))
            for r in (candidates(conn, now) if cap else []):
                if saves >= cap:
                    break
                if wb.left() < 3:
                    st["stopped"] = "time box reached"
                    break
                try:
                    use_cdx = not wb.keyed and now - r["first_seen"] >= WAYBACK_CDX_MIN_AGE_SEC
                    hit = wb.cdx(r["domain"], r["first_seen"]) if use_cdx else None
                except _Stop:
                    raise
                except Exception as e:  # noqa: BLE001 - nothing recorded: the domain is looked at again next run
                    st["errors"] += 1
                    cdx_errors += 1
                    log.info("wayback cdx %s: %s", r["domain"], wb.scrub(e))
                    if cdx_errors >= 3:
                        st["stopped"] = "repeated errors"
                        break
                    continue
                st["checked"] += 1
                if hit:
                    _put(conn, r["domain"], now, "exists", r["tries"], ts=hit[0], original=hit[1])
                    st["existing"] += 1
                    continue
                if saves:
                    _sleep(WAYBACK_PACE_SEC if wb.keyed else WAYBACK_PACE_ANON_SEC)
                    if wb.left() < 3:
                        st["stopped"] = "time box reached"
                        break
                saves += 1
                tries = r["tries"] + 1
                try:
                    if wb.keyed:
                        k = _keyed_save(conn, wb, r["domain"], now, tries, r["prev"])
                        if k == "busy":
                            st["stopped"] = "SPN2 busy: too many captures running"
                            break
                        st[k] += 1
                        st["submitted"] += 1
                    else:
                        res = wb.anon_save(r["domain"])
                        if res["status"] == "success":
                            _put(conn, r["domain"], now, "archived", tries, ts=res["ts"], original=res["original"])
                            st["saved"] += 1
                        else:
                            _put(conn, r["domain"], now, "error", tries, note=res.get("note"), prev=r["prev"])
                            st["blocked" if is_blocked(res.get("note")) else "errors"] += 1
                except _Stop:
                    raise
                except Exception as e:  # noqa: BLE001 - this domain only
                    conn.rollback()
                    _put(conn, r["domain"], now, "error", tries, note=wb.scrub(e)[:120])
                    st["errors"] += 1
                    log.info("wayback save %s: %s", r["domain"], wb.scrub(e))
        except _Stop as e:
            conn.rollback()
            st["stopped"] = wb.scrub(e)
            if "time box" not in st["stopped"]:
                meta_set(conn, "wayback:cooldown_until", now + WAYBACK_COOLDOWN_SEC)
                conn.commit()
    except Exception as e:  # noqa: BLE001 - best effort
        conn.rollback()
        st["stopped"] = "failed"
        log.warning("wayback pass failed: %s", wb.scrub(e))
    return st


def archive_payload(conn, names):
    """{domain: {status, snapshot_ts, snapshot_url}} for the published rows. A snapshot URL is text for the page, never a link."""
    out = {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute("SELECT domain,status,snapshot_ts,snapshot_url FROM domain_archive WHERE domain IN (%s)" % ",".join("?" * len(part)), part):
            ok = r["status"] in ("archived", "exists") and (r["snapshot_url"] or "").startswith(ARCHIVE + "/web/")
            out[r["domain"]] = dict(status=r["status"], snapshot_ts=_ts_iso(r["snapshot_ts"]) if ok else "", snapshot_url=r["snapshot_url"] if ok else None)
    return out
