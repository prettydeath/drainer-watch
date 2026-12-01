"""PhishDestroy (https://phishdestroy.io, MIT-licensed public data) through its keyless public API https://api.destroy.tools.
No key, no quota (only a flood guard: HTTP 429 + Retry-After, which is honoured); calls are sequential with a short pause.

1. List (every PD_FEED_SEC): the curated `primary` list is a listing source (`phishdestroy` bit, in INTEL_SOURCES / FEED_BITS).
   First read: /v1/feed/primary.csv (domain, listed_since): a listing of the last PD_FRESH_SEC gets its real first_seen, older ones
   are baseline (first_seen NULL, as for the other feeds, so the DNS / urlscan passes stay on what is new). Later reads: the delta
   endpoint from the stored cursor (`until` / `next_since`; HTTP 410 = cursor older than 30 days -> full read again). `removed`
   clears only the phishdestroy bit: a domain with another bit (other list, found by us) stays listed, one without any is marked
   not listed; a row is never deleted. When the API is down the raw GitHub list.txt is the fallback (full diff, no dates).
   The `community` list (1.19M aggregated domains) is not read: far too broad (see docs/method.md).
2. Brand campaigns (daily): /v1/campaign?brand=<watched brand> -> its domains get the `phishdestroy` bit (listed by PhishDestroy,
   NOT found by us) and the brand label of brandwatch (brand_hosts decision `listed`).
3. /v1/intel (cache PD_INTEL_SEC): target brand, kit, VirusTotal count, registration date of OUR finds (shown in the `also` line).
4. /v1/similar (per confirmed seed, PD_SIMILAR_SEC): same-actor domains matched by favicon / kit that we do not have yet are added as
   found by us (`pd_similar` bit, evidence row via pd_similar with the seed and what matched); IP-only matches are evidence only.
5. /v1/check/bulk (daily): which of our finds PhishDestroy lists too (shown in the `also` line).
Context only: nothing here changes a rating. Never raises."""
import csv
import io
import json
import logging
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

import requests

from . import domains as dm
from . import intel
from .constants import (INTEL_SOURCES, PD_API, PD_BRAND_MAX_PAGES, PD_BRAND_PAGE, PD_BRAND_SEC, PD_CHECK_BATCH, PD_CHECK_SEC, PD_FEED_MAX_BYTES,
                        PD_FEED_SEC, PD_FRESH_SEC, PD_INTEL_PER_RUN, PD_INTEL_SEC, PD_LIST, PD_PACE_SEC, PD_RAW_LIST, PD_SIMILAR_LIMIT,
                        PD_SIMILAR_PER_RUN, PD_SIMILAR_SEC)
from .db import meta_get, meta_set
from .util import redact

log = logging.getLogger("drainerwatch.intel_phishdestroy")
HOST = urlparse(PD_API).hostname
BIT = INTEL_SOURCES["phishdestroy"]
SRC = "phishdestroy"
_clock = time.monotonic         # tests replace these two
_sleep = time.sleep
MAX_JSON = 8 * 2 ** 20
DELTA_PAGES = 12                # delta pages (<= 50000 entries each) per run
ASK_AGAIN_SEC = 3600            # a failed list read is tried again after this


def _ts(s):
    try:
        return int(datetime.fromisoformat(str(s).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


class Api:
    """Sequential client for api.destroy.tools with a deadline. Raises intel.Stop at the deadline or on a long 429."""

    def __init__(self, deadline):
        self.deadline, self.calls = deadline, 0

    def request(self, method, path, params=None, body=None, headers=None, max_bytes=MAX_JSON, timeout=30):
        """(status, headers, body bytes). A 429 is waited out once when Retry-After fits the budget."""
        url = PD_API + path
        for attempt in (0, 1):
            left = self.deadline - _clock()
            if left < 2:
                raise intel.Stop("time box reached")
            if self.calls:
                _sleep(PD_PACE_SEC)
            self.calls += 1
            kw = dict(params=params, headers=dict(headers or {}, **{"User-Agent": "drainer-watch/0.1"}), timeout=(5, min(timeout, max(3, left - 1))),
                      stream=True)
            if body is not None:
                kw["json"] = body
            r = (requests.post if method == "POST" else requests.get)(url, **kw)
            try:
                if r.status_code == 429:
                    try:
                        wait = max(1, min(60, int(float(r.headers.get("Retry-After") or 5))))
                    except (TypeError, ValueError):
                        wait = 5
                    if attempt or wait > self.deadline - _clock() - 2:
                        raise intel.Stop("rate limited")
                    _sleep(wait)
                    continue
                if r.status_code != 200:
                    return r.status_code, r.headers, self._read(r, 65536)
                return 200, r.headers, self._read(r, max_bytes, strict=True)
            finally:
                r.close()
        raise intel.Stop("rate limited")

    @staticmethod
    def _read(r, max_bytes, strict=False):
        out, n = [], 0
        for chunk in r.iter_content(65536):
            n += len(chunk)
            if n > max_bytes:
                if strict:
                    raise RuntimeError("answer too large")
                break
            out.append(chunk)
        return b"".join(out)

    def json(self, method, path, params=None, body=None, headers=None, ok=(200,)):
        """(status, parsed JSON | None). Statuses outside `ok` (and 404 / 410, which the callers read) raise."""
        st, _, raw = self.request(method, path, params, body, headers)
        if st not in ok and st not in (404, 410):
            raise RuntimeError(f"HTTP {st}")
        try:
            return st, json.loads(raw) if raw else None
        except ValueError:
            if st in ok:
                raise RuntimeError("not JSON") from None
            return st, None


# ---------- 1. the list ----------
def parse_csv(body):
    """[(normalized domain, listed_since ts | None)] of `domain,listed_since` (header row skipped)."""
    out = []
    for row in csv.reader(io.StringIO(body.decode("utf-8", "replace"))):
        if not row or row[0].strip().lower() == "domain":
            continue
        d = dm.normalize(row[0])
        if d:
            out.append((d, _ts(row[1]) if len(row) > 1 and row[1].strip() else None))
    return out


def _first_seen(since, now, base_done):
    """first_seen of a new row: the real listing time when it is recent, else now once the source has a baseline, else NULL."""
    if since and since >= now - PD_FRESH_SEC:
        return min(since, now)
    return now if base_done else None


def apply_full(conn, entries, now, base_done):
    """Full list ({domain: since | None}) -> diff against what we have. The bit is added / cleared, rows are never deleted;
    a domain whose only bit this was becomes `listed=0`. More than half of our phishdestroy domains vanishing = broken list."""
    have = dict(conn.execute("SELECT domain,sources FROM domains").fetchall())
    mine = sum(1 for s in have.values() if s & BIT)
    drop = [d for d, s in have.items() if s & BIT and d not in entries]
    if mine and len(drop) > 0.5 * mine:
        raise RuntimeError(f"{len(drop)} domains would be delisted at once; list ignored")
    new = [(d, BIT, _first_seen(since, now, base_done), now) for d, since in entries.items() if d not in have]
    add = [(BIT, now, d) for d in entries if d in have and not have[d] & BIT]
    conn.executemany("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", new)
    conn.executemany("UPDATE domains SET sources=sources|?, listed=1, last_seen=? WHERE domain=?", add)
    conn.executemany("UPDATE domains SET sources=sources&?, listed=((sources&?)!=0), last_seen=? WHERE domain=?",
                     [(~BIT, ~BIT, now, d) for d in drop])
    return dict(listed=len(entries), new=sum(1 for x in new if x[2] is not None and base_done), baseline=sum(1 for x in new if x[2] is None),
                dated=sum(1 for x in new if x[2] is not None), added_source=len(add), delisted=len(drop))


def apply_delta(conn, added, removed, now):
    """Delta page -> bit added / cleared (same rules as apply_full). New rows are new in the list: first_seen = now."""
    n = dict(new=0, added_source=0, delisted=0)
    for d in added:
        r = conn.execute("SELECT sources FROM domains WHERE domain=?", (d,)).fetchone()
        if r is None:
            conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", (d, BIT, now, now))
            n["new"] += 1
        elif not r[0] & BIT:
            conn.execute("UPDATE domains SET sources=sources|?, listed=1, last_seen=? WHERE domain=?", (BIT, now, d))
            n["added_source"] += 1
    for d in removed:
        cur = conn.execute("UPDATE domains SET sources=sources&?, listed=((sources&?)!=0), last_seen=? WHERE domain=? AND (sources&?)!=0",
                           (~BIT, ~BIT, now, d, BIT))
        n["delisted"] += cur.rowcount
    return n


def _norm_list(xs):
    return [d for d in map(dm.normalize, xs or []) if d] if isinstance(xs, list) else []


def read_list(conn, api, now):
    """Full read (csv) or delta read of the primary list. Returns a counts dict."""
    k = "intel:phishdestroy:"
    base_done = meta_get(conn, k + "baseline") == "1"
    cursor = meta_get(conn, k + "cursor")
    if cursor and base_done:
        st = dict(mode="delta", pages=0, new=0, added_source=0, delisted=0)
        since = cursor
        for _ in range(DELTA_PAGES):
            code, j = api.json("GET", f"/v1/feed/{PD_LIST}/delta", params={"since": since})
            if code == 410:
                meta_set(conn, k + "cursor", "")
                conn.commit()
                return read_full(conn, api, now, base_done)
            if not isinstance(j, dict) or "until" not in j:
                raise RuntimeError("delta answer without `until`")
            r = apply_delta(conn, _norm_list(j.get("added")), _norm_list(j.get("removed")), now)
            for x in r:
                st[x] += r[x]
            st["pages"] += 1
            nxt = j.get("next_since") if j.get("truncated") else None
            meta_set(conn, k + "cursor", nxt or j["until"])       # progress is kept page by page: paging is lossless
            conn.commit()
            if not nxt:
                return st
            since = nxt
        st["stopped"] = "more pages next run"
        return st
    return read_full(conn, api, now, base_done)


def read_full(conn, api, now, base_done):
    k = "intel:phishdestroy:"
    st, h, body = api.request("GET", f"/v1/feed/{PD_LIST}.csv", max_bytes=PD_FEED_MAX_BYTES)
    if st != 200:
        raise RuntimeError(f"HTTP {st}")
    rows = parse_csv(body)
    if len(rows) < 1000:
        raise RuntimeError(f"list too small ({len(rows)})")
    entries = {}
    for d, since in rows:
        entries[d] = since if d not in entries else entries[d]
    res = apply_full(conn, entries, now, base_done)
    cur = None
    try:
        cur = parsedate_to_datetime(h.get("Last-Modified")).astimezone(timezone.utc)
    except (TypeError, ValueError):
        pass
    since_ts = int(cur.timestamp()) if cur else now - 3600
    meta_set(conn, k + "cursor", datetime.fromtimestamp(since_ts - 60, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    conn.commit()
    return dict(mode="full", **res)


def read_raw_fallback(conn, now):
    """API down: the raw GitHub list.txt (domains only). Full diff, no cursor (the API is tried again next time)."""
    st, _, body = dm._get(PD_RAW_LIST, timeout=(10, 30), max_bytes=PD_FEED_MAX_BYTES)
    if st != 200:
        raise RuntimeError(f"raw list HTTP {st}")
    entries = {d: None for d in map(dm.normalize, body.decode("utf-8", "replace").split()) if d}
    if len(entries) < 1000:
        raise RuntimeError(f"raw list too small ({len(entries)})")
    res = apply_full(conn, entries, now, meta_get(conn, "intel:phishdestroy:baseline") == "1")
    conn.commit()
    return dict(mode="raw", **res)


def list_pass(conn, api, now, st):
    if not intel.due(conn, "intel:phishdestroy", PD_FEED_SEC, now, ASK_AGAIN_SEC):
        return
    try:
        try:
            res = read_list(conn, api, now)
        except intel.Stop:
            raise
        except Exception as e:  # noqa: BLE001 - API down / answer broken: the raw list is the fallback
            conn.rollback()
            log.info("phishdestroy API list failed (%s), trying the raw list", redact(e))
            res = read_raw_fallback(conn, now)
            res["api_error"] = redact(e)[:120]
        st["list"] = res
        intel.mark(conn, SRC, now, "ok", ok=True, note=res.get("mode"))
    except intel.Stop:
        conn.rollback()
        raise
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        st["list"] = "failed"
        log.warning("phishdestroy list failed: %s", redact(e))
        intel.mark(conn, SRC, now, "failed", ok=False)


# ---------- 2. brand campaigns ----------
def brand_pass(conn, api, now, st):
    from . import brandwatch
    out = dict(brands=0, domains=0, new=0, labelled=0)
    for b in brandwatch.load_config():
        k = f"intel:phishdestroy:brand:{b['key']}"
        if now - int(meta_get(conn, k + ":at", "0") or 0) < PD_BRAND_SEC:
            continue
        rows, offset = [], 0
        for _ in range(PD_BRAND_MAX_PAGES):
            code, j = api.json("GET", "/v1/campaign", params={"brand": b["brand"], "limit": PD_BRAND_PAGE, "offset": offset})
            page = j.get("domains") if isinstance(j, dict) and isinstance(j.get("domains"), list) else []
            rows += [x for x in page if isinstance(x, dict)]
            offset += PD_BRAND_PAGE
            if len(page) < PD_BRAND_PAGE or code != 200:
                break
        out["brands"] += 1
        for x in rows:
            d = dm.normalize(x.get("domain"))
            if not d or intel.host_of(d) is None:
                continue
            out["domains"] += 1
            r = conn.execute("SELECT sources,listed FROM domains WHERE domain=?", (d,)).fetchone()
            det = _ts(x.get("detected_at"))
            if r is None:
                conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)",
                             (d, BIT, _first_seen(det, now, meta_get(conn, "intel:phishdestroy:baseline") == "1"), now))
                out["new"] += 1
            elif not r["sources"] & BIT or not r["listed"]:
                conn.execute("UPDATE domains SET sources=sources|?, listed=1, last_seen=? WHERE domain=?", (BIT, now, d))
            prev = conn.execute("SELECT decision FROM brand_hosts WHERE domain=? AND brand=?", (d, b["key"])).fetchone()
            if prev is None or prev["decision"] in ("evidence", "aged"):
                conn.execute("INSERT OR REPLACE INTO brand_hosts(domain,brand,decision,via,seen_at) VALUES(?,?,'listed','phishdestroy',?)",
                             (d, b["key"], now))
                out["labelled"] += 1
        meta_set(conn, k + ":at", now)
        conn.commit()
    if out["brands"]:
        st["brands"] = out


# ---------- 3. /v1/intel of our finds ----------
def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _s(v, n=120):
    return str(v)[:n] if v not in (None, "") else None


def pick_intel(conn, limit, now):
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d LEFT JOIN pd_intel i ON i.domain=d.domain WHERE d.listed=1 AND (d.sources & ?)!=0 "
        "AND (i.domain IS NULL OR i.checked_at<?) ORDER BY (i.domain IS NULL) DESC, (d.sources & ?)=0, i.checked_at, d.domain LIMIT ?",
        (dm.OURS_MASK, now - PD_INTEL_SEC, dm.RESEARCH_BIT, limit))]


def store_intel(conn, d, j, now):
    ok = isinstance(j, dict) and j.get("found") and isinstance(j.get("intel"), dict)
    if not ok:
        conn.execute("INSERT OR REPLACE INTO pd_intel(domain,checked_at,found) VALUES(?,?,0)", (d, now))
        return False
    i = j["intel"]
    c, rep, hs, lc, fp = (i.get(x) if isinstance(i.get(x), dict) else {} for x in ("classification", "reputation", "hosting", "lifecycle", "fingerprint"))
    conn.execute("INSERT OR REPLACE INTO pd_intel(domain,checked_at,found,brand,drainer,kit,scam,vt,vt_vendors,gsb,bl_hits,created,detected,status,favicon) "
                 "VALUES(?,?,1,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (d, now, _s(c.get("target_brand")), _s(c.get("drainer_type")), _s(c.get("kit_name")), _s(c.get("scam_type")),
                  _int(rep.get("vt_detections")), _int(rep.get("vt_vendors")), 1 if rep.get("gsb_flagged") else 0,
                  _int(rep.get("blocklist_count")), _s(lc.get("creation_date"), 10), _s(lc.get("detected_at"), 10),
                  _s(lc.get("site_status"), 16), _s(fp.get("favicon_hash"), 64)))
    return True


def intel_pass(conn, api, now, st):
    out = dict(picked=0, found=0, unknown=0, errors=0)
    for d in pick_intel(conn, PD_INTEL_PER_RUN, now):
        out["picked"] += 1
        try:
            code, j = api.json("GET", "/v1/intel", params={"domain": d})
        except intel.Stop:
            conn.commit()
            st["intel"] = out
            raise
        except Exception as e:  # noqa: BLE001
            out["errors"] += 1
            log.info("phishdestroy intel %s: %s", d, redact(e))
            continue
        out["found" if store_intel(conn, d, j, now) else "unknown"] += 1
    conn.commit()
    if out["picked"]:
        st["intel"] = out


# ---------- 4. same-actor pivot ----------
def pick_seeds(conn, limit, now):
    """Confirmed finds (research seeds first, then kit / brand pivot finds) not searched for PD_SIMILAR_SEC."""
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d LEFT JOIN pd_similar_seeds s ON s.domain=d.domain WHERE d.listed=1 AND (d.sources & ?)!=0 AND "
        "(s.domain IS NULL OR s.checked_at<?) ORDER BY (s.domain IS NOT NULL), (d.sources & ?)=0, s.checked_at, d.domain LIMIT ?",
        (dm.RESEARCH_BIT | dm.PIVOT_BIT, now - PD_SIMILAR_SEC, dm.RESEARCH_BIT, limit))]


def apply_similar(conn, seed, rows, now):
    """/v1/similar rows of one seed -> evidence rows, new domains (favicon / kit match only). Returns (seen, added)."""
    seen = added = 0
    for x in rows:
        if not isinstance(x, dict):
            continue
        d = dm.normalize(x.get("domain"))
        by = [str(m) for m in x.get("matched_by") or [] if isinstance(m, str)]
        if not d or d == seed or intel.host_of(d) is None or dm.shared_platform(d):
            continue
        seen += 1
        have = conn.execute("SELECT sources FROM domains WHERE domain=?", (d,)).fetchone()
        if have is None and any(m in ("favicon", "kit") for m in by) and added < PD_SIMILAR_LIMIT:
            det = _ts(x.get("detected_at"))
            conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", (d, dm.SIMILAR_BIT, min(det or now, now), now))
            added += 1
            have = (dm.SIMILAR_BIT,)
        if have is not None:
            conn.execute("INSERT OR IGNORE INTO domain_pivots(domain,via,value,seed_domain,uuid,seen_at) VALUES(?,'pd_similar',?,?,NULL,?)",
                         (d, ",".join(sorted(by))[:40], seed, now))
    return seen, added


def similar_pass(conn, api, now, st):
    out = dict(seeds=0, found=0, added=0, errors=0)
    for seed in pick_seeds(conn, PD_SIMILAR_PER_RUN, now):
        try:
            code, j = api.json("GET", "/v1/similar", params={"domain": seed, "limit": PD_SIMILAR_LIMIT})
        except intel.Stop:
            conn.commit()
            st["similar"] = out
            raise
        except Exception as e:  # noqa: BLE001
            out["errors"] += 1
            log.info("phishdestroy similar %s: %s", seed, redact(e))
            conn.execute("INSERT OR REPLACE INTO pd_similar_seeds(domain,checked_at,status) VALUES(?,?,'error')", (seed, now - PD_SIMILAR_SEC + 3600))
            continue
        out["seeds"] += 1
        if not isinstance(j, dict) or not j.get("found") or not isinstance(j.get("similar"), list):
            conn.execute("INSERT OR REPLACE INTO pd_similar_seeds(domain,checked_at,status,found,added) VALUES(?,?,'unknown',0,0)", (seed, now))
            continue
        seen, added = apply_similar(conn, seed, j["similar"], now)
        conn.execute("INSERT OR REPLACE INTO pd_similar_seeds(domain,checked_at,status,found,added) VALUES(?,?,'ok',?,?)", (seed, now, seen, added))
        out["found"] += seen
        out["added"] += added
    conn.commit()
    if out["seeds"] or out["errors"]:
        st["similar"] = out


# ---------- 5. bulk check of our finds ----------
def pick_check(conn, limit, now):
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d LEFT JOIN pd_check c ON c.domain=d.domain WHERE d.listed=1 AND (d.sources & ?)!=0 AND (d.sources & ?)=0 "
        "AND (c.domain IS NULL OR c.checked_at<?) ORDER BY (c.domain IS NOT NULL), c.checked_at, d.domain LIMIT ?",
        (dm.OURS_MASK, BIT, now - PD_CHECK_SEC, limit))]


def check_pass(conn, api, now, st):
    names = pick_check(conn, PD_CHECK_BATCH, now)
    if not names:
        return
    code, j = api.json("POST", "/v1/check/bulk", body={"domains": names})
    res = j.get("results") if isinstance(j, dict) and isinstance(j.get("results"), dict) else None
    if code != 200 or res is None:
        raise RuntimeError(f"bulk check answer unusable (HTTP {code})")
    n = 0
    for d in names:
        r = res.get(d)
        if not isinstance(r, dict):
            continue
        conn.execute("INSERT OR REPLACE INTO pd_check(domain,checked_at,threat,severity,listed_in,since) VALUES(?,?,?,?,?,?)",
                     (d, now, 1 if r.get("threat") is True else 0, _s(r.get("severity"), 16), _s(r.get("listed_in"), 24), _s(r.get("listed_since"), 10)))
        n += r.get("threat") is True
    conn.commit()
    st["check"] = dict(checked=len(names), listed=n)


# ---------- the pass ----------
def phishdestroy_pass(conn, now, deadline):
    """Counts dict (empty when nothing was due). Never raises."""
    st, secs = {}, {}
    api = Api(deadline)
    for name, fn in (("list", list_pass), ("brands", brand_pass), ("check", check_pass), ("intel", intel_pass), ("similar", similar_pass)):
        t0 = _clock()
        try:
            fn(conn, api, now, st)
        except intel.Stop as e:
            conn.rollback()
            st["stopped"] = str(e)
            break
        except Exception as e:  # noqa: BLE001
            conn.rollback()
            st[name + "_error"] = redact(e)[:120]
            log.warning("phishdestroy %s failed: %s", name, redact(e))
        finally:
            if _clock() - t0 >= 0.5:
                secs[name] = round(_clock() - t0, 1)
    if secs:
        st["secs"] = secs
    return st
