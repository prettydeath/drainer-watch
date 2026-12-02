"""Fresh urlscan captures of our live finds (URLSCAN_API_KEY only). urlscan.io visits the page; we never do.

Every run (inside domains.run, own time box, never raises):
1. poll: our pending submissions (older than URLSCAN_SUBMIT_WAIT_SEC) are read with GET /api/v1/result/<uuid>/ (404 until the
   scan is ready; given up after URLSCAN_SUBMIT_GIVEUP_SEC). A ready scan becomes the domain's newest scan in domain_scans
   (tries=0: the next urlscan pass reads its DOM text for address links) and is harvested at once (pivot.store_harvest: kit files,
   verdict, web3 flag, contacted hosts), so kit pivot, corroboration and Wayback all use it.
2. submit: alive domains (latest DNS answer ok) whose newest urlscan scan is older than URLSCAN_SUBMIT_STALE_SEC or missing, and
   that we did not submit within that time. Priority: found by us (kit pivot / brand favicon / PhishDestroy same-actor /
   registrant group / OTX passive DNS), then our research seeds, then feed domains that are corroborated (two feeds, a qualified
   kit file or an urlscan malicious verdict). POST /api/v1/scan/ with visibility `unlisted` and tag `drainer-watch`.
   Never: official brand domains, bare shared-hosting platforms, CDN / library hosts, research backend hosts.
Caps: URLSCAN_SUBMIT_PER_RUN, URLSCAN_SUBMIT_PER_DAY, and urlscan's unlisted day quota above URLSCAN_SUBMIT_RESERVE (cached
quota, domains.quota). A 429 stops the pass and its Retry-After is respected across runs.

Visibility (checked 2026-12-02): an unlisted scan is not in urlscan's public search, but its result page
https://urlscan.io/result/<uuid>/ is viewable without login (badge "Unlisted Scan"), so its link is published like any other."""
import logging

import requests

from . import domains as dm
from .constants import (PIVOT_RESULT_MAX_BYTES, URLSCAN_PACE_SEC, URLSCAN_SUBMIT_FEED_LOOKED_AT, URLSCAN_SUBMIT_GIVEUP_SEC,
                        URLSCAN_SUBMIT_PER_DAY, URLSCAN_SUBMIT_PER_RUN, URLSCAN_SUBMIT_POLLS_PER_RUN, URLSCAN_SUBMIT_RESERVE,
                        URLSCAN_SUBMIT_RETRIEVE_RESERVE, URLSCAN_SUBMIT_STALE_SEC, URLSCAN_SUBMIT_TAGS, URLSCAN_SUBMIT_VISIBILITY,
                        URLSCAN_SUBMIT_WAIT_SEC)
from .db import meta_get, meta_set
from .util import redact as _redact

log = logging.getLogger("drainerwatch.urlscan_submit")

SUBMIT_URL = f"{dm.URLSCAN}/api/v1/scan/"
FOUND_MASK = dm.PIVOT_BIT | dm.PDNS_BIT | dm.SIMILAR_BIT | dm.REGISTRANT_BIT      # found by us (not research seeds)
BACKOFF_KEY = "urlscan:submit_backoff"


class _Client(dm._Urlscan):
    """The budgeted urlscan client plus POST /api/v1/scan/ (paced; a 429 is never retried in the same run)."""

    def submit(self, domain):
        """(status, uuid or None, message, retry_after seconds or None)."""
        if self.deadline - dm._clock() < 3:
            raise dm._Stop("time box reached")
        if self.calls:
            dm._sleep(URLSCAN_PACE_SEC)
        self.calls += 1
        body = {"url": f"https://{domain}/", "visibility": URLSCAN_SUBMIT_VISIBILITY, "tags": list(URLSCAN_SUBMIT_TAGS)}
        r = requests.post(SUBMIT_URL, json=body, headers={"API-Key": self.key}, timeout=(5, 20))
        try:
            try:
                j = r.json()
            except ValueError:
                j = {}
            j = j if isinstance(j, dict) else {}
            ra = str(r.headers.get("Retry-After") or r.headers.get("X-Rate-Limit-Reset-After") or "")
            uuid = j.get("uuid") if r.status_code == 200 else None
            msg = str(j.get("message") or j.get("description") or "")[:200]
            return r.status_code, (uuid if dm.UUID_RE.fullmatch(uuid or "") else None), msg, (int(ra) if ra.isdigit() else None)
        finally:
            r.close()


def _official():
    from . import brandwatch                     # lazy: brandwatch imports domains / pivot
    try:
        return [o for b in brandwatch.load_config() for o in b["official"]]
    except Exception:  # noqa: BLE001 - no config: nothing to leave out beyond the other rules
        return []


def excluded(domain, official=()):
    """Never submitted: official brand domains (and their subdomains), CDN / library hosts, bare shared-hosting platforms."""
    from . import pivot
    return pivot.is_infra(domain) or any(domain == o or domain.endswith("." + o) for o in official)


def _rows(conn, now, where, args, limit):
    return conn.execute(
        "SELECT d.domain,d.sources FROM domains d JOIN domain_dns n ON n.domain=d.domain AND n.status='ok' "
        "LEFT JOIN domain_scans s ON s.domain=d.domain WHERE d.listed=1 AND d.first_seen IS NOT NULL AND "
        "(s.uuid IS NULL OR s.scanned_at IS NULL OR s.scanned_at<?) AND NOT EXISTS (SELECT 1 FROM urlscan_submits u WHERE "
        "u.domain=d.domain AND u.submitted_at>=?) AND NOT EXISTS (SELECT 1 FROM research_domains r WHERE r.domain=d.domain AND "
        f"r.role='backend') AND {where} ORDER BY d.first_seen DESC, d.domain LIMIT ?",
        (now - URLSCAN_SUBMIT_STALE_SEC, now - URLSCAN_SUBMIT_STALE_SEC, *args, limit)).fetchall()


def _corroborated(conn, names):
    """Feed domains with a second signal: listed by two feeds / intel sources, a qualified kit file, an urlscan malicious verdict."""
    out = set()
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        qs = ",".join("?" * len(part))
        out.update(r[0] for r in conn.execute(f"SELECT DISTINCT domain FROM scan_harvest WHERE malicious=1 AND domain IN ({qs})", part))
        out.update(r[0] for r in conn.execute(f"SELECT DISTINCT r.domain FROM scan_resources r JOIN kit_hashes k ON k.hash=r.hash AND "
                                              f"k.status='qualified' WHERE r.domain IN ({qs})", part))
    return out


def candidates(conn, now, limit):
    """[(domain, tier)] in priority order: 0 found by us, 1 research seed, 2 corroborated feed domain."""
    official = _official()
    out, seen = [], set()

    def take(rows, tier):
        for r in rows:
            if len(out) >= limit:
                return
            if r["domain"] not in seen and not excluded(r["domain"], official):
                seen.add(r["domain"])
                out.append((r["domain"], tier))
    take(_rows(conn, now, "(d.sources & ?)!=0", (FOUND_MASK,), limit * 4), 0)
    take(_rows(conn, now, "(d.sources & ?)!=0", (dm.RESEARCH_BIT,), limit * 4), 1)
    if len(out) < limit:
        feed = _rows(conn, now, "(d.sources & ?)!=0 AND (d.sources & ?)=0", (dm.FEED_MASK, FOUND_MASK | dm.RESEARCH_BIT),
                     URLSCAN_SUBMIT_FEED_LOOKED_AT)
        corr = _corroborated(conn, [r["domain"] for r in feed])
        take([r for r in feed if r["domain"] in corr or bin(r["sources"] & dm.FEED_MASK).count("1") >= 2], 2)
    return out


def _store_ready(conn, row, res, now):
    """A ready scan -> the domain's newest scan (domain_scans, tries=0 for the DOM read) + its harvest. Returns the scan dict."""
    from . import pivot
    scan = dm.parse_result(res)
    if not scan or scan["uuid"] != row["uuid"]:
        raise ValueError("result does not match the submission")
    conn.execute("INSERT OR REPLACE INTO domain_scans(domain,checked_at,tries,uuid,scanned_at,ip,asn,asnname,country,title,url,other_addrs) "
                 "VALUES(?,?,0,?,?,?,?,?,?,?,?,NULL)", (row["domain"], now, scan["uuid"], scan["scanned_at"], scan["ip"], scan["asn"],
                                                         scan["asnname"], scan["country"], scan["title"], scan["url"]))
    pivot.store_harvest(conn, scan["uuid"], row["domain"], now, "ok", 1, res)
    conn.execute("UPDATE urlscan_submits SET status='ready',checked_at=?,tries=tries+1,scanned_at=? WHERE id=?",
                 (now, scan["scanned_at"], row["id"]))
    return scan


def submitted_24h(conn, now):
    return conn.execute("SELECT COUNT(*) FROM urlscan_submits WHERE uuid IS NOT NULL AND submitted_at>=?", (now - 86400,)).fetchone()[0]


def submit_pass(conn, now, deadline, key=None):
    """Poll our pending submissions, then submit up to URLSCAN_SUBMIT_PER_RUN stale alive finds. Counts dict; never raises.
    The key goes to urlscan.io only and is scrubbed from every log line."""
    def redact(e):
        return _redact(e).replace(key, "***") if key else _redact(e)

    st = dict(polled=0, ready=0, gone=0, submitted=0, rejected=0, errors=0, stopped=None)
    if not key:
        st["note"] = "fresh urlscan captures need URLSCAN_API_KEY: skipped"
        return st
    try:
        us = _Client(deadline, key)
        pend = conn.execute("SELECT id,domain,uuid,submitted_at,tries FROM urlscan_submits WHERE status='pending' AND submitted_at<=? "
                            "ORDER BY submitted_at LIMIT ?", (now - URLSCAN_SUBMIT_WAIT_SEC, URLSCAN_SUBMIT_POLLS_PER_RUN)).fetchall()
        day_left = URLSCAN_SUBMIT_PER_DAY - conn.execute("SELECT COUNT(*) FROM urlscan_submits WHERE submitted_at>=?",
                                                         (now - 86400,)).fetchone()[0]
        backoff = int(meta_get(conn, BACKOFF_KEY, "0") or 0)
        todo = candidates(conn, now, min(URLSCAN_SUBMIT_PER_RUN, day_left)) if day_left > 0 and backoff <= now else []
        if not pend and not todo:
            if backoff > now:
                st["note"] = "urlscan asked us to wait"
            return st
        q = dm.quota(conn, us, now)
        if q is not None and "unlisted" not in q:        # cached before the unlisted count was kept: ask again
            meta_set(conn, "urlscan:quota", "{}")
            q = dm.quota(conn, us, now)
        if q is not None:
            st["quota"] = dict(unlisted_left=q.get("unlisted"), retrieve_left=q.get("retrieve"))
            if q["retrieve"] < URLSCAN_SUBMIT_RETRIEVE_RESERVE:
                pend = []
            room = max(0, (q.get("unlisted") or 0) - URLSCAN_SUBMIT_RESERVE)
            if room < len(todo):
                todo = todo[:room]
                st["note"] = "urlscan unlisted-scan day quota kept in reserve"
        for row in pend:
            try:
                code, res = us.result(row["uuid"], PIVOT_RESULT_MAX_BYTES)
                dm.quota_spent(conn, "retrieve")
                st["polled"] += 1
                if res is not None:
                    _store_ready(conn, row, res, now)
                    st["ready"] += 1
                elif code == 404 and now - row["submitted_at"] < URLSCAN_SUBMIT_GIVEUP_SEC:
                    conn.execute("UPDATE urlscan_submits SET checked_at=?,tries=tries+1 WHERE id=?", (now, row["id"]))
                else:
                    status = "gone" if code in (404, 410) else "error" if row["tries"] >= 2 or now - row["submitted_at"] >= URLSCAN_SUBMIT_GIVEUP_SEC else "pending"
                    conn.execute("UPDATE urlscan_submits SET status=?,checked_at=?,tries=tries+1,note=? WHERE id=?",
                                 (status, now, f"result HTTP {code}", row["id"]))
                    st["gone"] += status == "gone"
                    st["errors"] += status != "gone"
                conn.commit()
            except dm._Stop:
                raise
            except Exception as e:  # noqa: BLE001 - this scan only
                conn.rollback()
                st["errors"] += 1
                log.info("urlscan result %s: %s", row["domain"], redact(e))
        for d, tier in todo:
            code, uuid, msg, ra = us.submit(d)
            if code == 200 and uuid:
                conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status,tries,note) VALUES(?,?,?,'pending',0,?)",
                             (d, uuid, now, f"tier {tier}"))
                dm.quota_spent(conn, "unlisted")
                st["submitted"] += 1
            elif code == 429:
                meta_set(conn, BACKOFF_KEY, now + min(max(ra or 60, 1), 24 * 3600))
                conn.commit()
                st["stopped"] = f"rate limited (Retry-After {ra or 60} s)"
                break
            elif code in (401, 403):
                st["stopped"] = f"submit refused HTTP {code}"
                break
            elif code == 400:                       # urlscan will not scan it (blocked domain, DNS error, ...): not again for a week
                conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status,tries,note) VALUES(?,NULL,?,'rejected',1,?)",
                             (d, now, msg or "HTTP 400"))
                st["rejected"] += 1
            else:
                st["errors"] += 1
                log.info("urlscan submit %s: HTTP %s", d, code)
            conn.commit()
    except dm._Stop as e:
        st["stopped"] = str(e)
    except Exception as e:  # noqa: BLE001 - best effort
        conn.rollback()
        st["stopped"] = "failed"
        log.warning("urlscan submit pass failed: %s", redact(e))
    st["submitted_24h"] = submitted_24h(conn, now)
    return st


def fresh(conn, names):
    """{domain: uuid} of published rows whose newest scan is one we submitted."""
    out = {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT s.domain,s.uuid FROM domain_scans s JOIN urlscan_submits u ON u.uuid=s.uuid AND u.status='ready' "
                              f"WHERE s.domain IN ({','.join('?' * len(part))})", part):
            out[r[0]] = r[1]
    return out
