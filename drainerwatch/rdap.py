"""RDAP pass: registrar / registry status and registration date of the domains we publish (found by us, research seeds, newest
feed domains). A `clientHold` / `serverHold` (the registrar or registry pulled the domain out of the DNS) is good evidence that the
domain was abusive: the row stays and is marked `suspended`.

* https://rdap.org/domain/<d> redirects to the registry's own RDAP server (requests follows it; https only, size-capped).
* HTTP 429 from rdap.org stops the run; from a registry's own server it only defers that domain.
* Cadence: once per domain per RDAP_RECHECK_SEC (a failed lookup again after RDAP_ERROR_RETRY_SEC, RDAP_MAX_TRIES in a row),
  at most RDAP_PER_RUN domains and RDAP_TIME_BOX seconds per run, RDAP_PACE_SEC between lookups; 
* RDAP knows registrable domains only: a hostname (`api.amlbotpro.org`) is looked up as its apex (eTLD+1, Public Suffix List, ICANN
  section), once per run per apex, and every listed host of that apex gets the apex's answer. Hosts under a shared platform
  (PSL private section: pages.dev, vercel.app ... or constants.SHARED_HOSTS) are not looked up: the registry data would be the
  platform's. A "not found" for a host that still resolves in DNS is not a state (a live domain is registered): it is an error and
  is retried (RDAP_MAX_TRIES), the usual cause is a wrong apex or a registry hiccup.
* Only the status list and the registration date are stored: no registrant data. The phishing site is never contacted.
Never raises."""
import json
import logging
import re
import time
from datetime import datetime, timezone

import requests
from urllib.parse import urlparse

from . import domains as dm
try:                            # a dependency (pyproject); without it the apex is the last two labels (+ a few known 2-level suffixes)
    from publicsuffixlist import PublicSuffixList
    _PSL_ALL, _PSL_ICANN = PublicSuffixList(), PublicSuffixList(only_icann=True)
except Exception:  # noqa: BLE001
    _PSL_ALL = _PSL_ICANN = None
from .constants import (MAX_DOMAINS_PUBLISHED, RDAP_ERROR_RETRY_SEC, RDAP_HOLD, RDAP_MAX_BYTES, RDAP_MAX_TRIES, RDAP_PACE_SEC, RDAP_PER_RUN,
                        RDAP_RECHECK_SEC, RDAP_URL, SHARED_HOSTS)
from .util import redact

log = logging.getLogger("drainerwatch.rdap")
_clock = time.monotonic         # tests replace these two
_sleep = time.sleep
_http = requests.get


def norm_status(s):
    """'client hold' / 'clientHold' -> 'clienthold'."""
    return re.sub(r"[^a-z]", "", str(s).lower())


def is_hold(statuses):
    """The registrar / registry took the domain out of the DNS: clientHold / serverHold only. Server locks
    (server*Prohibited) are also set on protected legitimate domains, so they never count."""
    return bool({norm_status(s) for s in statuses or []} & RDAP_HOLD)


def parse(j):
    """RDAP domain object -> (statuses list, registration timestamp or None)."""
    if not isinstance(j, dict):
        return [], None
    sts = [str(s)[:40] for s in (j.get("status") or []) if isinstance(s, str)][:20]
    reg = None
    for ev in j.get("events") or []:
        if isinstance(ev, dict) and str(ev.get("eventAction")).lower() == "registration":
            try:
                t = datetime.fromisoformat(str(ev.get("eventDate")).replace("Z", "+00:00"))
                reg = int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())
            except ValueError:
                continue
            break
    return sts, reg


_FALLBACK_2LD = frozenset({"co.uk", "org.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "com.cn", "com.tr", "com.ua", "co.jp",
                           "co.in", "com.mx", "com.ar", "co.id", "com.sg", "com.hk", "com.tw", "co.kr"})


def apex(host):
    """(registrable domain, shared). `shared`: the host is a subdomain of a free-hosting platform (PSL private suffix / SHARED_HOSTS),
    its RDAP record would be the platform's. apex None: the host is itself a public suffix / has no registrable part."""
    h = str(host).strip().lower().rstrip(".")
    if any(h == p or h.endswith("." + p) for p in SHARED_HOSTS):
        return None, True
    if _PSL_ALL is not None:
        a = _PSL_ICANN.privatesuffix(h)
        if a is None:
            return None, False
        suf_all, suf_icann = _PSL_ALL.publicsuffix(h), _PSL_ICANN.publicsuffix(h)
        return a, bool(suf_all and suf_icann and suf_all != suf_icann)      # longer private suffix (x.pages.dev): shared platform
    labels = h.split(".")
    n = 3 if len(labels) > 2 and ".".join(labels[-2:]) in _FALLBACK_2LD else 2
    return (".".join(labels[-n:]) if len(labels) >= n else None), False


def lookup(domain, deadline):
    """(status ok|notfound|unsupported|error, statuses, registered). Raises dm._Stop on HTTP 429 / the time box."""
    left = deadline - _clock()
    if left < 2:
        raise dm._Stop("time box reached")
    r = _http(RDAP_URL + domain, headers={"Accept": "application/rdap+json, application/json"}, timeout=(5, min(15, left)), stream=True,
              allow_redirects=True)
    try:
        if r.status_code == 429:
            if urlparse(str(r.url)).hostname == "rdap.org":      # the redirector itself: stop the run
                raise dm._Stop("rdap rate limited")
            return "error", [], None                              # one registry's limit: this domain is tried again later, the run goes on
        if r.status_code == 404:
            return "notfound", [], None
        if r.status_code in (400, 501):        # no RDAP server for this TLD
            return "unsupported", [], None
        if r.status_code != 200 or not str(r.url).startswith("https://"):
            return "error", [], None
        body, n = [], 0
        for chunk in r.iter_content(65536):
            n += len(chunk)
            if n > RDAP_MAX_BYTES:
                return "error", [], None
            body.append(chunk)
        sts, reg = parse(json.loads(b"".join(body)))
        return "ok", sts, reg
    finally:
        r.close()


def pick(conn, limit, now):
    """Domains due for a lookup: found by us (kit pivot, research, ...) first, then the newest feed domains (the published
    window); never-checked before stale ones, newest first."""
    ours = dm.OURS_MASK
    cut = conn.execute("SELECT first_seen FROM domains WHERE listed=1 AND first_seen IS NOT NULL AND (sources & ?)!=0 AND (sources & ?)=0 "
                       "ORDER BY first_seen DESC LIMIT 1 OFFSET ?", (dm.FEED_MASK, ours, MAX_DOMAINS_PUBLISHED - 1)).fetchone()
    q = ("SELECT d.domain FROM domains d LEFT JOIN domain_rdap r ON r.domain=d.domain WHERE d.listed=1 AND d.first_seen IS NOT NULL AND "
         "(d.sources & ?)!=0 AND (r.domain IS NULL OR (r.status IN ('ok','notfound','unsupported') AND r.checked_at<?) OR "
         "(r.status='error' AND r.tries<? AND r.checked_at<?)) AND (? OR (d.sources & ?)!=0 OR d.first_seen>=?) "
         "ORDER BY (d.sources & ?)=0, (r.domain IS NOT NULL), d.first_seen DESC, d.domain LIMIT ?")
    return [x[0] for x in conn.execute(q, (dm.FEED_MASK | ours, now - RDAP_RECHECK_SEC, RDAP_MAX_TRIES, now - RDAP_ERROR_RETRY_SEC,
                                           0 if cut else 1, ours, cut[0] if cut else 0, ours, limit))]


def store(conn, domain, now, status, statuses, registered):
    prev = conn.execute("SELECT tries FROM domain_rdap WHERE domain=?", (domain,)).fetchone()
    tries = ((prev[0] + 1) if prev else 1) if status == "error" else 1
    conn.execute("INSERT OR REPLACE INTO domain_rdap(domain,checked_at,status,statuses,registered,tries) VALUES(?,?,?,?,?,?)",
                 (domain, now, status, json.dumps(statuses) if statuses else None, registered, tries))


def dns_ok(conn, domain):
    r = conn.execute("SELECT status FROM domain_dns WHERE domain=?", (domain,)).fetchone()
    return bool(r and r[0] == "ok")


def rdap_pass(conn, now, deadline, limit=RDAP_PER_RUN):
    """Look up the due domains (`limit` network lookups; shared-platform hosts cost none). Counts dict; never raises."""
    st = dict(picked=0, ok=0, notfound=0, held=0, errors=0, shared=0, stopped=None)
    cache = {}                                  # apex -> (status, statuses, registered) of this run
    net = 0
    try:
        for _ in range(5):                      # shared hosts are stored without a request: pick again for the rest of the limit
            todo = pick(conn, limit - net, now) if net < limit else []
            st["picked"] += len(todo)
            if not todo:
                break
            for d in todo:
                ap, shared = apex(d)
                if shared or not ap:
                    store(conn, d, now, "unsupported", [], None)           # not a registrable domain of its own: nothing to ask
                    st["shared"] += 1
                    continue
                if ap not in cache:
                    if net:
                        _sleep(RDAP_PACE_SEC)
                    try:
                        cache[ap] = lookup(ap, deadline)
                    except dm._Stop as e:
                        st["stopped"] = str(e)
                        break
                    except Exception as e:  # noqa: BLE001 - this domain only
                        cache[ap] = ("error", [], None)
                        log.info("rdap %s: %s", ap, redact(e))
                    net += 1
                status, sts, reg = cache[ap]
                if status == "notfound" and dns_ok(conn, d):
                    status = "error"                                       # resolves, so it is registered: our lookup is wrong, retry later
                store(conn, d, now, status, sts, reg)
                conn.commit()
                if status == "error":
                    st["errors"] += 1
                else:
                    st["ok" if status == "ok" else "notfound"] += 1
                    st["held"] += is_hold(sts)
            if st["stopped"]:
                break
        conn.commit()
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        st["stopped"] = "failed"
        log.warning("rdap pass failed: %s", redact(e))
    return st


def row_info(conn, names):
    """{domain: {statuses, registered, checked_at}} for the published rows (looked-up ones only)."""
    out = {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT domain,status,statuses,registered,checked_at FROM domain_rdap WHERE domain IN ({','.join('?' * len(part))})", part):
            try:
                sts = json.loads(r["statuses"] or "[]")
            except ValueError:
                sts = []
            out[r["domain"]] = dict(status=r["status"], statuses=sts, registered=r["registered"], checked_at=r["checked_at"])
    return out
