"""Kit pivot: more phishing domains from the kit files of known ones, and clusters by kit file / WalletConnect projectId.

Needs URLSCAN_API_KEY (skipped with a note without it). Only urlscan.io APIs are called; a phishing site is never contacted.
1. Harvest: the result JSON of a domain's urlscan scan (once per scan uuid) lists the files the page loaded with their sha256.
   JS / HTML / wasm / JSON files are stored; request URLs give WalletConnect projectIds (`projectId=<32 hex>`).
2. Candidates: per scan up to PIVOT_HASHES_PER_SCAN files of at least PIVOT_MIN_SIZE bytes, JS / HTML / wasm, not served by a
   library / CDN / analytics / wallet-SDK host (PIVOT_CDN_HOSTS) and not Cloudflare's /cdn-cgi/.
3. Qualification: `hash:<sha256>` search. A kit file has at most PIVOT_MAX_TOTAL hits, at least PIVOT_MIN_LISTED blocklisted
   result domains and a blocklisted share of at least PIVOT_MIN_LISTED_SHARE; else it is rejected for good (framework chunks,
   challenge scripts and cloned legit bundles have thousands of hits or almost no blocklisted domains). A file seen on fewer
   than two domains is searched once more later. Qualified files are searched again every PIVOT_RESEARCH_SEC.
4. Every result domain of a kit file that we do not have yet is added with the `urlscan_pivot` source bit (not a feed: the feed
   diff never sets, clears or delists it), first_seen = its oldest urlscan scan in the results; its newest scan is stored so the
   urlscan pass reads only its DOM text (no search). A domain whose registered domain is older than PIVOT_MAX_APEX_AGE_DAYS is
   never added (an old site serving the file is legit or hacked). Domains we have get the evidence row only.
5. Bodies of qualified kit files (/responses/<sha256>/) are read as text, size-capped, never executed or written to disk, for a
   projectId.
Budget: own time box, per-run caps, a day cap spread over the UTC day, and a reserve of urlscan's own daily quota
(GET /user/quotas/). Never raises."""
import ipaddress
import json
import logging
import math
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import clnames
from . import domains as dm
from .constants import (PIVOT_BODIES_PER_RUN, PIVOT_BODY_MAX_BYTES, PIVOT_CDN_HOSTS, PIVOT_HARVEST_PER_RUN, PIVOT_HASHES_PER_SCAN,
                        PIVOT_MAX_APEX_AGE_DAYS, PIVOT_MAX_NEW_PER_HASH, PIVOT_MAX_TOTAL, PIVOT_MIN_LISTED, PIVOT_MIN_LISTED_SHARE,
                        PIVOT_MIN_SIZE, PIVOT_RESEARCH_SEC, PIVOT_RESEARCH_SIZE, PIVOT_RESULT_MAX_BYTES, PIVOT_RETRIEVE_DAY_RESERVE,
                        PIVOT_SEARCH_DAY_RESERVE, PIVOT_SEARCH_MAX_BYTES, PIVOT_SEARCH_SIZE, PIVOT_SEARCHES_PER_DAY,
                        PIVOT_SEARCHES_PER_RUN, PIVOT_SINGLE_RETRY_SEC, SHARED_HOSTS, WEB3_HOSTS)
from .db import meta_get, meta_set
from .util import iso, redact as _redact

log = logging.getLogger("drainerwatch.pivot")

KEEP_MIME = ("javascript", "ecmascript", "html", "wasm", "json")      # stored resources (images, fonts, CSS are not)
CAND_MIME = ("javascript", "ecmascript", "html", "wasm")              # candidate kit files
ERROR_RETRY_SEC = 24 * 3600
MAX_PENDING_LOOKED_AT = 2000
MAX_PATH = 300                 # stored file path (URL path only: never the host or the query)


def _host_in(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


def is_infra(host):
    """Library / CDN / analytics / wallet-SDK host, urlscan itself, or a bare shared-hosting platform domain."""
    host = (host or "").lower()
    return _host_in(host, PIVOT_CDN_HOSTS) or host in SHARED_HOSTS


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def parse_resources(res, domain):
    """Result JSON -> ([resource dicts: hash, url_host, same_origin, size, mime, candidate], [projectIds from request URLs]).
    One entry per sha256 (its first request); `candidate` is set on at most PIVOT_HASHES_PER_SCAN files."""
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    page_dom = dm.normalize((res.get("page") or {}).get("domain")) or domain
    out, urls = {}, []
    for q in data.get("requests") or []:
        if not isinstance(q, dict):
            continue
        rq = (q.get("request") or {}).get("request") or {}
        url = str(rq.get("url") or "")
        urls.append(url)
        rs = q.get("response") or {}
        h = str(rs.get("hash") or "").lower()
        if not url.startswith(("http://", "https://")) or not dm.SHA_RE.fullmatch(h) or h in out:
            continue
        mime = str((rs.get("response") or {}).get("mimeType") or "").lower()[:80]
        if not any(t in mime for t in KEEP_MIME):
            continue
        u = urlparse(url)
        host = (u.hostname or "").lower()
        same = host.removeprefix("www.") == page_dom or host.endswith("." + page_dom)
        size = _int(rs.get("size"))
        cand = (any(t in mime for t in CAND_MIME) and size >= PIVOT_MIN_SIZE and not is_infra(host)
                and not u.path.startswith("/cdn-cgi/"))
        out[h] = dict(hash=h, url_host=host[:253], same_origin=int(same), size=size, mime=mime, candidate=cand,
                      path=(u.path or "/")[:MAX_PATH])
    keep = sorted((r for r in out.values() if r["candidate"]), key=lambda r: ("html" in r["mime"], -r["size"], r["hash"]))
    keep = {r["hash"] for r in keep[:PIVOT_HASHES_PER_SCAN]}
    for r in out.values():
        r["candidate"] = int(r["hash"] in keep)
    lists = res.get("lists") if isinstance(res.get("lists"), dict) else {}
    pids = set()
    for url in urls + [str(u) for u in (lists.get("urls") or [])]:
        pids.update(dm.extract_project_ids(url, url=True))
    return list(out.values()), sorted(pids)


def _third_party(host, page_dom):
    return bool(host) and not (host.removeprefix("www.") == page_dom or host.endswith("." + page_dom)) and not is_infra(host)


def contacted_hosts(res, domain):
    """Sorted third-party hosts a scanned page contacted (request URLs + urlscan's domain list): not the page's own host,
    not a library / CDN / analytics / wallet-SDK host. Often the drainer's backend; sometimes the impersonated brand's site."""
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    page_dom = dm.normalize((res.get("page") or {}).get("domain")) or domain
    out = set()
    for q in data.get("requests") or []:
        if not isinstance(q, dict):
            continue
        url = str(((q.get("request") or {}).get("request") or {}).get("url") or "")
        if url.startswith(("http://", "https://", "ws://", "wss://")):
            out.add((urlparse(url).hostname or "").lower())
    lists = res.get("lists") if isinstance(res.get("lists"), dict) else {}
    out.update(str(x).lower() for x in (lists.get("domains") or []) if isinstance(x, str))
    return sorted(h[:253] for h in out if _third_party(h, page_dom))


def verdict(res):
    """(malicious 0|1, score int|None, web3 0|1) of a result JSON: urlscan's overall verdict and whether the page requested a
    wallet-connect host. Costs nothing: the result is read anyway."""
    ov = ((res.get("verdicts") or {}).get("overall") or {}) if isinstance(res.get("verdicts"), dict) else {}
    sc = ov.get("score")
    hosts = set(contacted_hosts_all(res))
    web3 = any(h == w or h.endswith("." + w) for h in hosts for w in WEB3_HOSTS)
    return int(bool(ov.get("malicious"))), (sc if isinstance(sc, int) and not isinstance(sc, bool) else None), int(web3)


def contacted_hosts_all(res):
    """Every host a scan requested (request URLs + urlscan's domain list), library hosts included."""
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    out = set()
    for q in data.get("requests") or []:
        if isinstance(q, dict):
            url = str(((q.get("request") or {}).get("request") or {}).get("url") or "")
            if url.startswith(("http://", "https://", "ws://", "wss://")):
                out.add((urlparse(url).hostname or "").lower())
    lists = res.get("lists") if isinstance(res.get("lists"), dict) else {}
    out.update(str(x).lower() for x in (lists.get("domains") or []) if isinstance(x, str))
    return sorted(h for h in out if h)


def _add_hosts(conn, uuid, domain, hosts, hashes, ts):
    """scan_hosts rows for one scan; each host new for the scan adds one page to kit_hosts of every kit file of that scan."""
    for host in hosts:
        if conn.execute("INSERT OR IGNORE INTO scan_hosts(uuid,domain,host,scanned_at) VALUES(?,?,?,?)", (uuid, domain, host, ts)).rowcount:
            for sha in hashes:
                conn.execute("INSERT INTO kit_hosts(hash,host,pages,first_seen,last_seen) VALUES(?,?,1,?,?) ON CONFLICT(hash,host) DO UPDATE "
                             "SET pages=pages+1,first_seen=MIN(COALESCE(first_seen,excluded.first_seen),COALESCE(excluded.first_seen,first_seen)),"
                             "last_seen=MAX(COALESCE(last_seen,excluded.last_seen),COALESCE(excluded.last_seen,last_seen))", (sha, host, ts, ts))


def _seen_kit(conn, sha, ts, path=None):
    """Widen a kit file's first / last urlscan scan time; keep the first file path seen."""
    conn.execute("UPDATE kit_hashes SET path=COALESCE(path,?),first_seen=MIN(COALESCE(first_seen,?),COALESCE(?,first_seen)),"
                 "last_seen=MAX(COALESCE(last_seen,?),COALESCE(?,last_seen)) WHERE hash=?", (path, ts, ts, ts, ts, sha))


def store_harvest(conn, uuid, domain, now, status, tries, res=None):
    """Write one harvested scan. Returns (resources stored, projectIds stored)."""
    nres = npid = 0
    ts = None
    if res is not None:
        ts = _ts((res.get("task") or {}).get("time"))
        rows, pids = parse_resources(res, domain)
        for r in rows:
            conn.execute("INSERT OR IGNORE INTO scan_resources(uuid,domain,hash,url_host,same_origin,size,mime,candidate,path) "
                         "VALUES(?,?,?,?,?,?,?,?,?)", (uuid, domain, r["hash"], r["url_host"], r["same_origin"], r["size"], r["mime"],
                                                       r["candidate"], r["path"]))
            if r["candidate"]:
                conn.execute("INSERT OR IGNORE INTO kit_hashes(hash,status,first_domain,size,mime,added_at) VALUES(?,'pending',?,?,?,?)",
                             (r["hash"], domain, r["size"], r["mime"], now))
        hs = [r["hash"] for r in rows]
        kits = set()                                # candidates of this scan and files already known as kit files
        for i in range(0, len(hs), 400):
            part = hs[i:i + 400]
            kits.update(x[0] for x in conn.execute(f"SELECT hash FROM kit_hashes WHERE hash IN ({','.join('?' * len(part))})", part))
        for r in rows:
            if r["hash"] in kits:
                _seen_kit(conn, r["hash"], ts or now, r["path"])
        _add_hosts(conn, uuid, domain, contacted_hosts(res, domain), sorted(kits), ts or now)
        nres = len(rows)
        npid = dm.store_project_ids(conn, domain, pids, "url", now)
    mal, vsc, web3 = verdict(res) if res is not None else (None, None, None)
    conn.execute("INSERT OR REPLACE INTO scan_harvest(uuid,domain,harvested_at,tries,status,resources,scanned_at,malicious,vscore,web3) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?)", (uuid, domain, now, tries, status, nres if res is not None else None, ts, mal, vsc, web3))
    return nres, npid


def backfill_hosts(conn):
    """Once per database (meta `pivot:hosts_v1`): scan_hosts / kit_hosts from scan_resources stored before those tables existed
    (only the hosts of the stored JS / HTML / wasm / JSON files are known for those scans)."""
    if meta_get(conn, "pivot:hosts_v1"):
        return 0
    n = 0
    by_uuid = {}
    for r in conn.execute("SELECT r.uuid,r.domain,r.hash,r.url_host,r.same_origin,h.scanned_at,h.harvested_at FROM scan_resources r "
                          "LEFT JOIN scan_harvest h ON h.uuid=r.uuid ORDER BY r.uuid"):
        e = by_uuid.setdefault(r["uuid"], dict(domain=r["domain"], hosts=set(), hashes=set(), ts=r["scanned_at"] or r["harvested_at"]))
        e["hashes"].add(r["hash"])
        if not r["same_origin"] and _third_party((r["url_host"] or "").lower(), r["domain"]):
            e["hosts"].add(r["url_host"].lower())
    for uuid, e in by_uuid.items():
        if not e["hosts"]:
            continue
        hs = sorted(e["hashes"])
        kits = {x[0] for x in conn.execute(f"SELECT hash FROM kit_hashes WHERE hash IN ({','.join('?' * len(hs))})", hs)}
        _add_hosts(conn, uuid, e["domain"], sorted(e["hosts"]), sorted(kits), e["ts"])
        n += 1
    meta_set(conn, "pivot:hosts_v1", 1)
    conn.commit()
    return n


def pick_harvest(conn, limit, now):
    """Scans of listed non-baseline domains not harvested yet (our research seeds first - their kit files are the best seeds -, then
    blocklisted ones, then newest); a failed one after a day."""
    return conn.execute(
        "SELECT s.domain,s.uuid,COALESCE(h.tries,0) tries FROM domain_scans s JOIN domains d ON d.domain=s.domain "
        "LEFT JOIN scan_harvest h ON h.uuid=s.uuid WHERE s.uuid IS NOT NULL AND d.listed=1 AND d.first_seen IS NOT NULL AND "
        "(h.uuid IS NULL OR (h.status='error' AND h.tries<2 AND h.harvested_at<?)) "
        "ORDER BY (d.sources & ?)=0, (d.sources & ?)=0, d.first_seen DESC, d.domain LIMIT ?",
        (now - ERROR_RETRY_SEC, dm.RESEARCH_BIT, dm.FEED_MASK, limit)).fetchall()


def pick_search(conn, limit, now):
    """[(hash, research?)]: pending files first - one per scan before any scan gets a second, files shared by more of our
    domains first, then newer and larger -, then due re-searches (qualified after a day, single ones once after 3 days)."""
    pend = conn.execute("SELECT hash,size,added_at FROM kit_hashes WHERE status='pending' ORDER BY added_at DESC, hash LIMIT ?",
                        (MAX_PENDING_LOOKED_AT,)).fetchall()
    out = []
    if pend:
        hs = [r["hash"] for r in pend]
        uuids, shared = {}, {}
        for i in range(0, len(hs), 400):
            part = hs[i:i + 400]
            for r in conn.execute(f"SELECT hash,uuid,domain FROM scan_resources WHERE hash IN ({','.join('?' * len(part))})", part):
                uuids.setdefault(r["hash"], set()).add(r["uuid"])
                shared.setdefault(r["hash"], set()).add(r["domain"])
        done = {}                                   # uuid -> files of that scan already searched
        for r in conn.execute("SELECT r.uuid,COUNT(*) n FROM scan_resources r JOIN kit_hashes k ON k.hash=r.hash AND k.status!='pending' "
                              "WHERE r.candidate=1 GROUP BY r.uuid"):
            done[r["uuid"]] = r["n"]
        key = lambda r: (min((done.get(u, 0) for u in uuids.get(r["hash"], ())), default=0),       # noqa: E731
                         -len(shared.get(r["hash"], ())), -(r["added_at"] or 0), -(r["size"] or 0), r["hash"])
        out = [(r["hash"], False) for r in sorted(pend, key=key)[:limit]]
    if len(out) < limit:
        out += [(r[0], True) for r in conn.execute(
            "SELECT hash FROM kit_hashes WHERE (status='qualified' AND searched_at<?) OR (status='single' AND tries<2 AND searched_at<?) "
            "ORDER BY searched_at, hash LIMIT ?", (now - PIVOT_RESEARCH_SEC, now - PIVOT_SINGLE_RETRY_SEC, limit - len(out)))]
    return out


def _ts(s):
    try:
        return int(datetime.fromisoformat(str(s).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


def result_domains(results):
    """{domain: {first, newest result, apex_age}} of a hash search (newest first), infrastructure and IPs left out."""
    out = {}
    for res in results:
        page, task = res.get("page") or {}, res.get("task") or {}
        d = dm.normalize(page.get("domain"))
        if not d or _is_ip(d) or is_infra(d):
            continue
        ts = _ts(task.get("time"))
        e = out.get(d)
        if e is None:
            age = page.get("apexDomainAgeDays")
            out[d] = dict(first=ts, newest=res, apex_age=age if isinstance(age, int) else None)
        elif ts and (e["first"] is None or ts < e["first"]):
            e["first"] = ts
    return out


def _aged(d, e):
    """Registered domain older than PIVOT_MAX_APEX_AGE_DAYS (subdomains of a shared hosting platform never count)."""
    return e["apex_age"] is not None and e["apex_age"] > PIVOT_MAX_APEX_AGE_DAYS and not dm.shared_platform(d)


def apply_search(conn, sha, total, results, now, research):
    """Qualify a searched file and add / attach its domains. Returns dict(status, discovered, evidence)."""
    k = conn.execute("SELECT status,first_domain,tries FROM kit_hashes WHERE hash=?", (sha,)).fetchone()
    seed, tries = (k["first_domain"], k["tries"]) if k else (None, 0)
    doms = result_domains(results)
    have = {}
    names = list(doms)
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT domain,sources,listed FROM domains WHERE domain IN ({','.join('?' * len(part))})", part):
            have[r["domain"]] = r
    listed = sum(1 for d in doms if d in have and have[d]["sources"] & dm.FEED_MASK and have[d]["listed"])
    aged = sum(1 for d, e in doms.items() if _aged(d, e))
    distinct = len(doms)
    if research and k and k["status"] == "qualified":
        status, reason = ("rejected", "common") if total > PIVOT_MAX_TOTAL else ("qualified", None)
    elif total > PIVOT_MAX_TOTAL:
        status, reason = "rejected", "common"
    elif distinct < 2:
        status, reason = "single", None
    elif listed >= PIVOT_MIN_LISTED and listed / distinct >= PIVOT_MIN_LISTED_SHARE:
        status, reason = "qualified", None
    else:
        status, reason = "rejected", "few listed"
    out = dict(status=status, discovered=0, evidence=0)
    if status == "qualified":
        for d in sorted(doms, key=lambda x: -(doms[x]["first"] or 0)):
            e = doms[d]
            scan = dm.parse_result(e["newest"])
            if d not in have:
                if _aged(d, e) or out["discovered"] >= PIVOT_MAX_NEW_PER_HASH:
                    continue
                conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)",
                             (d, dm.PIVOT_BIT, min(e["first"] or now, now), now))
                out["discovered"] += 1
            if scan and not conn.execute("SELECT 1 FROM domain_scans WHERE domain=?", (d,)).fetchone():
                conn.execute("INSERT INTO domain_scans(domain,checked_at,tries,uuid,scanned_at,ip,asn,asnname,country,title,url) "
                             "VALUES(?,?,0,?,?,?,?,?,?,?,?)", (d, now, scan["uuid"], scan["scanned_at"], scan["ip"], scan["asn"],
                                                              scan["asnname"], scan["country"], scan["title"], scan["url"]))
            cur = conn.execute("INSERT OR IGNORE INTO domain_pivots(domain,via,value,seed_domain,uuid,seen_at) VALUES(?,'kit_hash',?,?,?,?)",
                               (d, sha, seed, scan["uuid"] if scan else None, now))
            out["evidence"] += cur.rowcount
    conn.execute("UPDATE kit_hashes SET status=?,reason=?,total=?,distinct_n=?,listed=?,aged=?,searched_at=?,tries=? WHERE hash=?",
                 (status, reason, total, distinct, listed, aged, now, tries + 1, sha))
    times = [t for t in (_ts((r.get("task") or {}).get("time")) for r in results) if t]
    if times:
        _seen_kit(conn, sha, min(times))
        _seen_kit(conn, sha, max(times))
    return out


def pick_bodies(conn, limit=PIVOT_BODIES_PER_RUN):
    """Qualified JS / HTML kit files whose body was not read yet (newest search first)."""
    return conn.execute("SELECT hash FROM kit_hashes WHERE status='qualified' AND body_checked_at IS NULL AND size<=? AND "
                        "(mime LIKE '%javascript%' OR mime LIKE '%ecmascript%' OR mime LIKE '%html%') ORDER BY searched_at DESC, hash LIMIT ?",
                        (PIVOT_BODY_MAX_BYTES, limit)).fetchall()


def _day_budget(conn, now):
    """Searches the pivot may still make today: the day cap spread over the UTC day."""
    day = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
    if meta_get(conn, "pivot:day") != day:
        meta_set(conn, "pivot:day", day)
        meta_set(conn, "pivot:searches", 0)
    used = int(meta_get(conn, "pivot:searches", "0") or 0)
    allow = math.ceil(PIVOT_SEARCHES_PER_DAY * min(1.0, (now % 86400 + 3600) / 86400))
    return max(0, allow - used)


def _count_search(conn):
    meta_set(conn, "pivot:searches", int(meta_get(conn, "pivot:searches", "0") or 0) + 1)


def pivot_pass(conn, now, deadline, key=None):
    """Harvest, search, qualify, add, read kit bodies. Counts dict; never raises. The key goes to urlscan.io only (the
    client's host check) and is scrubbed from every log line."""
    def redact(e):                                  # shadows util.redact here: also hide the key itself
        return _redact(e).replace(key, "***") if key else _redact(e)

    st = dict(harvested=0, resources=0, hashes_searched=0, qualified=0, rejected=0, single=0, discovered=0, evidence=0,
              project_ids=0, bodies=0, errors=0, stopped=None)
    try:
        backfill_hosts(conn)
    except Exception as e:  # noqa: BLE001 - best effort, retried next run
        conn.rollback()
        log.warning("pivot host backfill failed: %s", redact(e))
    if not key:
        st["note"] = "kit pivot needs URLSCAN_API_KEY: skipped"
        return st
    us = dm._Urlscan(deadline, key)
    try:
        harvest = pick_harvest(conn, PIVOT_HARVEST_PER_RUN, now)
        n_search = min(PIVOT_SEARCHES_PER_RUN, _day_budget(conn, now))
        if not (harvest or (n_search and pick_search(conn, 1, now)) or pick_bodies(conn)):
            return st
        can_search, can_retrieve = n_search > 0, True
        q = dm.quota(conn, us, now)
        if q is not None:
            left_s, left_r = q["search"], q["retrieve"]
            st["quota"] = dict(search_left=left_s, retrieve_left=left_r)
            can_search = can_search and left_s >= PIVOT_SEARCH_DAY_RESERVE
            can_retrieve = left_r >= PIVOT_RETRIEVE_DAY_RESERVE
            if not (can_search or can_retrieve):
                st["stopped"] = "urlscan daily quota low"
                return st

        def do_searches(searches):
            for sha, research in searches:
                st["_tried"] = st.get("_tried", 0) + 1
                try:
                    total, results = us.search_hash(sha, PIVOT_RESEARCH_SIZE if research else PIVOT_SEARCH_SIZE, PIVOT_SEARCH_MAX_BYTES)
                    _count_search(conn)
                    dm.quota_spent(conn, "search")
                    res = apply_search(conn, sha, total, results, now, research)
                    conn.commit()
                    st["hashes_searched"] += 1
                    st[{"qualified": "qualified", "rejected": "rejected", "single": "single"}[res["status"]]] += 1
                    st["discovered"] += res["discovered"]
                    st["evidence"] += res["evidence"]
                except dm._Stop:
                    raise
                except Exception as e:  # noqa: BLE001 - this file only; it stays pending
                    conn.rollback()
                    st["errors"] += 1
                    log.info("pivot search %s: %s", sha[:12], redact(e))

        if can_search:                                  # first: files harvested by earlier runs
            do_searches(pick_search(conn, n_search, now))
        if not can_retrieve:
            harvest = []
        for r in harvest:
            try:
                code, res = us.result(r["uuid"], PIVOT_RESULT_MAX_BYTES)
                status = "ok" if res is not None else "gone" if code in (404, 410) else "error"
                n, p = store_harvest(conn, r["uuid"], r["domain"], now, status, r["tries"] + 1, res)
                conn.commit()
                st["harvested"] += 1 if res is not None else 0
                st["resources"] += n
                st["project_ids"] += p
                st["errors"] += status == "error"
            except dm._Stop:
                raise
            except Exception as e:  # noqa: BLE001 - this scan only
                conn.rollback()
                st["errors"] += 1
                log.info("pivot harvest %s: %s", r["domain"], redact(e))
        if can_search and st.get("_tried", 0) < n_search:
            do_searches(pick_search(conn, n_search - st.get("_tried", 0), now))       # then files harvested just now
        bodies = pick_bodies(conn) if can_retrieve else []
        for r in bodies:
            try:
                text = us.response_text(r["hash"], PIVOT_BODY_MAX_BYTES)
                pids = sorted(set(dm.extract_project_ids(text)) | set(dm.extract_project_ids(text, url=True))) if text else []
                conn.execute("UPDATE kit_hashes SET body_checked_at=?,project_ids=? WHERE hash=?", (now, ",".join(pids) or None, r["hash"]))
                for d in [x[0] for x in conn.execute("SELECT DISTINCT domain FROM scan_resources WHERE hash=?", (r["hash"],))]:
                    st["project_ids"] += dm.store_project_ids(conn, d, pids, "kit_js", now)
                conn.commit()
                st["bodies"] += 1 if text is not None else 0
            except dm._Stop:
                raise
            except Exception as e:  # noqa: BLE001
                conn.rollback()
                st["errors"] += 1
                log.info("pivot body %s: %s", r["hash"][:12], redact(e))
    except dm._Stop as e:
        conn.rollback()
        st["stopped"] = str(e)
    except Exception as e:  # noqa: BLE001 - best effort
        conn.rollback()
        st["stopped"] = "failed"
        log.warning("pivot pass failed: %s", redact(e))
    conn.commit()
    st.pop("_tried", None)
    return st


# ---------- clusters / render ----------
class _UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def clusters(conn):
    """({domain: cluster id}, [cluster dicts, largest first]). Domains joined by a qualified kit file (scan resources + pivot
    evidence) or a shared projectId; a cluster has two domains at least. Id: `k_` + first 10 hex of its smallest qualified
    file hash, else `p_` + first 10 hex of its smallest projectId. `name` / `label` = {en, uk} readable names (clnames.py; the
    label is `<Theme>_<hash10>`); the id stays the key everywhere."""
    uf = _UF()
    qual = {r[0]: (r[1] or "") for r in conn.execute("SELECT hash,project_ids FROM kit_hashes WHERE status='qualified'")}
    for h, pids in qual.items():
        uf.find("h:" + h)
        for p in filter(None, pids.split(",")):
            uf.union("h:" + h, "p:" + p)
    edges = [(r[0], "h:" + r[1]) for r in conn.execute("SELECT DISTINCT domain,hash FROM scan_resources WHERE candidate=1") if r[1] in qual]
    edges += [(r[0], "h:" + r[1]) for r in conn.execute("SELECT domain,value FROM domain_pivots WHERE via='kit_hash'") if r[1] in qual]
    edges += [(r[0], "p:" + r[1]) for r in conn.execute("SELECT DISTINCT domain,project_id FROM domain_projectids")]
    known, names = {}, sorted({d for d, _ in edges})
    for i in range(0, len(names), 400):                       # only the domains on an edge (not the whole table)
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT domain,sources,listed,first_seen FROM domains WHERE domain IN ({','.join('?' * len(part))})", part):
            known[r[0]] = r
    for d, node in edges:
        if d in known:
            uf.union("d:" + d, node)
    comp = {}
    for x in list(uf.p):
        comp.setdefault(uf.find(x), []).append(x)
    seen = {r[0]: r[1] for r in conn.execute("SELECT domain,MAX(scanned_at) FROM domain_scans WHERE uuid IS NOT NULL GROUP BY domain")}
    member, out, ovr = {}, [], clnames._overrides()
    in_cl = sorted({n[2:] for nodes in comp.values() for n in nodes if n.startswith("d:")} if len(comp) else ())
    titles = {}                                               # urlscan page titles of the clustered domains (naming only)
    for part in _chunks(in_cl):
        for r in conn.execute(f"SELECT domain,title FROM domain_scans WHERE title IS NOT NULL AND domain IN ({','.join('?' * len(part))})", part):
            titles[r[0]] = r[1]
    for nodes in comp.values():
        ds = sorted(n[2:] for n in nodes if n.startswith("d:"))
        if len(ds) < 2:
            continue
        hs = sorted(n[2:] for n in nodes if n.startswith("h:"))
        ps = sorted(n[2:] for n in nodes if n.startswith("p:"))
        cid = ("k_" + hs[0][:10]) if hs else ("p_" + ps[0][:10])
        for d in ds:
            member[d] = cid
        newest = sorted(ds, key=lambda d: (-(known[d]["first_seen"] or 0), d))
        last = max([seen.get(d) or 0 for d in ds] + [known[d]["first_seen"] or 0 for d in ds])
        name = clnames.cluster_name(cid, ds, titles, ovr)
        out.append(dict(id=cid, name=name, label=clnames.cluster_label(cid, name), domains=len(ds), listed=sum(1 for d in ds if known[d]["sources"] & dm.FEED_MASK and known[d]["listed"]),
                        discovered=sum(1 for d in ds if not known[d]["sources"] & dm.FEED_MASK and known[d]["listed"]),
                        hashes=len(hs), project_ids=ps[:5], sample=newest[:3], last_seen=iso(last) if last else ""))
    out.sort(key=lambda c: (-c["domains"], c["id"]))
    return member, out


def row_fields(conn, names):
    """{domain: {pivot, project_ids}} for the published rows. `pivot` is the earliest evidence row (value shortened)."""
    piv, pids = {}, {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        qs = ",".join("?" * len(part))
        for r in conn.execute(f"SELECT domain,via,value,seed_domain,seen_at FROM domain_pivots WHERE domain IN ({qs}) "
                              f"ORDER BY seen_at DESC, value DESC", part):
            piv[r["domain"]] = dict(via=r["via"], value_short=r["value"][:12], seed_domain=r["seed_domain"])   # last write = earliest
        for r in conn.execute(f"SELECT DISTINCT domain,project_id FROM domain_projectids WHERE domain IN ({qs}) ORDER BY project_id", part):
            pids.setdefault(r["domain"], []).append(r["project_id"])
    return piv, pids


def stats(conn):
    """Short counts for the CLI."""
    one = lambda q: conn.execute(q).fetchone()[0]       # noqa: E731
    return dict(harvested=one("SELECT COUNT(*) FROM scan_harvest WHERE status='ok'"),
                kit=json.dumps({r[0]: r[1] for r in conn.execute("SELECT status,COUNT(*) FROM kit_hashes GROUP BY status")}),
                discovered=one(f"SELECT COUNT(*) FROM domains WHERE listed=1 AND (sources & {dm.FEED_MASK})=0"))


# ---------- indicators (IOCs): kit files, projectIds, hosts the kit pages contacted ----------
MAX_KIT_FILES_PUBLISHED = 50       # data.json domains_total.kit_files (the IOC files list every qualified kit file)
MAX_PIDS_PUBLISHED = 200           # data.json domains_total.project_ids
MAX_ROW_KITS = 3                   # full sha256 per published domain row
KIT_HOSTS_SHOWN = 5                # hosts per kit file in data.json
INDEX_MAX_KITS = 5                 # 12-char kit prefixes per domain in domains-index.txt
IOC_CSV, IOC_JSON = "kit-iocs.csv", "kit-iocs.json"
IOC_COLUMNS = ("type", "value", "first_seen", "last_seen", "domains", "listed", "found_by_us", "cluster", "status", "size", "path",
               "source", "name", "tags", "cluster_name")   # source urlscan | otx | threatfox; name / tags = malware or pulse name and tags
# (intel rows); cluster_name = English cluster label `<Theme>_<hash10>` (last column: older readers of the first 14 keep working)


def _chunks(xs, n=400):
    xs = list(xs)
    for i in range(0, len(xs), n):
        yield xs[i:i + n]


def _lo(a, b):
    return b if a is None else a if b is None else min(a, b)


def _hi(a, b):
    return b if a is None else a if b is None else max(a, b)


def kit_domains(conn):
    """{qualified sha256: set of our domains that served it} (harvested scans + pivot evidence)."""
    qual = [r[0] for r in conn.execute("SELECT hash FROM kit_hashes WHERE status='qualified'")]
    out = {h: set() for h in qual}
    for part in _chunks(qual):
        qs = ",".join("?" * len(part))
        for r in conn.execute(f"SELECT DISTINCT hash,domain FROM scan_resources WHERE hash IN ({qs})", part):
            out[r[0]].add(r[1])
        for r in conn.execute(f"SELECT value,domain FROM domain_pivots WHERE via='kit_hash' AND value IN ({qs})", part):
            out[r[0]].add(r[1])
    return out


def _dom_info(conn, names):
    """{domain: (in a blocklist, found by us, alive)} for our domain rows (delisted ones count in neither list)."""
    info = {}
    for part in _chunks(sorted(names)):
        qs = ",".join("?" * len(part))
        for r in conn.execute(f"SELECT d.domain,d.sources,d.listed,n.status FROM domains d LEFT JOIN domain_dns n ON n.domain=d.domain "
                              f"WHERE d.domain IN ({qs})", part):
            feed = bool(r["sources"] & dm.FEED_MASK)
            info[r["domain"]] = (feed and bool(r["listed"]), not feed and bool(r["listed"]), r["status"] == "ok")
    return info


def _counts(ds, info):
    known = [info[d] for d in ds if d in info]
    return dict(domains=len(known), listed=sum(1 for x in known if x[0]), discovered=sum(1 for x in known if x[1]),
                alive=sum(1 for x in known if x[2]))


def _cluster_of(ds, member):
    cs = sorted({member[d] for d in ds if d in member})
    return cs[0] if cs else None


def _cluster_names(cid, names):
    """name / label fields next to a cluster id: {cluster_name, cluster_label} ({en, uk} each, or None without a cluster)."""
    c = names.get(cid) if cid else None
    return dict(cluster_name=c["name"] if c else None, cluster_label=c["label"] if c else None)


def _iso(ts):
    return iso(ts) if ts else ""


def indicators(conn, member=None, names=None):
    """{kits, project_ids, hosts}: every qualified kit file, every WalletConnect projectId and every third-party host the pages of a
    qualified kit file contacted, with first / last seen, domain counts (ours: total, in a blocklist, found by us, alive) and the
    cluster; largest first. A kit file's times are urlscan scan times (else the newest scans of its domains); a projectId's are
    the runs that saw it. `names` = {cluster id: cluster dict} (clusters()); cluster_name / cluster_label are added next to `cluster`."""
    if member is None or names is None:
        member, cls = clusters(conn)
        names = {c["id"]: c for c in cls}
    kd = kit_domains(conn)
    pd = {}
    for r in conn.execute("SELECT project_id,domain,source,COALESCE(first_seen,seen_at) f,seen_at l FROM domain_projectids"):
        e = pd.setdefault(r["project_id"], dict(domains=set(), sources=set(), first=None, last=None))
        e["domains"].add(r["domain"])
        e["sources"].add(r["source"])
        e["first"], e["last"] = _lo(e["first"], r["f"]), _hi(e["last"], r["l"])
    uuids = set()                                   # scans that loaded a qualified kit file
    kh = {}
    for part in _chunks(kd):
        qs = ",".join("?" * len(part))
        uuids.update(r[0] for r in conn.execute(f"SELECT uuid FROM scan_resources WHERE hash IN ({qs})", part))
        for r in conn.execute(f"SELECT hash,host,pages,first_seen,last_seen FROM kit_hosts WHERE hash IN ({qs})", part):
            if not is_infra(r["host"]):         # rows stored before a host joined the infra list stay out of the output
                kh.setdefault(r["hash"], []).append(dict(r))
    host_doms = {}
    for r in conn.execute("SELECT uuid,domain,host FROM scan_hosts"):
        if r[0] in uuids:
            host_doms.setdefault(r[2], set()).add(r[1])
    alld = set().union(*kd.values()) if kd else set()
    info = _dom_info(conn, alld.union(*(e["domains"] for e in pd.values()), *host_doms.values()))
    scans = {}
    for part in _chunks(alld):
        for r in conn.execute(f"SELECT domain,scanned_at FROM domain_scans WHERE uuid IS NOT NULL AND scanned_at IS NOT NULL AND "
                              f"domain IN ({','.join('?' * len(part))})", part):
            scans[r[0]] = r[1]
    kits = []
    for part in _chunks(kd):
        for k in conn.execute(f"SELECT * FROM kit_hashes WHERE hash IN ({','.join('?' * len(part))})", part):
            ds = kd[k["hash"]]
            ts = [scans[d] for d in ds if d in scans]
            hosts = sorted(kh.get(k["hash"], []), key=lambda x: (-x["pages"], x["host"]))
            kits.append(dict(sha256=k["hash"], size=k["size"], mime=k["mime"], path=k["path"],
                             first_seen=_iso(k["first_seen"] or (min(ts) if ts else None)),
                             last_seen=_iso(k["last_seen"] or (max(ts) if ts else None)), status=k["status"], hits=k["total"],
                             result_domains=k["distinct_n"], **_counts(ds, info), cluster=(cl := _cluster_of(ds, member)),
                             **_cluster_names(cl, names), seed_domain=k["first_domain"], hosts=[dict(host=x["host"], pages=x["pages"]) for x in hosts]))
    kits.sort(key=lambda x: (-x["domains"], -(x["hits"] or 0), x["sha256"]))
    pids = [dict(id=p, first_seen=_iso(e["first"]), last_seen=_iso(e["last"]), **_counts(e["domains"], info), sources=sorted(e["sources"]),
                 cluster=(cl := _cluster_of(e["domains"], member)), **_cluster_names(cl, names)) for p, e in pd.items()]
    pids.sort(key=lambda x: (-x["domains"], x["id"]))
    hosts = {}
    for sha, rows in kh.items():
        for x in rows:
            e = hosts.setdefault(x["host"], dict(first=None, last=None, kits=set()))
            e["kits"].add(sha)
            e["first"], e["last"] = _lo(e["first"], x["first_seen"]), _hi(e["last"], x["last_seen"])
    host_list = [dict(host=host, first_seen=_iso(e["first"]), last_seen=_iso(e["last"]), **_counts(host_doms.get(host, set()), info),
                      kits=len(e["kits"]), cluster=(cl := _cluster_of(host_doms.get(host, set()), member)),
                      **_cluster_names(cl, names)) for host, e in hosts.items()]
    host_list.sort(key=lambda x: (-x["domains"], x["host"]))
    return dict(kits=kits, project_ids=pids, hosts=host_list)


def published(ind):
    """data.json shape: top MAX_KIT_FILES_PUBLISHED kit files (hosts cut to KIT_HOSTS_SHOWN) and MAX_PIDS_PUBLISHED projectIds."""
    return ([dict(k, hosts=k["hosts"][:KIT_HOSTS_SHOWN]) for k in ind["kits"][:MAX_KIT_FILES_PUBLISHED]],
            ind["project_ids"][:MAX_PIDS_PUBLISHED])


def row_kits(conn, names):
    """{domain: [up to MAX_ROW_KITS full sha256 of qualified kit files]} for the published rows (most widespread kit first)."""
    rank = {r[0]: i for i, r in enumerate(conn.execute(
        "SELECT hash FROM kit_hashes WHERE status='qualified' ORDER BY COALESCE(distinct_n,0) DESC, hash"))}
    out = {}
    if not rank:
        return out
    for part in _chunks(names):
        qs = ",".join("?" * len(part))
        for r in conn.execute(f"SELECT domain,hash FROM scan_resources WHERE domain IN ({qs}) UNION "
                              f"SELECT domain,value FROM domain_pivots WHERE via='kit_hash' AND domain IN ({qs})", part + part):
            if r[1] in rank:
                out.setdefault(r[0], set()).add(r[1])
    return {d: sorted(hs, key=lambda h: rank[h])[:MAX_ROW_KITS] for d, hs in out.items()}


def index_fields(conn):
    """{domain: (kits, pids)} for domains-index.txt: comma-joined 12-char prefixes of its qualified kit files, its projectIds."""
    kits = {}
    for h, ds in kit_domains(conn).items():
        for d in ds:
            kits.setdefault(d, set()).add(h[:12])
    pids = {}
    for r in conn.execute("SELECT DISTINCT domain,project_id FROM domain_projectids"):
        pids.setdefault(r[0], set()).add(r[1])
    return {d: (",".join(sorted(kits.get(d, ()))[:INDEX_MAX_KITS]), ",".join(sorted(pids.get(d, ())))) for d in set(kits) | set(pids)}


def _en(x):
    return (x.get("cluster_label") or {}).get("en", "")


def ioc_rows(ind):
    """IOC rows (IOC_COLUMNS) with raw values: the files are for machines; the web UI defangs hosts."""
    out = [dict(type="sha256", value=k["sha256"], first_seen=k["first_seen"], last_seen=k["last_seen"], domains=k["domains"],
                listed=k["listed"], found_by_us=k["discovered"], cluster=k["cluster"] or "", status=k["status"], size=k["size"],
                path=k["path"] or "", source="urlscan", name="", tags="", cluster_name=_en(k)) for k in ind["kits"]]
    out += [dict(type="walletconnect_project_id", value=p["id"], first_seen=p["first_seen"], last_seen=p["last_seen"], domains=p["domains"],
                 listed=p["listed"], found_by_us=p["discovered"], cluster=p["cluster"] or "", status="", size=None, path="",
                 source="urlscan", name="", tags="", cluster_name=_en(p)) for p in ind["project_ids"]]
    out += [dict(type="kit_host", value=h["host"], first_seen=h["first_seen"], last_seen=h["last_seen"], domains=h["domains"],
                 listed=h["listed"], found_by_us=h["discovered"], cluster=h["cluster"] or "", status="", size=None, path="",
                 source="urlscan", name="", tags="", cluster_name=_en(h)) for h in ind["hosts"]]
    return out


def write_iocs(conn, site_dir, now, ind=None):
    """site/kit-iocs.csv + kit-iocs.json (the same rows). A file is rewritten only when its content changed (no timestamp inside:
    the same data gives byte-identical files); generated_at = when the content last changed (meta). None when there is no IOC."""
    import csv
    import hashlib
    import io
    from pathlib import Path
    from . import intel
    ind = ind if ind is not None else indicators(conn)
    from . import brandwatch, research
    rows = ioc_rows(ind) + research.ioc_rows(conn) + brandwatch.ioc_rows(conn) + intel.ioc_rows(conn)
    if not rows:
        return None
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(IOC_COLUMNS)
    for r in rows:
        w.writerow(["" if r[c] is None else r[c] for c in IOC_COLUMNS])
    texts = ((IOC_CSV, buf.getvalue()), (IOC_JSON, json.dumps(rows, ensure_ascii=False, indent=1) + "\n"))
    site = Path(site_dir)
    site.mkdir(parents=True, exist_ok=True)
    for name, text in texts:
        p = site / name
        if not (p.exists() and p.read_bytes() == text.encode("utf-8")):
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
    sig = hashlib.sha256("".join(t for _, t in texts).encode("utf-8")).hexdigest()
    if meta_get(conn, "iocs:sig") != sig or not meta_get(conn, "iocs:at"):
        meta_set(conn, "iocs:sig", sig)
        meta_set(conn, "iocs:at", iso(now))
        conn.commit()
    counts = {}
    for r in rows:
        counts[r["type"]] = counts.get(r["type"], 0) + 1
    return dict(csv=IOC_CSV, json=IOC_JSON, generated_at=meta_get(conn, "iocs:at"), counts=counts)
