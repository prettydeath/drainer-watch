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

from . import domains as dm
from .constants import (PIVOT_BODIES_PER_RUN, PIVOT_BODY_MAX_BYTES, PIVOT_CDN_HOSTS, PIVOT_HARVEST_PER_RUN, PIVOT_HASHES_PER_SCAN,
                        PIVOT_MAX_APEX_AGE_DAYS, PIVOT_MAX_NEW_PER_HASH, PIVOT_MAX_TOTAL, PIVOT_MIN_LISTED, PIVOT_MIN_LISTED_SHARE,
                        PIVOT_MIN_SIZE, PIVOT_RESEARCH_SEC, PIVOT_RESEARCH_SIZE, PIVOT_RESULT_MAX_BYTES, PIVOT_RETRIEVE_DAY_RESERVE,
                        PIVOT_SEARCH_DAY_RESERVE, PIVOT_SEARCH_MAX_BYTES, PIVOT_SEARCH_SIZE, PIVOT_SEARCHES_PER_DAY,
                        PIVOT_SEARCHES_PER_RUN, PIVOT_SINGLE_RETRY_SEC, SHARED_HOSTS)
from .db import meta_get, meta_set
from .util import iso, redact as _redact

log = logging.getLogger("drainerwatch.pivot")

KEEP_MIME = ("javascript", "ecmascript", "html", "wasm", "json")      # stored resources (images, fonts, CSS are not)
CAND_MIME = ("javascript", "ecmascript", "html", "wasm")              # candidate kit files
ERROR_RETRY_SEC = 24 * 3600
MAX_PENDING_LOOKED_AT = 2000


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
        out[h] = dict(hash=h, url_host=host[:253], same_origin=int(same), size=size, mime=mime, candidate=cand)
    keep = sorted((r for r in out.values() if r["candidate"]), key=lambda r: ("html" in r["mime"], -r["size"], r["hash"]))
    keep = {r["hash"] for r in keep[:PIVOT_HASHES_PER_SCAN]}
    for r in out.values():
        r["candidate"] = int(r["hash"] in keep)
    lists = res.get("lists") if isinstance(res.get("lists"), dict) else {}
    pids = set()
    for url in urls + [str(u) for u in (lists.get("urls") or [])]:
        pids.update(dm.extract_project_ids(url, url=True))
    return list(out.values()), sorted(pids)


def store_harvest(conn, uuid, domain, now, status, tries, res=None):
    """Write one harvested scan. Returns (resources stored, projectIds stored)."""
    nres = npid = 0
    if res is not None:
        rows, pids = parse_resources(res, domain)
        for r in rows:
            conn.execute("INSERT OR IGNORE INTO scan_resources(uuid,domain,hash,url_host,same_origin,size,mime,candidate) VALUES(?,?,?,?,?,?,?,?)",
                         (uuid, domain, r["hash"], r["url_host"], r["same_origin"], r["size"], r["mime"], r["candidate"]))
            if r["candidate"]:
                conn.execute("INSERT OR IGNORE INTO kit_hashes(hash,status,first_domain,size,mime,added_at) VALUES(?,'pending',?,?,?,?)",
                             (r["hash"], domain, r["size"], r["mime"], now))
        nres = len(rows)
        npid = dm.store_project_ids(conn, domain, pids, "url", now)
    conn.execute("INSERT OR REPLACE INTO scan_harvest(uuid,domain,harvested_at,tries,status,resources) VALUES(?,?,?,?,?,?)",
                 (uuid, domain, now, tries, status, nres if res is not None else None))
    return nres, npid


def pick_harvest(conn, limit, now):
    """Scans of listed non-baseline domains not harvested yet (blocklisted ones first, then newest); a failed one after a day."""
    return conn.execute(
        "SELECT s.domain,s.uuid,COALESCE(h.tries,0) tries FROM domain_scans s JOIN domains d ON d.domain=s.domain "
        "LEFT JOIN scan_harvest h ON h.uuid=s.uuid WHERE s.uuid IS NOT NULL AND d.listed=1 AND d.first_seen IS NOT NULL AND "
        "(h.uuid IS NULL OR (h.status='error' AND h.tries<2 AND h.harvested_at<?)) "
        "ORDER BY (d.sources & ?)=0, d.first_seen DESC, d.domain LIMIT ?", (now - ERROR_RETRY_SEC, dm.FEED_MASK, limit)).fetchall()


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
    file hash, else `p_` + first 10 hex of its smallest projectId."""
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
    member, out = {}, []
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
        out.append(dict(id=cid, domains=len(ds), listed=sum(1 for d in ds if known[d]["sources"] & dm.FEED_MASK and known[d]["listed"]),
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
