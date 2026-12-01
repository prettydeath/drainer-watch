"""Brand watch: sites that impersonate a watched brand (AMLBot first; other AML / compliance brands in data/brand_watch.json).

The official brand favicon is copied kit-wide by many operators, so it is a BRAND-IMPERSONATION signal (any non-official site that
serves the official favicon), never an operator link. Per candidate host (urlscan `hash:<favicon sha256>` and `page.title:"..."`
searches, URLSCAN_API_KEY only, quota-aware, own cadence):

  favicon match                      -> added as found by us (via `brand_favicon`, high confidence); for brands with
                                        `favicon_requires: name_or_title` the page title or the host name must say the brand too
  title match AND host-name match    -> added as found by us (via `brand_title`, likely)
  title only / name only             -> evidence only (brand_evidence), not added
  registered domain older than a year-> not added, unless it is a favicon match scanned in the last 30 days

Official domains (and their subdomains), CDN / library hosts, bare hosting-platform domains and big cloud hosts are never candidates;
a subdomain of a free platform (x.pages.dev) is. Added domains get their scan stored, so DNS, Wayback, the kit-file harvest and the
clusters treat them like kit-pivot finds. First a full pass over each query (search_after pages, a few per run), afterwards only
`date:>now-3d` every BRAND_CADENCE_SEC. Never raises."""
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from . import domains as dm
from . import pivot
from .constants import PIVOT_SEARCH_DAY_RESERVE
from .db import meta_get, meta_set
from .util import redact as _redact

log = logging.getLogger("drainerwatch.brandwatch")
BRAND_FILE = Path(__file__).with_name("data") / "brand_watch.json"
BRAND_CADENCE_SEC = 2 * 3600       # incremental pass (date:>now-3d) at most this often
BRAND_SEARCHES_PER_RUN = 4         # urlscan search pages per run
BRAND_SEARCHES_PER_DAY = 80        # own cap per UTC day (the pivot and the urlscan pass share the key's 1000/day)
BRAND_SEARCH_DAY_RESERVE = 150     # no brand search while urlscan reports less search quota left for the day
BRAND_PAGE_SIZE = 500
BRAND_MAX_PAGES = 40               # pages of one full pass over a query (20000 hits)
BRAND_INCR_PAGES = 2
BRAND_MAX_BYTES = 8 * 2 ** 20
BRAND_MAX_APEX_AGE_DAYS = 365
BRAND_FAV_FRESH_SEC = 30 * 24 * 3600      # an old registered domain still counts when the favicon page was scanned this recently
BRAND_MAX_NEW_PER_RUN = 300
# never candidates, with their subdomains (big clouds / tunnels); free web-hosting platforms are handled by pivot.is_infra
EXCLUDE_SUFFIXES = ("windows.net", "azurewebsites.net", "azureedge.net", "azure.com", "microsoft.com", "amazonaws.com", "google.com",
                    "googleusercontent.com", "cloudflare.com", "edgeone.dev", "workers.dev", "ngrok.io", "ngrok-free.app", "trycloudflare.com")
SEEN_SIGNALS = ("favicon", "title", "name")


def load_config(path=None):
    """[brand dict] with every field validated (see data/brand_watch.json); [] when the file is missing / broken."""
    try:
        raw = json.loads(Path(path or BRAND_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for b in (raw.get("brands") if isinstance(raw, dict) else None) or []:
        if not isinstance(b, dict) or not re.fullmatch(r"[a-z0-9_]{2,32}", str(b.get("key") or "")) or not b.get("brand"):
            continue
        low = lambda xs: [str(x).lower() for x in (xs or []) if isinstance(x, str) and x.strip()]     # noqa: E731
        nt = b.get("name_tokens") if isinstance(b.get("name_tokens"), dict) else {}
        lab = b.get("label") if isinstance(b.get("label"), dict) else {}
        out.append(dict(key=b["key"], brand=str(b["brand"]), official=[d for d in map(dm.normalize, b.get("official_domains") or []) if d],
                        favicons=[h for h in low(b.get("favicon_sha256")) if re.fullmatch(r"[0-9a-f]{64}", h)],
                        titles=low(b.get("title_patterns")), base=low(nt.get("base")), any=low(nt.get("any")),
                        favicon_requires="name_or_title" if b.get("favicon_requires") == "name_or_title" else "none",
                        label=dict(en=str(lab.get("en") or f"{b['brand']} lookalike"), uk=str(lab.get("uk") or lab.get("en") or f"Двійник {b['brand']}"))))
    return out


def labels(path=None):
    """{campaign slug: {en, uk}} of the watched brands (slug = `brand_<key>`)."""
    return {"brand_" + b["key"]: b["label"] for b in load_config(path)}


def _host_text(host):
    labs = host.split(".")
    return ".".join(labs[:-1]) if len(labs) > 1 else host


def name_match(host, b):
    """The host name carries the brand: a base token inside it and one of the `any` words (whole token, or inside when 4+ letters)."""
    text = _host_text(host.lower())
    toks = [t for t in re.split(r"[^a-z0-9]+", text) if t]
    if not b["base"] or not any(x in text for x in b["base"]):
        return False
    return any(w in toks or (len(w) >= 4 and w in text) for w in b["any"])


def title_match(title, b):
    t = (title or "").lower()
    return bool(t) and any(p in t for p in b["titles"])


def is_official(host, b):
    return any(host == o or host.endswith("." + o) for o in b["official"])


def excluded(host):
    return pivot.is_infra(host) or any(host == s or host.endswith("." + s) for s in EXCLUDE_SUFFIXES)


def candidates(results, b, fav_hashes):
    """{host: dict(signals, uuid, scanned_at, title, apex_age, scan)} for the brand `b` from urlscan result dicts (a favicon query
    passes the hash it searched in `fav_hashes`: every hit of it carries that signal)."""
    out = {}
    for res in results:
        page, task = res.get("page") or {}, res.get("task") or {}
        host = dm.normalize(page.get("domain"))
        if not host or pivot._is_ip(host) or is_official(host, b) or excluded(host):
            continue
        scan = dm.parse_result(res)
        title = page.get("title")
        sig = set()
        if fav_hashes:
            sig.add("favicon")
        if title_match(title, b):
            sig.add("title")
        if name_match(host, b):
            sig.add("name")
        if not sig:
            continue
        age = page.get("apexDomainAgeDays")
        ts = pivot._ts(task.get("time"))
        e = out.setdefault(host, dict(signals=set(), uuid=None, scanned_at=None, title=None, apex_age=None, scan=None, first=None))
        e["signals"] |= sig
        e["first"] = ts if e["first"] is None or (ts and ts < e["first"]) else e["first"]
        if e["scanned_at"] is None or (ts and ts > e["scanned_at"]):
            e.update(uuid=(scan or {}).get("uuid"), scanned_at=ts, title=(str(title)[:200] if title else None), scan=scan,
                     apex_age=age if isinstance(age, int) else None)
    return out


def decide(signals, b, apex_age, scanned_at, now, shared_platform):
    """-> (decision, via, qualifies): decision added-able | evidence | aged; `via` brand_favicon / brand_title."""
    fav = "favicon" in signals and (b["favicon_requires"] == "none" or "title" in signals or "name" in signals)
    ttl = "title" in signals and "name" in signals
    if not (fav or ttl):
        return "evidence", None
    aged = apex_age is not None and apex_age > BRAND_MAX_APEX_AGE_DAYS and not shared_platform
    if aged and not (fav and scanned_at and scanned_at >= now - BRAND_FAV_FRESH_SEC):
        return "aged", None
    return "add", "brand_favicon" if fav else "brand_title"


def apply_hits(conn, b, found, now, st, room=BRAND_MAX_NEW_PER_RUN):
    """Store evidence rows, decide, add new domains (found by us). `found` = candidates(). Returns the number of domains added."""
    added = 0
    for host in sorted(found, key=lambda h: -(found[h]["scanned_at"] or 0)):
        e = found[host]
        old = {r[0] for r in conn.execute("SELECT signal FROM brand_evidence WHERE domain=? AND brand=?", (host, b["key"]))}
        sig = old | e["signals"]
        for s in sorted(e["signals"] - old):
            conn.execute("INSERT OR IGNORE INTO brand_evidence(domain,brand,signal,uuid,scanned_at,title,apex_age,seen_at) VALUES(?,?,?,?,?,?,?,?)",
                         (host, b["key"], s, e["uuid"], e["scanned_at"], e["title"], e["apex_age"], now))
        prev = conn.execute("SELECT decision FROM brand_hosts WHERE domain=? AND brand=?", (host, b["key"])).fetchone()
        plat = bool(dm.shared_platform(host))
        dec, via = decide(sig, b, e["apex_age"], e["scanned_at"], now, plat)
        have = conn.execute("SELECT sources,listed FROM domains WHERE domain=?", (host,)).fetchone()
        if dec == "add":
            if have is None:
                if added >= room:
                    dec = "evidence"                   # over the cap of this run: kept as evidence, decided again when seen again
                else:
                    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)",
                                 (host, dm.PIVOT_BIT, min(e["first"] or now, now), now))
                    conn.execute("INSERT OR IGNORE INTO domain_pivots(domain,via,value,seed_domain,uuid,seen_at) VALUES(?,?,?,NULL,?,?)",
                                 (host, via, b["key"], e["uuid"], now))
                    added += 1
                    dec = "added"
            else:                                       # already in a list / our data: only the brand label is new (our own add stays "added")
                dec = "added" if prev is not None and prev["decision"] == "added" else "listed"
            if dec in ("added", "listed") and e["scan"] and not conn.execute("SELECT 1 FROM domain_scans WHERE domain=?", (host,)).fetchone():
                s = e["scan"]
                conn.execute("INSERT INTO domain_scans(domain,checked_at,tries,uuid,scanned_at,ip,asn,asnname,country,title,url) "
                             "VALUES(?,?,0,?,?,?,?,?,?,?,?)", (host, now, s["uuid"], s["scanned_at"], s["ip"], s["asn"], s["asnname"],
                                                              s["country"], s["title"], s["url"]))
        if prev is None or prev["decision"] != dec:
            conn.execute("INSERT OR REPLACE INTO brand_hosts(domain,brand,decision,via,seen_at) VALUES(?,?,?,?,?)", (host, b["key"], dec, via, now))
        st["candidates"] += prev is None
        st[{"added": "added", "listed": "qualified", "aged": "evidence", "evidence": "evidence"}[dec]] += prev is None or prev["decision"] != dec
    return added


def _queries(b):
    return ([("fav:" + h, f"hash:{h}", h) for h in b["favicons"]]
            + [(f"title:{i}", f'page.title:"{p}"', None) for i, p in enumerate(b["titles"])])


def _state(conn, b, qid):
    try:
        return json.loads(meta_get(conn, f"brand:{b['key']}:{qid}", "") or "{}")
    except ValueError:
        return {}


def _day_budget(conn, now):
    day = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
    if meta_get(conn, "brand:day") != day:
        meta_set(conn, "brand:day", day)
        meta_set(conn, "brand:searches", 0)
    return max(0, BRAND_SEARCHES_PER_DAY - int(meta_get(conn, "brand:searches", "0") or 0))


def work_list(conn, now, brands=None):
    """[(brand, qid, q, fav hash)]: queries whose full pass is not done first, then done ones due for the incremental pass."""
    todo, due = [], []
    for b in (brands if brands is not None else load_config()):
        for qid, q, fav in _queries(b):
            s = _state(conn, b, qid)
            if not s.get("done"):
                todo.append((b, qid, q, fav))
            elif now - int(s.get("at", 0)) >= BRAND_CADENCE_SEC:
                due.append((b, qid, q, fav))
    return todo + due


def brand_pass(conn, now, deadline, key=None):
    """One brand-watch step. Counts dict; never raises; the key goes to urlscan.io only and is scrubbed from log lines."""
    def redact(e):
        return _redact(e).replace(key, "***") if key else _redact(e)

    st = dict(searches=0, hits=0, candidates=0, added=0, qualified=0, evidence=0, errors=0, stopped=None)
    try:
        work = work_list(conn, now)
        if not work:
            return st
        if not key:
            st["note"] = "brand watch needs URLSCAN_API_KEY: skipped"
            return st
        allow = min(BRAND_SEARCHES_PER_RUN, _day_budget(conn, now))
        if allow <= 0:
            st["stopped"] = "daily cap"
            return st
        us = dm._Urlscan(deadline, key)
        q = dm.quota(conn, us, now)
        if q is not None and q["search"] < BRAND_SEARCH_DAY_RESERVE:
            st["stopped"] = "urlscan daily quota low"
            return st
        room = BRAND_MAX_NEW_PER_RUN
        for b, qid, query, fav in work[:allow]:
            s = _state(conn, b, qid)
            incr = bool(s.get("done"))
            if incr:
                query, after, pages = f"({query}) AND date:>now-3d", None, BRAND_INCR_PAGES
            else:
                after, pages = s.get("cursor"), BRAND_MAX_PAGES
            try:
                total, res, nxt = us.search_query(query, BRAND_PAGE_SIZE, BRAND_MAX_BYTES, after)
                meta_set(conn, "brand:searches", int(meta_get(conn, "brand:searches", "0") or 0) + 1)
                dm.quota_spent(conn, "search")
                st["searches"] += 1
                st["hits"] += len(res)
                room -= apply_hits(conn, b, candidates(res, b, fav), now, st, max(0, room))
                n_pages = int(s.get("pages", 0)) + 1
                if incr or not nxt or n_pages >= pages:
                    s = dict(done=True, at=now, total=total, pages=n_pages)
                else:
                    s = dict(cursor=nxt, pages=n_pages, total=total)
                meta_set(conn, f"brand:{b['key']}:{qid}", json.dumps(s))
                conn.commit()
            except dm._Stop as e:
                conn.rollback()
                st["stopped"] = str(e)
                break
            except Exception as e:  # noqa: BLE001 - this query only; tried again next run
                conn.rollback()
                st["errors"] += 1
                log.info("brand watch %s/%s: %s", b["key"], qid, redact(e))
                if st["errors"] >= 3:
                    st["stopped"] = "repeated errors"
                    break
        conn.commit()
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        st["stopped"] = "failed"
        log.warning("brand watch failed: %s", redact(e))
    return st


def row_info(conn, names):
    """{domain: campaign slug `brand_<key>`} for published rows that qualify as a brand impersonation (added or already listed)."""
    out = {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT domain,brand FROM brand_hosts WHERE decision IN ('added','listed') AND domain IN "
                              f"({','.join('?' * len(part))}) ORDER BY brand", part):
            out.setdefault(r[0], "brand_" + r[1])
    return out


def summary(conn):
    """{brand key: {brand, label, found, qualified, added, evidence}} for domains_total.brand_watch."""
    out = {}
    for b in load_config():
        d = {r[0]: r[1] for r in conn.execute("SELECT decision,COUNT(*) FROM brand_hosts WHERE brand=? GROUP BY decision", (b["key"],))}
        n = sum(d.values())
        out[b["key"]] = dict(brand=b["brand"], label=b["label"], found=n, qualified=d.get("added", 0) + d.get("listed", 0),
                             added=d.get("added", 0), evidence=d.get("evidence", 0) + d.get("aged", 0))
    return out


def ioc_rows(conn):
    """IOC rows: the official favicon hashes of the watched brands (type favicon_sha256, name = brand)."""
    base = dict(first_seen="", last_seen="", domains=None, listed=None, found_by_us=None, cluster="", status="", size=None, path="",
                source="brand_watch", tags="official brand favicon: a non-official site serving it impersonates the brand", cluster_name="")
    return [dict(base, type="favicon_sha256", value=h, name=b["brand"]) for b in load_config() for h in b["favicons"]]
