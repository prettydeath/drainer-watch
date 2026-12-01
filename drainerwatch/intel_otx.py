"""AlienVault OTX (optional OTX_API_KEY; only otx.alienvault.com is called, the key only in its X-OTX-API-KEY header).

1. Feed (every OTX_FEED_SEC): indicators of the curated pulses (OTX_PULSES; a broad list only marks domains we already have) and,
   in a later pass of its own, of the pulses a search for OTX_SEARCH finds that were modified in the last OTX_SEARCH_DAYS days and say "drain" in their name / tags or come from OTX_AUTHORS (at most
   OTX_SEARCH_PULSES, at most OTX_SEARCH_MAX_IND indicators each; a pulse whose `modified` did not change is not read again).
   domain / hostname / URL host -> `domains` with the `otx` bit (listing source, additive); FileHash-SHA256 -> intel_iocs.
2. Enrichment (every OTX_PASS_SEC, a few lookups): alive published domains, ours first, get their OTX pulse count and the
   names of up to 3 pulses (otx_domain_info), shown as "also reported".
3. Passive-DNS pivot: a current IPv4 of an alive domain (not a shared-host subdomain, not on a CDN / big-cloud ASN of
   PDNS_SKIP_ASNS, ASN known) is looked up once a week. When OTX saw at most OTX_PDNS_MAX_HOSTS hostnames on it and at least one
   OTHER of them is already one of our listed domains, the hostnames OTX saw there in the last 30 days that we do not have are
   added as found by us (`otx_pdns` bit, at most OTX_PDNS_MAX_NEW per IP) with an evidence row (domain_pivots via otx_pdns,
   value = the IP, seed = the domain we started from). A lead, not a verdict; never a rating input. Never raises."""
import ipaddress
import json
import logging
from datetime import datetime, timezone

from . import domains as dm
from . import intel
from .constants import (OTX_API, OTX_AUTHORS, OTX_ENRICH_PER_PASS, OTX_ENRICH_RECHECK_SEC, OTX_FEED_SEC, OTX_MAX_PAGES, OTX_PAGE,
                        OTX_KNOWN_ONLY, OTX_LOOKUP_TIMEOUT, OTX_PASS_SEC, OTX_PDNS_FRESH_SEC, OTX_PDNS_MAX_HOSTS, OTX_PDNS_MAX_NEW, OTX_PDNS_PER_PASS, OTX_PDNS_RECHECK_SEC,
                        OTX_PULSES, OTX_SEARCH, OTX_SEARCH_DAYS, OTX_SEARCH_MAX_IND, OTX_SEARCH_PULSES, OTX_SEARCH_TIMEOUT, OTX_SKIP_AUTHORS,
                        PDNS_SKIP_ASNS)
from .db import meta_get, meta_set

log = logging.getLogger("drainerwatch.intel_otx")
HOST = "otx.alienvault.com"
DOMAIN_TYPES = ("domain", "hostname", "URL")
ERROR_RETRY_SEC = 6 * 3600       # a failed / timed-out lookup is tried again after this (OTX is slow at times)
LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8"))


def _ts(s):
    try:
        return int(datetime.fromisoformat(str(s).replace("Z", "+00:00")).replace(tzinfo=timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


def search_pulses(c, now):
    """[(id, name, modified)] of recent drainer pulses (curated ones left out: they are read anyway)."""
    j = c.request("GET", f"{OTX_API}/search/pulses", params={"q": OTX_SEARCH, "sort": "-modified", "limit": 50},
                  timeout=OTX_SEARCH_TIMEOUT)
    out = []
    for p in j.get("results") or []:
        if not isinstance(p, dict) or p.get("id") in OTX_PULSES or p.get("author_name") in OTX_SKIP_AUTHORS:
            continue
        mod = _ts(p.get("modified"))
        if not mod or mod < now - OTX_SEARCH_DAYS * 86400:
            continue
        name = str(p.get("name") or "")
        tags = [str(t).lower() for t in p.get("tags") or []]
        if not ("drain" in name.lower() or any("drain" in t for t in tags) or p.get("author_name") in OTX_AUTHORS):
            continue
        n = p.get("indicator_count")
        if isinstance(n, int) and n > OTX_SEARCH_MAX_IND:
            continue
        out.append((str(p["id"]), name, str(p.get("modified") or "")))
        if len(out) >= OTX_SEARCH_PULSES:
            break
    return out


def read_pulse(conn, c, pid, name, now, pages):
    """Indicators of one pulse -> domains / IOCs. Returns (domain result, iocs stored)."""
    items, n_ioc = [], 0
    for page in range(1, pages + 1):
        j = c.request("GET", f"{OTX_API}/pulses/{pid}/indicators", params={"limit": OTX_PAGE, "page": page})
        for x in j.get("results") or []:
            if not isinstance(x, dict):
                continue
            typ, val, ts = x.get("type"), str(x.get("indicator") or ""), _ts(x.get("created"))
            if typ in DOMAIN_TYPES:
                items.append((val, pid, name, ts))
            elif typ == "FileHash-SHA256" and dm.SHA_RE.fullmatch(val.lower()):
                intel.store_ioc(conn, "otx", "sha256", val.lower(), now, ref=pid, name=name, ts=ts)
                n_ioc += 1
        if not j.get("next"):
            break
    return intel.add_domains(conn, "otx", items, now, only_known=pid in OTX_KNOWN_ONLY), n_ioc


def _read(conn, c, now, st, pid, name, mod, pages):
    if mod and meta_get(conn, f"otx:pulse:{pid}") == mod:
        return                                          # unchanged since it was read
    res, n_ioc = read_pulse(conn, c, pid, name, now, pages)
    if mod:
        meta_set(conn, f"otx:pulse:{pid}", mod)
    conn.commit()
    st["pulses"] += 1
    st["iocs"] += n_ioc
    for k in ("new", "baseline", "added_source", "seen", "evidence_only"):
        st[k] += res[k]


def feed(conn, c, now, st):
    """The curated pulses (one pass)."""
    for pid, name in OTX_PULSES.items():
        _read(conn, c, now, st, pid, name, None, OTX_MAX_PAGES)
    return True


def search_feed(conn, c, now, st):
    """The pulse search and the pulses it finds (a pass of its own: the search alone takes ~12 s)."""
    for pid, name, mod in search_pulses(c, now):
        _read(conn, c, now, st, pid, name, mod, 1)
        st["search_pulses"] += 1
    return True


def pick_enrich(conn, now, limit=None):
    limit = OTX_ENRICH_PER_PASS if limit is None else limit
    return [r[0] for r in conn.execute(
        "SELECT d.domain FROM domains d JOIN domain_dns n ON n.domain=d.domain AND n.status='ok' LEFT JOIN otx_domain_info o ON "
        "o.domain=d.domain WHERE d.listed=1 AND d.first_seen IS NOT NULL AND (o.domain IS NULL OR o.checked_at<? OR "
        "(o.status='error' AND o.checked_at<?)) ORDER BY (d.sources & ?)!=0, d.first_seen DESC, d.domain LIMIT ?",
        (now - OTX_ENRICH_RECHECK_SEC, now - ERROR_RETRY_SEC, dm.FEED_MASK, limit))]


def enrich(conn, c, now, st):
    for d in pick_enrich(conn, now):
        try:
            j = c.request("GET", f"{OTX_API}/indicators/hostname/{d}/general", max_bytes=4 * 2 ** 20, timeout=OTX_LOOKUP_TIMEOUT)
            pi = j.get("pulse_info") or {}
            top = [dict(id=str(p.get("id")), name=str(p.get("name") or "")[:200]) for p in (pi.get("pulses") or [])[:3] if isinstance(p, dict)]
            conn.execute("INSERT OR REPLACE INTO otx_domain_info(domain,checked_at,status,pulses,top) VALUES(?,?,'ok',?,?)",
                         (d, now, int(pi.get("count") or 0), json.dumps(top, ensure_ascii=False)))
            st["enriched"] += 1
            st["with_pulses"] += bool(pi.get("count"))
        except intel.Stop:
            raise
        except Exception as e:  # noqa: BLE001 - this domain only; tried again after the recheck time
            conn.execute("INSERT OR REPLACE INTO otx_domain_info(domain,checked_at,status,pulses,top) VALUES(?,?,'error',NULL,NULL)", (d, now))
            st["errors"] += 1
            log.info("otx general %s: %s", d, intel.scrub(e, c.headers.get("X-OTX-API-KEY")))
        conn.commit()


def pick_pdns(conn, now, limit=None):
    """[(ip, seed domain)]: current IPv4 of alive listed domains (ours first, newest first), ASN known and not skipped."""
    limit = OTX_PDNS_PER_PASS if limit is None else limit
    # our own research IPs first (seed None): known-bad backend / hosting IPs, no ASN or CDN check, once a week each
    mine = [(r[0], None) for r in conn.execute(
        "SELECT r.ip FROM research_ips r LEFT JOIN otx_pdns_ips p ON p.ip=r.ip WHERE p.ip IS NULL OR p.checked_at<? OR "
        "(p.status='error' AND p.checked_at<?) ORDER BY r.role!='backend', r.campaign, r.ip LIMIT ?",
        (now - OTX_PDNS_RECHECK_SEC, now - ERROR_RETRY_SEC, limit))]
    if len(mine) >= limit:
        return mine
    rows = conn.execute(
        "SELECT i.ip,d.domain,a.asn FROM domains d JOIN domain_dns n ON n.domain=d.domain AND n.status='ok' "
        "JOIN domain_ips i ON i.domain=d.domain AND i.last_seen=n.resolved_at JOIN ip_asn a ON a.ip=i.ip "
        "LEFT JOIN otx_pdns_ips p ON p.ip=i.ip WHERE d.listed=1 AND d.first_seen IS NOT NULL AND a.asn IS NOT NULL AND "
        "(p.ip IS NULL OR p.checked_at<? OR (p.status='error' AND p.checked_at<?)) ORDER BY (d.sources & ?)!=0, d.first_seen DESC, "
        "d.domain, i.ip", (now - OTX_PDNS_RECHECK_SEC, now - ERROR_RETRY_SEC, dm.FEED_MASK)).fetchall()
    out, seen = list(mine), {ip for ip, _ in mine}
    limit = max(0, limit)
    for ip, d, asn in rows:
        if ip in seen or str(asn) in PDNS_SKIP_ASNS or dm.shared_platform(d):
            continue
        try:
            x = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if x.version != 4 or x.is_loopback or x.is_link_local or x.is_multicast or x.is_unspecified or any(x in n for n in LOCAL_NETS):
            continue
        seen.add(ip)
        out.append((ip, d))
        if len(out) >= limit:
            break
    return out


def apply_pdns(conn, ip, seed, records, now):
    """Passive-DNS records of one IP -> status, added domains. See the module docstring for the rule."""
    hosts = {}
    for x in records:
        if not isinstance(x, dict) or x.get("record_type") not in (None, "A"):
            continue
        h = dm.normalize(x.get("hostname"))
        if not h:
            continue
        last = _ts(x.get("last")) or 0
        first = _ts(x.get("first")) or last
        e = hosts.setdefault(h, [first, last])
        e[0], e[1] = min(e[0], first), max(e[1], last)
    if len(hosts) > OTX_PDNS_MAX_HOSTS:
        return "shared", 0
    names = sorted(hosts)
    have = {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT domain,sources,listed FROM domains WHERE domain IN ({','.join('?' * len(part))})", part):
            have[r[0]] = r
    others = [h for h in names if h != seed and h in have and have[h]["listed"]]
    if not others and seed is not None:             # seed None = a research IP: known bad, nothing else is required
        return "no_other", 0
    added = 0
    for h in sorted(names, key=lambda x: -hosts[x][1]):
        if h == seed:
            continue
        if h not in have:
            if (hosts[h][1] < now - OTX_PDNS_FRESH_SEC or added >= OTX_PDNS_MAX_NEW or intel.host_of(h) is None):
                continue
            conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)",
                         (h, dm.PDNS_BIT, min(hosts[h][0] or now, now), now))
            added += 1
        elif not have[h]["listed"]:
            continue                                    # a delisted domain is not re-listed by the pivot
        conn.execute("INSERT OR IGNORE INTO domain_pivots(domain,via,value,seed_domain,uuid,seen_at) VALUES(?,'otx_pdns',?,?,NULL,?)",
                     (h, ip, seed, now))
    return "ok", added


def pdns(conn, c, now, st):
    for ip, seed in pick_pdns(conn, now):
        try:
            j = c.request("GET", f"{OTX_API}/indicators/IPv4/{ip}/passive_dns", max_bytes=8 * 2 ** 20, timeout=OTX_LOOKUP_TIMEOUT)
            recs = j.get("passive_dns") or []
            status, added = apply_pdns(conn, ip, seed, recs, now)
            conn.execute("INSERT OR REPLACE INTO otx_pdns_ips(ip,checked_at,status,hostnames,added,seed_domain) VALUES(?,?,?,?,?,?)",
                         (ip, now, status, len({str(x.get('hostname')) for x in recs if isinstance(x, dict)}), added, seed))
            st["pdns_ips"] += 1
            st["pdns_added"] += added
        except intel.Stop:
            raise
        except Exception as e:  # noqa: BLE001
            conn.rollback()
            conn.execute("INSERT OR REPLACE INTO otx_pdns_ips(ip,checked_at,status,hostnames,added,seed_domain) VALUES(?,?,'error',NULL,0,?)",
                         (ip, now, seed))
            st["errors"] += 1
            log.info("otx pdns %s: %s", ip, intel.scrub(e, c.headers.get("X-OTX-API-KEY")))
        conn.commit()


def otx_pass(conn, now, deadline, key=None):
    """Feed (when due), enrichment and passive DNS inside the time box. Counts dict; never raises."""
    st = dict(pulses=0, iocs=0, new=0, baseline=0, added_source=0, seen=0, evidence_only=0, search_pulses=0, enriched=0, with_pulses=0, pdns_ips=0, pdns_added=0,
              errors=0, stopped=None)
    if not key:
        intel.mark(conn, "otx", now, "no key")
        st["note"] = "OTX needs OTX_API_KEY: skipped"
        return st
    if not intel.due(conn, "intel:otx:pass", OTX_PASS_SEC, now, retry=0):
        st["note"] = "not due"
        return st
    c = intel.Client(HOST, {"X-OTX-API-KEY": key}, deadline, pace=0.3)
    feed_ok = None
    try:
        if intel.due(conn, "intel:otx", OTX_FEED_SEC, now):
            try:
                feed_ok = feed(conn, c, now, st)
            except intel.Stop:
                raise
            except Exception as e:  # noqa: BLE001
                conn.rollback()
                feed_ok = False
                st["errors"] += 1
                log.warning("otx feed failed: %s", intel.scrub(e, key))
        elif intel.due(conn, "intel:otx:search", OTX_FEED_SEC, now):
            try:
                search_feed(conn, c, now, st)
                meta_set(conn, "intel:otx:search:at", now)
            except intel.Stop:
                raise
            except Exception as e:  # noqa: BLE001 - tried again after an hour
                conn.rollback()
                meta_set(conn, "intel:otx:search:try", now)
                st["errors"] += 1
                log.info("otx search: %s", intel.scrub(e, key))
            conn.commit()
        enrich(conn, c, now, st)
        pdns(conn, c, now, st)
    except intel.Stop as e:
        conn.rollback()
        st["stopped"] = str(e)
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        st["stopped"] = "failed"
        log.warning("otx pass failed: %s", intel.scrub(e, key))
    meta_set(conn, "intel:otx:pass:at", now)
    if feed_ok is True:
        intel.mark(conn, "otx", now, "ok", ok=True)
    elif feed_ok is False:
        intel.mark(conn, "otx", now, "failed", ok=False)
    elif meta_get(conn, "intel:otx:status") in (None, "no key"):
        intel.mark(conn, "otx", now, "partial" if st["stopped"] else "ok")
    conn.commit()
    return st
