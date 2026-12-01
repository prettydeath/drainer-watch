"""Shared parts of the other intel sources (intel_otx.py, intel_threatfox.py, intel_chainabuse.py).

* A budgeted JSON client per source: paced, size-capped, the key sent only to the source's own host, a 429 / time box ends the
  pass, the key never in a log line or an error text.
* Domains of a source are listing sources like the feeds (bit in INTEL_SOURCES, part of FEED_BITS) but additive: a source never
  delists. The first read of a source is its baseline (first_seen NULL, like a feed's first read); later new domains get
  first_seen = now ("new in the lists"). Every listing is kept as an evidence row (intel_domains), every other IOC in intel_iocs.
* Cadence and status in meta: intel:<src>:at (last good read), :try (last failed one), :status, :note.
Nothing is ever deleted; a domain never changes a rating."""
import ipaddress
import json
import logging
import time
from urllib.parse import urlparse

import requests

from . import domains as dm
from .constants import INTEL_SOURCES
from .db import meta_get, meta_set
from .util import iso, redact as _redact

log = logging.getLogger("drainerwatch.intel")

_clock = time.monotonic         # tests replace these two
_sleep = time.sleep
MAX_BODY = 16 * 2 ** 20
SOURCES = tuple(INTEL_SOURCES)


class Stop(Exception):
    """Rate limited, or the pass's time box is spent."""


def scrub(e, *keys):
    s = _redact(e)
    for k in keys:
        if k:
            s = s.replace(k, "***")
    return s


class Client:
    """JSON over HTTPS to one host. `headers` (with the key) are sent only when the URL's host is `host`."""

    def __init__(self, host, headers, deadline, pace=0.5, auth=None):
        self.host, self.headers, self.deadline, self.pace, self.auth, self.calls = host, headers, deadline, pace, auth, 0

    def request(self, method, url, params=None, body=None, max_bytes=MAX_BODY, timeout=30):
        if urlparse(url).hostname != self.host:
            raise ValueError("refusing a request to another host")
        left = self.deadline - _clock()
        if left < 2:
            raise Stop("time box reached")
        if self.calls:
            _sleep(self.pace)
        self.calls += 1
        fn = requests.post if method == "POST" else requests.get
        kw = dict(params=params, headers=dict(self.headers, **{"User-Agent": "drainer-watch/0.1"}), timeout=(5, min(timeout, max(3, left - 1))),
                  stream=True)
        if body is not None:
            kw["json"] = body
        if self.auth:
            kw["auth"] = self.auth
        r = fn(url, **kw)
        try:
            if r.status_code == 429:
                raise Stop("rate limited")
            if r.status_code in (401, 403):
                raise RuntimeError(f"HTTP {r.status_code} (key refused)")
            if r.status_code != 200:
                raise RuntimeError(f"HTTP {r.status_code}")
            out, n = [], 0
            for chunk in r.iter_content(65536):
                n += len(chunk)
                if n > max_bytes:
                    raise RuntimeError("answer too large")
                out.append(chunk)
            return json.loads(b"".join(out))
        finally:
            r.close()


# ---------- cadence / status ----------
def due(conn, key, every, now, retry=3600):
    """True when `key` last succeeded `every` seconds ago or more and did not fail in the last `retry` seconds."""
    return (now - int(meta_get(conn, key + ":at", "0") or 0) >= every
            and now - int(meta_get(conn, key + ":try", "0") or 0) >= retry)


def mark(conn, src, now, status, note=None, ok=None):
    """Record a pass result. ok=True stamps :at (good read), ok=False stamps :try (failed); None stamps neither."""
    k = f"intel:{src}"
    meta_set(conn, k + ":status", status)
    meta_set(conn, k + ":checked", now)
    if note is not None:
        meta_set(conn, k + ":note", note)
    if ok is True:
        meta_set(conn, k + ":at", now)
        meta_set(conn, k + ":baseline", 1)        # the first complete read was the baseline
    elif ok is False:
        meta_set(conn, k + ":try", now)
    conn.commit()


def status(conn):
    """{source: {status, checked, at, domains}} for data.json `domains_total.sources_status`."""
    out = {}
    for src, bit in (*INTEL_SOURCES.items(), ("registrant", dm.REGISTRANT_BIT)):      # registrant: grouping source, domains = taken from groups
        k = f"intel:{src}"
        st = meta_get(conn, k + ":status")
        at = int(meta_get(conn, k + ":at", "0") or 0)
        chk = int(meta_get(conn, k + ":checked", "0") or 0)
        out[src] = dict(status=st or "never", at=iso(at) if at else "", checked=iso(chk) if chk else "",
                        domains=conn.execute("SELECT COUNT(*) FROM domains WHERE listed=1 AND (sources & ?)!=0", (bit,)).fetchone()[0])
    return out


# ---------- storage ----------
def host_of(raw):
    """A domain / hostname / URL from an intel source -> our normalized domain, or None (IPs, infrastructure, junk)."""
    d = dm.normalize(raw)
    if not d:
        return None
    try:
        ipaddress.ip_address(d)
        return None
    except ValueError:
        pass
    from .pivot import is_infra
    return None if is_infra(d) or "." not in d else d


def add_domains(conn, src, items, now, only_known=False):
    """items: [(raw domain / url, ref, name, ts or None)]. Adds / marks domains with the source bit (never delists) and keeps an
    evidence row per (domain, ref). Until the source's first complete read (mark(ok=True)) new domains are baseline (first_seen
    NULL). only_known: a broad list (mostly not crypto): only domains we already have get the bit; the others keep just the
    evidence row. Returns {new, baseline, added_source, seen, evidence_only}."""
    bit = INTEL_SOURCES[src]
    base_done = meta_get(conn, f"intel:{src}:baseline") == "1"
    out = dict(new=0, baseline=0, added_source=0, seen=0, evidence_only=0)
    seen = set()
    for raw, ref, name, ts in items:
        d = host_of(raw)
        if not d:
            continue
        if d not in seen:
            seen.add(d)
            r = conn.execute("SELECT sources,listed FROM domains WHERE domain=?", (d,)).fetchone()
            if r is None and only_known:
                out["evidence_only"] += 1
            elif r is None:
                conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)",
                             (d, bit, now if base_done else None, now))
                out["new" if base_done else "baseline"] += 1
            elif not r["sources"] & bit or not r["listed"]:
                conn.execute("UPDATE domains SET sources=sources|?, listed=1, last_seen=? WHERE domain=?", (bit, now, d))
                out["added_source"] += 1
        conn.execute("INSERT INTO intel_domains(domain,source,ref,name,first_seen,last_seen) VALUES(?,?,?,?,?,?) "
                     "ON CONFLICT(domain,source,ref) DO UPDATE SET last_seen=excluded.last_seen,name=COALESCE(excluded.name,name)",
                     (d, src, str(ref)[:64], (name or None) and str(name)[:200], ts or now, now))
    out["seen"] = len(seen)
    return out


def store_ioc(conn, src, typ, value, now, ref=None, name=None, tags=None, confidence=None, reporter=None, ts=None):
    conn.execute("INSERT INTO intel_iocs(source,type,value,ref,name,tags,confidence,reporter,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?) "
                 "ON CONFLICT(source,type,value) DO UPDATE SET last_seen=excluded.last_seen,ref=COALESCE(excluded.ref,ref),"
                 "name=COALESCE(excluded.name,name),tags=COALESCE(excluded.tags,tags),confidence=COALESCE(excluded.confidence,confidence),"
                 "reporter=COALESCE(excluded.reporter,reporter)",
                 (src, typ, str(value)[:500], ref and str(ref)[:64], name and str(name)[:200], tags and ",".join(tags)[:300],
                  confidence, reporter and str(reporter)[:80], ts or now, now))


# ---------- render ----------
ALSO_ITEMS = 3


def row_also(conn, names):
    """{domain: [also entries]} for the published rows: other sources that list it.
    phishdestroy: {src, n: 1, pd {...compact fields}} for our own finds (its /v1/intel record and / or its list verdict);
    otx: {src, n (pulses), items [{id, name}]} (lookup count when larger than the pulses we read);
    threatfox: {src, n, items [{id, name}]}; chainabuse: {src, n (reports), addresses [{chain, address}] max 3}."""
    out = {}
    for part in [names[i:i + 400] for i in range(0, len(names), 400)]:
        qs = ",".join("?" * len(part))
        ev = {}
        for r in conn.execute(f"SELECT domain,source,ref,name FROM intel_domains WHERE domain IN ({qs}) ORDER BY last_seen DESC, ref", part):
            ev.setdefault((r[0], r[1]), []).append(dict(id=r[2], name=r[3] or ""))
        info = {r[0]: r for r in conn.execute(f"SELECT domain,pulses,top FROM otx_domain_info WHERE status='ok' AND domain IN ({qs})", part)}
        addrs = {}
        for r in conn.execute(f"SELECT domain,chain,address,COUNT(DISTINCT report_id) n FROM chainabuse_addrs WHERE domain IN ({qs}) AND "
                              f"address!='' GROUP BY domain,chain,address ORDER BY n DESC, chain, address", part):
            addrs.setdefault(r[0], []).append(dict(chain=r[1], address=r[2]))
        pdi = {r["domain"]: r for r in conn.execute(f"SELECT * FROM pd_intel WHERE found=1 AND domain IN ({qs})", part)}
        pdc = {r["domain"]: r for r in conn.execute(f"SELECT * FROM pd_check WHERE threat=1 AND domain IN ({qs})", part)}
        for d in part:
            lst = []
            pd = pd_entry(pdi.get(d), pdc.get(d))
            if pd:
                lst.append(dict(src="phishdestroy", n=1, pd=pd))
            items = ev.get((d, "otx"), [])
            o = info.get(d)
            if o and o["pulses"]:
                try:
                    top = json.loads(o["top"] or "[]")
                except ValueError:
                    top = []
                seen = {x["id"] for x in items}
                items = items + [x for x in top if isinstance(x, dict) and x.get("id") not in seen]
            if items or (o and o["pulses"]):
                lst.append(dict(src="otx", n=max(len(items), (o["pulses"] if o else 0) or 0), items=items[:ALSO_ITEMS]))
            tf = ev.get((d, "threatfox"), [])
            if tf:
                lst.append(dict(src="threatfox", n=len(tf), items=tf[:ALSO_ITEMS]))
            ca = ev.get((d, "chainabuse"), [])
            if ca:
                lst.append(dict(src="chainabuse", n=len(ca), addresses=addrs.get(d, [])[:ALSO_ITEMS]))
            if lst:
                out[d] = lst
    return out


def pd_entry(i, c):
    """Compact PhishDestroy facts of one of our finds, or None. `i` = pd_intel row (found), `c` = pd_check row (threat). No empty fields."""
    out = {}
    if i is not None:
        out.update(brand=i["brand"], kit=i["kit"], drainer=i["drainer"] if i["drainer"] not in ("clean", "none", "unknown") else None, scam=i["scam"], vt=i["vt"], vt_vendors=i["vt_vendors"],
                   gsb=bool(i["gsb"]) or None, created=i["created"], status=i["status"])
    if c is not None:
        out.update(listed_in=c["listed_in"], severity=c["severity"], since=c["since"])
    return {k: v for k, v in out.items() if v not in (None, "")} or None


IOC_TYPES = {"sha256": "sha256", "md5": "md5", "ip_port": "ip_port", "url": "url"}


def ioc_rows(conn):
    """Intel-source IOC rows for kit-iocs.csv / .json (pivot.IOC_COLUMNS): sha256 / md5 / ip:port / url, raw values."""
    out = []
    for r in conn.execute("SELECT * FROM intel_iocs WHERE type IN ('sha256','md5','ip_port','url') ORDER BY source,type,value"):
        out.append(dict(type=r["type"], value=r["value"], first_seen=iso(r["first_seen"]) if r["first_seen"] else "",
                        last_seen=iso(r["last_seen"]) if r["last_seen"] else "", domains=None, listed=None, found_by_us=None,
                        cluster="", status="", size=None, path="", source=r["source"], name=(r["name"] or "")[:120],
                        tags=r["tags"] or "", cluster_name=""))
    return out
