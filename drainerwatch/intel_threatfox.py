"""abuse.ch ThreatFox (optional ABUSECH_AUTH_KEY; only threatfox-api.abuse.ch is called, the key only in its Auth-Key header).

Every THREATFOX_SEC: `taginfo` for each tag in THREATFOX_TAGS and `get_iocs` for the last day, kept when a tag or the malware
name contains a THREATFOX_KEYWORDS word (and, for the broad `crypto` tag, when the IOC is also tagged `phishing`).
domain / url host -> `domains` with the `threatfox` bit (listing source, additive); every kept IOC (domain, url, ip:port,
sha256, md5) -> intel_iocs with malware, tags, confidence, reporter and ThreatFox's first_seen. Never raises.
Checked 2026-12-01: ThreatFox has no drainer tag or malware family; the crypto + phishing sha256 (Snoopy Triage) are the only
matches, so this source mostly adds file hashes."""
import logging
import re
from datetime import datetime, timezone

from . import domains as dm
from . import intel
from .constants import THREATFOX_API, THREATFOX_KEYWORDS, THREATFOX_SEC, THREATFOX_TAGS

log = logging.getLogger("drainerwatch.intel_threatfox")
HOST = "threatfox-api.abuse.ch"
MD5_RE = re.compile(r"[0-9a-f]{32}")
IP_PORT_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}")


def _ts(s):
    try:
        return int(datetime.strptime(str(s).replace(" UTC", ""), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


def keep(x, tag=None):
    """A drainer / crypto-phishing IOC? See the module docstring."""
    tags = [str(t).lower() for t in x.get("tags") or []]
    mal = str(x.get("malware_printable") or x.get("malware") or "").lower()
    if any(k in t for k in THREATFOX_KEYWORDS for t in tags) or any(k in mal for k in THREATFOX_KEYWORDS):
        return True
    return tag == "crypto" and "crypto" in tags and "phishing" in tags


def apply(conn, rows, now):
    """Store kept IOCs. Returns (domain result, iocs stored)."""
    items, n = [], 0
    for x in rows:
        typ, val = x.get("ioc_type"), str(x.get("ioc") or "").strip()
        ref, ts = str(x.get("id") or ""), _ts(x.get("first_seen"))
        tags = [str(t) for t in x.get("tags") or []]
        name = str(x.get("malware_printable") or x.get("malware") or "")
        label = (name + (" · " + ", ".join(tags) if tags else ""))[:200]
        kw = dict(ref=ref, name=name, tags=tags, confidence=x.get("confidence_level") if isinstance(x.get("confidence_level"), int) else None,
                  reporter=x.get("reporter"), ts=ts)
        if typ in ("domain", "url"):
            items.append((val, ref, label, ts))
            intel.store_ioc(conn, "threatfox", typ, val if typ == "url" else (dm.normalize(val) or val), now, **kw)
        elif typ == "sha256_hash" and dm.SHA_RE.fullmatch(val.lower()):
            intel.store_ioc(conn, "threatfox", "sha256", val.lower(), now, **kw)
        elif typ == "md5_hash" and MD5_RE.fullmatch(val.lower()):
            intel.store_ioc(conn, "threatfox", "md5", val.lower(), now, **kw)
        elif typ == "ip:port" and IP_PORT_RE.fullmatch(val):
            intel.store_ioc(conn, "threatfox", "ip_port", val, now, **kw)
        else:
            continue
        n += 1
    return intel.add_domains(conn, "threatfox", items, now), n


def threatfox_pass(conn, now, deadline, key=None):
    """Counts dict; never raises."""
    st = dict(calls=0, iocs=0, new=0, baseline=0, added_source=0, seen=0, errors=0, stopped=None)
    if not key:
        intel.mark(conn, "threatfox", now, "no key")
        st["note"] = "ThreatFox needs ABUSECH_AUTH_KEY: skipped"
        return st
    if not intel.due(conn, "intel:threatfox", THREATFOX_SEC, now):
        st["note"] = "not due"
        return st
    c = intel.Client(HOST, {"Auth-Key": key}, deadline, pace=0.5)
    rows = {}
    try:
        for tag in THREATFOX_TAGS:
            j = c.request("POST", THREATFOX_API, body={"query": "taginfo", "tag": tag, "limit": 1000})
            st["calls"] += 1
            if isinstance(j.get("data"), list):
                rows.update((str(x.get("id")), x) for x in j["data"] if isinstance(x, dict) and keep(x, tag))
        j = c.request("POST", THREATFOX_API, body={"query": "get_iocs", "days": 1})
        st["calls"] += 1
        if isinstance(j.get("data"), list):
            rows.update((str(x.get("id")), x) for x in j["data"] if isinstance(x, dict) and keep(x))
        res, st["iocs"] = apply(conn, list(rows.values()), now)
        for k in ("new", "baseline", "added_source", "seen"):
            st[k] = res[k]
        conn.commit()
        intel.mark(conn, "threatfox", now, "ok", ok=True)
    except intel.Stop as e:
        conn.rollback()
        st["stopped"] = str(e)
        intel.mark(conn, "threatfox", now, "partial")
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        st["errors"] += 1
        st["stopped"] = "failed"
        log.warning("threatfox pass failed: %s", intel.scrub(e, key))
        intel.mark(conn, "threatfox", now, "failed", ok=False)
    return st
