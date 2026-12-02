"""The project's own research seeds: domains, kit backend hosts, WalletConnect projectIds and backend IPs from our investigations
(drainerwatch/data/research_iocs.json). Technical indicators only - no personal data, no case text.

  {"campaigns": {slug: {"en", "uk"}},
   "domains": [{"domain", "campaign", "role": lure|backend, "confidence": confirmed|likely, "first_seen": YYYY-MM-DD|null}],
   "project_ids": [{"id", "campaign"}], "ips": [{"ip", "campaign", "role": backend|hosting}]}

`sync()` runs on every domains run (cheap: it does nothing while the file content is unchanged) and is idempotent:
- every domain becomes a listed row with the `research` bit (domains.sources, "found by us" like the kit pivot; first_seen = the date
  in the file, else the day it was first added); an existing row only gets the bit (and a first_seen when it was a baseline row).
  The bit is never cleared: a domain removed from the file stays listed.
- campaign / role / confidence live in research_domains (UI line per row, IOC files); projectIds and IPs in their own tables.
IPs feed the OTX passive-DNS pivot (intel_otx.pick_pdns): they skip the ASN checks and the "another listed domain" rule, the
>50-hostnames rule still applies. Never raises."""
import hashlib
import ipaddress
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from . import domains as dm
from .db import meta_get, meta_set
from .util import redact

log = logging.getLogger("drainerwatch.research")
RESEARCH_FILE = Path(__file__).with_name("data") / "research_iocs.json"
PID_RE = re.compile(r"[0-9a-f]{32}")
ROLES = ("lure", "backend")
CONFIDENCE = ("confirmed", "likely")
IP_ROLES = ("backend", "hosting")


def _day(s):
    try:
        return int(datetime.strptime(str(s), "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


def load_file(path=None):
    """Validated content of the file: {campaigns, domains, project_ids, ips} (bad entries dropped); empty when missing / broken."""
    out = dict(campaigns={}, domains=[], project_ids=[], ips=[])
    try:
        raw = json.loads(Path(path or RESEARCH_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return out
    if not isinstance(raw, dict):
        return out
    camps = raw.get("campaigns") if isinstance(raw.get("campaigns"), dict) else {}
    for k, v in camps.items():
        if isinstance(v, dict) and isinstance(v.get("en"), str):
            out["campaigns"][str(k)] = dict(en=v["en"], uk=v["uk"] if isinstance(v.get("uk"), str) else v["en"])
    seen = set()
    for x in raw.get("domains") or []:
        if not isinstance(x, dict):
            continue
        d = dm.normalize(x.get("domain"))
        if not d or d in seen or x.get("campaign") not in out["campaigns"]:
            continue
        seen.add(d)
        out["domains"].append(dict(domain=d, campaign=x["campaign"], role=x.get("role") if x.get("role") in ROLES else "lure",
                                   confidence=x.get("confidence") if x.get("confidence") in CONFIDENCE else "likely",
                                   first_seen=_day(x.get("first_seen"))))
    for x in raw.get("project_ids") or []:
        if isinstance(x, dict) and PID_RE.fullmatch(str(x.get("id") or "").lower()) and x.get("campaign") in out["campaigns"]:
            out["project_ids"].append(dict(id=x["id"].lower(), campaign=x["campaign"]))
    for x in raw.get("ips") or []:
        try:
            ip = ipaddress.ip_address(str(x.get("ip")))
        except (ValueError, AttributeError):
            continue
        if ip.version == 4 and ip.is_global and x.get("campaign") in out["campaigns"] and x.get("role") in IP_ROLES:
            out["ips"].append(dict(ip=str(ip), campaign=x["campaign"], role=x["role"]))
    return out


def campaign_labels(path=None):
    """{slug: {en, uk}} of the file."""
    return load_file(path)["campaigns"]


def sync(conn, now, path=None):
    """Load the file into the tables and the domains table. Returns dict(domains, added, ips, project_ids) or None when unchanged.
    Never raises."""
    try:
        p = Path(path or RESEARCH_FILE)
        text = p.read_text(encoding="utf-8") if p.exists() else ""
        sig = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if meta_get(conn, "research:sig") == sig:
            return None
        data = load_file(p)
        added = 0
        conn.execute("DELETE FROM research_domains")
        conn.execute("DELETE FROM research_ips")
        conn.execute("DELETE FROM research_pids")
        for x in data["domains"]:
            conn.execute("INSERT INTO research_domains(domain,campaign,role,confidence) VALUES(?,?,?,?)",
                         (x["domain"], x["campaign"], x["role"], x["confidence"]))
            ts = min(x["first_seen"] or now, now)
            r = conn.execute("SELECT sources,first_seen,listed FROM domains WHERE domain=?", (x["domain"],)).fetchone()
            if r is None:
                conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)",
                             (x["domain"], dm.RESEARCH_BIT, ts, now))
                added += 1
            elif not r["sources"] & dm.RESEARCH_BIT or not r["listed"] or r["first_seen"] is None:
                conn.execute("UPDATE domains SET sources=sources|?, listed=1, last_seen=?, first_seen=COALESCE(first_seen,?) WHERE domain=?",
                             (dm.RESEARCH_BIT, now, ts, x["domain"]))
        conn.executemany("INSERT INTO research_ips(ip,campaign,role) VALUES(?,?,?)", [(x["ip"], x["campaign"], x["role"]) for x in data["ips"]])
        conn.executemany("INSERT INTO research_pids(id,campaign) VALUES(?,?)", [(x["id"], x["campaign"]) for x in data["project_ids"]])
        meta_set(conn, "research:sig", sig)
        conn.commit()
        return dict(domains=len(data["domains"]), added=added, ips=len(data["ips"]), project_ids=len(data["project_ids"]))
    except Exception as e:  # noqa: BLE001 - the seeds are an extra; the run goes on
        conn.rollback()
        log.warning("research seeds failed: %s", redact(e))
        return None


def row_info(conn, names):
    """{domain: campaign slug} for the published rows."""
    out = {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT domain,campaign FROM research_domains WHERE domain IN ({','.join('?' * len(part))})", part):
            out[r[0]] = r[1]
    return out


def counts(conn):
    """{campaign: domains} of the loaded seeds."""
    return {r[0]: r[1] for r in conn.execute("SELECT campaign,COUNT(*) FROM research_domains GROUP BY campaign")}


def ioc_rows(conn):
    """IOC rows (pivot.IOC_COLUMNS): backend hosts (kit_host), projectIds and IPs, source `research`, name = campaign slug."""
    base = dict(first_seen="", last_seen="", domains=None, listed=None, found_by_us=None, cluster="", status="", size=None, path="",
                source="research", tags="", cluster_name="")
    out = [dict(base, type="kit_host", value=r["domain"], name=r["campaign"], tags=r["confidence"] or "")
           for r in conn.execute("SELECT * FROM research_domains WHERE role='backend' ORDER BY campaign,domain")]
    out += [dict(base, type="walletconnect_project_id", value=r["id"], name=r["campaign"])
            for r in conn.execute("SELECT * FROM research_pids ORDER BY campaign,id")]
    out += [dict(base, type="ip", value=r["ip"], name=r["campaign"], tags=r["role"] or "")
            for r in conn.execute("SELECT * FROM research_ips ORDER BY campaign,ip")]
    return out


def confidences(conn, names):
    """{domain: confirmed|likely} of the research seeds among the published rows."""
    out = {}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        for r in conn.execute(f"SELECT domain,confidence FROM research_domains WHERE confidence IS NOT NULL AND domain IN ({','.join('?' * len(part))})", part):
            out[r[0]] = r[1]
    return out
