"""Registrant grouping of domains (PhishDestroy DestroyScammers data/data.json: domains grouped by registrant e-mail).

PERSONAL DATA: the file also carries e-mails, names, Google ids, photos and phones. None of it is kept: only `email` and `domains` are
read, the e-mail is replaced at once by a salted hash (`grp`, REGISTRANT_SALT) and every other field is dropped. The hash is a grouping
key in our database only; it is never published (no e-mail, name or hash reaches data.json, the index file or the IOC files).

Pivot (daily): a group of at most REGISTRANT_MAX_GROUP domains that holds a confirmed seed - a domain found by us through the kit
pivot, a brand watch or our research seeds (domains.PIVOT_BIT / RESEARCH_BIT), or a domain linked to a tracked address - gives its other
domains as found by us (`registrant` bit; evidence row via `registrant`: value = group size, seed = the seed domain; the UI shows
"same registrant as <seed> (N domains)"). A candidate must be in a list already (any FEED_MASK source, PhishDestroy's included) or
resolve now (DoH, REGISTRANT_RESOLVE_PER_RUN per run, REGISTRANT_MAX_TRIES tries); otherwise it is not taken. No apex-age rule: a
registrant group is not a urlscan result, so no age is at hand. Seeds are never other registrant / similar / passive-DNS finds.
Never raises."""
import hashlib
import json
import logging

from . import domains as dm
from . import intel
from .constants import (DESTROYSCAMMERS_URL, REGISTRANT_MAX_BYTES, REGISTRANT_MAX_GROUP, REGISTRANT_MAX_TRIES, REGISTRANT_RESOLVE_PER_RUN,
                        REGISTRANT_SALT, REGISTRANT_SEC)
from .db import meta_get, meta_set
from .util import redact

log = logging.getLogger("drainerwatch.intel_registrant")
BIT = dm.REGISTRANT_BIT
SEED_MASK = dm.PIVOT_BIT | dm.RESEARCH_BIT
RETRY_SEC = 3600
SAMPLE = 12


def group_id(email):
    """Salted hash of a registrant e-mail (lower-case, trimmed): the grouping key. 64 bits of it are kept."""
    return hashlib.sha256((REGISTRANT_SALT + "\0" + str(email).strip().lower()).encode("utf-8")).hexdigest()[:16]


def ingest(conn, body):
    """Replace the groups with those of `body` (data.json bytes). Only groups of two or more domains are kept. Returns the group count."""
    j = json.loads(body)
    recs = j.get("emails") if isinstance(j, dict) else None
    if not isinstance(recs, list):
        raise RuntimeError("no `emails` list")
    rows, groups = [], set()
    for rec in recs:
        if not isinstance(rec, dict) or not isinstance(rec.get("email"), str) or not isinstance(rec.get("domains"), list):
            continue
        ds = sorted({d for d in (dm.normalize(x) for x in rec["domains"] if isinstance(x, str)) if d})
        if len(ds) < 2:
            continue
        total = rec.get("total_domains")
        size = max(len(ds), total if isinstance(total, int) and not isinstance(total, bool) else 0)
        g = group_id(rec["email"])
        groups.add(g)
        rows += [(g, d, size) for d in ds]
    del j, recs                                              # the personal fields go with the parsed file
    if len(groups) < 100:
        raise RuntimeError(f"too few groups ({len(groups)})")
    conn.execute("DELETE FROM registrant_domains")
    conn.executemany("INSERT OR IGNORE INTO registrant_domains(grp,domain,size) VALUES(?,?,?)", rows)
    return len(groups)


def seeds(conn):
    """{group: (size, [seed domains])} of groups with 2..REGISTRANT_MAX_GROUP domains that hold a confirmed seed."""
    out = {}
    for r in conn.execute(
            "SELECT r.grp,r.size,r.domain FROM registrant_domains r JOIN domains d ON d.domain=r.domain WHERE d.listed=1 AND r.size<=? AND "
            "((d.sources & ?)!=0 OR EXISTS (SELECT 1 FROM domain_links l WHERE l.domain=r.domain)) ORDER BY r.grp, (d.sources & ?)=0, r.domain",
            (REGISTRANT_MAX_GROUP, SEED_MASK, dm.RESEARCH_BIT)):
        out.setdefault(r[0], (r[1], []))[1].append(r[2])
    return out


def _evidence(conn, d, size, seed, now):
    conn.execute("INSERT OR IGNORE INTO domain_pivots(domain,via,value,seed_domain,uuid,seen_at) VALUES(?,'registrant',?,?,NULL,?)",
                 (d, str(size), seed, now))


def pivot(conn, now, deadline, st):
    doh = None
    todo = []                                                 # (domain, grp, seed, size) that must resolve first
    sample = []
    for grp, (size, sd) in seeds(conn).items():
        seed = sd[0]
        for (d,) in conn.execute("SELECT domain FROM registrant_domains WHERE grp=? ORDER BY domain", (grp,)).fetchall():
            if d in sd or intel.host_of(d) is None or dm.shared_platform(d):
                continue
            st["candidates"] += 1
            r = conn.execute("SELECT sources,listed FROM domains WHERE domain=?", (d,)).fetchone()
            if r is not None and r["sources"] & dm.OURS_MASK:
                _evidence(conn, d, size, seed, now)           # already ours (kit pivot, research ...): evidence only
            elif r is not None and r["listed"] and r["sources"] & dm.FEED_MASK:
                conn.execute("UPDATE domains SET sources=sources|?, last_seen=? WHERE domain=?", (BIT, now, d))
                _evidence(conn, d, size, seed, now)
                st["tagged"] += 1
                sample.append((d, seed, size, "list"))
            else:
                p = conn.execute("SELECT state,tries,checked_at FROM registrant_pending WHERE domain=?", (d,)).fetchone()
                if p is None:
                    conn.execute("INSERT INTO registrant_pending(domain,grp,seed,size,state,tries) VALUES(?,?,?,?,'pending',0)", (d, grp, seed, size))
                    todo.append((d, grp, seed, size))
                elif p["state"] == "pending" and (p["checked_at"] or 0) < now - 20 * 3600:
                    todo.append((d, grp, seed, size))
    for d, grp, seed, size in todo[:REGISTRANT_RESOLVE_PER_RUN]:
        try:
            doh = doh or dm._Doh(deadline)
            res = dm.resolve_domain(doh, d)
        except dm._Stop:
            break
        except Exception:  # noqa: BLE001
            continue
        if res["status"] == "ok":
            if conn.execute("SELECT 1 FROM domains WHERE domain=?", (d,)).fetchone():
                conn.execute("UPDATE domains SET sources=sources|?, listed=1, last_seen=? WHERE domain=?", (BIT, now, d))
            else:
                conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", (d, BIT, now, now))
            dm.store_dns(conn, d, now, res)
            _evidence(conn, d, size, seed, now)
            conn.execute("UPDATE registrant_pending SET state='added',checked_at=? WHERE domain=?", (now, d))
            st["resolved_added"] += 1
            sample.append((d, seed, size, "resolves"))
        else:
            tries = conn.execute("SELECT tries FROM registrant_pending WHERE domain=?", (d,)).fetchone()[0] + 1
            conn.execute("UPDATE registrant_pending SET tries=?,checked_at=?,state=? WHERE domain=?",
                         (tries, now, "dead" if tries >= REGISTRANT_MAX_TRIES else "pending", d))
            st["unresolved"] += 1
    st["sample"] = sample[:SAMPLE]
    conn.commit()


def registrant_pass(conn, now, deadline, fetch=None):
    """Counts dict (note `not due` when nothing was done). `fetch(headers)` -> (status, headers, body) is the download (tests replace it)."""
    st = dict(groups=0, seed_groups=0, candidates=0, tagged=0, resolved_added=0, unresolved=0, sample=[])
    if not intel.due(conn, "intel:registrant", REGISTRANT_SEC, now, RETRY_SEC):
        st["note"] = "not due"
        return st
    try:
        k = "registrant:"
        hdr = {}
        if meta_get(conn, k + "etag"):
            hdr["If-None-Match"] = meta_get(conn, k + "etag")
        status, h, body = (fetch or (lambda hd: dm._get(DESTROYSCAMMERS_URL, hd, timeout=(10, 40), max_bytes=REGISTRANT_MAX_BYTES)))(hdr)
        if status == 200:
            st["groups"] = ingest(conn, body)
            meta_set(conn, k + "etag", h.get("ETag") or "")
            conn.commit()
        elif status != 304:
            raise RuntimeError(f"HTTP {status}")
        st["seed_groups"] = len(seeds(conn))
        pivot(conn, now, deadline, st)
        intel.mark(conn, "registrant", now, "ok", ok=True)
    except Exception as e:  # noqa: BLE001
        conn.rollback()
        st["error"] = redact(e)[:120]
        log.warning("registrant pass failed: %s", redact(e))
        intel.mark(conn, "registrant", now, "failed", ok=False)
    return st
