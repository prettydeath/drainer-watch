"""State, corroboration score and confidence of a published domain row (domains.payload).

state (row_state):   suspended  RDAP says the registrar / registry holds the domain (rdap.is_hold): evidence of abuse, row kept
                     dead       latest DNS answer nxdomain / noanswer on DOMAIN_DEAD_MIN_CHECKS checks in a row, or for more than
                                DOMAIN_DEAD_AFTER_SEC (since the first failing answer, else since first_seen)
                     alive      everything else (also: not resolved yet, one failing answer so far)
evidence (signals):  kit (qualified kit file) | brand (favicon / title match of a watched brand) | project_id (projectId shared with
                     another domain) | urlscan_malicious (verdicts.overall.malicious of its harvested scan) | listed (listed by another
                     source: one source for a domain found by us, two for a feed domain) | research (our research seed, `confirmed`)
score (constants SCORE_*): alive + evidence 3, alive 2, suspended 1, dead 0. The published order inside the found-by-us block and
                     inside the feed block is (score desc, newest first_seen).
confidence (brand rows only): `likely` while the brand match is the only signal; `confirmed` once a second one exists: third-party
                     backend host (not the brand's own), web3 / wallet-connect requests or a projectId, urlscan malicious verdict,
                     listed by any source, kit file, shared projectId, registrar hold. Research rows carry the file's confidence."""
from . import brandwatch
from . import domains as dm
from .constants import (DOMAIN_DEAD_AFTER_SEC, DOMAIN_DEAD_MIN_CHECKS, SCORE_ALIVE, SCORE_ALIVE_EVIDENCED, SCORE_DEAD, SCORE_SUSPENDED)

SECOND_SIGNALS = ("backend_host", "web3", "urlscan_malicious", "listed_any", "kit", "project_id", "registrar_hold")


def row_state(held, dns_status, nx_checks, nx_since, first_seen, now):
    """suspended | dead | alive (see the module doc). Timestamps in seconds; first_seen / nx_since may be None."""
    if held:
        return "suspended"
    if dns_status in ("nxdomain", "noanswer"):
        since = nx_since or first_seen
        if (nx_checks or 0) >= DOMAIN_DEAD_MIN_CHECKS or (since is not None and now - since > DOMAIN_DEAD_AFTER_SEC):
            return "dead"
    return "alive"


def score(state, evidenced):
    if state == "suspended":
        return SCORE_SUSPENDED
    if state == "dead":
        return SCORE_DEAD
    return SCORE_ALIVE_EVIDENCED if evidenced else SCORE_ALIVE


def facts(conn, names):
    """{domain: {malicious, web3, hosts: [str], shared_pid}} straight from the tables, for the published rows."""
    out = {n: dict(malicious=False, web3=False, hosts=[], shared_pid=False) for n in names}
    for i in range(0, len(names), 400):
        part = names[i:i + 400]
        qs = ",".join("?" * len(part))
        for r in conn.execute(f"SELECT domain,MAX(malicious),MAX(web3) FROM scan_harvest WHERE status='ok' AND domain IN ({qs}) GROUP BY domain", part):
            out[r[0]]["malicious"], out[r[0]]["web3"] = bool(r[1]), bool(r[2])
        for r in conn.execute(f"SELECT DISTINCT domain,host FROM scan_hosts WHERE domain IN ({qs})", part):
            out[r[0]]["hosts"].append(r[1])
        for r in conn.execute(f"SELECT DISTINCT p.domain FROM domain_projectids p WHERE p.domain IN ({qs}) AND EXISTS "
                              f"(SELECT 1 FROM domain_projectids q WHERE q.project_id=p.project_id AND q.domain!=p.domain)", part):
            out[r[0]]["shared_pid"] = True
    return out


def _official(campaign):
    if campaign and campaign.startswith("brand_"):
        for b in brandwatch.load_config():
            if "brand_" + b["key"] == campaign:
                return b["official"]
    return []


def assess(e, fact, held, now, first_seen_ts, dns_meta, research_conf):
    """Sets state / evidence / score / confidence on the published row dict `e` (needs: sources, also, campaign, kit_hashes,
    project_ids, dns). `dns_meta` = (nx_checks, nx_since) of domain_dns; `research_conf` = file confidence or None."""
    st = (e.get("dns") or {}).get("status")
    state = row_state(held, st, dns_meta[0], dns_meta[1], first_seen_ts, now)
    feed = [s for s in e["sources"] if s in _FEED_NAMES]
    lists = set(feed) | {a["src"] for a in e.get("also") or []}
    camp = e.get("campaign") or ""
    brand = camp.startswith("brand_")
    ev = []
    if e.get("kit_hashes"):
        ev.append("kit")
    if brand:
        ev.append("brand")
    if fact["shared_pid"]:
        ev.append("project_id")
    if fact["malicious"]:
        ev.append("urlscan_malicious")
    if len(lists) >= (2 if feed else 1):
        ev.append("listed")
    if research_conf == "confirmed":
        ev.append("research")
    e["state"] = state
    e["evidence"] = ev
    e["score"] = score(state, bool(ev))
    if held:
        e["registrar_hold"] = True
    if research_conf:
        e["confidence"] = research_conf
    elif brand:
        off = _official(camp)
        backend = [h for h in fact["hosts"] if not any(h == o or h.endswith("." + o) for o in off)]
        second = (bool(backend) or fact["web3"] or bool(e.get("project_ids")) or fact["malicious"] or bool(lists) or bool(e.get("kit_hashes"))
                  or fact["shared_pid"] or held)
        e["confidence"] = "confirmed" if second else "likely"
    return e


_FEED_NAMES = frozenset(dm.BIT_NAME[b] for b in dm.BIT_NAME if b & dm.FEED_MASK)
