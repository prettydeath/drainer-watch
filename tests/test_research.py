"""Own research seeds (research.py): loader, idempotent sync, found-by-us semantics, never delisted, priority in the urlscan / harvest /
Wayback queues, OTX passive-DNS seeding of research IPs, IOC rows, payload fields. Offline; every domain is made up (example TLDs)."""
import json

import pytest

from drainerwatch import domains, intel_otx, pivot, research, wayback
from drainerwatch.db import connect, meta_get
from drainerwatch.render import build_payload

NOW = 1_800_000_000                     # 2027-01-15 08:00 UTC
DAY = 86400
FILE = dict(
    campaigns={"camp_a": dict(en="Campaign A", uk="Кампанія А"), "camp_b": dict(en="Campaign B", uk="Кампанія Б")},
    domains=[
        dict(domain="lure-one.example", campaign="camp_a", role="lure", confidence="confirmed", first_seen="2027-01-10"),
        dict(domain="Lure-Two.EXAMPLE", campaign="camp_a", role="lure", confidence="likely", first_seen=None),
        dict(domain="api.backend-one.example", campaign="camp_a", role="backend", confidence="confirmed", first_seen="2027-01-01"),
        dict(domain="other.example", campaign="camp_b", role="weird", confidence="sure", first_seen="not a date"),
        dict(domain="bad domain", campaign="camp_a"), dict(domain="x.example", campaign="no_such_campaign"),
        dict(domain="lure-one.example", campaign="camp_b"),                       # duplicate: first wins
        "junk",
    ],
    project_ids=[dict(id="A" * 32, campaign="camp_a"), dict(id="short", campaign="camp_a"), dict(id="b" * 32, campaign="nope")],
    ips=[dict(ip="8.8.4.4", campaign="camp_a", role="backend"), dict(ip="9.9.9.9", campaign="camp_a", role="hosting"),
         dict(ip="192.0.2.7", campaign="camp_a", role="bogus"), dict(ip="not-an-ip", campaign="camp_a", role="backend"),
         dict(ip="10.0.0.1", campaign="camp_a", role="backend"), dict(ip="2001:db8::1", campaign="camp_a", role="backend")],
)


def db():
    return connect(":memory:")


@pytest.fixture()
def seeds(tmp_path, monkeypatch):
    p = tmp_path / "research_iocs.json"
    p.write_text(json.dumps(FILE), encoding="utf-8")
    monkeypatch.setattr(research, "RESEARCH_FILE", p)
    return p


def test_loader_validates_everything(seeds):
    d = research.load_file()
    assert [x["domain"] for x in d["domains"]] == ["lure-one.example", "lure-two.example", "api.backend-one.example", "other.example"]
    other = d["domains"][3]
    assert (other["role"], other["confidence"], other["first_seen"]) == ("lure", "likely", None)       # bad values fall back
    assert d["domains"][0]["first_seen"] == 1_799_539_200                                              # 2027-01-10 UTC
    assert d["project_ids"] == [dict(id="a" * 32, campaign="camp_a")]
    assert [x["ip"] for x in d["ips"]] == ["8.8.4.4", "9.9.9.9"]                                       # bad role / text / private / IPv6 dropped
    seeds.write_text("not json")
    assert research.load_file() == dict(campaigns={}, domains=[], project_ids=[], ips=[])
    seeds.unlink()
    assert research.load_file()["domains"] == []


def test_sync_adds_found_by_us_rows_and_is_idempotent(seeds):
    conn = db()
    r = research.sync(conn, NOW)
    assert r["domains"] == 4 and r["added"] == 4 and r["project_ids"] == 1
    rows = {x["domain"]: x for x in conn.execute("SELECT * FROM domains")}
    assert all(x["sources"] == domains.RESEARCH_BIT and x["listed"] == 1 for x in rows.values())
    assert rows["lure-one.example"]["first_seen"] == 1_799_539_200                  # the date in the file
    assert rows["lure-two.example"]["first_seen"] == NOW                            # no date: the day it was added
    assert domains.RESEARCH_BIT & domains.OURS_MASK and not domains.RESEARCH_BIT & domains.FEED_MASK
    assert domains.BIT_NAME[domains.RESEARCH_BIT] == "research"
    snap = [tuple(x) for x in conn.execute("SELECT * FROM domains ORDER BY domain")]
    assert research.sync(conn, NOW + 99) is None and meta_get(conn, "research:sig")        # unchanged file: nothing happens
    assert [tuple(x) for x in conn.execute("SELECT * FROM domains ORDER BY domain")] == snap
    assert domains.run(conn, time_box=1, now=NOW + 99).get("research") is None


def test_existing_rows_only_get_the_bit(seeds):
    conn = db()
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('lure-one.example',1,NULL,5,1),"
                 "('lure-two.example',2,777,5,1),('other.example',1,888,5,0)")
    research.sync(conn, NOW)
    r = {x["domain"]: x for x in conn.execute("SELECT * FROM domains")}
    assert r["lure-one.example"]["sources"] == 1 | domains.RESEARCH_BIT and r["lure-one.example"]["first_seen"] == 1_799_539_200   # baseline row dated
    assert r["lure-two.example"]["first_seen"] == 777 and r["lure-two.example"]["sources"] == 2 | domains.RESEARCH_BIT
    assert r["other.example"]["listed"] == 1                                         # relisted by the research bit


def test_never_delisted_by_a_feed_or_by_the_file(seeds, monkeypatch):
    conn = db()
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('lure-one.example',1,5,5,1),"
                 "('keep-a.example',1,5,5,1),('keep-b.example',1,5,5,1)")
    research.sync(conn, NOW)
    monkeypatch.setattr(domains, "FEED_MIN", 1)
    body = json.dumps(["keep-a.example", "keep-b.example", "other-feed-domain.example"]).encode()
    monkeypatch.setattr(domains, "_get", lambda *a, **k: (200, {}, body))
    monkeypatch.setitem(domains.PARSERS, "scamsniffer", lambda j: j)
    res = domains.ingest_feed(conn, "scamsniffer", NOW + 10)
    assert res["delisted"] == 1                                                      # the feed dropped it ...
    r = conn.execute("SELECT sources,listed FROM domains WHERE domain='lure-one.example'").fetchone()
    assert r["listed"] == 1 and r["sources"] == domains.RESEARCH_BIT                 # ... the research bit keeps it listed
    seeds.write_text(json.dumps(dict(campaigns=FILE["campaigns"], domains=[], project_ids=[], ips=[])))
    research.sync(conn, NOW + 20)
    assert conn.execute("SELECT COUNT(*) FROM domains WHERE (sources & ?)!=0 AND listed=1", (domains.RESEARCH_BIT,)).fetchone()[0] == 4
    assert conn.execute("SELECT COUNT(*) FROM research_domains").fetchone()[0] == 0


def test_priority_in_urlscan_harvest_and_wayback(seeds):
    conn = db()
    old = NOW - 200 * DAY
    for d, src, first in (("feed-new.example", 1, NOW - 60), ("pivot-new.example", domains.PIVOT_BIT, NOW - 30)):
        conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", (d, src, first, NOW))
        conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status,cname) VALUES(?,?,1,'ok',NULL)", (d, NOW))
    research.sync(conn, NOW)                                                        # research domains: old first_seen, no DNS at all
    conn.execute("UPDATE domains SET first_seen=? WHERE domain='lure-one.example'", (old,))
    conn.commit()
    todo = domains.pick(conn, 10, NOW)
    assert set(todo[:4]) == {"lure-one.example", "lure-two.example", "api.backend-one.example", "other.example"}
    assert todo[4:] == ["pivot-new.example", "feed-new.example"]                    # dead research domains still searched; others after
    assert domains.pick(conn, 2, NOW) == todo[:2]                                   # the limit applies to the research part too
    conn.execute("INSERT INTO domain_scans(domain,checked_at,tries,uuid) VALUES('lure-one.example',?,1,NULL)", (NOW,))
    assert "lure-one.example" not in domains.pick(conn, 10, NOW) and "lure-one.example" in domains.pick(conn, 10, NOW + 2 * DAY)
    # hash-pivot harvest: research scans first
    for i, d in enumerate(("feed-new.example", "pivot-new.example", "lure-two.example")):
        conn.execute("INSERT OR REPLACE INTO domain_scans(domain,checked_at,tries,uuid,scanned_at) VALUES(?,?,0,?,?)", (d, NOW, f"{i:08x}-0000-4000-8000-{i:012x}", NOW))
    assert [r["domain"] for r in pivot.pick_harvest(conn, 5, NOW)][0] == "lure-two.example"
    # Wayback: alive research domains first
    conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status,cname) VALUES('lure-two.example',?,1,'ok',NULL)", (NOW,))
    conn.execute("INSERT OR REPLACE INTO domain_scans(domain,checked_at,tries,uuid,scanned_at) VALUES('pivot-new.example',?,1,'u',?)", (NOW, NOW))
    names = [r["domain"] for r in wayback.candidates(conn, NOW)]
    assert names.index("lure-two.example") < names.index("pivot-new.example")


def test_pdns_seeding_of_research_ips(seeds, monkeypatch):
    conn = db()
    research.sync(conn, NOW)
    assert [x[0] for x in conn.execute("SELECT ip FROM research_ips ORDER BY ip")] == ["8.8.4.4", "9.9.9.9"]
    picked = intel_otx.pick_pdns(conn, NOW)
    assert picked == [("8.8.4.4", None), ("9.9.9.9", None)]                         # backend first; no ASN row or alive domain needed
    recs = [dict(hostname="fresh-lure.example", record_type="A", first="2027-01-12T00:00:00", last="2027-01-14T00:00:00"),
            dict(hostname="stale.example", record_type="A", first="2026-01-01T00:00:00", last="2026-02-01T00:00:00")]
    assert intel_otx.apply_pdns(conn, "8.8.4.4", None, recs, NOW) == ("ok", 1)  # nothing else listed is required for a research IP
    assert conn.execute("SELECT sources FROM domains WHERE domain='fresh-lure.example'").fetchone()[0] == domains.PDNS_BIT
    assert intel_otx.apply_pdns(conn, "8.8.4.4", "lure-one.example", [dict(hostname="x1.example", record_type="A", last="2027-01-14T00:00:00")], NOW)[0] == "no_other"
    many = [dict(hostname=f"h{i}.example", record_type="A", last="2027-01-14T00:00:00") for i in range(51)]
    assert intel_otx.apply_pdns(conn, "8.8.4.4", None, many, NOW) == ("shared", 0)  # the >50 hostnames rule still holds
    conn.execute("INSERT INTO otx_pdns_ips VALUES('8.8.4.4',?,'ok',2,1,NULL)", (NOW,))
    assert [p[0] for p in intel_otx.pick_pdns(conn, NOW + DAY)] == ["9.9.9.9"]      # weekly per IP
    assert "8.8.4.4" in [p[0] for p in intel_otx.pick_pdns(conn, NOW + 8 * DAY)]


def test_ioc_rows_and_payload(seeds, tmp_path):
    conn = db()
    research.sync(conn, NOW)
    rows = research.ioc_rows(conn)
    assert {(r["type"], r["value"]) for r in rows} == {("kit_host", "api.backend-one.example"), ("walletconnect_project_id", "a" * 32),
                                                       ("ip", "8.8.4.4"), ("ip", "9.9.9.9")}
    assert all(r["source"] == "research" and r["name"] == "camp_a" for r in rows) and all(set(r) == set(pivot.IOC_COLUMNS) for r in rows)
    info = pivot.write_iocs(conn, tmp_path, NOW)
    assert info["counts"]["kit_host"] == 1
    csv = (tmp_path / "kit-iocs.csv").read_text()
    assert "kit_host,api.backend-one.example,,,,,,,,,,research,camp_a,confirmed," in csv
    p = build_payload(conn, now=NOW)
    r = {x["domain"]: x for x in p["domains"]}
    assert r["lure-one.example"]["sources"] == ["research"] and r["lure-one.example"]["campaign"] == "camp_a"
    assert r["lure-one.example"]["campaign_label"] == dict(en="Campaign A", uk="Кампанія А")
    assert p["domains_total"]["campaigns"] == {"camp_a": dict(en="Campaign A", uk="Кампанія А", domains=3),
                                               "camp_b": dict(en="Campaign B", uk="Кампанія Б", domains=1)}
    assert p["domains_total"]["discovered"] == 4                                    # counted as found by us
    json.dumps(p)


def test_shipped_file_is_clean_and_valid():
    """The committed list: valid, only technical indicators (no @handles, emails, phone numbers, paths, case words)."""
    import re
    from pathlib import Path
    path = Path(research.__file__).with_name("data") / "research_iocs.json"
    text = path.read_text(encoding="utf-8")
    d = research.load_file(path)
    raw = json.loads(text)
    assert len(d["domains"]) == len(raw["domains"]) and len(d["project_ids"]) == len(raw["project_ids"]) and len(d["ips"]) == len(raw["ips"])
    assert set(raw) == {"campaigns", "domains", "project_ids", "ips"}
    assert not re.search(r"@\w|t\.me|\+\d{7,}|[A-Z]:\\|police|case|заява|поліц", text, re.I)
    assert all(set(x) == {"domain", "campaign", "role", "confidence", "first_seen"} for x in raw["domains"])
