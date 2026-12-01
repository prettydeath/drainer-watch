"""Brand watch (brandwatch.py): config, signals, decisions, pagination state, quota gate, payload / IOC fields. Offline: urlscan answers
are canned; every host is made up (example TLDs / a fake brand `acmeguard`)."""
import json

import pytest

from drainerwatch import brandwatch, domains
from drainerwatch.db import connect, meta_get
from drainerwatch.render import build_payload
from drainerwatch import pivot

NOW = 1_800_000_000                     # 2027-01-15 08:00 UTC
DAY = 86400
FAV = "ab" * 32
CFG = dict(brands=[
    dict(key="acme", brand="AcmeGuard", official_domains=["acmeguard.example"], favicon_sha256=[FAV.upper(), "short"],
         title_patterns=["AcmeGuard", "Acme Guard"], name_tokens=dict(base=["acme"], any=["check", "scan", "x", "report"]),
         label=dict(en="AcmeGuard lookalike", uk="Двійник AcmeGuard")),
    dict(key="strict", brand="Strict", official_domains=["strict.example"], favicon_sha256=["cd" * 32], title_patterns=["Strict"],
         name_tokens=dict(base=["strict"], any=["check"]), favicon_requires="name_or_title"),
    dict(key="BAD KEY", brand="x"), "junk"])


def uuid(n):
    return f"{n:08x}-0000-4000-8000-{n:012x}"


def res(domain, title=None, age=10, ts="2027-01-14T10:00:00.000Z", n=1, ip="203.0.113.7"):
    return dict(task=dict(uuid=uuid(n), time=ts), page=dict(domain=domain, apexDomain=domain, title=title, apexDomainAgeDays=age, ip=ip,
                                                          asn="AS64500", asnname="EXAMPLE-AS, US", country="US", url=f"https://{domain}/"),
                _id=uuid(n), sort=[1_799_000_000_000 + n, uuid(n)])


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    p = tmp_path / "brand_watch.json"
    p.write_text(json.dumps(CFG), encoding="utf-8")
    monkeypatch.setattr(brandwatch, "BRAND_FILE", p)
    return p


def db():
    return connect(":memory:")


def test_config_is_validated(cfg):
    b = brandwatch.load_config()
    assert [x["key"] for x in b] == ["acme", "strict"]
    a = b[0]
    assert a["favicons"] == [FAV] and a["titles"] == ["acmeguard", "acme guard"] and a["official"] == ["acmeguard.example"]
    assert a["favicon_requires"] == "none" and b[1]["favicon_requires"] == "name_or_title"
    assert b[1]["label"] == dict(en="Strict lookalike", uk="Двійник Strict")
    assert brandwatch.labels() == {"brand_acme": a["label"], "brand_strict": b[1]["label"]}
    cfg.write_text("{broken")
    assert brandwatch.load_config() == [] and brandwatch.labels() == {}


def test_shipped_config_has_the_official_amlbot_favicon():
    from pathlib import Path
    p = Path(brandwatch.__file__).with_name("data") / "brand_watch.json"
    b = {x["key"]: x for x in brandwatch.load_config(p)}
    assert b["amlbot"]["favicons"] == ["5f5e527b934604aca616122cb13de8a844caa057dc72d8e9310086998f6c61a7"]
    assert b["amlbot"]["official"] == ["amlbot.com"] and b["amlbot"]["label"]["uk"] == "Двійник AMLBot"
    assert all(len(x["favicons"]) >= 1 and x["titles"] and x["base"] for x in b.values())


def test_name_and_title_matching(cfg):
    a = brandwatch.load_config()[0]
    assert brandwatch.name_match("acme-checker.example", a) and brandwatch.name_match("x.acmescan.example", a)
    assert brandwatch.name_match("acme-x.example", a)                                  # `x` as a whole token
    assert not brandwatch.name_match("acme.example", a) and not brandwatch.name_match("check.example", a)
    assert not brandwatch.name_match("acmeexample.com", a)                              # `x` inside a word does not count
    assert brandwatch.title_match("Welcome to ACMEGUARD - wallet check", a) and not brandwatch.title_match("Other", a)
    assert not brandwatch.title_match(None, a)


def test_candidates_exclusions(cfg):
    a = brandwatch.load_config()[0]
    rs = [res("acmeguard.example"), res("app.acmeguard.example"),                      # official + its subdomain
          res("pages.dev"), res("x.pages.dev"), res("acme.windows.net"), res("cdn.jsdelivr.net"), res("203.0.113.9"),
          res("lure.example"), res("edge.edgeone.dev")]
    got = brandwatch.candidates(rs, a, FAV)
    assert set(got) == {"x.pages.dev", "lure.example"}                                  # a platform subdomain is a candidate, the platform is not
    assert got["lure.example"]["signals"] == {"favicon"}
    # without the favicon query only title / name signals
    assert brandwatch.candidates([res("lure.example", "Home")], a, None) == {}
    got = brandwatch.candidates([res("acme-scan.example", "AcmeGuard")], a, None)
    assert got["acme-scan.example"]["signals"] == {"title", "name"}


def test_decisions(cfg):
    a, s = brandwatch.load_config()
    d = lambda sig, b=a, age=10, at=NOW - 3600, plat=False: brandwatch.decide(set(sig), b, age, at, NOW, plat)   # noqa: E731
    assert d({"favicon"}) == ("add", "brand_favicon")
    assert d({"title", "name"}) == ("add", "brand_title")
    assert d({"favicon", "title", "name"}) == ("add", "brand_favicon")
    assert d({"title"}) == ("evidence", None) and d({"name"}) == ("evidence", None)
    assert d({"favicon"}, s) == ("evidence", None) and d({"favicon", "name"}, s) == ("add", "brand_favicon")     # name_or_title brand
    assert d({"title", "name"}, age=400) == ("aged", None)                                                      # old registered domain
    assert d({"favicon"}, age=400, at=NOW - 5 * DAY) == ("add", "brand_favicon")                                # ... unless favicon + fresh scan
    assert d({"favicon"}, age=400, at=NOW - 60 * DAY) == ("aged", None)
    assert d({"title", "name"}, age=400, plat=True) == ("add", "brand_title")                                   # platform subdomains: age is the platform's


def test_apply_hits_adds_found_by_us_rows_with_evidence(cfg):
    conn = db()
    a = brandwatch.load_config()[0]
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('known.example',1,5,5,1)")
    st = dict(searches=0, hits=0, candidates=0, added=0, qualified=0, evidence=0, errors=0, stopped=None)
    rs = [res("lure.example", "AcmeGuard", n=1), res("known.example", n=2), res("title-only.example", "AcmeGuard", n=3),
          res("old-acme-scan.example", "AcmeGuard", age=900, n=4)]
    found = {**brandwatch.candidates(rs[:2], a, FAV), **brandwatch.candidates(rs[2:], a, None)}
    assert brandwatch.apply_hits(conn, a, found, NOW, st) == 1
    d = {r["domain"]: r for r in conn.execute("SELECT * FROM domains")}
    assert d["lure.example"]["sources"] == domains.PIVOT_BIT and d["lure.example"]["listed"] == 1
    assert d["lure.example"]["first_seen"] == 1_799_920_800                             # the scan time (2027-01-14 10:00 UTC)
    assert d["known.example"]["sources"] == 1 and "title-only.example" not in d and "old-acme-scan.example" not in d
    piv = conn.execute("SELECT via,value,uuid FROM domain_pivots WHERE domain='lure.example'").fetchone()
    assert tuple(piv) == ("brand_favicon", "acme", uuid(1))
    assert conn.execute("SELECT uuid,title FROM domain_scans WHERE domain='lure.example'").fetchone()[0] == uuid(1)    # scan kept: harvest seed
    dec = {r[0]: r[1] for r in conn.execute("SELECT domain,decision FROM brand_hosts")}
    assert dec == {"lure.example": "added", "known.example": "listed", "title-only.example": "evidence", "old-acme-scan.example": "aged"}
    ev = [tuple(r) for r in conn.execute("SELECT domain,signal FROM brand_evidence ORDER BY domain,signal")]
    assert ("lure.example", "favicon") in ev and ("lure.example", "title") in ev and ("title-only.example", "title") in ev
    snap = [tuple(r) for r in conn.execute("SELECT * FROM domains ORDER BY domain")]
    assert brandwatch.apply_hits(conn, a, found, NOW + 60, st) == 0                       # idempotent
    assert [tuple(r) for r in conn.execute("SELECT * FROM domains ORDER BY domain")] == snap
    assert brandwatch.row_info(conn, ["lure.example", "known.example", "title-only.example"]) == {"lure.example": "brand_acme", "known.example": "brand_acme"}
    assert brandwatch.summary(conn)["acme"] == dict(brand="AcmeGuard", label=a["label"], found=4, qualified=2, added=1, evidence=2)
    assert {(r["type"], r["value"]) for r in brandwatch.ioc_rows(conn)} == {("favicon_sha256", FAV), ("favicon_sha256", "cd" * 32)}
    # a second signal later turns an evidence-only host into an added one
    brandwatch.apply_hits(conn, a, brandwatch.candidates([res("title-only.example", "x", n=9)], a, FAV), NOW + 90, st)
    assert conn.execute("SELECT decision FROM brand_hosts WHERE domain='title-only.example'").fetchone()[0] == "added"


class FakeUS:
    calls = []

    def __init__(self, deadline, key=None):
        self.key = key

    def search_query(self, q, size, max_bytes, after=None):
        FakeUS.calls.append((q, size, after))
        pages = FakeUS.pages
        i = 0 if after is None else int(after.split(",")[0])
        r = pages[i] if i < len(pages) else []
        return 7, r, (f"{i + 1},x" if i + 1 < len(pages) and r else None)


def run_pass(conn, now, **k):
    return brandwatch.brand_pass(conn, now, 10**12, "KEY-123")


def test_pass_paginates_then_goes_incremental(cfg, monkeypatch):
    conn = db()
    cfg.write_text(json.dumps(dict(brands=[CFG["brands"][0]])))
    monkeypatch.setattr(brandwatch.dm, "_Urlscan", FakeUS)
    monkeypatch.setattr(brandwatch.dm, "quota", lambda *a: dict(search=900, retrieve=9000))
    monkeypatch.setattr(brandwatch, "BRAND_SEARCHES_PER_RUN", 1)
    FakeUS.calls = []
    FakeUS.pages = [[res("a1.example", n=1)], [res("a2.example", n=2)], []]
    st = run_pass(conn, NOW)
    assert st["searches"] == 1 and st["added"] == 1 and FakeUS.calls[0] == (f"hash:{FAV}", brandwatch.BRAND_PAGE_SIZE, None)
    st = run_pass(conn, NOW + 600)
    assert FakeUS.calls[1][2] == "1,x" and st["added"] == 1                              # continues from the cursor
    assert json.loads(meta_get(conn, "brand:acme:fav:" + FAV)).get("done") is None             # still walking
    run_pass(conn, NOW + 1200)                                                           # third page empty: the full pass is done
    n = len(FakeUS.calls)
    run_pass(conn, NOW + 1800)
    run_pass(conn, NOW + 1800 + 600)                                                    # title queries are still being walked
    assert len(FakeUS.calls) > n
    for i in range(6):
        run_pass(conn, NOW + 4000 + i)
    n = len(FakeUS.calls)
    assert run_pass(conn, NOW + 4100)["searches"] == 0 and len(FakeUS.calls) == n       # all done, not due yet
    FakeUS.pages = [[res("a3.example", n=3)]]
    st = run_pass(conn, NOW + 4000 + brandwatch.BRAND_CADENCE_SEC + 10)
    assert st["searches"] == 1 and FakeUS.calls[-1][0].endswith("AND date:>now-3d") and FakeUS.calls[-1][2] is None
    assert conn.execute("SELECT COUNT(*) FROM domains WHERE (sources & ?)!=0", (domains.PIVOT_BIT,)).fetchone()[0] == 3


def test_pass_needs_key_quota_and_budget(cfg, monkeypatch):
    conn = db()
    assert "needs URLSCAN_API_KEY" in brandwatch.brand_pass(conn, NOW, 10**12, None)["note"]
    monkeypatch.setattr(brandwatch.dm, "_Urlscan", FakeUS)
    FakeUS.calls, FakeUS.pages = [], [[res("a1.example", n=1)]]
    monkeypatch.setattr(brandwatch.dm, "quota", lambda *a: dict(search=brandwatch.BRAND_SEARCH_DAY_RESERVE - 1, retrieve=9000))
    assert run_pass(conn, NOW)["stopped"] == "urlscan daily quota low" and not FakeUS.calls
    monkeypatch.setattr(brandwatch.dm, "quota", lambda *a: None)
    monkeypatch.setattr(brandwatch, "BRAND_SEARCHES_PER_DAY", 2)
    assert run_pass(conn, NOW)["searches"] == 2 and run_pass(conn, NOW + 5)["stopped"] == "daily cap"
    assert run_pass(conn, NOW + DAY)["searches"] == 2                                   # the counter resets on a new UTC day


def test_pass_never_raises(cfg, monkeypatch):
    conn = db()

    class Boom(FakeUS):
        def search_query(self, *a, **k):
            raise RuntimeError("boom KEY-123")
    monkeypatch.setattr(brandwatch.dm, "_Urlscan", Boom)
    monkeypatch.setattr(brandwatch.dm, "quota", lambda *a: None)
    st = run_pass(conn, NOW)
    assert st["errors"] == 3 and st["stopped"] == "repeated errors"


def test_payload_and_iocs(cfg, tmp_path):
    conn = db()
    a = brandwatch.load_config()[0]
    st = dict(searches=0, hits=0, candidates=0, added=0, qualified=0, evidence=0, errors=0, stopped=None)
    brandwatch.apply_hits(conn, a, brandwatch.candidates([res("lure.example", n=1)], a, FAV), NOW, st)
    conn.commit()
    p = build_payload(conn, now=NOW)
    r = {x["domain"]: x for x in p["domains"]}["lure.example"]
    assert r["sources"] == ["urlscan_pivot"] and r["campaign"] == "brand_acme" and r["campaign_label"] == a["label"]
    assert r["pivot"]["via"] == "brand_favicon"
    assert p["domains_total"]["brand_watch"]["acme"]["added"] == 1 and p["domains_total"]["campaigns"] == {}
    pivot.write_iocs(conn, tmp_path, NOW)
    assert f"favicon_sha256,{FAV},,,,,,,,,,brand_watch,AcmeGuard," in (tmp_path / "kit-iocs.csv").read_text()
    json.dumps(p)
