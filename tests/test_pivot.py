"""Kit pivot (pivot.py), domain priority / ordering, keep-all-domains. Offline: requests.get is replaced by canned responses.
All domains here are made up (example / test TLDs); hashes and uuids are synthetic."""
import json
import logging
import re
from pathlib import Path
from urllib.parse import urlparse

import pytest
import requests

from drainerwatch import domains, pivot
from drainerwatch.constants import (DOMAIN_FEEDS, PIVOT_MAX_TOTAL, PIVOT_RESEARCH_SEC, PIVOT_SEARCHES_PER_DAY, PIVOT_SEARCH_DAY_RESERVE)
from drainerwatch.db import connect, meta_get
from drainerwatch.render import build_payload
from drainerwatch.util import iso

FX = Path(__file__).parent / "fixtures" / "domains"
NOW = 1_800_000_000                     # 2027-01-15 08:00 UTC
KEY = "URLSCANKEY-0123456789abcdef"
US = "https://urlscan.io"
SEARCH = f"{US}/api/v1/search/"
QUOTAS = f"{US}/user/quotas/"
PID = "0123456789abcdef0123456789abcdef"
PID2 = "fedcba9876543210fedcba9876543210"


def h(n):
    return f"{n:064x}"


def uuid(n):
    return f"{n:08x}-0000-4000-8000-{n:012x}"


KIT, KIT_HTML, CHUNK, SMALL, CDN_JS = h(0xA1), h(0xA2), h(0xB1), h(0xC1), h(0xD1)


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = headers or {}

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def close(self):
        pass


class Net:
    """url -> Resp | list (consumed in order) | callable(params, headers). Records every call."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, params=None, headers=None, timeout=None, stream=None):
        self.calls.append(dict(url=url, params=params, headers=headers or {}))
        r = self.routes.get(url)
        if r is None:
            raise requests.ConnectionError("no route " + url)
        if isinstance(r, list):
            r = r.pop(0) if len(r) > 1 else r[0]
        return r(params, headers) if callable(r) else r


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(domains, "_sleep", lambda s: None)


def net(monkeypatch, routes):
    n = Net(routes)
    monkeypatch.setattr(requests, "get", n)
    return n


def db():
    return connect(":memory:")


def add(conn, d, sources=1, first=NOW - 3600, listed=1):
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,?)", (d, sources, first, NOW, listed))


def scan(conn, d, u, ts=NOW - 600, tries=1):
    conn.execute("INSERT INTO domain_scans(domain,checked_at,tries,uuid,scanned_at,title) VALUES(?,?,?,?,?,?)", (d, NOW, tries, u, ts, "t"))


def req(url, sha, size, mime, typ="Script"):
    return dict(request=dict(type=typ, request=dict(url=url)), response=dict(hash=sha, size=size, response=dict(mimeType=mime)))


def result_json(domain):
    """A trimmed urlscan result: the page's own kit JS, its HTML, a framework chunk, a tiny runtime, CDN / challenge / image files."""
    return dict(page=dict(domain=domain), data=dict(requests=[
        req(f"https://{domain}/", KIT_HTML, 76000, "text/html", "Document"),
        req(f"https://{domain}/assets/kit.js", KIT, 51000, "application/javascript"),
        req(f"https://{domain}/_next/static/chunks/main.js", CHUNK, 120000, "application/javascript"),
        req(f"https://{domain}/_next/static/chunks/webpack.js", SMALL, 546, "application/javascript"),
        req("https://cdn.jsdelivr.net/npm/lib@1.0.0/x.wasm", CDN_JS, 30144, "application/wasm", "Fetch"),
        req(f"https://{domain}/cdn-cgi/challenge-platform/h/b/orchestrate/x", h(0xE1), 44000, "application/javascript"),
        req(f"https://{domain}/hero.avif", h(0xF1), 90000, "image/avif", "Image"),
        req(f"https://{domain}/api/cfg", h(0xF2), 500, "application/json", "Fetch"),
        req(f"https://rpc.walletconnect.org/v1/?chainId=eip155:1&projectId={PID}", h(0xF3), 200, "application/json", "Fetch"),
        req("blob:https://x/1", None, None, None),
        req("data:truncated", h(0xF4), 3000, "image/svg+xml", "Image"),
    ]), lists=dict(urls=[f"https://api.web3modal.org/getWallets?projectId={PID}&x=1"]))


def hit(domain, n, t="2027-01-14T10:00:00.000Z", age=3, title="Claim"):
    return dict(task=dict(uuid=uuid(n), time=t, url=f"https://{domain}/"), _id=uuid(n),
                page=dict(domain=domain, ip="198.51.100.4", asn="AS64500", asnname="EXAMPLE-AS, US", title=title, url=f"https://{domain}/",
                          apexDomainAgeDays=age))


def search_body(total, hits):
    return dict(total=total, results=hits, has_more=False)


def quotas(search_left=900, retrieve_left=9000):
    return Resp(200, dict(limits=dict(search=dict(day=dict(limit=1000, remaining=search_left, used=1000 - search_left)),
                                      retrieve=dict(day=dict(limit=10000, remaining=retrieve_left, used=10000 - retrieve_left)))))


# ---------- result JSON ----------
def test_parse_resources_filters_and_candidates():
    rows, pids = pivot.parse_resources(result_json("seed-kit.example"), "seed-kit.example")
    by = {r["hash"]: r for r in rows}
    assert set(by) == {KIT_HTML, KIT, CHUNK, SMALL, CDN_JS, h(0xE1), h(0xF2), h(0xF3)}       # no images / svg / blob
    assert by[KIT]["same_origin"] == 1 and by[CDN_JS]["same_origin"] == 0 and by[KIT]["url_host"] == "seed-kit.example"
    cand = {x for x, r in by.items() if r["candidate"]}
    # largest JS first, then HTML; never the 546-byte runtime, the CDN wasm, the challenge script or a JSON response
    assert cand == {CHUNK, KIT, KIT_HTML}
    assert pids == [PID]


def test_parse_resources_cap_per_scan(monkeypatch):
    monkeypatch.setattr(pivot, "PIVOT_HASHES_PER_SCAN", 2)
    rows, _ = pivot.parse_resources(result_json("seed-kit.example"), "seed-kit.example")
    assert {r["hash"] for r in rows if r["candidate"]} == {CHUNK, KIT}


def test_is_infra():
    assert pivot.is_infra("cdn.jsdelivr.net") and pivot.is_infra("fonts.reown.com") and pivot.is_infra("pages.dev")
    assert pivot.is_infra("urlscan.io") and not pivot.is_infra("claim-pages.example") and not pivot.is_infra("x.pages.dev")


# ---------- project ids ----------
def test_project_id_extraction_url_dom_js():
    assert domains.extract_project_ids(f"https://relay.walletconnect.org/?auth=x&projectId={PID}", url=True) == [PID]
    assert domains.extract_project_ids(f"https://x/?projectId={PID}zz", url=True) == []
    js = f'const c={{projectId:"{PID}",metadata:{{}}}};var o={{"projectId": \'{PID2}\'}};projectId="{PID}"'
    assert domains.extract_project_ids(js) == sorted([PID, PID2])
    assert domains.extract_project_ids("projectId: 'not-hex-at-all-0000000000000000000'") == []


# ---------- harvest + search ----------
def seed_db():
    conn = db()
    for i, d in enumerate(("seed-kit.example", "listed-a.example", "listed-b.example")):
        add(conn, d, first=NOW - 3600 * (i + 1))
    scan(conn, "seed-kit.example", uuid(1))
    add(conn, "old-baseline.example", first=None)
    conn.commit()
    return conn


def kit_search(params, headers):
    q = params["q"]
    if q == f"hash:{KIT}":
        return Resp(200, search_body(40, [hit("fresh-one.example", 10, "2027-01-15T07:00:00.000Z"), hit("listed-a.example", 11),
                                          hit("fresh-one.example", 12, "2027-01-13T07:00:00.000Z"), hit("listed-b.example", 13),
                                          hit("seed-kit.example", 14), hit("old-baseline.example", 15),
                                          hit("old-legit.example", 16, age=4000), hit("x.pages.dev", 17, age=900),
                                          hit("cdn.jsdelivr.net", 18), hit("198.51.100.9", 19)]))
    if q == f"hash:{CHUNK}":
        return Resp(200, search_body(250000, [hit(f"site{i}.example", 100 + i, age=2000) for i in range(30)]))
    if q == f"hash:{KIT_HTML}":
        return Resp(200, search_body(1, [hit("seed-kit.example", 20)]))
    return Resp(200, search_body(0, []))


def routes(extra=None):
    r = {QUOTAS: quotas(), f"{US}/api/v1/result/{uuid(1)}/": Resp(200, result_json("seed-kit.example")), SEARCH: kit_search,
         f"{US}/responses/{KIT}/": Resp(200, f'window.cfg={{projectId:"{PID2}"}}'.encode())}
    r.update(extra or {})
    return r


def run_pass(conn, now=NOW, box=60, key=KEY):
    return pivot.pivot_pass(conn, now, domains._clock() + box, key)


def test_full_pass_qualifies_kit_rejects_framework_and_adds_domains(monkeypatch):
    conn = seed_db()
    monkeypatch.setattr(pivot, "PIVOT_SEARCHES_PER_RUN", 3)
    n = net(monkeypatch, routes())
    st = run_pass(conn)
    assert st["harvested"] == 1 and st["hashes_searched"] == 3 and st["stopped"] is None
    k = {r["hash"]: dict(r) for r in conn.execute("SELECT * FROM kit_hashes")}
    assert k[CHUNK]["status"] == "rejected" and k[CHUNK]["reason"] == "common" and k[CHUNK]["total"] == 250000
    assert k[KIT_HTML]["status"] == "single"
    kit = k[KIT]
    # result domains: fresh-one, listed-a, listed-b, seed-kit, old-baseline, old-legit, x.pages.dev (CDN host and IP left out)
    assert kit["status"] == "qualified" and kit["distinct_n"] == 7 and kit["listed"] == 4 and kit["aged"] == 1 and kit["total"] == 40
    assert st["discovered"] == 2 and st["qualified"] == 1 and st["rejected"] == 1 and st["single"] == 1
    d = {r["domain"]: dict(r) for r in conn.execute("SELECT * FROM domains")}
    assert d["fresh-one.example"]["sources"] == domains.PIVOT_BIT and d["fresh-one.example"]["listed"] == 1
    assert d["fresh-one.example"]["first_seen"] == NOW - 2 * 86400 - 3600        # oldest urlscan scan in the results
    assert d["x.pages.dev"]["sources"] == domains.PIVOT_BIT                     # an old platform apex never counts as aged
    assert "old-legit.example" not in d                                         # old registered domain: never added
    assert d["listed-a.example"]["sources"] == 1 and d["old-baseline.example"]["first_seen"] is None      # evidence only
    ev = {r["domain"]: dict(r) for r in conn.execute("SELECT * FROM domain_pivots")}
    assert set(ev) == {"fresh-one.example", "listed-a.example", "listed-b.example", "seed-kit.example", "old-baseline.example", "x.pages.dev"}
    assert ev["fresh-one.example"]["via"] == "kit_hash" and ev["fresh-one.example"]["value"] == KIT
    assert ev["fresh-one.example"]["seed_domain"] == "seed-kit.example" and ev["fresh-one.example"]["uuid"] == uuid(10)
    s = conn.execute("SELECT * FROM domain_scans WHERE domain='fresh-one.example'").fetchone()
    assert s["uuid"] == uuid(10) and s["tries"] == 0 and s["title"] == "Claim"     # the urlscan pass reads only its DOM, no search
    pids = {(r["domain"], r["project_id"], r["source"]) for r in conn.execute("SELECT * FROM domain_projectids")}
    assert ("seed-kit.example", PID, "url") in pids and ("seed-kit.example", PID2, "kit_js") in pids
    assert st["bodies"] == 1
    assert all(urlparse(c["url"]).hostname == "urlscan.io" for c in n.calls)      # the phishing site itself is never fetched
    assert all(c["headers"].get("API-Key") == KEY for c in n.calls)
    assert int(meta_get(conn, "pivot:searches")) == 3
    # nothing is searched twice in the same day; rejected never again
    calls = len(n.calls)
    st = run_pass(conn, NOW + 600)                                              # (harvests the scans of the domains it found)
    assert st["hashes_searched"] == 0 and not any(c["url"] == SEARCH for c in n.calls[calls:])


def test_research_only_qualified_after_a_day(monkeypatch):
    conn = seed_db()
    monkeypatch.setattr(pivot, "PIVOT_SEARCHES_PER_RUN", 3)
    net(monkeypatch, routes())
    run_pass(conn)
    assert pivot.pick_search(conn, 5, NOW + PIVOT_RESEARCH_SEC - 1) == []
    later = NOW + PIVOT_RESEARCH_SEC + 1
    assert pivot.pick_search(conn, 5, later) == [(KIT, True)]                   # rejected: never; single: after 3 days
    assert pivot.pick_search(conn, 5, NOW + 3 * 86400 + 1) == [(KIT, True), (KIT_HTML, True)]
    n = net(monkeypatch, routes({SEARCH: lambda p, hd: Resp(200, search_body(55, [hit("next-wave.example", 30, "2027-01-16T07:00:00.000Z")]))}))
    st = run_pass(conn, later)
    assert st["hashes_searched"] == 1 and st["discovered"] == 1
    assert next(c for c in n.calls if c["url"] == SEARCH)["params"]["size"] == pivot.PIVOT_RESEARCH_SIZE
    assert conn.execute("SELECT status FROM kit_hashes WHERE hash=?", (KIT,)).fetchone()[0] == "qualified"   # one domain: still a kit


def test_few_listed_is_rejected():
    conn = seed_db()
    conn.execute("INSERT INTO kit_hashes(hash,status,first_domain) VALUES(?,'pending','seed-kit.example')", (KIT,))
    hits = [hit(f"other{i}.example", 40 + i) for i in range(9)] + [hit("listed-a.example", 50)]
    res = pivot.apply_search(conn, KIT, 10, hits, NOW, False)
    assert res["status"] == "rejected" and res["discovered"] == 0               # 1 listed of 10
    assert conn.execute("SELECT reason FROM kit_hashes").fetchone()[0] == "few listed"


def test_listed_share_threshold(monkeypatch):
    conn = seed_db()
    conn.execute("INSERT INTO kit_hashes(hash,status,first_domain) VALUES(?,'pending','seed-kit.example')", (KIT,))
    hits = [hit(f"other{i}.example", 40 + i) for i in range(8)] + [hit("listed-a.example", 50), hit("listed-b.example", 51)]
    assert pivot.apply_search(conn, KIT, 10, hits, NOW, False)["status"] == "qualified"      # 2 of 10 = 0.2
    monkeypatch.setattr(pivot, "PIVOT_MIN_LISTED_SHARE", 0.25)
    conn.execute("UPDATE kit_hashes SET status='pending'")
    conn.execute("DELETE FROM domains WHERE sources=?", (domains.PIVOT_BIT,))
    assert pivot.apply_search(conn, KIT, 10, hits, NOW, False)["status"] == "rejected"
    assert pivot.apply_search(conn, KIT, PIVOT_MAX_TOTAL + 1, hits, NOW, False)["status"] == "rejected"


def test_delisted_domain_is_not_relisted_by_the_pivot():
    conn = seed_db()
    add(conn, "fixed.example", first=NOW - 86400, listed=0)
    conn.execute("UPDATE domains SET sources=0 WHERE domain='fixed.example'")
    conn.execute("INSERT INTO kit_hashes(hash,status,first_domain) VALUES(?,'pending','seed-kit.example')", (KIT,))
    pivot.apply_search(conn, KIT, 3, [hit("listed-a.example", 1), hit("listed-b.example", 2), hit("fixed.example", 3)], NOW, False)
    assert tuple(conn.execute("SELECT listed,sources FROM domains WHERE domain='fixed.example'").fetchone()) == (0, 0)
    assert conn.execute("SELECT COUNT(*) FROM domain_pivots WHERE domain='fixed.example'").fetchone()[0] == 1


# ---------- feeds vs pivot ----------
def test_feed_refresh_never_delists_or_overwrites_pivot_domains(monkeypatch):
    monkeypatch.setattr(domains, "FEED_MIN", 2)
    conn = db()
    ss, mm = DOMAIN_FEEDS["scamsniffer"][1], DOMAIN_FEEDS["metamask"][1]
    net(monkeypatch, {ss: Resp(200, (FX / "scamsniffer_day1.json").read_bytes()), mm: Resp(200, (FX / "metamask.json").read_bytes())})
    domains.refresh_feeds(conn, NOW, force=True)
    feed_dom = conn.execute("SELECT domain FROM domains WHERE sources & 1 LIMIT 1").fetchone()[0]
    add(conn, "ours-only.example", sources=domains.PIVOT_BIT, first=NOW - 50)
    conn.execute("UPDATE domains SET sources=sources|? WHERE domain=?", (domains.PIVOT_BIT, feed_dom))
    conn.commit()
    net(monkeypatch, {ss: Resp(200, (FX / "scamsniffer_day2.json").read_bytes()), mm: Resp(304)})
    domains.refresh_feeds(conn, NOW + 7 * 3600)
    r = conn.execute("SELECT sources,listed,first_seen FROM domains WHERE domain='ours-only.example'").fetchone()
    assert tuple(r) == (domains.PIVOT_BIT, 1, NOW - 50)
    gone = set(json.loads((FX / "scamsniffer_day1.json").read_bytes())) - set(json.loads((FX / "scamsniffer_day2.json").read_bytes()))
    if domains.normalize(feed_dom) in {domains.normalize(x) for x in gone}:
        assert conn.execute("SELECT listed FROM domains WHERE domain=?", (feed_dom,)).fetchone()[0] == 1   # still found by us
    assert domains.BIT_NAME[domains.PIVOT_BIT] == "urlscan_pivot" and not domains.PIVOT_BIT & domains.FEED_MASK


def test_delisted_domains_keep_their_rows_and_history(monkeypatch):
    monkeypatch.setattr(domains, "FEED_MIN", 2)
    conn = db()
    ss, mm = DOMAIN_FEEDS["scamsniffer"][1], DOMAIN_FEEDS["metamask"][1]
    day1 = json.loads((FX / "scamsniffer_day1.json").read_bytes())
    day2 = json.loads((FX / "scamsniffer_day2.json").read_bytes())
    net(monkeypatch, {ss: Resp(200, json.dumps(day1).encode()), mm: Resp(500)})
    domains.refresh_feeds(conn, NOW, force=True)
    gone = sorted({domains.normalize(x) for x in day1} - {domains.normalize(x) for x in day2} - {None})
    assert gone
    d = gone[0]
    for t, q in (("domain_dns", "INSERT INTO domain_dns(domain,resolved_at,tries,status,cname) VALUES(?,1,1,'ok',NULL)"), ("domain_ips", "INSERT INTO domain_ips VALUES(?,'192.0.2.1',1,1)"),
                 ("domain_scans", "INSERT INTO domain_scans(domain,checked_at,uuid) VALUES(?,1,'u')"),
                 ("domain_archive", "INSERT INTO domain_archive VALUES(?,1,1,'archived',NULL,'20270101000000','u',NULL)"),
                 ("domain_pivots", "INSERT INTO domain_pivots VALUES(?,'kit_hash','h','s','u',1)"),
                 ("domain_links", "INSERT INTO domain_links(domain,chain,address,role) VALUES(?,'eth','0x01','contract')")):
        conn.execute(q, (d,))
    conn.commit()
    net(monkeypatch, {ss: Resp(200, json.dumps(day2).encode()), mm: Resp(500)})
    domains.refresh_feeds(conn, NOW + 7 * 3600, force=True)
    assert conn.execute("SELECT listed FROM domains WHERE domain=?", (d,)).fetchone()[0] == 0
    for t in ("domain_dns", "domain_ips", "domain_scans", "domain_archive", "domain_pivots", "domain_links"):
        assert conn.execute(f"SELECT COUNT(*) FROM {t} WHERE domain=?", (d,)).fetchone()[0] == 1, t


def test_no_code_deletes_domain_rows():
    src = "\n".join(p.read_text(encoding="utf-8") for p in (Path(__file__).parent.parent / "drainerwatch").glob("*.py"))
    tables = ("domains", "domain_scans", "domain_links", "domain_dns", "domain_ips", "ip_asn", "asn_names", "domain_archive",
              "scan_harvest", "scan_resources", "kit_hashes", "domain_pivots", "domain_projectids", "scan_hosts", "kit_hosts",
              "intel_domains", "intel_iocs", "otx_domain_info", "otx_pdns_ips", "chainabuse_reports", "chainabuse_addrs")
    for t in tables:
        assert not re.search(rf"DELETE\s+FROM\s+{t}\b", src, re.I) and not re.search(rf"DROP\s+TABLE\s+(IF\s+EXISTS\s+)?{t}\b", src, re.I), t


# ---------- budget / stop ----------
def test_no_key_skips_with_a_note(monkeypatch):
    conn = seed_db()
    n = net(monkeypatch, routes())
    st = run_pass(conn, key=None)
    assert "URLSCAN_API_KEY" in st["note"] and n.calls == []


def test_day_budget_is_spread_over_the_day():
    conn = db()
    midnight = NOW - NOW % 86400
    assert pivot._day_budget(conn, midnight) == -(-PIVOT_SEARCHES_PER_DAY // 24)           # first hour's share
    for _ in range(pivot._day_budget(conn, midnight)):
        pivot._count_search(conn)
    assert pivot._day_budget(conn, midnight + 60) == 0
    assert pivot._day_budget(conn, midnight + 86399) == PIVOT_SEARCHES_PER_DAY - -(-PIVOT_SEARCHES_PER_DAY // 24)
    assert pivot._day_budget(conn, midnight + 86400) == -(-PIVOT_SEARCHES_PER_DAY // 24)    # new UTC day: counter reset


def test_low_urlscan_quota_stops_searches_and_retrieves(monkeypatch):
    conn = seed_db()
    n = net(monkeypatch, routes({QUOTAS: quotas(search_left=PIVOT_SEARCH_DAY_RESERVE - 1)}))
    st = run_pass(conn)
    assert st["harvested"] == 1 and st["hashes_searched"] == 0 and not any(c["url"] == SEARCH for c in n.calls)
    conn2 = seed_db()
    n = net(monkeypatch, routes({QUOTAS: quotas(search_left=10, retrieve_left=10)}))
    st = run_pass(conn2)
    assert st["stopped"] == "urlscan daily quota low" and [c["url"] for c in n.calls] == [QUOTAS]


def test_quota_endpoint_failure_falls_back_to_own_caps(monkeypatch):
    conn = seed_db()
    net(monkeypatch, routes({QUOTAS: Resp(500)}))
    st = run_pass(conn)
    assert st["harvested"] == 1 and st["hashes_searched"] == pivot.PIVOT_SEARCHES_PER_RUN and "quota" not in st


def test_429_stops_the_pass(monkeypatch):
    conn = seed_db()
    net(monkeypatch, routes({SEARCH: Resp(429, headers={"Retry-After": "3600"})}))
    st = run_pass(conn)
    assert "rate limited" in st["stopped"] and st["harvested"] == 1
    assert conn.execute("SELECT COUNT(*) FROM kit_hashes WHERE status='pending'").fetchone()[0] == 3     # nothing lost: searched later


def test_time_box(monkeypatch):
    conn = seed_db()
    now = [0.0]
    monkeypatch.setattr(domains, "_clock", lambda: now[0])

    def slow(p, hd):
        now[0] += 10
        return kit_search(p, hd)
    monkeypatch.setattr(pivot, "PIVOT_SEARCHES_PER_RUN", 3)
    net(monkeypatch, routes({SEARCH: slow}))
    st = pivot.pivot_pass(conn, NOW, 13, KEY)
    assert st["stopped"] == "time box reached" and st["hashes_searched"] == 2


def test_key_never_logged(monkeypatch, caplog):
    conn = seed_db()

    def boom(p, hd):
        raise requests.ConnectionError(f"proxy said: header API-Key {hd['API-Key']}")
    net(monkeypatch, routes({SEARCH: boom, QUOTAS: boom}))
    with caplog.at_level(logging.DEBUG):
        st = run_pass(conn)
    assert st["errors"] >= 1
    text = caplog.text + json.dumps(st) + json.dumps(build_payload(conn, now=NOW))
    assert KEY not in text


def test_run_wires_the_pivot_pass(monkeypatch):
    conn = seed_db()
    seen = []
    monkeypatch.setattr(pivot, "pivot_pass", lambda c, now, dl, key: seen.append(key) or dict(discovered=0))
    for f in ("refresh_feeds", "dns_pass", "urlscan_pass"):
        monkeypatch.setattr(domains, f, lambda *a, **k: {})
    monkeypatch.setattr(domains.wayback, "wayback_pass", lambda *a, **k: {})
    monkeypatch.setenv("URLSCAN_API_KEY", KEY)
    assert domains.run(conn, time_box=60, now=NOW)["pivot"] == dict(discovered=0) and seen == [KEY]


# ---------- urlscan pass reads the DOM of pivot scans ----------
def test_urlscan_pass_reads_dom_of_pivot_scans_without_search(monkeypatch):
    conn = db()
    add(conn, "fresh-one.example", sources=domains.PIVOT_BIT)
    scan(conn, "fresh-one.example", uuid(10), tries=0)
    conn.commit()
    n = net(monkeypatch, {f"{US}/dom/{uuid(10)}/": Resp(200, f'<script>cfg={{projectId:"{PID}"}}</script>'.encode())})
    st = domains.urlscan_pass(conn, NOW, domains._clock() + 30, 5, KEY)
    assert st["dom"] == 1 and st["checked"] == 1 and not any(c["url"] == SEARCH for c in n.calls)
    assert tuple(conn.execute("SELECT tries,uuid FROM domain_scans").fetchone()) == (1, uuid(10))
    assert tuple(conn.execute("SELECT project_id,source FROM domain_projectids").fetchone()) == (PID, "dom")
    assert domains.urlscan_pass(conn, NOW, domains._clock() + 30, 5, KEY)["checked"] == 0
    assert domains.urlscan_pass(conn, NOW, domains._clock() + 30, 5, None)["checked"] == 0      # keyless: never asked


# ---------- clusters / payload ----------
def test_clusters_by_kit_hash_and_project_id(monkeypatch):
    conn = seed_db()
    monkeypatch.setattr(pivot, "PIVOT_SEARCHES_PER_RUN", 3)
    net(monkeypatch, routes())
    run_pass(conn)
    add(conn, "p-one.example", first=NOW - 100)
    add(conn, "p-two.example", sources=domains.PIVOT_BIT, first=NOW - 200)
    domains.store_project_ids(conn, "p-one.example", ["9" * 32], "dom", NOW)
    domains.store_project_ids(conn, "p-two.example", ["9" * 32], "url", NOW)
    conn.commit()
    member, cl = pivot.clusters(conn)
    kid = "k_" + KIT[:10]
    assert member["fresh-one.example"] == member["seed-kit.example"] == member["listed-a.example"] == kid
    assert member["p-one.example"] == member["p-two.example"] == "p_" + "9" * 10
    big = cl[0]
    assert big["id"] == kid and big["domains"] == 6 and big["discovered"] == 2 and big["hashes"] == 1
    assert sorted(big["project_ids"]) == sorted([PID, PID2]) and len(big["sample"]) == 3
    assert next(c for c in cl if c["id"].startswith("p_"))["domains"] == 2


def test_payload_order_fields_and_totals(monkeypatch):
    conn = seed_db()
    monkeypatch.setattr(pivot, "PIVOT_SEARCHES_PER_RUN", 3)
    net(monkeypatch, routes())
    run_pass(conn)
    conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status,cname) VALUES('listed-a.example',?,1,'ok',NULL),('fresh-one.example',?,1,'nxdomain',NULL)", (NOW, NOW))
    add(conn, "ancient-ours.example", sources=domains.PIVOT_BIT, first=NOW - 30 * 86400)
    conn.commit()
    p = build_payload(conn, now=NOW)
    names = [d["domain"] for d in p["domains"]]
    # ours first (any age), newest first; then feed domains newest first
    assert names == ["x.pages.dev", "fresh-one.example", "ancient-ours.example", "seed-kit.example", "listed-a.example", "listed-b.example"]
    r = {d["domain"]: d for d in p["domains"]}
    assert r["fresh-one.example"]["sources"] == ["urlscan_pivot"] and r["fresh-one.example"]["alive"] is False
    assert r["listed-a.example"]["alive"] is True and r["seed-kit.example"]["alive"] is False
    assert r["fresh-one.example"]["pivot"] == dict(via="kit_hash", value_short=KIT[:12], seed_domain="seed-kit.example")
    assert r["fresh-one.example"]["cluster"] == "k_" + KIT[:10] and r["seed-kit.example"]["project_ids"] == [PID, PID2]
    assert r["fresh-one.example"]["urlscan"]["result_url"] == f"{US}/result/{uuid(10)}/"
    t = p["domains_total"]
    assert t["discovered"] == 3 and t["alive"] == 1 and t["archive_blocked"] == 0 and t["clusters"][0]["id"] == "k_" + KIT[:10]
    json.dumps(p)


def test_discovered_rows_are_never_cut_off(monkeypatch):
    conn = db()
    monkeypatch.setattr(domains, "MAX_DOMAINS_PUBLISHED", 5)
    monkeypatch.setattr(domains, "MAX_DISCOVERED_PUBLISHED", 3)
    for i in range(6):
        add(conn, f"feed{i}.example", first=NOW - i)                            # newer than every discovered one
    for i in range(4):
        add(conn, f"ours{i}.example", sources=domains.PIVOT_BIT, first=NOW - 3600 - i)
    conn.commit()
    names = [d["domain"] for d in build_payload(conn, now=NOW)["domains"]]
    assert names == ["ours0.example", "ours1.example", "ours2.example", "feed0.example", "feed1.example"]


def test_dns_pick_puts_our_domains_first():
    conn = db()
    add(conn, "feed-new.example", first=NOW - 10)
    add(conn, "ours-old.example", sources=domains.PIVOT_BIT, first=NOW - 5000)
    add(conn, "feed-old.example", first=NOW - 20)
    conn.commit()
    assert domains.pick_dns(conn, 10, NOW) == ["ours-old.example", "feed-new.example", "feed-old.example"]


def test_pending_searches_go_before_new_harvests(monkeypatch):
    conn = seed_db()
    conn.execute("INSERT INTO kit_hashes(hash,status,first_domain,size,mime,added_at) VALUES(?,'pending','seed-kit.example',51000,"
                 "'application/javascript',?)", (KIT, NOW - 600))
    conn.commit()
    monkeypatch.setattr(pivot, "PIVOT_SEARCHES_PER_RUN", 1)
    n = net(monkeypatch, routes())
    st = run_pass(conn)
    urls = [c["url"] for c in n.calls]
    assert urls.index(SEARCH) < urls.index(f"{US}/api/v1/result/{uuid(1)}/") and st["hashes_searched"] == 1 and st["harvested"] == 1
    assert urls.count(SEARCH) == 1                                               # the run's search budget is shared by both phases


# ---------- urlscan pass: searches only where they pay off ----------
EMPTY_SEARCH = Resp(200, search_body(0, []))


def test_urlscan_searches_only_alive_feed_domains_and_dom_reads_go_first(monkeypatch):
    conn = db()
    for i, (d, st) in enumerate((("alive-new.example", "ok"), ("dead.example", "nxdomain"), ("alive-old.example", "ok"))):
        add(conn, d, first=NOW - 100 * (i + 1))
        conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES(?,?,1,?)", (d, NOW, st))
    add(conn, "never-resolved.example", first=NOW - 10)
    add(conn, "ours.example", sources=domains.PIVOT_BIT, first=NOW - 5000)
    scan(conn, "ours.example", uuid(7), tries=0)
    conn.commit()
    assert domains.pick(conn, 10, NOW) == ["alive-new.example", "alive-old.example"]
    n = net(monkeypatch, {QUOTAS: quotas(), SEARCH: EMPTY_SEARCH, f"{US}/dom/{uuid(7)}/": Resp(200, b"<html></html>")})
    st = domains.urlscan_pass(conn, NOW, domains._clock() + 30, 2, KEY)
    urls = [c["url"] for c in n.calls]
    assert urls[0] == f"{US}/dom/{uuid(7)}/" and urls.count(SEARCH) == 1      # the limit (2) goes to our DOM read first
    assert st["checked"] == 2 and [c["params"]["q"] for c in n.calls if c["url"] == SEARCH] == ["page.domain:alive-new.example"]
    # a not-found alive domain is rechecked once after a day; once it is dead it is not
    conn.execute("UPDATE domain_dns SET status='nxdomain' WHERE domain='alive-new.example'")
    assert domains.pick(conn, 10, NOW + 2 * 86400) == ["alive-old.example"]


def test_urlscan_pass_keeps_the_search_reserve_and_caches_quota(monkeypatch):
    conn = db()
    for i in range(6):
        add(conn, f"a{i}.example", first=NOW - i)
        conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES(?,?,1,'ok')", (f"a{i}.example", NOW))
    conn.commit()
    n = net(monkeypatch, {QUOTAS: quotas(search_left=domains.URLSCAN_SEARCH_RESERVE + 2), SEARCH: EMPTY_SEARCH})
    st = domains.urlscan_pass(conn, NOW, domains._clock() + 30, 10, KEY)
    assert st["checked"] == 2 and "kit pivot" in st["note"] and st["search_left"] == domains.URLSCAN_SEARCH_RESERVE + 2
    assert json.loads(meta_get(conn, "urlscan:quota"))["search"] == domains.URLSCAN_SEARCH_RESERVE      # lowered locally
    calls = [c["url"] for c in n.calls].count(QUOTAS)
    st = domains.urlscan_pass(conn, NOW + 60, domains._clock() + 30, 10, KEY)        # cached: no new quota call, no room
    assert st["checked"] == 0 and [c["url"] for c in n.calls].count(QUOTAS) == calls
    st = domains.urlscan_pass(conn, NOW + domains.URLSCAN_QUOTA_CACHE_SEC + 1, domains._clock() + 30, 10, KEY)
    assert [c["url"] for c in n.calls].count(QUOTAS) == calls + 1


def test_urlscan_pass_unknown_quota_still_searches(monkeypatch):
    conn = db()
    add(conn, "a.example")
    conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES('a.example',?,1,'ok')", (NOW,))
    conn.commit()
    net(monkeypatch, {QUOTAS: Resp(500), SEARCH: EMPTY_SEARCH})
    assert domains.urlscan_pass(conn, NOW, domains._clock() + 30, 10, KEY)["checked"] == 1
