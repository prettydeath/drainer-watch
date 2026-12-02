"""Phishing-domain layer: feed diff / baseline, normalisation, urlscan parse, DOM address matching, budget / 429, render shape.
Offline: requests.get is replaced by a table of canned responses."""
import json
from pathlib import Path

import pytest
import requests

from drainerwatch import domains
from drainerwatch.constants import DOMAIN_FEEDS
from drainerwatch.db import connect, meta_get
from drainerwatch.render import build_payload
from drainerwatch.util import iso
from tests.helpers import a

FX = Path(__file__).parent / "fixtures" / "domains"
UUID = "01a226f2-bf34-724c-a5d7-f40cfe80b69a"
SS, MM = DOMAIN_FEEDS["scamsniffer"][1], DOMAIN_FEEDS["metamask"][1]
SEARCH, DOM = "https://urlscan.io/api/v1/search/", f"https://urlscan.io/dom/{UUID}/"
TRON = "TRcvCk5fLxxgRc7KopfPXb3GzUqZMjcKkn"
NOW = 1_800_000_000


def fx(name):
    return (FX / name).read_bytes()


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code, self.body, self.headers = status, body, headers or {}

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def close(self):
        pass


class Net:
    """requests.get stand-in: url -> Resp | list of Resp (consumed in order) | callable(params, headers). Records every call."""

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
    monkeypatch.setattr(domains, "FEED_MIN", 2)
    monkeypatch.setattr(domains, "_sleep", lambda s: None)


@pytest.fixture(autouse=True)
def two_feeds(monkeypatch):
    """These tests are about the two JSON feeds; the PhishDestroy text feed has its own tests (test_phishdestroy.py)."""
    monkeypatch.delitem(domains.DOMAIN_FEEDS, "phishdestroy_crypto")


def net(monkeypatch, routes):
    n = Net(routes)
    monkeypatch.setattr(requests, "get", n)
    return n


def db():
    return connect(":memory:")


# ---------- normalisation ----------
def test_normalize():
    n = domains.normalize
    assert n("Old-One.com") == "old-one.com" and n("www.old-two.com") == "old-two.com" and n("*.old-three.org") == "old-three.org"
    assert n("https://old-four.net/path?x=1") == "old-four.net" and n("user@evil.io:8080/x") == "evil.io"
    assert n("bücher.example") == "xn--bcher-kva.example" and n("xn--80ak6aa92e.com") == "xn--80ak6aa92e.com"
    assert n("trailing.dot.") == "trailing.dot"
    assert n("") is None and n(None) is None and n("nodots") is None and n("bad host.com") is None and n("a" * 300 + ".com") is None


# ---------- feeds ----------
def counts(conn):
    return {r["domain"]: (r["sources"], r["first_seen"], r["listed"]) for r in conn.execute("SELECT * FROM domains")}


def test_feed_baseline_then_diff(monkeypatch):
    conn = db()
    r = Resp(200, fx("scamsniffer_day1.json"), {"ETag": 'W/"1"'})
    net(monkeypatch, {SS: r, MM: Resp(200, fx("metamask.json"), {"Last-Modified": "Sat, 28 Nov 2026 00:00:00 GMT"})})
    out = domains.refresh_feeds(conn, NOW)
    assert out["scamsniffer"]["baseline"] == 8 and out["scamsniffer"]["new"] == 0
    c = counts(conn)
    assert c["old-one.com"] == (3, None, 1)                 # in both feeds, baseline: first_seen NULL
    assert c["xn--bcher-kva.example"] == (1, None, 1) and c["metamask-only.com"] == (2, None, 1)
    assert "fresh-drain.xyz" in c and c["fresh-drain.xyz"][1] is None       # metamask baseline too: also not "new"
    assert meta_get(conn, "domfeed:scamsniffer:etag") == 'W/"1"' and meta_get(conn, "domfeed:metamask:baseline") == "1"
    # a feed that is not due is not asked again (6 h)
    n = net(monkeypatch, {})
    assert domains.refresh_feeds(conn, NOW + 3600) == {"scamsniffer": "not due", "metamask": "not due"} and not n.calls
    # next day: conditional request, real first_seen only for domains new to the table; old-six.io delisted
    t2 = NOW + 7 * 3600
    n = net(monkeypatch, {SS: Resp(200, fx("scamsniffer_day2.json"), {"ETag": 'W/"2"'}), MM: Resp(304)})
    out = domains.refresh_feeds(conn, t2)
    assert n.calls[0]["headers"]["If-None-Match"] == 'W/"1"' and n.calls[1]["headers"]["If-Modified-Since"].startswith("Sat, 28")
    assert out["metamask"] == "not modified" and out["scamsniffer"]["new"] == 1 and out["scamsniffer"]["delisted"] == 1
    c = counts(conn)
    assert c["fresh-drain.xyz"][1] is None and c["fresh-two.xyz"] == (1, t2, 1)    # fresh-drain.xyz was baseline of the metamask feed
    assert c["old-six.io"] == (0, None, 0) and c["old-one.com"][1] is None
    assert meta_get(conn, "domfeed:scamsniffer:at") == str(t2)


def test_late_feed_does_not_make_old_domains_new(monkeypatch):
    conn = db()
    net(monkeypatch, {SS: Resp(200, fx("scamsniffer_day1.json")), MM: Resp(500)})
    assert domains.refresh_feeds(conn, NOW)["metamask"] == "failed"
    assert meta_get(conn, "domfeed:metamask:try") == str(NOW) and meta_get(conn, "domfeed:metamask:at") is None
    net(monkeypatch, {MM: Resp(200, fx("metamask.json"))})
    assert domains.refresh_feeds(conn, NOW + 600)["metamask"] == "not due"              # failed feeds wait 1 h
    domains.refresh_feeds(conn, NOW + 3601)
    c = counts(conn)
    assert c["old-seven.com"] == (2, None, 1) and c["metamask-only.com"][1] is None      # first read of that feed = baseline


def test_delisted_domain_can_return(monkeypatch):
    conn = db()
    net(monkeypatch, {SS: Resp(200, fx("scamsniffer_day1.json")), MM: Resp(500)})
    domains.refresh_feeds(conn, NOW)
    net(monkeypatch, {SS: Resp(200, fx("scamsniffer_day2.json")), MM: Resp(500)})
    domains.refresh_feeds(conn, NOW + 7 * 3600, force=True)
    net(monkeypatch, {SS: Resp(200, fx("scamsniffer_day1.json")), MM: Resp(500)})
    domains.refresh_feeds(conn, NOW + 14 * 3600, force=True)
    assert counts(conn)["old-six.io"] == (1, None, 1)           # relisted: still baseline, listed again
    assert counts(conn)["fresh-two.xyz"][2] == 0                # and the one that vanished is delisted


def test_broken_feeds_are_ignored(monkeypatch):
    conn = db()
    net(monkeypatch, {SS: Resp(200, fx("scamsniffer_day1.json")), MM: Resp(500)})
    domains.refresh_feeds(conn, NOW)
    monkeypatch.setattr(domains, "FEED_MIN", 2)
    net(monkeypatch, {SS: Resp(200, b'["only-one.com"]'), MM: Resp(200, b"not json")})
    out = domains.refresh_feeds(conn, NOW + 7 * 3600, force=True)
    assert out == {"scamsniffer": "failed", "metamask": "failed"}
    assert sum(v[2] for v in counts(conn).values()) == 8        # a tiny list never delists the rest
    net(monkeypatch, {SS: Resp(200, json.dumps(["a1.com", "a2.com"]).encode()), MM: Resp(500)})
    assert domains.refresh_feeds(conn, NOW + 14 * 3600, force=True)["scamsniffer"] == "failed"   # > 50 % delisted at once


# ---------- urlscan parse / DOM ----------
def test_parse_result():
    s = domains.parse_result(json.loads(fx("urlscan_search.json"))["results"][0])
    assert s == dict(uuid=UUID, scanned_at=1795949780, ip="188.114.97.3", asn="AS13335", country="US", title="Claim your airdrop",
                     asnname="CLOUDFLARENET - Cloudflare, Inc., US", url="https://fresh-drain.xyz/claim")
    assert domains.parse_result({"task": {"uuid": UUID}, "page": {"asnname": "HOSTER-AS - Some Hoster, DE"}})["country"] == "DE"   # no page.country
    assert domains.parse_result({"task": {"uuid": "not-a-uuid"}}) is None


def test_extract_addresses_text_only():
    evm, tron = domains.extract_addresses(fx("dom_page.html").decode())
    assert evm == {a(0xAA), a(0xBB), a(0xCC)}                   # lower-cased and de-duplicated; the 64-hex hash is not an address
    assert tron == {TRON}                                       # the look-alike with a broken checksum is dropped


def seed_known(conn):
    for addr, tier, cat, labels in ((a(0xAA), "T1", None, "[]"), (a(0xCC), "T3", "poisoning", "[]"),
                                    (a(0xD1), "T2", None, "[]"), (a(0x5E), "T2", None, '["service_sweep_capped"]')):
        conn.execute("INSERT INTO contracts(chain,address,tier,score,labels,category,first_seen,last_seen) VALUES('eth',?,?,50,?,?,"
                     "'2026-11-01T00:00:00Z','2026-11-02T00:00:00Z')", (addr, tier, labels, cat))
    conn.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs) VALUES('eth',?,?,'operator',0.2,1)", (a(0xD1), a(0xBB)))      # payout wallet of a T2 drainer
    conn.execute("INSERT INTO payouts(chain,drainer,wallet,role,share,txs) VALUES('eth',?,?,'operator',0.2,1)", (a(0x5E), a(0x99)))      # of a capped service sweep
    conn.execute("INSERT INTO contract_deployer(chain,address,deployer) VALUES('eth',?,?)", (a(0xD1), a(0xDE)))
    conn.execute("INSERT INTO contracts(chain,address,tier,score,labels) VALUES('tron',?,'T1',90,'[]')", (TRON,))
    conn.commit()


def test_known_addresses_only_flagged_subjects():
    conn = db()
    seed_known(conn)
    k = domains.known_addresses(conn)
    assert dict(k[a(0xAA)]) == {"eth": "contract"} and dict(k[a(0xBB)]) == {"eth": "payout"} and dict(k[a(0xDE)]) == {"eth": "deployer"}
    assert dict(k[TRON]) == {"tron": "contract"}
    assert a(0xCC) not in k and a(0x99) not in k                # poisoning and service-sweep payouts are never linked


# ---------- urlscan pass ----------
def due(conn, *names, dns=None):
    """Non-baseline feed domains; dns="ok" makes them alive (the urlscan pass searches only alive ones)."""
    for i, d in enumerate(names):
        conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen) VALUES(?,1,?,?)", (d, NOW - i, NOW - i))
        if dns:
            conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES(?,?,1,?)", (d, NOW, dns))
    conn.commit()


def run_pass(conn, key=None, limit=15, box=45):
    return domains.urlscan_pass(conn, NOW + 100, domains._clock() + box, limit, key)


def test_pass_with_key_links_known_addresses_only(monkeypatch):
    conn = db()
    seed_known(conn)
    due(conn, "fresh-drain.xyz", "baseline-excluded.com", dns="ok")
    conn.execute("UPDATE domains SET first_seen=NULL WHERE domain='baseline-excluded.com'")
    n = net(monkeypatch, {SEARCH: Resp(200, fx("urlscan_search.json")), DOM: Resp(200, fx("dom_page.html"))})
    st = run_pass(conn, key="k-secret")
    assert st["checked"] == 1 and st["found"] == 1 and st["dom"] == 1 and st["links"] == 3 and st["stopped"] is None
    assert next(c for c in n.calls if c["url"] == SEARCH)["params"] == {"q": "page.domain:fresh-drain.xyz", "size": 1}
    assert all(c["headers"] == {"API-Key": "k-secret"} for c in n.calls)   # (incl. the /user/quotas/ check)
    links = {(r["chain"], r["address"], r["role"]) for r in conn.execute("SELECT * FROM domain_links")}
    assert links == {("eth", a(0xAA), "contract"), ("eth", a(0xBB), "payout"), ("tron", TRON, "contract")}
    s = conn.execute("SELECT * FROM domain_scans WHERE domain='fresh-drain.xyz'").fetchone()
    assert s["uuid"] == UUID and s["asn"] == "AS13335" and s["other_addrs"] == 1        # 0xcc is on the page, but not ours
    assert conn.execute("SELECT 1 FROM domain_scans WHERE domain='baseline-excluded.com'").fetchone() is None


def test_keyless_dom_denied_is_remembered(monkeypatch):
    conn = db()
    seed_known(conn)
    due(conn, "fresh-drain.xyz", "second.example", dns="ok")
    n = net(monkeypatch, {SEARCH: Resp(200, fx("urlscan_search.json")), DOM: Resp(403, b'{"warning": "not logged in"}')})
    st = run_pass(conn)
    assert st["found"] == 2 and st["links"] == 0 and "URLSCAN_API_KEY" in st["note"]
    assert [c["url"] for c in n.calls].count(DOM) == 1                  # one 403 stops the DOM requests of this run
    assert all("API-Key" not in c["headers"] for c in n.calls)
    assert conn.execute("SELECT other_addrs FROM domain_scans WHERE domain='fresh-drain.xyz'").fetchone()[0] is None
    due(conn, "later.example", dns="ok")  # next run: keyless DOM not retried for a day
    n = net(monkeypatch, {SEARCH: Resp(200, fx("urlscan_search.json")), DOM: Resp(403)})
    run_pass(conn)
    assert DOM not in [c["url"] for c in n.calls]


def test_no_scan_then_one_recheck(monkeypatch):
    conn = db()
    due(conn, "unknown.example", dns="ok")
    net(monkeypatch, {SEARCH: Resp(200, fx("urlscan_empty.json"))})
    assert run_pass(conn)["found"] == 0
    assert conn.execute("SELECT uuid,tries FROM domain_scans").fetchone()[:] == (None, 1)
    assert domains.pick(conn, 5, NOW + 100) == [] and domains.pick(conn, 5, NOW + 100 + 25 * 3600) == ["unknown.example"]
    domains.urlscan_pass(conn, NOW + 25 * 3600, domains._clock() + 45)
    assert domains.pick(conn, 5, NOW + 90 * 3600) == []                  # twice is enough


def test_limit_and_newest_first(monkeypatch):
    conn = db()
    due(conn, *[f"d{i}.example" for i in range(6)], dns="ok")  # d0 is the newest
    n = net(monkeypatch, {SEARCH: Resp(200, fx("urlscan_empty.json"))})
    assert run_pass(conn, limit=3)["checked"] == 3
    assert [c["params"]["q"] for c in n.calls] == ["page.domain:d0.example", "page.domain:d1.example", "page.domain:d2.example"]


def test_429_waits_once_then_stops(monkeypatch):
    conn = db()
    due(conn, "a.example", "b.example", "c.example", dns="ok")
    sleeps = []
    monkeypatch.setattr(domains, "_sleep", sleeps.append)
    ok = Resp(200, fx("urlscan_empty.json"))
    net(monkeypatch, {SEARCH: [Resp(429, headers={"Retry-After": "5"}), ok, Resp(429, headers={"Retry-After": "5"}), Resp(429, headers={"Retry-After": "5"})]})
    st = run_pass(conn)
    assert sleeps.count(5) == 2 and st["checked"] == 1 and "rate limited" in st["stopped"]    # a ok after one wait; b limited twice in a row
    # a Retry-After longer than the box: no waiting, the run ends at once
    conn2 = db()
    due(conn2, "a.example", dns="ok")
    sleeps.clear()
    net(monkeypatch, {SEARCH: Resp(429, headers={"Retry-After": "3600"})})
    st = run_pass(conn2, box=45)
    assert st["checked"] == 0 and "120" in st["stopped"] and sleeps == []


def test_time_box_and_errors(monkeypatch):
    conn = db()
    due(conn, "a.example", "b.example", "c.example", "d.example", dns="ok")
    now = [0.0]
    monkeypatch.setattr(domains, "_clock", lambda: now[0])

    def tick(params, headers):
        now[0] += 20
        return Resp(200, fx("urlscan_empty.json"))
    net(monkeypatch, {SEARCH: tick})
    st = domains.urlscan_pass(conn, NOW, now[0] + 45, 15)
    assert st["checked"] == 3 and st["stopped"] == "time box reached"      # 45 s box, 20 s per call: the fourth finds under 2 s left
    conn2 = db()
    due(conn2, "a.example", "b.example", "c.example", "d.example", dns="ok")
    net(monkeypatch, {SEARCH: Resp(500)})
    st = run_pass(conn2)
    assert st["errors"] == 3 and st["checked"] == 0 and st["stopped"] == "repeated errors"
    assert conn2.execute("SELECT COUNT(*) FROM domain_scans").fetchone()[0] == 0     # errors are not "checked"


def test_run_never_raises(monkeypatch):
    conn = db()
    due(conn, "a.example", dns="ok")
    net(monkeypatch, {})                                                 # every request: ConnectionError
    out = domains.run(conn, time_box=60, now=NOW)
    assert out["feeds"] == {"scamsniffer": "failed", "metamask": "failed"} and out["urlscan"]["errors"] == 1
    monkeypatch.setattr(domains, "refresh_feeds", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(domains, "urlscan_pass", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(domains, "dns_pass", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(domains.wayback, "wayback_pass", lambda *a, **k: 1 / 0)
    from drainerwatch import pivot
    monkeypatch.setattr(pivot, "pivot_pass", lambda *a, **k: 1 / 0)
    from drainerwatch import intel_chainabuse, intel_otx, intel_threatfox
    monkeypatch.setattr(intel_otx, "otx_pass", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(intel_threatfox, "threatfox_pass", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(intel_chainabuse, "chainabuse_pass", lambda *a, **k: 1 / 0)
    assert domains.run(conn, time_box=60, now=NOW) == {}


# ---------- render ----------
DOMAIN_KEYS = {"domain", "sources", "first_seen", "urlscan", "linked", "dns", "shared_host", "shared_platform", "archive", "alive", "pivot",
               "cluster", "project_ids", "state", "evidence", "score"}
SRC0 = {k: dict(status="never", at="", checked="", domains=0) for k in ("otx", "threatfox", "chainabuse", "phishdestroy", "registrant")}
EXTRA0 = dict(states=dict(alive=0, dead=0, suspended=0), rdap_checked=0, alive=0, discovered=0, archive_blocked=0, urlscan_submitted=0, clusters=[], kit_files=[], project_ids=[], campaigns={}, brand_watch={}, sources_status=SRC0)


def test_empty_payload_shape():
    p = build_payload(db(), now=NOW)
    assert p["domains"] == [] and p["domains_total"] == dict(listed=0, baseline=0, new_24h=0, new_7d=0, linked=0, archived=0, resolved=0, top_asn=[], shared_hosts=[], **EXTRA0)


def test_render_domains_and_case_blocks(monkeypatch):
    conn = db()
    seed_known(conn)
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen) VALUES('old.example',1,NULL,1)")
    due(conn, "fresh-drain.xyz", "no-scan.example", dns="ok")
    conn.execute("UPDATE domains SET sources=3, first_seen=? WHERE domain='fresh-drain.xyz'", (NOW - 3600,))
    conn.execute("UPDATE domains SET first_seen=? WHERE domain='no-scan.example'", (NOW - 8 * 86400,))
    net(monkeypatch, {SEARCH: Resp(200, fx("urlscan_search.json")), DOM: Resp(200, fx("dom_page.html"))})
    domains.urlscan_pass(conn, NOW, domains._clock() + 45, 1, "k")
    p = build_payload(conn, now=NOW)
    assert p["domains_total"] == dict(listed=3, baseline=1, new_24h=1, new_7d=1, linked=1, archived=0, resolved=2, top_asn=[], shared_hosts=[],
                                      **dict(EXTRA0, alive=2, states=dict(alive=2, dead=0, suspended=0)))
    assert [d["domain"] for d in p["domains"]] == ["fresh-drain.xyz", "no-scan.example"]       # newest first, baseline never listed
    d = p["domains"][0]
    assert set(d) == DOMAIN_KEYS and d["sources"] == ["scamsniffer", "metamask"] and d["first_seen"] == iso(NOW - 3600)
    assert d["urlscan"] == dict(ip="188.114.97.3", asn="AS13335", asnname="CLOUDFLARENET - Cloudflare, Inc., US", country="US",
                                title="Claim your airdrop", url="https://fresh-drain.xyz/claim", scanned_at=iso(1795949780), result_url=f"https://urlscan.io/result/{UUID}/")
    assert p["domains"][1]["urlscan"] is None and p["domains"][1]["linked"] == []
    # linked: the contract itself (0xaa), the payout wallet 0xbb -> its T2 drainer 0xd1; TRON contract; best tier first
    got = [(x["chain"], x["address"], x["tier"], x["via"]) for x in d["linked"]]
    assert got == [("eth", a(0xAA), "T1", "contract"), ("tron", TRON, "T1", "contract"), ("eth", a(0xD1), "T2", "payout")]
    assert d["linked"][2]["page_address"] == a(0xBB) and "page_address" not in d["linked"][0]
    c = {x["address"]: x for x in p["contracts"]}
    assert c[a(0xAA)]["domains"] == [dict(domain="fresh-drain.xyz", first_seen=d["first_seen"], result_url=f"https://urlscan.io/result/{UUID}/")]
    assert "domains" in c[a(0xD1)] and "domains" not in c[a(0x5E)]                 # only linked cases carry the block
    json.dumps(p)


def test_published_domains_are_capped(monkeypatch):
    conn = db()
    monkeypatch.setattr(domains, "MAX_DOMAINS_PUBLISHED", 4)
    due(conn, *[f"d{i}.example" for i in range(9)])
    assert [d["domain"] for d in build_payload(conn, now=NOW)["domains"]] == [f"d{i}.example" for i in range(4)]


# ---------- DNS + ASN ----------
def ans(*rr, status=0):
    return dict(Status=status, Answer=[dict(name="x", type=t, TTL=60, data=d) for t, d in rr]) if rr else dict(Status=status)


def cymru_origin(asn, cc="US"):
    return ans((16, f'"{asn} | 1.2.3.0/24 | {cc} | arin | 2007-03-19"'))


class Doh:
    """_doh_http stand-in: (name, type) -> dict | Exception; first url = Cloudflare, second = Google."""

    def __init__(self, table, cf_down=False):
        self.table, self.cf_down, self.calls = table, cf_down, []

    def __call__(self, url, params, timeout):
        self.calls.append((url, params["name"], params["type"]))
        if self.cf_down and "cloudflare" in url:
            raise requests.ConnectionError("cf down")
        r = self.table.get((params["name"], params["type"]), ans(status=3))
        if isinstance(r, Exception):
            raise r
        return r


def doh(monkeypatch, table, **kw):
    d = Doh(table, **kw)
    monkeypatch.setattr(domains, "_doh_http", d)
    return d


def dns_run(conn, now=NOW, limit=80, box=45):
    return domains.dns_pass(conn, now, domains._clock() + box, limit)


EDGE = {("AS13335.asn.cymru.com", "TXT"): ans((16, '"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"')),
        ("3.97.114.188.origin.asn.cymru.com", "TXT"): cymru_origin("13335")}


def test_resolve_ok_cname_ipv6_and_asn(monkeypatch):
    conn = db()
    due(conn, "a.example")
    v6 = "2606:4700::6810:84e5"
    table = {("a.example", "A"): ans((5, "edge.cdn.example."), (5, "last.cdn.example."), (1, "188.114.97.3")),
             ("a.example", "AAAA"): ans((28, v6)), **EDGE,
             (domains._cymru_zone(v6), "TXT"): cymru_origin("13335")}
    assert domains._cymru_zone(v6).endswith(".origin6.asn.cymru.com") and domains._cymru_zone(v6).startswith("5.e.4.8.")
    doh(monkeypatch, table)
    st = dns_run(conn)
    assert (st["resolved"], st["nx"], st["errors"], st["asn_lookups"]) == (1, 0, 0, 3)          # 2 IPs + 1 AS name
    r = conn.execute("SELECT * FROM domain_dns").fetchone()
    assert (r["status"], r["cname"], r["tries"]) == ("ok", "last.cdn.example", 1)
    assert sorted(x["ip"] for x in conn.execute("SELECT ip FROM domain_ips")) == ["188.114.97.3", v6]
    a4 = conn.execute("SELECT * FROM ip_asn WHERE ip='188.114.97.3'").fetchone()
    assert (a4["asn"], a4["cc"], a4["prefix"], a4["asname"]) == ("13335", "US", "1.2.3.0/24", "CLOUDFLARENET - Cloudflare, Inc., US")


def test_nxdomain_noanswer_and_error(monkeypatch):
    conn = db()
    due(conn, "nx.example", "empty.example", "bad.example")
    table = {("empty.example", "A"): ans(), ("empty.example", "AAAA"): ans(),
             ("bad.example", "A"): ans(status=2), ("bad.example", "AAAA"): ans(status=2)}
    doh(monkeypatch, table)
    st = dns_run(conn)
    got = {r["domain"]: r["status"] for r in conn.execute("SELECT domain,status FROM domain_dns")}
    assert got == {"nx.example": "nxdomain", "empty.example": "noanswer", "bad.example": "error"}
    assert (st["nx"], st["noanswer"], st["errors"], st["resolved"]) == (1, 1, 1, 0)


def test_cloudflare_down_falls_back_to_google(monkeypatch):
    conn = db()
    due(conn, "a.example")
    d = doh(monkeypatch, {("a.example", "A"): ans((1, "1.2.3.4"))}, cf_down=True)
    assert dns_run(conn)["resolved"] == 1
    assert any("dns.google" in c[0] for c in d.calls) and conn.execute("SELECT COUNT(*) FROM domain_ips").fetchone()[0] == 1


def test_cymru_multiple_asns_first_wins_and_cache(monkeypatch):
    conn = db()
    due(conn, "a.example", "b.example")
    table = {("a.example", "A"): ans((1, "9.9.9.9")), ("b.example", "A"): ans((1, "9.9.9.9")),
             ("9.9.9.9.origin.asn.cymru.com", "TXT"): ans((16, '"64512 64513 | 9.9.9.0/24 | DE | ripencc | 2001-01-01"')),
             ("AS64512.asn.cymru.com", "TXT"): ans((16, '"64512 | DE | ripencc | 2001-01-01 | EXAMPLE-AS Example GmbH, DE"'))}
    d = doh(monkeypatch, table)
    st = dns_run(conn)
    assert tuple(conn.execute("SELECT asn,cc,asname FROM ip_asn").fetchone()) == ("64512", "DE", "EXAMPLE-AS Example GmbH, DE")
    assert sum(1 for c in d.calls if c[2] == "TXT") == 2 and st["asn_lookups"] == 2        # one IP, one name: shared by both domains
    n = len(d.calls)
    dns_run(conn, NOW + 3 * 86400)                                                         # resolves again; ASN cached (< 7 d)
    assert not any(c[1].endswith("cymru.com") for c in d.calls[n:])
    dns_run(conn, NOW + 8 * 86400)                                                         # past the week: looked up again
    assert any(c[1].endswith("cymru.com") for c in d.calls[n:])


def test_unrouted_ip_has_no_asn(monkeypatch):
    conn = db()
    due(conn, "a.example")
    doh(monkeypatch, {("a.example", "A"): ans((1, "10.0.0.1"))})
    dns_run(conn)
    r = conn.execute("SELECT asn,checked_at FROM ip_asn").fetchone()
    assert r["asn"] is None and r["checked_at"] == NOW


def test_ip_history_old_ip_becomes_past(monkeypatch):
    conn = db()
    due(conn, "a.example")
    t = {("a.example", "A"): ans((1, "1.1.1.1"))}
    doh(monkeypatch, t)
    dns_run(conn)
    t[("a.example", "A")] = ans((1, "2.2.2.2"), (1, "1.1.1.1"))
    dns_run(conn, NOW + 25 * 3600)
    t[("a.example", "A")] = ans((1, "2.2.2.2"))
    dns_run(conn, NOW + 50 * 3600)
    rows = {r["ip"]: (r["first_seen"], r["last_seen"]) for r in conn.execute("SELECT * FROM domain_ips")}
    assert rows == {"1.1.1.1": (NOW, NOW + 25 * 3600), "2.2.2.2": (NOW + 25 * 3600, NOW + 50 * 3600)}
    ips = build_payload(conn, now=NOW + 50 * 3600)["domains"][0]["dns"]["ips"]
    assert [(i["ip"], i.get("past", False)) for i in ips] == [("2.2.2.2", False), ("1.1.1.1", True)]
    t[("a.example", "A")] = ans(status=3)                                    # later NXDOMAIN: every IP is past
    dns_run(conn, NOW + 80 * 3600)
    dns = build_payload(conn, now=NOW + 80 * 3600)["domains"][0]["dns"]
    assert dns["status"] == "nxdomain" and dns["ips"] and all(i["past"] for i in dns["ips"])


def test_pick_order_and_recheck_windows():
    conn = db()
    due(conn, "old.example", "new.example", "mid.example", "err.example", "stale.example")
    ft = {"old.example": NOW - 20 * 86400, "new.example": NOW - 100, "mid.example": NOW - 3600, "err.example": NOW - 5000,
          "stale.example": NOW - 40 * 86400}
    for d, f in ft.items():
        conn.execute("UPDATE domains SET first_seen=? WHERE domain=?", (f, d))
    assert domains.pick_dns(conn, 80, NOW) == ["new.example", "mid.example", "err.example", "old.example", "stale.example"]
    assert domains.pick_dns(conn, 2, NOW) == ["new.example", "mid.example"]
    ins = lambda d, st, at, tries=1: conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES(?,?,?,?)", (d, at, tries, st))  # noqa: E731
    ins("new.example", "ok", NOW - 3600)                  # < 24 h: not due
    ins("mid.example", "ok", NOW - 25 * 3600)             # recent + older than 24 h: due again
    ins("old.example", "ok", NOW - 25 * 3600)             # first seen 20 d ago: resolved once, never again
    ins("stale.example", "nxdomain", NOW - 99999)
    ins("err.example", "error", NOW - 1800)               # failed < 1 h ago: wait
    assert domains.pick_dns(conn, 80, NOW) == ["mid.example"]
    conn.execute("UPDATE domain_dns SET resolved_at=? WHERE domain='err.example'", (NOW - 3700,))
    assert domains.pick_dns(conn, 80, NOW) == ["mid.example", "err.example"]
    conn.execute("UPDATE domain_dns SET tries=3 WHERE domain='err.example'")
    assert domains.pick_dns(conn, 80, NOW) == ["mid.example"]                # three failures: given up


def test_error_tries_count_and_reset(monkeypatch):
    conn = db()
    due(conn, "a.example")
    t = {("a.example", "A"): ans(status=2), ("a.example", "AAAA"): ans(status=2)}
    doh(monkeypatch, t)
    dns_run(conn, NOW)
    dns_run(conn, NOW + 3700)
    assert conn.execute("SELECT tries FROM domain_dns").fetchone()[0] == 2
    t[("a.example", "A")] = ans((1, "1.2.3.4"))
    dns_run(conn, NOW + 8000)
    assert tuple(conn.execute("SELECT status,tries FROM domain_dns").fetchone()) == ("ok", 1)


def test_dns_time_box_stops(monkeypatch):
    conn = db()
    due(conn, *[f"d{i}.example" for i in range(5)])
    doh(monkeypatch, {})
    st = domains.dns_pass(conn, NOW, domains._clock() - 1)                   # box already spent
    assert st["stopped"] == "time box reached" and conn.execute("SELECT COUNT(*) FROM domain_dns").fetchone()[0] == 0


def test_payload_dns_top_asn_and_shared_hosts(monkeypatch):
    conn = db()
    due(conn, "a.example", "b.example", "x.pages.dev", "y.pages.dev", "nx.example")
    table = {("a.example", "A"): ans((1, "188.114.97.3")), ("b.example", "A"): ans((1, "188.114.97.3")),
             ("x.pages.dev", "A"): ans((1, "188.114.97.3")), ("y.pages.dev", "A"): ans((1, "188.114.97.3")), **EDGE}
    doh(monkeypatch, table)
    dns_run(conn)
    p = build_payload(conn, now=NOW + 60)
    by = {d["domain"]: d for d in p["domains"]}
    a_ = by["a.example"]["dns"]
    assert a_["status"] == "ok" and a_["cname"] is None and a_["resolved_at"] == iso(NOW)
    assert a_["ips"] == [dict(ip="188.114.97.3", asn="AS13335", asname="CLOUDFLARENET - Cloudflare, Inc., US", cc="US",
                              first_seen=iso(NOW), last_seen=iso(NOW))]
    assert by["x.pages.dev"]["shared_host"] and by["x.pages.dev"]["shared_platform"] == "pages.dev"
    assert not by["a.example"]["shared_host"] and by["a.example"]["shared_platform"] is None
    assert by["nx.example"]["dns"]["status"] == "nxdomain" and by["nx.example"]["dns"]["ips"] == []
    assert p["domains_total"]["resolved"] == 4
    assert p["domains_total"]["top_asn"] == [dict(asn="AS13335", asname="CLOUDFLARENET - Cloudflare, Inc., US", cc="US", n=2)]   # shared hosts left out
    assert p["domains_total"]["shared_hosts"] == [dict(platform="pages.dev", n=2)]
    json.dumps(p)


def test_shared_platform():
    assert domains.shared_platform("x.pages.dev") == "pages.dev" and domains.shared_platform("a.b.github.io") == "github.io"
    assert domains.shared_platform("pages.dev") is None and domains.shared_platform("notpages.dev") is None


def test_payload_caps_ips_and_never_resolved_is_null():
    conn = db()
    due(conn, "a.example", "b.example")
    conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES('a.example',?,1,'ok')", (NOW,))
    for i in range(12):
        conn.execute("INSERT INTO domain_ips VALUES('a.example',?,?,?)", (f"1.1.1.{i}", NOW - i, NOW if i < 2 else NOW - i))
    by = {d["domain"]: d for d in build_payload(conn, now=NOW)["domains"]}
    ips = by["a.example"]["dns"]["ips"]
    assert len(ips) == 8 and [bool(i.get("past")) for i in ips[:3]] == [False, False, True] and by["b.example"]["dns"] is None


def test_run_keeps_a_minimum_slice_for_every_later_pass(monkeypatch):
    """A squeezed box (64 s, as in the 2026-12-02 CI run) used to be eaten by the first passes: pivot ... wayback never ran."""
    from drainerwatch import (brandwatch, intel_chainabuse, intel_otx, intel_phishdestroy, intel_registrant, intel_threatfox, pivot, rdap,
                              research, urlscan_submit, wayback)
    now, got = [1000.0], {}
    clk = lambda: now[0]                                                                         # noqa: E731
    for m in (domains, rdap, wayback):
        monkeypatch.setattr(m, "_clock", clk)

    def greedy(name):                           # every pass wants all the time it is offered
        def f(conn, nw, deadline, *a, **k):
            got[name] = deadline - now[0]
            now[0] = deadline
            return {}
        return f
    monkeypatch.setattr(domains, "refresh_feeds", lambda *a, **k: {})
    monkeypatch.setattr(research, "sync", lambda *a, **k: {})
    for mod, fn, name in ((intel_phishdestroy, "phishdestroy_pass", "phishdestroy"), (domains, "dns_pass", "dns"), (rdap, "rdap_pass", "rdap"),
                          (domains, "urlscan_pass", "urlscan"), (urlscan_submit, "submit_pass", "urlscan_submit"), (pivot, "pivot_pass", "pivot"),
                          (brandwatch, "brand_pass", "brand"), (intel_otx, "otx_pass", "otx"), (intel_threatfox, "threatfox_pass", "threatfox"),
                          (intel_chainabuse, "chainabuse_pass", "chainabuse"), (intel_registrant, "registrant_pass", "registrant"),
                          (wayback, "wayback_pass", "wayback")):
        monkeypatch.setattr(mod, fn, greedy(name))
    domains.run(db(), time_box=64)
    assert set(got) == {"phishdestroy", "dns", "rdap", "urlscan", "urlscan_submit", "pivot", "brand", "otx", "threatfox", "chainabuse", "registrant",
                        "wayback"}
    assert all(v >= domains.DOMAIN_PASS_MIN_SLICE - 1e-9 for v in got.values()) and sum(got.values()) <= 64 + 1e-9
    assert got["phishdestroy"] < 40 and got["wayback"] >= 4                                      # the first passes are trimmed, the last one runs
    now[0] = 1000.0
    got.clear()
    domains.run(db(), time_box=500)                                                             # plenty of time: own boxes, nothing trimmed
    assert got["phishdestroy"] == 40 and got["rdap"] == 25 and got["wayback"] == 55
