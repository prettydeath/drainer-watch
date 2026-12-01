"""Other intel sources: OTX (feed, enrichment, passive-DNS pivot), ThreatFox, Chainabuse. Offline: requests.get / post are replaced by
canned answers shaped like the real APIs (checked 2026-12-01; Chainabuse from its public API reference). All domains are made up
(example / test TLDs); keys are fake."""
import base64
import json
import logging

import pytest
import requests

from drainerwatch import domains, intel, intel_chainabuse, intel_otx, intel_threatfox
from drainerwatch.constants import OTX_PULSES
from drainerwatch.db import connect, meta_get
from drainerwatch.render import build_payload
from drainerwatch.util import iso
from tests.helpers import a
from tests.test_domains import seed_known

NOW = 1_800_000_000                     # 2027-01-15 08:00 UTC
OTX_KEY = "OTXKEY-0123456789abcdef0123456789abcdef"
TF_KEY = "TFKEY-fedcba9876543210"
CA_KEY = "CAKEY-55aa55aa55aa"
OTX = "https://otx.alienvault.com/api/v1"
TF = "https://threatfox-api.abuse.ch/api/v1/"
CA = "https://api.chainabuse.com/v0/reports"
CUR = next(iter(OTX_PULSES))
SHA = "ab" * 32


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self.body = json.dumps(body if body is not None else {}).encode()
        self.headers = {}

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def close(self):
        pass


class Net:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, params=None, headers=None, timeout=None, stream=None, json=None, auth=None):
        self.calls.append(dict(url=url, params=params or {}, headers=headers or {}, json=json, auth=auth))
        r = self.routes.get(url)
        if r is None:
            raise requests.ConnectionError("no route " + url)
        if callable(r):
            r = r(params or {}, json)
        return r if isinstance(r, Resp) else Resp(200, r)


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(intel, "_sleep", lambda s: None)
    for k in ("OTX_API_KEY", "ABUSECH_AUTH_KEY", "CHAINABUSE_API_KEY", "CHAINABUSE_CALLS_PER_MONTH"):
        monkeypatch.delenv(k, raising=False)


def net(monkeypatch, routes):
    n = Net(routes)
    monkeypatch.setattr(requests, "get", n)
    monkeypatch.setattr(requests, "post", n)
    return n


def db():
    return connect(":memory:")


def add(conn, d, sources=1, first=NOW - 3600, listed=1, dns=None, ip=None, asn=None):
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,?)", (d, sources, first, NOW, listed))
    if dns:
        conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES(?,?,1,?)", (d, NOW - 60, dns))
    if ip:
        conn.execute("INSERT OR IGNORE INTO domain_ips VALUES(?,?,?,?)", (d, ip, NOW - 60, NOW - 60))
        if asn:
            conn.execute("INSERT OR IGNORE INTO ip_asn(ip,asn,checked_at) VALUES(?,?,?)", (ip, asn, NOW))


def box(s=30):
    return intel._clock() + s


# ---------- OTX ----------
def ind(typ, val, t="2027-01-14T10:00:00"):
    return dict(type=typ, indicator=val, created=t)


def otx_routes(page2=True, search=None, extra=None):
    r = {
        f"{OTX}/pulses/{CUR}": dict(name="PhishDestroy - Live phishing domains (last 30 days)"),
        f"{OTX}/pulses/{CUR}/indicators": lambda p, j: (
            dict(results=[ind("domain", "claim-otx.example"), ind("hostname", "app.wallet-otx.example"),
                          ind("URL", "https://url-host.example/connect?x=1"), ind("IPv4", "198.51.100.1"),
                          ind("FileHash-SHA256", SHA.upper()), ind("domain", "pages.dev"), ind("domain", "listed-feed.example")],
                 next="p2" if page2 else None) if p.get("page") == 1 else
            dict(results=[ind("domain", "page-two.example")], next=None)),
        f"{OTX}/search/pulses": search or dict(results=[
            dict(id="a" * 24, name="Phishing site impersonating Ledger", modified="2027-01-14T00:00:00", author_name="ANtiBondar554", tags=[]),
            dict(id="b" * 24, name="Snoopy Triage malicious infrastructure", modified="2027-01-14T00:00:00", author_name="Whack.sh",
                 tags=["phishing", "malware"]),
            dict(id="c" * 24, name="Old drainer pulse", modified="2026-10-01T00:00:00", author_name="x", tags=["drainer"]),
            dict(id="d" * 24, name="Inferno drainer kit", modified="2027-01-10T00:00:00", author_name="y", tags=[], indicator_count=99999),
            dict(id=CUR, name="curated", modified="2027-01-15T00:00:00", author_name="phishdestroy"),
            dict(id="9" * 24, name="PhishDestroy Monthly - All Domains", modified="2027-01-15T00:00:00", author_name="phishdestroy", tags=[])]),
        f"{OTX}/pulses/{'a' * 24}/indicators": dict(results=[ind("domain", "ledger-otx.example")], next=None),
    }
    r.update(extra or {})
    return r


def test_otx_without_key_is_skipped(monkeypatch):
    conn = db()
    n = net(monkeypatch, {})
    st = intel_otx.otx_pass(conn, NOW, box(), None)
    assert "skipped" in st["note"] and not n.calls and meta_get(conn, "intel:otx:status") == "no key"
    assert intel.status(conn)["otx"]["status"] == "no key"


def test_otx_feed_baseline_then_new_iocs_and_filters(monkeypatch):
    conn = db()
    add(conn, "listed-feed.example")
    conn.commit()
    n = net(monkeypatch, otx_routes())
    st = intel_otx.otx_pass(conn, NOW, box(), OTX_KEY)
    assert st["stopped"] is None and st["pulses"] == 1 and st["iocs"] == 1 and st["search_pulses"] == 0    # curated only
    d = {r["domain"]: dict(r) for r in conn.execute("SELECT * FROM domains")}
    otx = 8
    # the curated list is broad (mostly not crypto): it only marks domains we have; the rest keep an evidence row only
    assert d["listed-feed.example"]["sources"] == 1 | otx and d["listed-feed.example"]["first_seen"] == NOW - 3600
    for x in ("claim-otx.example", "app.wallet-otx.example", "url-host.example", "page-two.example"):   # pages followed, URL -> host
        assert x not in d, x
        assert conn.execute("SELECT name FROM intel_domains WHERE domain=? AND source='otx'", (x,)).fetchone()[0] == OTX_PULSES[CUR]
    assert st["evidence_only"] == 4
    assert not conn.execute("SELECT 1 FROM intel_domains WHERE domain IN ('pages.dev','198.51.100.1')").fetchone()
    assert conn.execute("SELECT type,value,ref FROM intel_iocs").fetchall()[0][:] == ("sha256", SHA, CUR)
    urls = {c["url"] for c in n.calls}
    assert f"{OTX}/pulses/{'b' * 24}/indicators" not in urls and f"{OTX}/pulses/{'c' * 24}/indicators" not in urls   # filtered
    assert f"{OTX}/pulses/{'d' * 24}/indicators" not in urls                                                        # too big
    assert f"{OTX}/pulses/{'9' * 24}/indicators" not in {c["url"] for c in n.calls}                                 # broad lists
    assert all(c["headers"].get("X-OTX-API-KEY") == OTX_KEY for c in n.calls)
    assert all(c["url"].startswith(OTX) for c in n.calls)
    assert meta_get(conn, "intel:otx:status") == "ok" and int(meta_get(conn, "intel:otx:at")) == NOW
    # within 30 min: nothing; the next pass runs the search: a crypto-specific pulse lists its domains (after the baseline: new)
    k = len(n.calls)
    assert intel_otx.otx_pass(conn, NOW + 600, box(), OTX_KEY)["note"] == "not due" and len(n.calls) == k
    st = intel_otx.otx_pass(conn, NOW + 1900, box(), OTX_KEY)
    assert st["search_pulses"] == 1 and f"{OTX}/pulses/{CUR}/indicators" not in {c["url"] for c in n.calls[k:]}
    r = conn.execute("SELECT sources,first_seen,listed FROM domains WHERE domain='ledger-otx.example'").fetchone()
    assert tuple(r) == (otx, NOW + 1900, 1)
    k = len(n.calls)
    intel_otx.otx_pass(conn, NOW + 3800, box(), OTX_KEY)                    # neither is due: enrichment / pDNS only
    assert not any("/pulses/" in c["url"] or "/search/" in c["url"] for c in n.calls[k:])
    # after 6 h: a changed search pulse is read again and its new domain is new (first_seen); an unchanged one is not read
    routes = otx_routes(page2=False, search=dict(results=[
        dict(id="a" * 24, name="Phishing site impersonating Ledger", modified="2027-01-14T00:00:00", author_name="ANtiBondar554", tags=[]),
        dict(id="e" * 24, name="Phishing site impersonating Jupiter", modified="2027-01-15T09:00:00", author_name="ANtiBondar554", tags=[])]))
    routes[f"{OTX}/pulses/{'e' * 24}/indicators"] = dict(results=[ind("domain", "fresh-otx.example")], next=None)
    n2 = net(monkeypatch, routes)
    intel_otx.otx_pass(conn, NOW + 7 * 3600, box(), OTX_KEY)                # curated
    intel_otx.otx_pass(conn, NOW + 7 * 3600 + 1900, box(), OTX_KEY)         # search
    assert conn.execute("SELECT first_seen FROM domains WHERE domain='fresh-otx.example'").fetchone()[0] == NOW + 7 * 3600 + 1900
    assert f"{OTX}/pulses/{'a' * 24}/indicators" not in {c["url"] for c in n2.calls}
    assert conn.execute("SELECT listed FROM domains WHERE domain='ledger-otx.example'").fetchone()[0] == 1    # never delisted


def test_otx_enrichment_ours_first(monkeypatch):
    conn = db()
    add(conn, "feed-alive.example", dns="ok")
    add(conn, "ours-alive.example", sources=domains.PIVOT_BIT, first=NOW - 9000, dns="ok")
    add(conn, "dead.example", dns="nxdomain")
    conn.commit()
    monkeypatch.setattr(intel_otx, "OTX_ENRICH_PER_PASS", 1)
    gen = dict(pulse_info=dict(count=7, pulses=[dict(id="e" * 24, name="Crypto phishing wave"), dict(id="f" * 24, name="Drainers")]))
    meta = {"intel:otx:at": NOW}                                   # feed not due
    routes = {f"{OTX}/indicators/hostname/ours-alive.example/general": gen, f"{OTX}/indicators/hostname/feed-alive.example/general": gen}
    net(monkeypatch, routes)
    for k, v in meta.items():
        conn.execute("INSERT INTO meta VALUES(?,?)", (k, str(v)))
    st = intel_otx.otx_pass(conn, NOW, box(), OTX_KEY)
    assert st["enriched"] == 1
    assert [r[0] for r in conn.execute("SELECT domain FROM otx_domain_info")] == ["ours-alive.example"]
    p = build_payload(conn, now=NOW)
    row = next(r for r in p["domains"] if r["domain"] == "ours-alive.example")
    assert row["also"] == [dict(src="otx", n=7, items=[dict(id="e" * 24, name="Crypto phishing wave"), dict(id="f" * 24, name="Drainers")])]
    assert "also" not in next(r for r in p["domains"] if r["domain"] == "feed-alive.example")


def pdns_body(*hosts, last="2027-01-10T00:00:00"):
    return dict(passive_dns=[dict(hostname=h, address="x", record_type="A", first="2027-01-01T00:00:00", last=l if l else last)
                             for h, l in hosts], count=len(hosts))


def test_otx_passive_dns_pivot(monkeypatch):
    conn = db()
    add(conn, "seed-vps.example", dns="ok", ip="203.0.113.10", asn="14061")
    add(conn, "sister-listed.example")
    add(conn, "cf-seed.example", dns="ok", ip="104.16.0.1", asn="13335")             # Cloudflare: never looked up
    add(conn, "shared-seed.example", dns="ok", ip="203.0.113.20", asn="24940")
    add(conn, "lonely-seed.example", dns="ok", ip="203.0.113.30", asn="24940")
    add(conn, "x.pages.dev", dns="ok", ip="203.0.113.40", asn="24940")              # platform subdomain: never looked up
    conn.execute("INSERT INTO meta VALUES('intel:otx:at',?)", (str(NOW),))
    conn.commit()
    monkeypatch.setattr(intel_otx, "OTX_ENRICH_PER_PASS", 0)
    routes = {
        f"{OTX}/indicators/IPv4/203.0.113.10/passive_dns": pdns_body(("seed-vps.example", None), ("sister-listed.example", None),
                                                                     ("new-sibling.example", None), ("stale-sibling.example", "2026-06-01T00:00:00"),
                                                                     ("cdn.jsdelivr.net", None)),
        f"{OTX}/indicators/IPv4/203.0.113.20/passive_dns": pdns_body(*[(f"h{i}.example", None) for i in range(60)], ("sister-listed.example", None)),
        f"{OTX}/indicators/IPv4/203.0.113.30/passive_dns": pdns_body(("lonely-seed.example", None), ("unknown-one.example", None)),
    }
    n = net(monkeypatch, routes)
    st = intel_otx.otx_pass(conn, NOW, box(), OTX_KEY)
    assert st["pdns_ips"] == 3 and st["pdns_added"] == 1
    looked = {c["url"].split("/IPv4/")[1].split("/")[0] for c in n.calls if "/IPv4/" in c["url"]}
    assert looked == {"203.0.113.10", "203.0.113.20", "203.0.113.30"}                # no Cloudflare, no pages.dev
    d = {r["domain"]: dict(r) for r in conn.execute("SELECT * FROM domains")}
    assert d["new-sibling.example"]["sources"] == domains.PDNS_BIT and d["new-sibling.example"]["first_seen"] == intel_otx._ts("2027-01-01T00:00:00")
    assert "stale-sibling.example" not in d and "cdn.jsdelivr.net" not in d and "unknown-one.example" not in d and "h1.example" not in d
    st_ip = {r["ip"]: r["status"] for r in conn.execute("SELECT * FROM otx_pdns_ips")}
    assert st_ip == {"203.0.113.10": "ok", "203.0.113.20": "shared", "203.0.113.30": "no_other"}
    ev = conn.execute("SELECT via,value,seed_domain FROM domain_pivots WHERE domain='new-sibling.example'").fetchone()
    assert tuple(ev) == ("otx_pdns", "203.0.113.10", "seed-vps.example")
    p = build_payload(conn, now=NOW)
    row = next(r for r in p["domains"] if r["domain"] == "new-sibling.example")
    assert row["sources"] == ["otx_pdns"] and row["pivot"]["via"] == "otx_pdns" and p["domains_total"]["discovered"] == 1
    assert p["domains"][0]["domain"] == "new-sibling.example"                                     # found by us: listed first


def test_otx_key_never_logged(monkeypatch, caplog):
    conn = db()
    net(monkeypatch, {f"{OTX}/pulses/{CUR}/indicators": lambda p, j: (_ for _ in ()).throw(RuntimeError("boom " + OTX_KEY))})
    with caplog.at_level(logging.INFO):
        st = intel_otx.otx_pass(conn, NOW, box(), OTX_KEY)
    assert st["errors"] >= 1 and OTX_KEY not in caplog.text and "***" in caplog.text
    assert meta_get(conn, "intel:otx:status") == "failed"


def test_client_refuses_other_hosts():
    c = intel.Client("otx.alienvault.com", {"X-OTX-API-KEY": "k"}, box())
    with pytest.raises(ValueError):
        c.request("GET", "https://evil.example/api")


def test_client_stops_on_429(monkeypatch):
    net(monkeypatch, {f"{OTX}/x": Resp(429)})
    with pytest.raises(intel.Stop):
        intel.Client("otx.alienvault.com", {}, box()).request("GET", f"{OTX}/x")


# ---------- ThreatFox ----------
def tf_ioc(i, ioc, typ, tags, malware="Unknown malware", conf=75):
    return dict(id=i, ioc=ioc, ioc_type=typ, threat_type="payload", malware_printable=malware, confidence_level=conf,
                first_seen="2027-01-14 10:00:00 UTC", reporter="someone", tags=tags)


def tf_routes():
    def answer(p, j):
        if j["query"] == "taginfo" and j["tag"] == "crypto":
            return dict(query_status="ok", data=[tf_ioc(1, "cd" * 32, "sha256_hash", ["SnoopyTriage", "crypto", "phishing"]),
                                                 tf_ioc(2, "ef" * 32, "sha256_hash", ["crypto"])])          # crypto alone: left out
        if j["query"] == "taginfo":
            return dict(query_status="no_result", data="Your search did not yield any results")
        return dict(query_status="ok", data=[
            tf_ioc(3, "claim-tf.example", "domain", ["drainer"]),
            tf_ioc(4, "https://kit-tf.example/drain.js", "url", ["web3"], malware="Inferno Drainer"),
            tf_ioc(5, "198.51.100.9:8443", "ip:port", ["wallet-drainer"]),
            tf_ioc(6, "0123456789abcdef0123456789abcdef", "md5_hash", ["cryptodrainer"]),
            tf_ioc(7, "gophish-c2.example", "domain", ["GoPhish", "phishing"]),                              # not a drainer
        ])
    return {TF: answer}


def test_threatfox_pass(monkeypatch):
    conn = db()
    n = net(monkeypatch, tf_routes())
    st = intel_threatfox.threatfox_pass(conn, NOW, box(), TF_KEY)
    assert st["stopped"] is None and st["iocs"] == 5 and st["baseline"] == 2
    assert all(c["headers"].get("Auth-Key") == TF_KEY and c["url"] == TF for c in n.calls)
    assert [c["json"]["query"] for c in n.calls].count("get_iocs") == 1
    iocs = {(r["type"], r["value"]): dict(r) for r in conn.execute("SELECT * FROM intel_iocs")}
    assert set(iocs) == {("sha256", "cd" * 32), ("domain", "claim-tf.example"), ("url", "https://kit-tf.example/drain.js"),
                         ("ip_port", "198.51.100.9:8443"), ("md5", "0123456789abcdef0123456789abcdef")}
    x = iocs[("url", "https://kit-tf.example/drain.js")]
    assert x["name"] == "Inferno Drainer" and x["tags"] == "web3" and x["confidence"] == 75 and x["reporter"] == "someone"
    assert x["first_seen"] == intel_threatfox._ts("2027-01-14 10:00:00 UTC")
    d = {r[0]: r[1] for r in conn.execute("SELECT domain,sources FROM domains")}
    assert d == {"claim-tf.example": 16, "kit-tf.example": 16}
    k = len(n.calls)
    assert intel_threatfox.threatfox_pass(conn, NOW + 1800, box(), TF_KEY)["note"] == "not due" and len(n.calls) == k
    assert intel_threatfox.threatfox_pass(conn, NOW, box(), None)["note"].startswith("ThreatFox needs")


def test_threatfox_failure_is_marked(monkeypatch):
    conn = db()
    net(monkeypatch, {TF: Resp(500)})
    st = intel_threatfox.threatfox_pass(conn, NOW, box(), TF_KEY)
    assert st["stopped"] == "failed" and meta_get(conn, "intel:threatfox:status") == "failed"
    assert not intel.due(conn, "intel:threatfox", 3600, NOW + 600)                    # retried after an hour


# ---------- Chainabuse ----------
def report(rid, created, addrs, cat="PHISHING"):
    return dict(id=rid, createdAt=created, trusted=False, checked=True, scamCategory=cat, addresses=addrs)


def ca_routes(reports):
    return {CA: dict(reports=reports, count=len(reports))}


def test_chainabuse_pass_links_known_addresses_only(monkeypatch):
    conn = db()
    seed_known(conn)                                      # a(0xAA) T1 contract on eth, a(0xBB) payout wallet on eth
    before = {(c["chain"], c["address"]): (c["tier"], c["score"]) for c in build_payload(conn, now=NOW)["contracts"]}
    reps = [report("r1", "2027-01-14T10:00:00.000Z", [dict(domain="https://claim-ca.example/airdrop", chain=None, address=None),
                                                      dict(domain=None, chain="ETH", address=a(0xBB).upper()),
                                                      dict(domain=None, chain="ETH", address="0x" + "77" * 20)]),
            report("r2", "2027-01-13T10:00:00.000Z", [dict(domain="other-ca.example", chain="BINANCE", address=a(0xAA))]),   # wrong chain
            report("r3", "2027-01-12T10:00:00.000Z", [dict(domain=None, chain="BTC", address="bc1qexample")])]
    n = net(monkeypatch, ca_routes(reps))
    st = intel_chainabuse.chainabuse_pass(conn, NOW, box(), CA_KEY)
    assert st["calls"] == 1 and st["reports"] == 3 and st["links"] == 1 and st["stopped"] is None
    c = n.calls[0]
    assert c["auth"] == (CA_KEY, "") and c["params"]["category"] == "PHISHING" and "since" not in c["params"]
    links = [tuple(r) for r in conn.execute("SELECT domain,chain,address,role,src FROM domain_links")]
    assert links == [("claim-ca.example", "eth", a(0xBB), "payout", "chainabuse")]
    pairs = {tuple(r) for r in conn.execute("SELECT report_id,domain,chain,address FROM chainabuse_addrs")}
    assert ("r1", "claim-ca.example", "ETH", "0x" + "77" * 20) in pairs and ("r3", "", "BTC", "bc1qexample") in pairs
    assert {r[0]: r[1] for r in conn.execute("SELECT domain,sources FROM domains")} == {"claim-ca.example": 32, "other-ca.example": 32}
    p = build_payload(conn, now=NOW)
    after = {(c["chain"], c["address"]): (c["tier"], c["score"]) for c in p["contracts"]}
    assert after == before                                # a domain / report never changes a rating
    # (baseline rows are not published; mark them new to see them)
    conn.execute("UPDATE domains SET first_seen=? WHERE domain='claim-ca.example'", (NOW - 60,))
    conn.commit()
    p = build_payload(conn, now=NOW)
    row = next(r for r in p["domains"] if r["domain"] == "claim-ca.example")
    assert row["linked"][0]["src"] == "chainabuse" and row["linked"][0]["via"] == "payout"
    ca = next(x for x in row["also"] if x["src"] == "chainabuse")
    assert ca["n"] == 1 and {x["address"] for x in ca["addresses"]} == {a(0xBB), "0x" + "77" * 20}
    assert {(c["chain"], c["address"]): (c["tier"], c["score"]) for c in p["contracts"]} == before
    # the next read asks only for newer reports, after the interval
    assert intel_chainabuse.chainabuse_pass(conn, NOW + 3600, box(), CA_KEY)["note"] == "not due"
    later = NOW + intel_chainabuse.interval() + 1
    n2 = net(monkeypatch, ca_routes([]))
    intel_chainabuse.chainabuse_pass(conn, later, box(), CA_KEY)
    assert n2.calls[0]["params"]["since"] == "2027-01-13T10:00:00Z"                 # newest report time minus a day


def test_chainabuse_monthly_budget_and_no_key(monkeypatch):
    conn = db()
    monkeypatch.setenv("CHAINABUSE_CALLS_PER_MONTH", "2")
    assert intel_chainabuse.interval() == 15 * 86400
    n = net(monkeypatch, ca_routes([]))
    intel_chainabuse.chainabuse_pass(conn, NOW, box(), CA_KEY)
    conn.execute("UPDATE meta SET v=? WHERE k='intel:chainabuse:at'", (str(NOW - 20 * 86400),))
    intel_chainabuse.chainabuse_pass(conn, NOW, box(), CA_KEY)
    conn.execute("UPDATE meta SET v=? WHERE k='intel:chainabuse:at'", (str(NOW - 40 * 86400),))
    st = intel_chainabuse.chainabuse_pass(conn, NOW, box(), CA_KEY)
    assert len(n.calls) == 2 and st["note"] == "monthly call budget spent"
    monkeypatch.setenv("CHAINABUSE_CALLS_PER_MONTH", "9")
    assert intel_chainabuse.interval() == int(30 * 86400 / 9)
    conn2 = db()
    st = intel_chainabuse.chainabuse_pass(conn2, NOW, box(), None)
    assert "skipped" in st["note"] and len(n.calls) == 2


# ---------- render / storage ----------
def test_payload_sources_status_and_ioc_files(monkeypatch, tmp_path):
    from drainerwatch.render import render_all
    conn = db()
    net(monkeypatch, tf_routes())
    intel_threatfox.threatfox_pass(conn, NOW, box(), TF_KEY)
    intel_otx.otx_pass(conn, NOW, box(), None)
    p = render_all(conn, tmp_path / "none.html", tmp_path / "site", tmp_path / "data", now=NOW)
    s = p["domains_total"]["sources_status"]
    assert s["threatfox"] == dict(status="ok", at=iso(NOW), checked=iso(NOW), domains=2)
    assert s["otx"]["status"] == "no key" and s["chainabuse"]["status"] == "never"
    info = p["domains_total"]["ioc_files"]
    assert info["counts"] == {"sha256": 1, "md5": 1, "ip_port": 1, "url": 1}
    rows = (tmp_path / "site" / "kit-iocs.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].endswith(",source,name,tags,cluster_name")
    assert any(r.startswith("ip_port,198.51.100.9:8443,") and ",threatfox," in r for r in rows)
    j = json.loads((tmp_path / "site" / "kit-iocs.json").read_text(encoding="utf-8"))
    assert {x["source"] for x in j} == {"threatfox"}


def test_found_by_us_and_listing_bits():
    assert domains.OURS_MASK == (domains.PIVOT_BIT | domains.PDNS_BIT | domains.RESEARCH_BIT | domains.SIMILAR_BIT | domains.REGISTRANT_BIT) and not domains.OURS_MASK & domains.FEED_MASK
    assert {domains.BIT_NAME[b] for b in (8, 16, 32, 64)} == {"otx", "threatfox", "chainabuse", "otx_pdns"}
    from drainerwatch import wayback
    assert wayback.FEED_MASK == domains.FEED_MASK


def test_feed_diff_keeps_intel_bits(monkeypatch):
    """A blocklist that drops a domain does not delist it while an intel source still lists it."""
    conn = db()
    add(conn, "both.example", sources=1 | 8)
    for i in range(1500):
        add(conn, f"f{i}.example")
    conn.execute("INSERT INTO meta VALUES('domfeed:scamsniffer:baseline','1')")
    conn.commit()
    feed = [f"f{i}.example" for i in range(1500)]
    monkeypatch.setattr(requests, "get", lambda url, **k: Resp(200, feed if "scamsniffer" in url else {"blacklist": []}))
    monkeypatch.setattr(domains, "FEED_MIN", 1)
    domains.ingest_feed(conn, "scamsniffer", NOW)
    r = conn.execute("SELECT sources,listed FROM domains WHERE domain='both.example'").fetchone()
    assert (r[0], r[1]) == (8, 1)


def test_auth_header_never_sent_elsewhere(monkeypatch):
    seen = []
    monkeypatch.setattr(requests, "get", lambda url, **k: seen.append((url, k.get("headers"), k.get("auth"))) or Resp(200, {}))
    intel.Client("api.chainabuse.com", {}, box(), auth=(CA_KEY, "")).request("GET", CA)
    assert seen[0][2] == (CA_KEY, "") and base64.b64encode(CA_KEY.encode()) not in json.dumps(seen[0][1]).encode()


def test_redact_hides_env_keys(monkeypatch):
    from drainerwatch.util import redact
    monkeypatch.setenv("OTX_API_KEY", OTX_KEY)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", TF_KEY)
    assert OTX_KEY not in redact("GET failed " + OTX_KEY) and TF_KEY not in redact(f"x {TF_KEY} y")


def test_rating_code_never_reads_domain_or_intel_tables():
    from pathlib import Path
    root = Path(__file__).parent.parent / "drainerwatch"
    for f in ("policy.py", "codeclass.py"):
        src = (root / f).read_text(encoding="utf-8")
        for t in ("domain_links", "domains", "intel_", "chainabuse", "otx_"):
            assert t not in src, (f, t)
