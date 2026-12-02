"""RDAP pass, row state, corroboration order, brand confidence, urlscan verdict, DNS streak. Offline; made-up example.* hosts."""
import json

import pytest

from drainerwatch import corroboration, domains, pivot, rdap, research
from drainerwatch.db import connect
from drainerwatch.render import build_payload

NOW = 1_800_000_000
DAY = 86400
OURS = domains.PIVOT_BIT


def db():
    return connect(":memory:")


def add(conn, d, sources=OURS, first=NOW - 3600, dns="ok", nx=None):
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", (d, sources, first, NOW))
    if dns:
        conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status,cname,nx_checks,nx_since) VALUES(?,?,1,?,NULL,?,?)",
                     (d, NOW, dns, nx[0] if nx else None, nx[1] if nx else None))


class Resp:
    def __init__(self, code, body=None, url="https://rdap.example.test/domain/x"):
        self.status_code, self.url, self._b = code, url, json.dumps(body).encode() if body is not None else b""

    def iter_content(self, n):
        yield self._b

    def close(self):
        pass


def fake(monkeypatch, table):
    seen = []

    def get(url, **kw):
        seen.append(url)
        r = table[url.rsplit("/", 1)[1]]
        if isinstance(r, Exception):
            raise r
        return r
    monkeypatch.setattr(rdap, "_http", get)
    monkeypatch.setattr(rdap, "_sleep", lambda s: None)
    return seen


HOLD = dict(status=["client hold", "client transfer prohibited"], events=[dict(eventAction="registration", eventDate="2026-11-01T10:00:00Z")])
REG = 1793527200 - 0


def test_parse_and_hold():
    sts, reg = rdap.parse(HOLD)
    assert sts == ["client hold", "client transfer prohibited"] and reg == 1793527200
    assert rdap.parse("junk") == ([], None)
    assert rdap.is_hold(["clientHold"]) and rdap.is_hold(["server hold"]) and not rdap.is_hold(["client transfer prohibited", "active"])
    assert not rdap.is_hold(["serverDeleteProhibited", "serverUpdateProhibited", "serverTransferProhibited"])   # locks: also on protected legit domains


def test_pass_stores_paces_and_never_raises(monkeypatch):
    conn = db()
    for d in ("a.example", "b.example", "c.example", "d.example", "e.example"):
        add(conn, d, first=NOW - 100 * (ord(d[0]) - 96), dns=None if d == "b.example" else "ok")          # a newest; b does not resolve
    seen = fake(monkeypatch, {"a.example": Resp(200, HOLD), "b.example": Resp(404, {}), "c.example": Resp(429),       # c: a registry's own limit
                              "d.example": RuntimeError("boom"), "e.example": Resp(429, url="https://rdap.org/domain/e.example")})
    st = rdap.rdap_pass(conn, NOW, rdap._clock() + 30)
    assert st["ok"] == 1 and st["notfound"] == 1 and st["errors"] == 2 and st["held"] == 1 and st["stopped"] == "rdap rate limited"
    assert len(seen) == 5 and seen[0].startswith("https://rdap.org/domain/")          # a registry 429 does not stop the run, rdap.org's does
    info = rdap.row_info(conn, [x + ".example" for x in "abcde"])
    assert info["a.example"]["statuses"][0] == "client hold" and info["a.example"]["registered"] == 1793527200
    assert info["b.example"]["status"] == "notfound" and info["c.example"]["status"] == "error" and "e.example" not in info
    # cadence: only the never-asked one right away, the errors again after a day, the rest after a week
    assert rdap.pick(conn, 20, NOW + 100) == ["e.example"]
    assert set(rdap.pick(conn, 20, NOW + DAY + 100)) == {"c.example", "d.example", "e.example"}
    assert set(rdap.pick(conn, 20, NOW + 8 * DAY)) == {x + ".example" for x in "abcde"}
    assert len(rdap.pick(conn, 2, NOW + 8 * DAY)) == 2                          # per-run cap


def test_apex_and_shared_platforms():
    assert rdap.apex("api.amlbotpro.org") == ("amlbotpro.org", False)
    assert rdap.apex("a.b.example.co.uk") == ("example.co.uk", False)
    assert rdap.apex("ld-aml-skantron-click.pages.dev") == (None, True)       # PSL private suffix: the platform's record
    assert rdap.apex("x.blogspot.com")[1] and rdap.apex("x.vercel.app")[1]
    assert rdap.apex("org")[0] is None


def test_pass_asks_the_apex_once_and_skips_shared_hosts(monkeypatch):
    conn = db()
    for d in ("api.apex-one.test", "www.apex-one.test", "apex-one.test", "kit-x.pages.dev", "kit-y.vercel.app", "plain.example"):
        add(conn, d, first=NOW - 100 - len(d))
    seen = fake(monkeypatch, {"apex-one.test": Resp(200, HOLD), "plain.example": Resp(200, {"status": ["active"]})})
    st = rdap.rdap_pass(conn, NOW, rdap._clock() + 30, limit=3)
    assert sorted(x.rsplit("/", 1)[1] for x in seen) == ["apex-one.test", "plain.example"]      # one request per apex, none for pages.dev
    assert st["shared"] == 2 and st["ok"] == 4 and st["held"] == 3
    info = rdap.row_info(conn, ["api.apex-one.test", "www.apex-one.test", "kit-x.pages.dev"])
    assert info["api.apex-one.test"]["statuses"][0] == "client hold" and info["www.apex-one.test"]["registered"] == 1793527200
    assert info["kit-x.pages.dev"]["status"] == "unsupported"


def test_notfound_of_a_resolving_domain_is_an_error_not_a_state(monkeypatch):
    conn = db()
    add(conn, "live.example", dns="ok")
    add(conn, "gone.example", dns="nxdomain", nx=(3, NOW - DAY))
    fake(monkeypatch, {"live.example": Resp(404, {}), "gone.example": Resp(404, {})})
    st = rdap.rdap_pass(conn, NOW, rdap._clock() + 30)
    assert st["errors"] == 1 and st["notfound"] == 1
    info = rdap.row_info(conn, ["live.example", "gone.example"])
    assert info["live.example"]["status"] == "error" and info["gone.example"]["status"] == "notfound"
    assert rdap.pick(conn, 20, NOW + DAY + 100) == ["live.example"]            # retried after a day


def test_pass_time_box_and_no_candidates(monkeypatch):
    conn = db()
    assert rdap.rdap_pass(conn, NOW, rdap._clock() + 30)["picked"] == 0
    add(conn, "a.example")
    fake(monkeypatch, {"a.example": Resp(200, HOLD)})
    assert rdap.rdap_pass(conn, NOW, rdap._clock() - 1)["stopped"] == "time box reached"


def test_row_state():
    st = corroboration.row_state
    assert st(True, "nxdomain", 5, NOW, NOW, NOW) == "suspended"
    assert st(False, "nxdomain", 2, NOW - 100, NOW - 100, NOW) == "dead"
    assert st(False, "nxdomain", 1, NOW - 100, NOW - 100, NOW) == "alive"            # one failing answer, young
    assert st(False, "noanswer", 1, NOW - 8 * DAY, NOW - 9 * DAY, NOW) == "dead"      # failing for more than a week
    assert st(False, "nxdomain", None, None, NOW - 9 * DAY, NOW) == "dead"            # legacy row: first_seen decides
    assert st(False, "ok", None, None, NOW - 90 * DAY, NOW) == "alive" and st(False, None, None, None, None, NOW) == "alive"
    assert [corroboration.score(s, e) for s, e in (("alive", True), ("alive", False), ("suspended", True), ("dead", True))] == [3, 2, 1, 0]


def test_dns_streak_counts_failing_answers():
    conn = db()
    for i, (status, want) in enumerate((("nxdomain", 1), ("nxdomain", 2), ("error", 2), ("noanswer", 3), ("ok", None), ("nxdomain", 1))):
        domains.store_dns(conn, "x.example", NOW + i, dict(status=status, cname=None, ips=[]))
        assert conn.execute("SELECT nx_checks FROM domain_dns").fetchone()[0] == want
    assert conn.execute("SELECT nx_since FROM domain_dns").fetchone()[0] == NOW + 5


def test_payload_order_state_and_totals():
    conn = db()
    for d, dns, kw in (("dead-new.example", "nxdomain", dict(first=NOW - 60, nx=(3, NOW - DAY))),
                       ("held-new.example", "nxdomain", dict(first=NOW - 120, nx=(1, NOW - 10))),
                       ("plain-old.example", "ok", dict(first=NOW - 5 * DAY)),
                       ("kit-older.example", "ok", dict(first=NOW - 6 * DAY)),
                       ("plain-new.example", "ok", dict(first=NOW - 30))):
        add(conn, d, dns=dns, **kw)
    conn.execute("INSERT INTO domain_rdap(domain,checked_at,status,statuses,registered) VALUES('held-new.example',?,'ok',?,?)",
                 (NOW, json.dumps(["server hold"]), NOW - 40 * DAY))
    conn.execute("INSERT INTO scan_harvest(uuid,domain,harvested_at,tries,status,malicious) VALUES('u1','kit-older.example',?,1,'ok',1)", (NOW,))
    conn.commit()
    p = build_payload(conn, now=NOW)
    order = [d["domain"] for d in p["domains"]]
    assert order == ["kit-older.example", "plain-new.example", "plain-old.example", "held-new.example", "dead-new.example"]
    rows = {d["domain"]: d for d in p["domains"]}
    assert rows["kit-older.example"]["evidence"] == ["urlscan_malicious"] and rows["kit-older.example"]["score"] == 3
    h = rows["held-new.example"]
    assert (h["state"], h["score"], h["registrar_hold"], h["registrar_status"]) == ("suspended", 1, True, ["server hold"])
    assert h["registered"] == domains.iso(NOW - 40 * DAY)[:10]
    assert rows["dead-new.example"]["state"] == "dead" and rows["plain-new.example"]["state"] == "alive"
    assert p["domains_total"]["states"] == dict(alive=3, dead=1, suspended=1) and p["domains_total"]["rdap_checked"] == 1


def test_feed_block_needs_a_second_source_and_comes_after_found_by_us():
    conn = db()
    add(conn, "feed-one.example", sources=1, first=NOW - 10)
    add(conn, "feed-two.example", sources=1 | 2, first=NOW - 20)
    add(conn, "ours.example", first=NOW - 5 * DAY)
    p = build_payload(conn, now=NOW)
    assert [d["domain"] for d in p["domains"]] == ["ours.example", "feed-two.example", "feed-one.example"]
    assert [d["score"] for d in p["domains"]] == [2, 3, 2]                             # feed-two: listed by a second source


@pytest.fixture()
def brand(tmp_path, monkeypatch):
    from drainerwatch import brandwatch
    p = tmp_path / "b.json"
    p.write_text(json.dumps(dict(brands=[dict(key="acme", brand="AcmeGuard", official_domains=["acmeguard.example"], favicon_sha256=["ab" * 32],
                                              title_patterns=["acmeguard"], name_tokens=dict(base=["acme"], any=["check"]))])))
    monkeypatch.setattr(brandwatch, "BRAND_FILE", p)


def brand_row(conn, d):
    add(conn, d)
    conn.execute("INSERT INTO brand_hosts(domain,brand,decision,via,seen_at) VALUES(?,?,?,?,?)", (d, "acme", "added", "brand_favicon", NOW))


def test_brand_confidence_likely_until_second_signal(brand):
    conn = db()
    for d in ("fav-only.example", "fav-host.example", "fav-official-host.example", "fav-mal.example", "fav-web3.example", "fav-held.example",
              "fav-listed.example"):
        brand_row(conn, d)
    conn.execute("INSERT INTO scan_hosts(uuid,domain,host,scanned_at) VALUES('u','fav-host.example','api.drain-backend.example',1),"
                 "('u','fav-official-host.example','www.acmeguard.example',1)")
    conn.execute("INSERT INTO scan_harvest(uuid,domain,harvested_at,tries,status,malicious,web3) VALUES('m','fav-mal.example',1,1,'ok',1,0),"
                 "('w','fav-web3.example',1,1,'ok',0,1)")
    conn.execute("INSERT INTO domain_rdap(domain,checked_at,status,statuses) VALUES('fav-held.example',?,'ok',?)", (NOW, json.dumps(["client hold"])))
    conn.execute("INSERT INTO intel_domains(domain,source,ref,name,first_seen,last_seen) VALUES('fav-listed.example','threatfox','1','x',1,1)")
    conn.commit()
    rows = {d["domain"]: d for d in build_payload(conn, now=NOW)["domains"]}
    got = {k: v["confidence"] for k, v in rows.items()}
    assert got == {"fav-only.example": "likely", "fav-official-host.example": "likely", "fav-host.example": "confirmed",
                   "fav-mal.example": "confirmed", "fav-web3.example": "confirmed", "fav-held.example": "confirmed",
                   "fav-listed.example": "confirmed"}
    assert "brand" in rows["fav-only.example"]["evidence"]


def test_research_confidence_is_published(tmp_path, monkeypatch):
    p = tmp_path / "r.json"
    p.write_text(json.dumps(dict(campaigns=dict(c=dict(en="C", uk="К")), domains=[
        dict(domain="sure.example", campaign="c", confidence="confirmed"), dict(domain="maybe.example", campaign="c", confidence="likely")])))
    monkeypatch.setattr(research, "RESEARCH_FILE", p)
    conn = db()
    research.sync(conn, NOW)
    conn.commit()
    rows = {d["domain"]: d for d in build_payload(conn, now=NOW)["domains"]}
    assert rows["sure.example"]["confidence"] == "confirmed" and "research" in rows["sure.example"]["evidence"]
    assert rows["maybe.example"]["confidence"] == "likely" and rows["maybe.example"]["evidence"] == []


def test_urlscan_verdict_and_web3_from_the_result():
    res = dict(task=dict(time="2027-01-14T10:00:00.000Z"), page=dict(domain="x.example"), verdicts=dict(overall=dict(malicious=True, score=100)),
               data=dict(requests=[dict(request=dict(request=dict(url="https://relay.walletconnect.org/?projectId=" + "a" * 32)))]))
    assert pivot.verdict(res) == (1, 100, 1)
    assert pivot.verdict(dict(page={}, verdicts=dict(overall=dict(malicious=False, score=0)), data={})) == (0, 0, 0)
    assert pivot.verdict({}) == (0, None, 0)
    conn = db()
    pivot.store_harvest(conn, "00000000-0000-4000-8000-000000000000", "x.example", NOW, "ok", 1, res)
    r = conn.execute("SELECT malicious,vscore,web3 FROM scan_harvest").fetchone()
    assert tuple(r) == (1, 100, 1)
