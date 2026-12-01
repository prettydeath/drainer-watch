"""PhishDestroy: the keyless API (list + delta, brand campaigns, intel, similar, bulk check), the crypto text feed and the registrant
grouping. Offline: requests.get / post are replaced by canned answers shaped like the real API (checked 2026-12-01). Domains are made up
(example / test names); the e-mails are fake (@example.com) and must never reach the database payload, data.json or the IOC files."""
import json

import pytest
import requests

from drainerwatch import domains, intel, intel_phishdestroy as pd, intel_registrant as reg
from drainerwatch.constants import DOMAIN_FEEDS, PD_API, PD_RAW_LIST
from drainerwatch.db import connect, meta_get, meta_set
from drainerwatch.render import build_payload, render_all
from tests.test_domains import doh, ans

NOW = 1_800_000_000
DAY = 86400
BIT, CRYPTO = 256, 512
PRIMARY_CSV = PD_API + "/v1/feed/primary.csv"
DELTA = PD_API + "/v1/feed/primary/delta"
EMAILS = ("alice@example.com", "bob@example.com", "carol@example.com")


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code = status
        self.body = body if isinstance(body, bytes) else (json.dumps(body).encode() if not isinstance(body, str) else body.encode())
        self.headers = headers or {}

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def close(self):
        pass


class Net:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, params=None, headers=None, timeout=None, stream=None, json=None, **kw):
        self.calls.append((url, dict(params or {}), json))
        r = self.routes.get(url)
        if r is None:
            raise requests.ConnectionError("no route " + url)
        if callable(r):
            r = r(params or {}, json)
        return r


def net(monkeypatch, routes):
    n = Net(routes)
    monkeypatch.setattr(requests, "get", n)
    monkeypatch.setattr(requests, "post", n)
    return n


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(pd, "_sleep", lambda s: None)


def db():
    return connect(":memory:")


def csv_body(rows):
    return ("domain,listed_since\n" + "".join(f"{d},{s}\n" for d, s in rows)).encode()


def iso(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def many(n=1100, prefix="bulk"):
    return [(f"{prefix}{i}.example", iso(NOW - 60 * DAY)) for i in range(n)]


def run(conn, now=NOW, box=60):
    return pd.phishdestroy_pass(conn, now, pd._clock() + box)


def rows(conn):
    return {r["domain"]: (r["sources"], r["first_seen"], r["listed"]) for r in conn.execute("SELECT * FROM domains")}


# ---------- list ----------
def test_full_read_dates_recent_listings_and_keeps_old_as_baseline(monkeypatch):
    conn = db()
    body = csv_body(many() + [("fresh.example", iso(NOW - 3600)), ("week.example", iso(NOW - 5 * DAY)), ("nodate.example", "")])
    net(monkeypatch, {PRIMARY_CSV: Resp(200, body, {"Last-Modified": "Tue, 15 Jan 2027 07:55:00 GMT"})})
    st = run(conn)
    assert st["list"]["mode"] == "full" and st["list"]["dated"] == 2 and st["list"]["baseline"] == 1101
    r = rows(conn)
    assert r["fresh.example"] == (BIT, NOW - 3600, 1) and r["week.example"][1] == NOW - 5 * DAY
    assert r["bulk1.example"] == (BIT, None, 1) and r["nodate.example"][1] is None
    assert meta_get(conn, "intel:phishdestroy:baseline") == "1" and meta_get(conn, "intel:phishdestroy:cursor") == "2027-01-15T07:54:00Z"
    p = build_payload(conn, now=NOW)
    assert p["domains_total"]["sources_status"]["phishdestroy"]["domains"] == 1103
    assert [d["domain"] for d in p["domains"]][:2] == ["fresh.example", "week.example"] and p["domains"][0]["sources"] == ["phishdestroy"]


def test_not_due_and_failed_retry(monkeypatch):
    conn = db()
    n = net(monkeypatch, {PRIMARY_CSV: Resp(200, csv_body(many()), {})})
    run(conn)
    n2 = net(monkeypatch, {})
    assert run(conn, NOW + 3600).get("list") is None and not n2.calls                # 6 h cadence


def test_delta_adds_removes_and_pages(monkeypatch):
    conn = db()
    net(monkeypatch, {PRIMARY_CSV: Resp(200, csv_body(many() + [("gone.example", iso(NOW - 40 * DAY)), ("shared.example", iso(NOW - 40 * DAY))]), {})})
    run(conn)
    conn.execute("UPDATE domains SET sources=sources|1 WHERE domain='shared.example'")     # also in ScamSniffer
    conn.execute("UPDATE domains SET sources=sources|128 WHERE domain='bulk3.example'")    # our research seed
    conn.commit()
    pages = {}

    def delta(params, _):
        return Resp(200, pages[params["since"]])
    cur = meta_get(conn, "intel:phishdestroy:cursor")
    pages[cur] = dict(added=["new1.example"], removed=["gone.example", "shared.example", "bulk3.example"], until="U1", truncated=True, next_since="c1.x")
    pages["c1.x"] = dict(added=["new2.example", "bulk5.example"], removed=[], until="U2", truncated=False, next_since=None)
    net(monkeypatch, {DELTA: delta})
    st = run(conn, NOW + 7 * 3600)
    assert st["list"]["mode"] == "delta" and st["list"]["pages"] == 2 and st["list"]["new"] == 2 and st["list"]["delisted"] == 3
    r = rows(conn)
    assert r["new1.example"] == (BIT, NOW + 7 * 3600, 1)                             # new in the list: first_seen = now
    assert r["gone.example"][0] == 0 and r["gone.example"][2] == 0                   # row kept, not listed
    assert r["shared.example"] == (1, r["shared.example"][1], 1)                     # another list still lists it
    assert r["bulk3.example"][0] == 128 and r["bulk3.example"][2] == 1               # found by us: never delisted
    assert meta_get(conn, "intel:phishdestroy:cursor") == "U2"


def test_delta_410_reads_the_full_list_again(monkeypatch):
    conn = db()
    net(monkeypatch, {PRIMARY_CSV: Resp(200, csv_body(many()), {})})
    run(conn)
    net(monkeypatch, {DELTA: Resp(410, {"error": "gone", "full_feed": PRIMARY_CSV}), PRIMARY_CSV: Resp(200, csv_body(many() + [("added.example", iso(NOW))]), {})})
    st = run(conn, NOW + 7 * 3600)
    assert st["list"]["mode"] == "full" and "added.example" in rows(conn)


def test_api_down_falls_back_to_the_raw_list_and_never_mass_delists(monkeypatch):
    conn = db()
    raw = "\n".join(d for d, _ in many()).encode()
    net(monkeypatch, {PRIMARY_CSV: Resp(503, b""), PD_RAW_LIST: Resp(200, raw)})
    st = run(conn)
    assert st["list"]["mode"] == "raw" and len(rows(conn)) == 1100 and meta_get(conn, "intel:phishdestroy:cursor") is None
    net(monkeypatch, {PRIMARY_CSV: Resp(503, b""), PD_RAW_LIST: Resp(200, "\n".join(d for d, _ in many(1100)[:300]).encode())})
    run(conn, NOW + 7 * 3600)
    assert sum(1 for v in rows(conn).values() if v[2]) == 1100                       # 800 would vanish at once: ignored
    assert meta_get(conn, "intel:phishdestroy:status") == "failed"


def test_429_waits_retry_after_once(monkeypatch):
    conn = db()
    slept, calls = [], []
    monkeypatch.setattr(pd, "_sleep", slept.append)

    def csv(params, _):
        calls.append(1)
        return Resp(429, {"error": "rate_limited"}, {"Retry-After": "4"}) if len(calls) == 1 else Resp(200, csv_body(many()), {})
    net(monkeypatch, {PRIMARY_CSV: csv})
    st = run(conn)
    assert 4 in slept and st["list"]["mode"] == "full"
    conn2 = db()
    net(monkeypatch, {PRIMARY_CSV: Resp(429, {}, {"Retry-After": "300"})})
    assert run(conn2, box=30)["stopped"] == "rate limited"


def test_crypto_text_feed(monkeypatch):
    conn = db()
    body = ("# Title\n# About\n\nhttps://scam-one.example/login\nscam-two.example\n" + "".join(f"host{i}.example/p\n" for i in range(400))).encode()
    import drainerwatch.domains as dm
    monkeypatch.setattr(dm, "_get", lambda *a, **k: (200, {}, body))
    out = dm.ingest_feed(conn, "phishdestroy_crypto", NOW)
    assert out["baseline"] == 402 and rows(conn)["scam-one.example"] == (CRYPTO, None, 1)
    assert dm.BIT_NAME[CRYPTO] == "phishdestroy_crypto" and DOMAIN_FEEDS["phishdestroy_crypto"][0] == CRYPTO


# ---------- brands, intel, similar, check ----------
def test_brand_campaign_is_listed_not_found_by_us(monkeypatch, tmp_path):
    from drainerwatch import brandwatch
    f = tmp_path / "brands.json"
    f.write_text(json.dumps(dict(brands=[dict(key="amlbot", brand="AMLBot", official_domains=["amlbot.com"], label=dict(en="AMLBot lookalike", uk="Двійник AMLBot")),
                                         dict(key="sumsub", brand="Sumsub")])), encoding="utf-8")
    monkeypatch.setattr(brandwatch, "BRAND_FILE", f)
    conn = db()
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('amlbot-known.example',1,NULL,1,1)")
    conn.commit()
    camp = dict(campaign="AMLBot", by="brand", total=3, alive=1, distinct_ips=2,
                domains=[dict(domain="amlbot-check.example", detected_at=iso(NOW - 3600), site_status="alive"),
                         dict(domain="amlbot-known.example", detected_at=iso(NOW - 3600)), dict(domain="192.0.2.7")])

    def campaign(params, _):
        return Resp(200, camp) if params["brand"] == "AMLBot" else Resp(404, dict(campaign=params["brand"], total=0, domains=[]))
    net(monkeypatch, {PD_API + "/v1/campaign": campaign, PRIMARY_CSV: Resp(500)})
    st = run(conn)
    assert st["brands"]["brands"] == 2 and st["brands"]["domains"] == 2 and st["brands"]["labelled"] == 2
    r = rows(conn)
    assert r["amlbot-check.example"][0] == BIT and r["amlbot-known.example"][0] == 1 | BIT
    assert {x["brand"] for x in conn.execute("SELECT brand FROM brand_hosts WHERE via='phishdestroy'")} == {"amlbot"}
    p = build_payload(conn, now=NOW)
    row = next(d for d in p["domains"] if d["domain"] == "amlbot-check.example")
    assert row["campaign"] == "brand_amlbot" and row["sources"] == ["phishdestroy"]       # label, but a listing: not found by us


INTEL = dict(domain="ours.example", found=True, intel=dict(
    classification=dict(target_brand="AMLBot", drainer_type="clean", kit_name="kit-x", scam_type="drainer"),
    reputation=dict(vt_detections=7, vt_vendors=90, gsb_flagged=True, blocklist_count=3), hosting=dict(ip_address="198.51.100.1", registrar="R"),
    lifecycle=dict(creation_date="2026-11-20T00:00:00Z", detected_at="2026-11-25T01:00:00Z", site_status="alive"),
    fingerprint=dict(favicon_hash="abc"), ai=dict(summary="x")))


def test_intel_and_bulk_check_enrich_our_finds_in_the_also_line(monkeypatch):
    conn = db()
    for d, s in (("ours.example", domains.PIVOT_BIT), ("research.example", domains.RESEARCH_BIT), ("listed.example", 1)):
        conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", (d, s, NOW - 100, NOW))
    conn.commit()
    meta_set(conn, 'intel:phishdestroy:at', NOW)

    def intel_(params, _):
        return Resp(200, INTEL) if params["domain"] == "ours.example" else Resp(404, dict(domain=params["domain"], found=False, intel=None))

    def bulk(params, body):
        assert sorted(body["domains"]) == ["ours.example", "research.example"]       # ours, not the ones PhishDestroy lists by its list bit
        return Resp(200, dict(results={"ours.example": dict(threat=True, severity="high", listed_in="community", listed_since="2026-11-26T00:00:00Z"),
                                      "research.example": dict(threat=False)}))
    net(monkeypatch, {PD_API + "/v1/intel": intel_, PD_API + "/v1/check/bulk": bulk, PD_API + "/v1/similar": Resp(404, dict(found=False))})
    st = run(conn)
    assert st["intel"]["found"] == 1 and st["intel"]["unknown"] == 1 and st["check"]["listed"] == 1
    also = intel.row_also(conn, ["ours.example", "research.example", "listed.example"])
    assert set(also) == {"ours.example"} and also["ours.example"][0] == dict(src="phishdestroy", n=1, pd=dict(
        brand="AMLBot", kit="kit-x", scam="drainer", vt=7, vt_vendors=90, gsb=True, created="2026-11-20", status="alive",
        listed_in="community", severity="high", since="2026-11-26"))
    assert "drainer_type" not in json.dumps(also) and "ai" not in also["ours.example"][0]["pd"]
    n = net(monkeypatch, {})
    run(conn, NOW + 3600)
    assert not n.calls                                                              # cached 24 h


def test_similar_adds_favicon_and_kit_matches_as_found_by_us(monkeypatch):
    conn = db()
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('seed.example',?,?,?,1),('listed.example',1,NULL,1,1),"
                 "('feed-only.example',1,NULL,1,1)", (domains.RESEARCH_BIT, NOW, NOW))
    meta_set(conn, 'intel:phishdestroy:at', NOW)
    sim = dict(domain="seed.example", found=True, count=4, similar=[
        dict(domain="twin-a.example", matched_by=["favicon"], detected_at=iso(NOW - DAY)),
        dict(domain="twin-b.example", matched_by=["kit", "ip"]),
        dict(domain="ip-only.example", matched_by=["ip"]),
        dict(domain="listed.example", matched_by=["favicon"]),
        dict(domain="x.pages.dev", matched_by=["favicon"])])
    net(monkeypatch, {PD_API + "/v1/similar": Resp(200, sim), PD_API + "/v1/intel": Resp(404, dict(found=False)), PD_API + "/v1/check/bulk": Resp(200, dict(results={}))})
    st = run(conn)
    assert st["similar"]["added"] == 2 and st["similar"]["found"] == 4
    r = rows(conn)
    assert r["twin-a.example"][0] == domains.SIMILAR_BIT and r["twin-b.example"][0] == domains.SIMILAR_BIT
    assert "ip-only.example" not in r and r["listed.example"][0] == 1                 # a listed domain keeps its bits; ip-only: no row
    ev = {x["domain"]: (x["value"], x["seed_domain"]) for x in conn.execute("SELECT * FROM domain_pivots WHERE via='pd_similar'")}
    assert ev["twin-b.example"] == ("ip,kit", "seed.example") and ev["listed.example"] == ("favicon", "seed.example") and "ip-only.example" not in ev
    assert conn.execute("SELECT status FROM pd_similar_seeds WHERE domain='seed.example'").fetchone()[0] == "ok"
    p = build_payload(conn, now=NOW)
    row = next(d for d in p["domains"] if d["domain"] == "twin-a.example")
    assert row["sources"] == ["pd_similar"] and row["pivot"]["via"] == "pd_similar" and row["pivot"]["seed_domain"] == "seed.example"


# ---------- registrant grouping ----------
def groups_json(extra=None):
    recs = [dict(email=EMAILS[0], domains=["seed.example", "sibling-listed.example", "sibling-live.example", "sibling-dead.example", "plain.example"],
                 total_domains=5, contacts=["+380000000000"], google=dict(id="1234567890", name="Alice Example", photo="http://img.example/a.jpg"),
                 passwords=["hunter2"], phone_intel=dict(n="+1"), registrars=[]),
            dict(email=EMAILS[1], domains=["big-%d.example" % i for i in range(51)] + ["seed2.example"], total_domains=52),
            dict(email=EMAILS[2], domains=["single.example"], total_domains=1),
            dict(email=7, domains="x"), "junk"]
    recs += [dict(email=f"g{i}@example.com", domains=[f"g{i}-a.example", f"g{i}-b.example"], total_domains=2) for i in range(120)]
    return json.dumps(dict(emails=recs + (extra or []))).encode()


def seed_registrant(conn):
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('seed.example',?,?,?,1),('seed2.example',?,?,?,1),"
                 "('sibling-listed.example',1,NULL,1,1),('plain.example',?,?,?,1)",
                 (domains.PIVOT_BIT, NOW, NOW, domains.RESEARCH_BIT, NOW, NOW, domains.PDNS_BIT, NOW, NOW))
    conn.execute("INSERT INTO domain_links(domain,chain,address,role,src) VALUES('g1-a.example','eth','0xabc','contract',NULL)")
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('g1-a.example',1,NULL,1,1)")
    conn.commit()


def reg_run(conn, body, monkeypatch, table, now=NOW):
    doh(monkeypatch, table)
    return reg.registrant_pass(conn, now, domains._clock() + 30, fetch=lambda hdr: (200, {"ETag": 'W/"x"'}, body))


def test_registrant_pivot_takes_group_members_without_personal_data(monkeypatch):
    conn = db()
    seed_registrant(conn)
    table = {("sibling-live.example", "A"): ans((1, "198.51.100.5")), ("sibling-dead.example", "A"): ans(status=3), ("sibling-dead.example", "AAAA"): ans(status=3),
             ("sibling-live.example", "AAAA"): ans()}
    st = reg_run(conn, groups_json(), monkeypatch, table)
    assert st["groups"] == 122 and st["seed_groups"] == 2                              # seed.example group + the linked g1-a group; 52-group too big
    assert st["tagged"] == 1 and st["resolved_added"] == 1 and st["unresolved"] == 2     # + g1-b (unknown)
    r = rows(conn)
    assert r["sibling-listed.example"][0] == 1 | domains.REGISTRANT_BIT                # in a list already: tagged
    assert r["sibling-live.example"] == (domains.REGISTRANT_BIT, NOW, 1)               # resolves: new row, found by us
    assert "sibling-dead.example" not in r and "big-1.example" not in r and "single.example" not in r
    assert r["plain.example"][0] == domains.PDNS_BIT                                   # ours already: evidence only
    ev = {x["domain"]: (x["value"], x["seed_domain"]) for x in conn.execute("SELECT * FROM domain_pivots WHERE via='registrant'")}
    assert ev["sibling-live.example"] == ("5", "seed.example") and "sibling-dead.example" not in ev
    assert conn.execute("SELECT state,tries FROM registrant_pending WHERE domain='sibling-dead.example'").fetchone()[:] == ("pending", 1)
    assert meta_get(conn, "intel:registrant:status") == "ok" and meta_get(conn, "registrant:etag") == 'W/"x"'
    # the dead candidate is tried again, 3 tries at most; a seed is never another registrant find
    for i in range(1, 4):
        reg_run(conn, groups_json(), monkeypatch, table, NOW + i * (DAY + 60))
    assert conn.execute("SELECT state,tries FROM registrant_pending WHERE domain='sibling-dead.example'").fetchone()[:] == ("dead", 3)


def test_no_email_or_personal_field_is_ever_stored_or_published(monkeypatch, tmp_path):
    conn = db()
    seed_registrant(conn)
    reg_run(conn, groups_json(), monkeypatch, {("sibling-live.example", "A"): ans((1, "198.51.100.5"))})
    render_all(conn, site_dir=tmp_path / "site", data_dir=tmp_path / "data", now=NOW)
    secrets = [*EMAILS, "example.com", "Alice", "1234567890", "+380000000000", "hunter2", "a.jpg", reg.group_id(EMAILS[0])]
    dump = "\n".join(conn.iterdump()).lower()
    published = "".join(f.read_text(encoding="utf-8", errors="ignore") for f in (tmp_path).rglob("*") if f.is_file()).lower()
    assert "sibling-live.example" in published and "same registrant" not in published     # text lives in the UI, data.json has the pivot only
    for s_ in secrets[:-1]:
        assert s_.lower() not in dump, s_
    for s_ in secrets:
        assert s_.lower() not in published, s_
    assert reg.group_id(EMAILS[0]) in dump and "alice" not in dump                       # only the hash is kept
    assert reg.group_id(" Alice@Example.com ") == reg.group_id(EMAILS[0]) and reg.group_id(EMAILS[1]) != reg.group_id(EMAILS[0])
    j = json.loads((tmp_path / "site" / "data.json").read_text(encoding="utf-8"))
    row = next(d for d in j["domains"] if d["domain"] == "sibling-live.example")
    assert row["sources"] == ["registrant"] and row["pivot"] == dict(via="registrant", value_short="5", seed_domain="seed.example")
    assert j["domains_total"]["sources_status"]["registrant"]["domains"] == 2


def test_registrant_304_and_failure_and_cadence(monkeypatch):
    conn = db()
    seed_registrant(conn)
    reg_run(conn, groups_json(), monkeypatch, {})
    assert reg.registrant_pass(conn, NOW + 3600, 0, fetch=lambda h: (500, {}, b""))["note"] == "not due"
    seen = []
    st = reg.registrant_pass(conn, NOW + DAY + 1, domains._clock() + 20, fetch=lambda h: (seen.append(h) or (304, {}, b"")))
    assert seen[0]["If-None-Match"] == 'W/"x"' and st["seed_groups"] == 2 and st["groups"] == 0
    bad = reg.registrant_pass(conn, NOW + 3 * DAY, domains._clock() + 20, fetch=lambda h: (200, {}, b"{not json"))
    assert "error" in bad and meta_get(conn, "intel:registrant:status") == "failed"
    assert conn.execute("SELECT COUNT(*) FROM registrant_domains").fetchone()[0] > 0   # a broken download keeps the groups
    small = reg.registrant_pass(conn, NOW + 5 * DAY, domains._clock() + 20, fetch=lambda h: (200, {}, json.dumps(dict(emails=[])).encode()))
    assert "error" in small and conn.execute("SELECT COUNT(*) FROM registrant_domains").fetchone()[0] > 0


def test_run_includes_the_new_passes_and_never_raises(monkeypatch):
    conn = db()
    net(monkeypatch, {})
    out = domains.run(conn, time_box=60, now=NOW)
    assert out["phishdestroy"]["list"] == "failed" and out["registrant"]["error"]
