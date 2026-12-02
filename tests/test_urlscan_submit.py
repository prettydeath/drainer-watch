"""Fresh urlscan captures (urlscan_submit.py). Offline: requests.get / requests.post are replaced by canned responses.
All domains are made up (example / test TLDs); uuids and hashes are synthetic."""
import json

import pytest
import requests

from drainerwatch import domains, urlscan_submit as us
from drainerwatch.constants import (URLSCAN_SUBMIT_GIVEUP_SEC, URLSCAN_SUBMIT_PER_DAY, URLSCAN_SUBMIT_PER_RUN, URLSCAN_SUBMIT_RESERVE,
                                    URLSCAN_SUBMIT_STALE_SEC)
from drainerwatch.db import connect, meta_get

NOW = 1_800_000_000
KEY = "URLSCANKEY-0123456789abcdef"
U = "https://urlscan.io"
QUOTAS = f"{U}/user/quotas/"
FEED1, FEED2 = [b for b, _ in domains.DOMAIN_FEEDS.values()][:2]


def uuid(n):
    return f"{n:08x}-0000-4000-8000-{n:012x}"


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = headers or {}

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def json(self):
        return json.loads(self.body)

    def close(self):
        pass


class Net:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, params=None, headers=None, timeout=None, stream=None, json=None):
        self.calls.append(dict(url=url, headers=headers or {}, json=json))
        r = self.routes.get(url)
        if r is None:
            raise requests.ConnectionError("no route " + url)
        if isinstance(r, list):
            r = r.pop(0) if len(r) > 1 else r[0]
        return r(json) if callable(r) else r


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(domains, "_sleep", lambda s: None)
    monkeypatch.setattr(us, "_official", lambda: ["officialbrand.example"])


def quotas(unlisted=900, retrieve=9000, search=900):
    return Resp(200, dict(limits=dict(search=dict(day=dict(remaining=search)), retrieve=dict(day=dict(remaining=retrieve)),
                                      unlisted=dict(day=dict(limit=1000, remaining=unlisted)), features=[])))


def db():
    return connect(":memory:")


def add(conn, d, sources, first=NOW - 3600, alive=True, scanned_at=None, u=None):
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES(?,?,?,?,1)", (d, sources, first, NOW))
    conn.execute("INSERT INTO domain_dns(domain,resolved_at,status) VALUES(?,?,?)", (d, NOW - 60, "ok" if alive else "nxdomain"))
    if u:
        conn.execute("INSERT INTO domain_scans(domain,checked_at,tries,uuid,scanned_at) VALUES(?,?,1,?,?)", (d, NOW, u, scanned_at))


def setup(monkeypatch, routes, gets=None):
    post = Net(routes)
    get = Net(gets or {QUOTAS: quotas()})
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(requests, "get", get)
    return post, get


def run(conn, key=KEY):
    return us.submit_pass(conn, NOW, domains._clock() + 60, key)


def accept(start=1):
    n = [start]

    def f(body):
        n[0] += 1
        return Resp(200, dict(uuid=uuid(n[0]), visibility=body["visibility"], message="Submission successful"))
    return f


def result(domain, n, t="2027-01-15T08:00:05.000Z"):
    return dict(task=dict(uuid=uuid(n), time=t, url=f"https://{domain}/", visibility="unlisted"),
                page=dict(domain=domain, ip="198.51.100.9", asn="AS64500", asnname="EXAMPLE-AS, US", title="Claim", url=f"https://{domain}/"),
                verdicts=dict(overall=dict(malicious=True, score=100)),
                data=dict(requests=[dict(request=dict(type="Script", request=dict(url=f"https://{domain}/kit.js")),
                                         response=dict(hash="ab" * 32, size=50000, response=dict(mimeType="application/javascript")))]))


def test_no_key_does_nothing(monkeypatch):
    post, get = setup(monkeypatch, {})
    conn = db()
    add(conn, "found.example", domains.PIVOT_BIT)
    st = run(conn, key=None)
    assert st["submitted"] == 0 and "URLSCAN_API_KEY" in st["note"]
    assert not post.calls and not get.calls


def test_priority_caps_exclusions_and_body(monkeypatch):
    post, get = setup(monkeypatch, {us.SUBMIT_URL: accept()})
    conn = db()
    add(conn, "feed-single.example", FEED1, first=NOW - 10)                   # one feed, nothing else: not corroborated
    add(conn, "feed-double.example", FEED1 | FEED2, first=NOW - 20)          # two feeds: corroborated
    add(conn, "research.example", domains.RESEARCH_BIT, first=NOW - 30)
    add(conn, "found-old.example", domains.PIVOT_BIT, first=NOW - 40, u=uuid(900), scanned_at=NOW - URLSCAN_SUBMIT_STALE_SEC - 5)
    add(conn, "found-fresh.example", domains.PIVOT_BIT, first=NOW - 5, u=uuid(901), scanned_at=NOW - 3600)   # scanned an hour ago
    add(conn, "found-dead.example", domains.PIVOT_BIT, alive=False)
    add(conn, "registrant.example", domains.REGISTRANT_BIT, first=NOW - 50)
    add(conn, "login.officialbrand.example", domains.PIVOT_BIT, first=NOW - 1)    # official brand domain
    add(conn, "pages.dev", domains.PIVOT_BIT, first=NOW - 2)                    # bare shared-hosting platform
    st = run(conn)
    sent = [c["json"]["url"] for c in post.calls]
    assert sent == ["https://found-old.example/", "https://registrant.example/", "https://research.example/",
                    "https://feed-double.example/"][:URLSCAN_SUBMIT_PER_RUN]
    assert st["submitted"] == len(sent)
    body = post.calls[0]["json"]
    assert body["visibility"] == "unlisted" and body["tags"] == ["drainer-watch"]
    assert post.calls[0]["headers"] == {"API-Key": KEY}
    rows = conn.execute("SELECT domain,status FROM urlscan_submits ORDER BY id").fetchall()
    assert all(r["status"] == "pending" for r in rows)
    assert json.loads(meta_get(conn, "urlscan:quota"))["unlisted"] == 900 - len(sent)
    post.calls.clear()
    run(conn)                                                                  # submitted within the week: never twice
    assert not post.calls


def test_day_cap_and_quota_reserve(monkeypatch):
    post, _ = setup(monkeypatch, {us.SUBMIT_URL: accept()}, {QUOTAS: quotas(unlisted=URLSCAN_SUBMIT_RESERVE + 1)})
    conn = db()
    for i in range(4):
        add(conn, f"f{i}.example", domains.PIVOT_BIT, first=NOW - i)
    st = run(conn)
    assert st["submitted"] == 1 and "reserve" in st["note"]
    conn2 = db()
    for i in range(URLSCAN_SUBMIT_PER_DAY):
        conn2.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'ready')", (f"x{i}.example", uuid(500 + i), NOW - 100))
    add(conn2, "more.example", domains.PIVOT_BIT)
    post.calls.clear()
    assert run(conn2)["submitted"] == 0 and not post.calls


def test_429_backs_off_across_runs(monkeypatch):
    post, _ = setup(monkeypatch, {us.SUBMIT_URL: Resp(429, dict(message="slow down"), {"Retry-After": "300"})})
    conn = db()
    add(conn, "a.example", domains.PIVOT_BIT)
    add(conn, "b.example", domains.PIVOT_BIT)
    st = run(conn)
    assert "Retry-After 300" in st["stopped"] and len(post.calls) == 1
    assert int(meta_get(conn, us.BACKOFF_KEY)) == NOW + 300
    assert not conn.execute("SELECT COUNT(*) FROM urlscan_submits").fetchone()[0]
    post.calls.clear()
    run(conn)
    assert not post.calls


def test_rejected_submit_not_retried_for_a_week(monkeypatch):
    post, _ = setup(monkeypatch, {us.SUBMIT_URL: Resp(400, dict(message="DNS Error - Could not resolve domain"))})
    conn = db()
    add(conn, "bad.example", domains.PIVOT_BIT)
    st = run(conn)
    assert st["rejected"] == 1
    r = conn.execute("SELECT * FROM urlscan_submits").fetchone()
    assert r["status"] == "rejected" and r["uuid"] is None and "DNS Error" in r["note"]
    post.calls.clear()
    run(conn)
    assert not post.calls


def test_poll_ready_becomes_newest_scan_and_is_harvested(monkeypatch):
    conn = db()
    add(conn, "found.example", domains.PIVOT_BIT, u=uuid(900), scanned_at=NOW - URLSCAN_SUBMIT_STALE_SEC - 5)
    conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'pending')", ("found.example", uuid(7), NOW - 120))
    _, get = setup(monkeypatch, {us.SUBMIT_URL: accept()},
                      {QUOTAS: quotas(), f"{U}/api/v1/result/{uuid(7)}/": Resp(200, result("found.example", 7))})
    st = run(conn)
    assert st["ready"] == 1 and st["submitted"] == 0           # its newest scan is fresh now: no new submit
    s = conn.execute("SELECT * FROM domain_scans WHERE domain='found.example'").fetchone()
    assert s["uuid"] == uuid(7) and s["tries"] == 0 and s["ip"] == "198.51.100.9"         # tries=0: DOM text read next urlscan pass
    h = conn.execute("SELECT * FROM scan_harvest WHERE uuid=?", (uuid(7),)).fetchone()
    assert h["status"] == "ok" and h["malicious"] == 1
    assert conn.execute("SELECT status FROM urlscan_submits").fetchone()[0] == "ready"
    assert all(c["headers"].get("API-Key") == KEY for c in get.calls)
    assert us.fresh(conn, ["found.example"]) == {"found.example": uuid(7)}
    assert domains.pick_dom(conn, 5)[0]["uuid"] == uuid(7)


def test_poll_404_waits_then_gives_up(monkeypatch):
    conn = db()
    conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'pending')", ("a.example", uuid(7), NOW - 60))
    conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'pending')",
                 ("b.example", uuid(8), NOW - URLSCAN_SUBMIT_GIVEUP_SEC - 1))
    conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'pending')", ("c.example", uuid(9), NOW - 2))
    setup(monkeypatch, {}, {QUOTAS: quotas(), f"{U}/api/v1/result/{uuid(7)}/": Resp(404), f"{U}/api/v1/result/{uuid(8)}/": Resp(404)})
    st = run(conn)
    assert st["polled"] == 2 and st["gone"] == 1                 # c is too young to poll
    got = {r["domain"]: r["status"] for r in conn.execute("SELECT domain,status FROM urlscan_submits")}
    assert got == {"a.example": "pending", "b.example": "gone", "c.example": "pending"}


def test_never_raises_and_key_not_logged(monkeypatch, caplog):
    def boom(*a, **k):
        raise requests.ConnectionError("failed with key " + KEY)
    monkeypatch.setattr(requests, "get", boom)
    monkeypatch.setattr(requests, "post", boom)
    conn = db()
    add(conn, "a.example", domains.PIVOT_BIT)
    st = run(conn)
    assert st["stopped"] == "failed"
    assert KEY not in caplog.text


def test_payload_marks_fresh_and_counts(monkeypatch):
    conn = db()
    add(conn, "found.example", domains.PIVOT_BIT, u=uuid(7), scanned_at=NOW - 60)
    add(conn, "other.example", domains.PIVOT_BIT, u=uuid(8), scanned_at=NOW - 60)
    conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'ready')", ("found.example", uuid(7), NOW - 600))
    conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'pending')", ("x.example", uuid(9), NOW - 60))
    conn.execute("INSERT INTO urlscan_submits(domain,uuid,submitted_at,status) VALUES(?,?,?,'ready')", ("y.example", uuid(10), NOW - 90000))
    rows, total, _ = domains.payload(conn, [], NOW)
    by = {e["domain"]: e for e in rows}
    assert by["found.example"]["urlscan"]["fresh"] is True
    assert by["found.example"]["urlscan"]["result_url"] == f"{U}/result/{uuid(7)}/"
    assert "fresh" not in by["other.example"]["urlscan"]
    assert total["urlscan_submitted"] == 2
