"""Wayback capture pass + the domains-index.txt search file. Offline: requests.get / post are replaced by canned responses."""
import json
import logging
from urllib.parse import urlparse

import pytest
import requests

from drainerwatch import domains, render, wayback
from drainerwatch.constants import WAYBACK_COOLDOWN_SEC, WAYBACK_MAX_TRIES, WAYBACK_PER_RUN, WAYBACK_PER_RUN_ANON, WAYBACK_RETRY_SEC
from drainerwatch.db import connect, meta_get
from drainerwatch.render import build_payload
from drainerwatch.util import iso

NOW = 1_800_000_000
ACC, SEC = "ACCESSKEY123", "SECRETKEY456"
CDX = "https://web.archive.org/cdx/search/cdx"
SAVE = "https://web.archive.org/save"
JOB_URL = "https://web.archive.org/save/status/job-1234-abcd"
TS = "20270115103000"


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code, self.body, self.headers = status, body if isinstance(body, bytes) else json.dumps(body).encode(), headers or {}

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def close(self):
        pass


class Net:
    """requests.get / post stand-in: (method, url) -> Resp | list (consumed in order) | callable(kw). A trailing * in the url is a prefix."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def _do(self, method, url, **kw):
        self.calls.append(dict(method=method, url=url, **kw))
        key = next((k for k in self.routes if k[0] == method and (url == k[1] or (k[1].endswith("*") and url.startswith(k[1][:-1])))), None)
        if key is None:
            raise requests.ConnectionError("no route " + url)
        r = self.routes[key]
        if isinstance(r, list):
            r = r.pop(0) if len(r) > 1 else r[0]
        r = r(kw) if callable(r) else r
        if isinstance(r, Exception):
            raise r
        return r

    def get(self, url, **kw):
        return self._do("GET", url, **kw)

    def post(self, url, **kw):
        return self._do("POST", url, **kw)


def net(monkeypatch, routes):
    n = Net(routes)
    monkeypatch.setattr(requests, "get", n.get)
    monkeypatch.setattr(requests, "post", n.post)
    return n


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(wayback, "_sleep", lambda s: None)


def db():
    return connect(":memory:")


def add(conn, name, age=0, dns="ok", first=True):
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen) VALUES(?,1,?,?)", (name, (NOW - age) if first else None, NOW - age))
    if dns:
        conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status) VALUES(?,?,1,?)", (name, NOW, dns))
    conn.commit()


def run(conn, now=NOW, keys=(ACC, SEC), box=60):
    return wayback.wayback_pass(conn, now, wayback._clock() + box, *keys)


def row(conn, d):
    r = conn.execute("SELECT * FROM domain_archive WHERE domain=?", (d,)).fetchone()
    return dict(r) if r else None


EMPTY = Resp(200, b"[]")
CDX_HIT = Resp(200, [["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"],
                     ["com,x)/", TS, "https://x.com/", "text/html", "200", "ABC", "1234"]])
SPN_OK = Resp(200, dict(url="https://x.com/", job_id="job-1234-abcd"))


def status(**j):
    return Resp(200, j)


# ---------- candidates ----------
def test_candidates_only_ok_newest_first_never_baseline():
    conn = db()
    add(conn, "old.example", age=300)
    add(conn, "new.example", age=10)
    add(conn, "nx.example", age=5, dns="nxdomain")
    add(conn, "undns.example", age=4, dns=None)
    add(conn, "base.example", first=False)
    assert [r["domain"] for r in wayback.candidates(conn, NOW)] == ["new.example", "old.example"]


# ---------- CDX ----------
def test_existing_capture_is_recorded_and_no_save_requested(monkeypatch):
    conn = db()
    add(conn, "x.example", age=3600)
    n = net(monkeypatch, {("GET", CDX): CDX_HIT})
    st = run(conn)
    assert st["existing"] == 1 and st["saved"] == 0 and st["checked"] == 1
    assert row(conn, "x.example")["status"] == "exists"
    assert row(conn, "x.example")["snapshot_url"] == f"https://web.archive.org/web/{TS}/https://x.com/"
    assert [c["method"] for c in n.calls] == ["GET"] and n.calls[0]["params"]["url"] == "x.example"
    assert n.calls[0]["params"]["limit"] == -1 and n.calls[0]["params"]["from"] == iso(NOW - 3600)[:10].replace("-", "")
    run(conn, NOW + 99999)                                                  # recorded: never asked again
    assert len(n.calls) == 1


# ---------- keyed SPN2 ----------
def test_keyed_success_sends_the_documented_request(monkeypatch):
    conn = db()
    add(conn, "x.example")
    n = net(monkeypatch, {("GET", CDX): EMPTY, ("POST", SAVE): SPN_OK,
                          ("GET", JOB_URL): status(status="success", timestamp=TS, original_url="https://x.example/")})
    st = run(conn)
    assert st["saved"] == 1 and st["pending"] == 0
    post = next(c for c in n.calls if c["method"] == "POST")
    assert post["data"] == {"url": "https://x.example/", "capture_outlinks": "0", "capture_screenshot": "1", "skip_first_archive": "1",
                            "if_not_archived_within": "7d"}
    assert post["headers"]["Authorization"] == f"LOW {ACC}:{SEC}" and post["headers"]["Accept"] == "application/json"
    assert row(conn, "x.example")["status"] == "archived" and row(conn, "x.example")["snapshot_ts"] == TS
    assert row(conn, "x.example")["snapshot_url"] == f"https://web.archive.org/web/{TS}/https://x.example/"
    assert all(urlparse(c["url"]).hostname == "web.archive.org" for c in n.calls)      # keys only go to archive.org


def test_keyed_pending_then_success_next_run(monkeypatch):
    conn = db()
    add(conn, "x.example")
    n = net(monkeypatch, {("GET", CDX): EMPTY, ("POST", SAVE): SPN_OK,
                          ("GET", JOB_URL): [status(status="pending"), status(status="pending"), status(status="pending"),
                                             status(status="success", timestamp=TS, original_url="https://x.example/")]})
    st = run(conn)
    assert st["pending"] == 1 and row(conn, "x.example")["status"] == "pending" and row(conn, "x.example")["job_id"] == "job-1234-abcd"
    st = run(conn, NOW + 600)
    assert st["saved"] == 1 and row(conn, "x.example")["status"] == "archived"
    assert sum(c["method"] == "POST" for c in n.calls) == 1                  # no second capture request


def test_keyed_error_retried_after_window_up_to_max_tries(monkeypatch):
    conn = db()
    add(conn, "x.example")
    err = status(status="error", status_ext="error:invalid-host-resolution", message="Couldn't resolve host")
    n = net(monkeypatch, {("GET", CDX): EMPTY, ("POST", SAVE): SPN_OK, ("GET", JOB_URL): err})
    t = NOW
    for i in range(1, WAYBACK_MAX_TRIES + 1):
        assert run(conn, t)["errors"] == 1
        r = row(conn, "x.example")
        assert r["status"] == "error" and r["tries"] == i and "invalid-host-resolution" in r["note"]
        assert run(conn, t + WAYBACK_RETRY_SEC - 1)["checked"] == 0           # window not over
        t += WAYBACK_RETRY_SEC + 1
    posts = sum(c["method"] == "POST" for c in n.calls)
    assert run(conn, t)["checked"] == 0 and sum(c["method"] == "POST" for c in n.calls) == posts      # max tries reached


def test_keyed_per_run_cap_and_pacing(monkeypatch):
    conn = db()
    for i in range(WAYBACK_PER_RUN + 3):
        add(conn, f"d{i}.example", age=i)
    slept = []
    monkeypatch.setattr(wayback, "_sleep", slept.append)
    net(monkeypatch, {("GET", CDX): EMPTY, ("POST", SAVE): SPN_OK, ("GET", "https://web.archive.org/save/status/*"): status(status="pending")})
    run(conn)                                                               # the cap, not the box, ends it
    assert conn.execute("SELECT COUNT(*) FROM domain_archive").fetchone()[0] == WAYBACK_PER_RUN
    assert wayback.WAYBACK_PACE_SEC in slept


def test_bad_keys_stop_with_cooldown(monkeypatch):
    conn = db()
    add(conn, "x.example")
    net(monkeypatch, {("GET", CDX): EMPTY, ("POST", SAVE): Resp(401, {"message": "bad"})})
    st = run(conn)
    assert "rejected" in st["stopped"] and meta_get(conn, "wayback:cooldown_until") == str(NOW + WAYBACK_COOLDOWN_SEC) and row(conn, "x.example") is None


# ---------- anonymous ----------
def test_anonymous_parses_snapshot_from_headers_and_is_capped(monkeypatch):
    conn = db()
    for i in range(WAYBACK_PER_RUN_ANON + 2):
        add(conn, f"d{i}.example", age=i)
    n = net(monkeypatch, {("GET", CDX): EMPTY,
                          ("GET", "https://web.archive.org/save/https://d0.example/"): Resp(302, b"", {"Location": f"/web/{TS}/https://d0.example/"}),
                          ("GET", "https://web.archive.org/save/https://d1.example/"): Resp(200, b"", {"Content-Location": f"/web/{TS}/https://d1.example/"}),
                          ("GET", "https://web.archive.org/save/https://d2.example/"): Resp(200, b"", {})})
    st = run(conn, keys=(None, None))
    assert st["saved"] == 2 and st["errors"] == 1
    assert row(conn, "d0.example")["snapshot_url"] == f"https://web.archive.org/web/{TS}/https://d0.example/"
    assert row(conn, "d1.example")["status"] == "archived" and row(conn, "d2.example")["status"] == "error" and row(conn, "d3.example") is None
    saves = [c for c in n.calls if c["url"].startswith(SAVE + "/")]
    assert len(saves) == WAYBACK_PER_RUN_ANON and all("Authorization" not in c["headers"] for c in n.calls)
    assert all(c.get("allow_redirects") is False for c in saves)


@pytest.mark.parametrize("code", [429, 520, 523])
def test_rate_limit_stops_and_remembers_cooldown(monkeypatch, code):
    conn = db()
    add(conn, "a.example", age=1)
    add(conn, "b.example", age=2)
    n = net(monkeypatch, {("GET", CDX): EMPTY, ("GET", "https://web.archive.org/save/*"): Resp(code, b"")})
    st = run(conn, keys=(None, None))
    assert str(code) in st["stopped"] and row(conn, "b.example") is None and row(conn, "a.example") is None
    assert meta_get(conn, "wayback:cooldown_until") == str(NOW + WAYBACK_COOLDOWN_SEC)
    calls = len(n.calls)
    assert run(conn, NOW + 60, keys=(None, None))["stopped"] == "cool-down" and len(n.calls) == calls          # silent during the cool-down
    run(conn, NOW + WAYBACK_COOLDOWN_SEC + 1, keys=(None, None))
    assert len(n.calls) > calls


# ---------- secrets ----------
def test_keys_never_in_logs_or_rows(monkeypatch, caplog):
    conn = db()
    add(conn, "x.example")
    net(monkeypatch, {("GET", CDX): EMPTY,
                      ("POST", SAVE): lambda kw: requests.ConnectionError(f"failed with {kw['headers']['Authorization']} and {ACC}/{SEC}")})
    with caplog.at_level(logging.DEBUG):
        st = run(conn)
    assert st["errors"] == 1
    text = caplog.text + json.dumps([dict(r) for r in conn.execute("SELECT * FROM domain_archive")]) + json.dumps(st) + json.dumps(build_payload(conn, now=NOW))
    assert ACC not in text and SEC not in text and f"LOW {ACC}" not in text


def test_run_wires_keys_from_env_and_never_raises(monkeypatch):
    conn = db()
    add(conn, "x.example")
    seen = []
    monkeypatch.setattr(domains.wayback, "wayback_pass", lambda c, now, dl, a, s: seen.append((a, s)) or dict(checked=0))
    monkeypatch.setattr(domains, "refresh_feeds", lambda *a, **k: {})
    monkeypatch.setattr(domains, "dns_pass", lambda *a, **k: {})
    monkeypatch.setattr(domains, "urlscan_pass", lambda *a, **k: {})
    monkeypatch.setenv("IA_ACCESS_KEY", ACC)
    monkeypatch.setenv("IA_SECRET_KEY", SEC)
    assert domains.run(conn, time_box=60, now=NOW)["wayback"] == dict(checked=0) and seen == [(ACC, SEC)]
    monkeypatch.delenv("IA_ACCESS_KEY")
    domains.run(conn, time_box=60, now=NOW)
    assert seen[-1] == (None, SEC)
    monkeypatch.setattr(domains.wayback, "wayback_pass", lambda *a: 1 / 0)
    assert "wayback" not in domains.run(conn, time_box=60, now=NOW)


# ---------- payload ----------
def test_payload_archive_fields():
    conn = db()
    for i, d in enumerate(["ok.example", "pend.example", "bad.example", "none.example"]):
        add(conn, d, age=i)
    url = f"https://web.archive.org/web/{TS}/https://ok.example/"
    conn.execute("INSERT INTO domain_archive VALUES('ok.example',1,?,'archived','j',?,?,NULL)", (NOW, TS, url))
    conn.execute("INSERT INTO domain_archive VALUES('pend.example',1,?,'pending','j2',NULL,NULL,NULL)", (NOW,))
    conn.execute("INSERT INTO domain_archive VALUES('bad.example',2,?,'error',NULL,NULL,'https://evil.example/x','boom')", (NOW,))
    p = build_payload(conn, now=NOW)
    by = {d["domain"]: d["archive"] for d in p["domains"]}
    assert by["ok.example"] == dict(status="archived", snapshot_ts="2027-01-15T10:30:00Z", snapshot_url=url)
    assert by["pend.example"] == dict(status="pending", snapshot_ts="", snapshot_url=None)
    assert by["bad.example"] == dict(status="error", snapshot_ts="", snapshot_url=None)       # no URL outside archive.org is published
    assert by["none.example"] is None and p["domains_total"]["archived"] == 1
    json.dumps(p)


# ---------- domains-index.txt ----------
def test_index_content_sorted_and_stable(tmp_path):
    conn = db()
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen) VALUES('zeta.example',1,NULL,1),('alpha.example',3,?,?),('mid.example',2,NULL,1)", (NOW, NOW))
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen,listed) VALUES('gone.example',1,NULL,1,0)")
    conn.commit()
    r = domains.write_index(conn, tmp_path, NOW)
    assert r == dict(file="domains-index.txt", count=3, generated_at=iso(NOW))
    raw = (tmp_path / "domains-index.txt").read_bytes()
    assert raw.decode() == f"alpha.example\t{iso(NOW)}\tscamsniffer,metamask\nmid.example\t\tmetamask\nzeta.example\t\tscamsniffer\n" and b"\r" not in raw
    assert domains.write_index(conn, tmp_path, NOW + 999)["generated_at"] == iso(NOW)             # unchanged table: same file, same stamp
    assert (tmp_path / "domains-index.txt").read_bytes() == raw
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen) VALUES('beta.example',1,NULL,5)")
    r = domains.write_index(conn, tmp_path, NOW + 1000)
    assert r["count"] == 4 and r["generated_at"] == iso(NOW + 1000) and (tmp_path / "domains-index.txt").read_text().splitlines()[1].startswith("beta.example")
    (tmp_path / "domains-index.txt").unlink()                                                      # fresh CI checkout: rewritten
    assert domains.write_index(conn, tmp_path, NOW + 2000)["count"] == 4 and (tmp_path / "domains-index.txt").exists()


def test_index_absent_without_domains(tmp_path):
    assert domains.write_index(db(), tmp_path, NOW) is None and not (tmp_path / "domains-index.txt").exists()


def test_render_all_writes_index_and_total(tmp_path):
    conn = db()
    conn.execute("INSERT INTO domains(domain,sources,first_seen,last_seen) VALUES('a.example',1,NULL,1)")
    conn.commit()
    site = tmp_path / "site"
    p = render.render_all(conn, tmp_path / "nope.html", site, tmp_path / "data", now=NOW)
    assert p["domains_total"]["index"] == dict(file="domains-index.txt", count=1, generated_at=iso(NOW))
    assert (site / "domains-index.txt").read_text() == "a.example\t\tscamsniffer\n"
    assert json.loads((site / "data.json").read_text(encoding="utf-8"))["domains_total"]["index"]["count"] == 1
    p2 = render.render_all(connect(":memory:"), tmp_path / "nope.html", tmp_path / "s2", tmp_path / "d2", now=NOW)
    assert "index" not in p2["domains_total"]
