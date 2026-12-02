"""Kit files and WalletConnect projectIds as indicators (IOCs): durable storage (incl. migrating an older database), the hosts kit
pages contact, data.json fields, kit-iocs.csv / .json, index columns. Offline; all domains are made up (example / test TLDs)."""
import csv
import io
import json
import sqlite3

from drainerwatch import domains, pivot
from drainerwatch.db import connect
from drainerwatch.render import build_payload, render_all
from drainerwatch.util import iso
from tests.test_pivot import (KEY, KIT, KIT_HTML, NOW, PID, PID2, Resp, add, db, fast, h, hit, net, req, result_json, routes, run_pass,  # noqa: F401
                              scan, seed_db, uuid)

SCAN_T = "2027-01-15T07:30:00.000Z"
BACKEND = "api.drain-backend.example"


def result_with_backend(domain, t=SCAN_T):
    r = result_json(domain)
    r["task"] = dict(uuid=uuid(1), time=t)
    r["data"]["requests"].append(req(f"https://{BACKEND}/v2/claim?x=1", h(0x77), 300, "application/json", "XHR"))
    r["data"]["requests"].append(dict(request=dict(request=dict(url="wss://ws.drain-backend.example/socket")), response=dict()))
    r["lists"]["domains"] = [domain, "fonts.reown.com", "cdn.jsdelivr.net", BACKEND]
    return r


def run_full(monkeypatch, conn=None):
    conn = conn or seed_db()
    monkeypatch.setattr(pivot, "PIVOT_SEARCHES_PER_RUN", 3)
    net(monkeypatch, routes({f"https://urlscan.io/api/v1/result/{uuid(1)}/": Resp(200, result_with_backend("seed-kit.example"))}))
    run_pass(conn)
    return conn


# ---------- storage ----------
OLD_SCHEMA = """
CREATE TABLE scan_harvest (uuid TEXT PRIMARY KEY, domain TEXT NOT NULL, harvested_at INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL, resources INTEGER) WITHOUT ROWID;
CREATE TABLE scan_resources (uuid TEXT NOT NULL, domain TEXT NOT NULL, hash TEXT NOT NULL, url_host TEXT, same_origin INTEGER, size INTEGER,
    mime TEXT, candidate INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (uuid, hash)) WITHOUT ROWID;
CREATE TABLE kit_hashes (hash TEXT PRIMARY KEY, status TEXT NOT NULL, total INTEGER, distinct_n INTEGER, listed INTEGER, aged INTEGER,
    reason TEXT, searched_at INTEGER, tries INTEGER NOT NULL DEFAULT 0, first_domain TEXT, size INTEGER, mime TEXT, added_at INTEGER,
    body_checked_at INTEGER, project_ids TEXT) WITHOUT ROWID;
CREATE TABLE domain_projectids (domain TEXT NOT NULL, project_id TEXT NOT NULL, source TEXT NOT NULL, seen_at INTEGER,
    PRIMARY KEY (domain, project_id, source)) WITHOUT ROWID;
CREATE TABLE domains (domain TEXT PRIMARY KEY, sources INTEGER NOT NULL, first_seen INTEGER, last_seen INTEGER, listed INTEGER NOT NULL DEFAULT 1) WITHOUT ROWID;
"""


def test_old_database_gets_the_new_columns_and_keeps_its_rows(tmp_path):
    p = tmp_path / "old.sqlite"
    c = sqlite3.connect(p)
    c.executescript(OLD_SCHEMA)
    c.execute("INSERT INTO kit_hashes(hash,status,first_domain,size,mime,total,distinct_n) VALUES(?,'qualified','seed-kit.example',51000,"
              "'application/javascript',40,7)", (KIT,))
    c.execute("INSERT INTO scan_resources VALUES(?,'seed-kit.example',?,'seed-kit.example',1,51000,'application/javascript',1)", (uuid(1), KIT))
    c.execute("INSERT INTO scan_resources VALUES(?,'seed-kit.example',?,'api.old-backend.example',0,900,'application/json',0)", (uuid(1), h(5)))
    c.execute("INSERT INTO scan_resources VALUES(?,'seed-kit.example',?,'cdn.jsdelivr.net',0,9000,'application/javascript',0)", (uuid(1), h(6)))
    c.execute("INSERT INTO scan_harvest VALUES(?,'seed-kit.example',?,1,'ok',3)", (uuid(1), NOW - 50))
    c.execute("INSERT INTO domain_projectids VALUES('seed-kit.example',?,'url',?)", (PID, NOW - 500))
    c.execute("INSERT INTO domains VALUES('seed-kit.example',1,?,?,1)", (NOW - 900, NOW))
    c.commit()
    c.close()
    conn = connect(p)
    cols = lambda t: {r[1] for r in conn.execute(f"PRAGMA table_info({t})")}      # noqa: E731
    assert {"path"} <= cols("scan_resources") and {"scanned_at"} <= cols("scan_harvest")
    assert {"path", "first_seen", "last_seen"} <= cols("kit_hashes") and "first_seen" in cols("domain_projectids")
    assert conn.execute("SELECT COUNT(*) FROM scan_resources").fetchone()[0] == 3
    assert conn.execute("SELECT status FROM kit_hashes").fetchone()[0] == "qualified"
    connect(p).close()                                                           # a second open is a no-op
    # the projectId keeps its first sighting across later ones
    domains.store_project_ids(conn, "seed-kit.example", [PID], "url", NOW)
    r = conn.execute("SELECT first_seen,seen_at FROM domain_projectids").fetchone()
    assert (r[0], r[1]) == (NOW - 500, NOW)
    # hosts of the files stored before kit_hosts existed: filled once, CDN hosts left out
    assert pivot.backfill_hosts(conn) == 1 and pivot.backfill_hosts(conn) == 0
    assert [tuple(x) for x in conn.execute("SELECT hash,host,pages,first_seen FROM kit_hosts")] == [(KIT, "api.old-backend.example", 1, NOW - 50)]
    ind = pivot.indicators(conn)
    assert ind["kits"][0]["sha256"] == KIT and ind["kits"][0]["path"] is None and ind["kits"][0]["hosts"] == [dict(host="api.old-backend.example", pages=1)]
    assert ind["project_ids"][0]["first_seen"] == iso(NOW - 500)


def test_contacted_hosts_leave_out_own_host_and_cdns():
    assert pivot.contacted_hosts(result_with_backend("seed-kit.example"), "seed-kit.example") == [BACKEND, "ws.drain-backend.example"]


def test_harvest_stores_path_scan_time_and_hosts(monkeypatch):
    conn = run_full(monkeypatch)
    t = pivot._ts(SCAN_T)
    assert conn.execute("SELECT scanned_at FROM scan_harvest WHERE uuid=?", (uuid(1),)).fetchone()[0] == t
    assert conn.execute("SELECT path FROM scan_resources WHERE hash=?", (KIT,)).fetchone()[0] == "/assets/kit.js"
    assert conn.execute("SELECT path FROM scan_resources WHERE hash=?", (h(0x77),)).fetchone()[0] == "/v2/claim"     # never the query
    k = conn.execute("SELECT * FROM kit_hashes WHERE hash=?", (KIT,)).fetchone()
    # first / last = urlscan scan times: the harvested scan and the oldest / newest hash-search result
    assert k["path"] == "/assets/kit.js" and k["first_seen"] == pivot._ts("2027-01-13T07:00:00.000Z") and k["last_seen"] == t
    hosts = {(r["hash"], r["host"]): r["pages"] for r in conn.execute("SELECT * FROM kit_hosts")}
    assert hosts[(KIT, BACKEND)] == 1 and hosts[(KIT, "ws.drain-backend.example")] == 1
    assert not any(hst in ("cdn.jsdelivr.net", "fonts.reown.com", "seed-kit.example") for _, hst in hosts)
    # the same scan stored again never counts twice
    pivot.store_harvest(conn, uuid(1), "seed-kit.example", NOW, "ok", 1, result_with_backend("seed-kit.example"))
    assert conn.execute("SELECT pages FROM kit_hosts WHERE hash=? AND host=?", (KIT, BACKEND)).fetchone()[0] == 1


# ---------- payload ----------
def test_payload_kit_files_project_ids_and_row_hashes(monkeypatch):
    conn = run_full(monkeypatch)
    conn.execute("INSERT INTO domain_dns(domain,resolved_at,tries,status,cname) VALUES('fresh-one.example',?,1,'ok',NULL)", (NOW,))
    conn.commit()
    p = build_payload(conn, now=NOW)
    t = p["domains_total"]
    kf = t["kit_files"]
    assert [k["sha256"] for k in kf] == [KIT]                                    # qualified only (not the single / rejected ones)
    k = kf[0]
    assert k["path"] == "/assets/kit.js" and k["size"] == 51000 and k["mime"] == "application/javascript" and k["status"] == "qualified"
    assert k["hits"] == 40 and k["result_domains"] == 7 and k["seed_domain"] == "seed-kit.example" and k["cluster"] == "k_" + KIT[:10]
    # ours: seed-kit, listed-a, listed-b, old-baseline (feeds), fresh-one, x.pages.dev (found by us)
    assert (k["domains"], k["listed"], k["discovered"], k["alive"]) == (6, 4, 2, 1)
    assert k["first_seen"] == "2027-01-13T07:00:00Z" and k["last_seen"] == iso(pivot._ts(SCAN_T))
    assert k["hosts"][:2] == [dict(host=BACKEND, pages=1), dict(host="ws.drain-backend.example", pages=1)]
    pids = {x["id"]: x for x in t["project_ids"]}
    assert set(pids) == {PID, PID2} and pids[PID]["sources"] == ["url"] and pids[PID2]["sources"] == ["kit_js"]
    assert pids[PID]["domains"] == 1 and pids[PID]["cluster"] == "k_" + KIT[:10] and pids[PID]["first_seen"] == iso(NOW)
    rows = {d["domain"]: d for d in p["domains"]}
    assert rows["fresh-one.example"]["kit_hashes"] == [KIT] and rows["seed-kit.example"]["kit_hashes"] == [KIT]
    json.dumps(p)


def test_row_hashes_are_capped(monkeypatch):
    conn = db()
    add(conn, "many.example")
    for i in range(5):
        conn.execute("INSERT INTO kit_hashes(hash,status,distinct_n) VALUES(?,'qualified',?)", (h(0x100 + i), i))
        conn.execute("INSERT INTO domain_pivots(domain,via,value,seen_at) VALUES('many.example','kit_hash',?,?)", (h(0x100 + i), NOW))
    conn.execute("INSERT INTO kit_hashes(hash,status) VALUES(?,'rejected')", (h(0x200),))
    conn.execute("INSERT INTO domain_pivots(domain,via,value,seen_at) VALUES('many.example','kit_hash',?,?)", (h(0x200), NOW))
    conn.commit()
    assert pivot.row_kits(conn, ["many.example"]) == {"many.example": [h(0x104), h(0x103), h(0x102)]}     # widest first, max 3


def test_old_style_payload_without_kits_has_empty_lists():
    p = build_payload(db(), now=NOW)
    assert p["domains_total"]["kit_files"] == [] and p["domains_total"]["project_ids"] == []


# ---------- IOC files + index ----------
def test_ioc_files_content_and_stable_rewrite(monkeypatch, tmp_path):
    conn = run_full(monkeypatch)
    site, data = tmp_path / "site", tmp_path / "data"
    p = render_all(conn, tmp_path / "none.html", site, data, now=NOW)
    info = p["domains_total"]["ioc_files"]
    assert info == dict(csv="kit-iocs.csv", json="kit-iocs.json", generated_at=iso(NOW),
                        counts=dict(sha256=1, walletconnect_project_id=2, kit_host=2))
    rows = list(csv.DictReader(io.StringIO((site / "kit-iocs.csv").read_text(encoding="utf-8"))))
    assert list(rows[0]) == list(pivot.IOC_COLUMNS)
    by = {(r["type"], r["value"]): r for r in rows}
    k = by[("sha256", KIT)]
    assert (k["path"], k["size"], k["status"], k["domains"], k["listed"], k["found_by_us"], k["cluster"]) == (
        "/assets/kit.js", "51000", "qualified", "6", "4", "2", "k_" + KIT[:10])
    assert ("walletconnect_project_id", PID) in by and ("kit_host", BACKEND) in by        # raw values in the machine files
    assert by[("kit_host", BACKEND)]["domains"] == "1"
    assert "[.]" not in (site / "kit-iocs.csv").read_text(encoding="utf-8")
    j = json.loads((site / "kit-iocs.json").read_text(encoding="utf-8"))
    assert len(j) == len(rows) and {x["type"] for x in j} == {"sha256", "walletconnect_project_id", "kit_host"}
    assert json.loads((site / "data.json").read_text(encoding="utf-8"))["domains_total"]["ioc_files"]["csv"] == "kit-iocs.csv"
    # same data later: byte-identical files, same generated_at
    before = (site / "kit-iocs.csv").stat().st_mtime_ns, (site / "kit-iocs.json").read_bytes()
    p2 = render_all(conn, tmp_path / "none.html", site, data, now=NOW + 3600)
    assert p2["domains_total"]["ioc_files"]["generated_at"] == iso(NOW)
    assert (site / "kit-iocs.csv").stat().st_mtime_ns == before[0] and (site / "kit-iocs.json").read_bytes() == before[1]
    # new data: new time
    domains.store_project_ids(conn, "listed-a.example", ["e" * 32], "dom", NOW + 7200)
    conn.commit()
    p3 = render_all(conn, tmp_path / "none.html", site, data, now=NOW + 7200)
    assert p3["domains_total"]["ioc_files"]["generated_at"] == iso(NOW + 7200)
    assert p3["domains_total"]["ioc_files"]["counts"]["walletconnect_project_id"] == 3


def test_no_iocs_no_files(tmp_path):
    conn = db()
    add(conn, "a.example")
    conn.commit()
    p = render_all(conn, tmp_path / "none.html", tmp_path / "site", tmp_path / "data", now=NOW)
    assert "ioc_files" not in p["domains_total"] and not (tmp_path / "site" / "kit-iocs.csv").exists()


def test_index_has_kit_prefixes_and_project_ids_at_the_end(monkeypatch, tmp_path):
    conn = run_full(monkeypatch)
    assert domains.INDEX_COLUMNS[:3] == ("domain", "first_seen", "sources") and domains.INDEX_COLUMNS[-3:] == ("kits", "pids", "cluster_name")
    domains.write_index(conn, tmp_path, NOW)
    lines = {ln.split("\t")[0]: ln.split("\t") for ln in (tmp_path / "domains-index.txt").read_text().splitlines()}
    assert all(len(v) == len(domains.INDEX_COLUMNS) for v in lines.values())
    assert lines["fresh-one.example"][-3:-1] == [KIT[:12], ""]
    assert lines["seed-kit.example"][-3:-1] == [KIT[:12], ",".join(sorted([PID, PID2]))]
    assert lines["listed-b.example"][-2] == "" and lines["listed-b.example"][-1].endswith("_" + KIT[:10])
    assert lines["fresh-one.example"][-1] == lines["seed-kit.example"][-1] and lines["fresh-one.example"][-1].endswith("_" + KIT[:10])
