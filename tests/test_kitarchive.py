"""Private kit archive (kitarchive.py). Offline: requests.get / requests.post are replaced by canned responses. The "kit files"
are synthetic byte strings; nothing here is real malware."""
import hashlib
import json
import zipfile

import pytest
import requests

from drainerwatch import domains, kitarchive as ka

KEY = "URLSCANKEY-0123456789abcdef"
U = "https://urlscan.io"
NOW = 1_800_000_000
MARK = b"SYNTHETIC-KIT-MARKER-7f3a"


def blob(i, n=5000):
    return MARK + bytes([i]) * n + b"/* drainer kit test body */"


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code = status
        self.content = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = headers or {}

    def iter_content(self, n):
        for i in range(0, len(self.content), n):
            yield self.content[i:i + n]

    def json(self):
        return json.loads(self.content)

    def close(self):
        pass


class Net:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, params=None, headers=None, timeout=None, stream=None, data=None, json=None):
        self.calls.append(dict(url=url, params=params, headers=headers or {}))
        r = self.routes.get(url)
        if r is None:
            raise requests.ConnectionError("no route " + url)
        return r


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(domains, "_sleep", lambda s: None)


def quotas(retrieve=9000, search=900):
    return Resp(200, dict(limits=dict(retrieve=dict(day=dict(remaining=retrieve)), search=dict(day=dict(remaining=search)))))


def ioc(sha, source="urlscan", last="2027-01-10T00:00:00Z", typ="sha256"):
    return dict(type=typ, value=sha, first_seen="2027-01-01T00:00:00Z", last_seen=last, domains=3, listed=1, found_by_us=2,
                cluster="c1", status="qualified", size=5000, path="/assets/kit.js", source=source, name="", tags="", cluster_name="Claim_0123456789")


def search_hit(n, domain):
    u = f"{n:08x}-0000-4000-8000-{n:012x}"
    return dict(_id=u, task=dict(uuid=u, time="2027-01-10T00:00:00.000Z"), page=dict(domain=domain))


def setup(monkeypatch, files, extra=None):
    routes = {f"{U}/user/quotas/": quotas()}
    for sha, body in files.items():
        routes[f"{U}/responses/{sha}/"] = Resp(200, body) if isinstance(body, bytes) else body
    routes[f"{U}/api/v1/search/"] = Resp(200, dict(total=2, results=[search_hit(1, "claim-a.example"), search_hit(2, "claim-b.example")]))
    routes.update(extra or {})
    n = Net(routes)
    monkeypatch.setattr(requests, "get", n)
    return n


def all_bytes(d):
    return {p: p.read_bytes() for p in d.rglob("*") if p.is_file()}


def test_zipcrypto_roundtrip(tmp_path):
    data = [("a.bin", blob(1)), ("b.bin", b""), ("c.bin", bytes(range(256)) * 300)]
    p = tmp_path / "x.kitzip"
    with open(p, "wb") as fh:
        w = ka.ZipCryptoWriter(fh, b"infected")
        for name, d in data:
            w.writestr(name, d)
        w.close()
    z = zipfile.ZipFile(p)
    assert [i.flag_bits & 1 for i in z.infolist()] == [1, 1, 1]
    for name, d in data:
        assert z.read(name, pwd=b"infected") == d
    with pytest.raises(RuntimeError):
        z.read("a.bin", pwd=b"wrong")
    assert MARK not in p.read_bytes()


def test_archive_verifies_and_never_writes_raw(monkeypatch, tmp_path):
    good1, good2, bad = blob(1), blob(2), blob(3)
    s1, s2, s3 = (hashlib.sha256(x).hexdigest() for x in (good1, good2, bad))
    s4 = "ab" * 32                                                     # not on urlscan
    setup(monkeypatch, {s1: good1, s2: good2, s3: bad + b"tampered", s4: Resp(404)})
    rows = ka._norm_rows([ioc(s1), ioc(s2, "research"), ioc(s3), ioc(s4), ioc("cd" * 32, "otx"), ioc("ef" * 32, typ="kit_host")])
    assert {r["sha256"] for r in rows} == {s1, s2, s3, s4}            # intel malware hashes / other types left out
    out = tmp_path / "arch"
    st = ka.archive(out, KEY, rows, now=NOW)
    assert (st["downloaded"], st["mismatch"], st["missing"]) == (2, 1, 1)
    for p, b in all_bytes(out).items():                               # no file on disk holds a sample in the clear
        assert MARK not in b, p
    zips = list(out.glob("*.kitzip"))
    assert len(zips) == 1 and not list(out.glob("*.part"))
    z = zipfile.ZipFile(zips[0])
    assert sorted(z.namelist()) == sorted([f"{s1}.bin", f"{s2}.bin"])
    assert z.read(f"{s1}.bin", pwd=b"infected") == good1
    man = json.loads((out / ka.MANIFEST_JSON).read_text(encoding="utf-8"))
    assert man["archives"][0]["sha256"] == hashlib.sha256(zips[0].read_bytes()).hexdigest()
    assert man["archives"][0]["encryption"] == ka.encryption_method()
    smp = {s["sha256"]: s for s in man["samples"]}
    assert set(smp) == {s1, s2}
    assert smp[s1]["sample_domains"] == "claim-a[.]example;claim-b[.]example" and smp[s1]["zip"] == zips[0].name
    assert smp[s1]["urlscan_uuid"].startswith("00000001-")
    csvt = (out / ka.MANIFEST_CSV).read_text(encoding="utf-8").splitlines()
    assert csvt[0].split(",") == list(ka.COLUMNS) and len(csvt) == 3
    state = json.loads((out / ka.STATE_JSON).read_text(encoding="utf-8"))
    assert state[s3]["status"] == "mismatch" and state[s4]["status"] == "missing"


def test_idempotent_resume_and_retry_after_a_week(monkeypatch, tmp_path):
    a, b = blob(1), blob(2)
    sa, sb = hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()
    net = setup(monkeypatch, {sa: a, sb: Resp(404)})
    out = tmp_path / "arch"
    rows = ka._norm_rows([ioc(sa), ioc(sb)])
    ka.archive(out, KEY, rows, now=NOW, search=False)
    net.calls.clear()
    st = ka.archive(out, KEY, rows, now=NOW + 60, search=False)          # nothing new: no file fetched, no new archive
    assert st["downloaded"] == 0 and not [c for c in net.calls if "/responses/" in c["url"]]
    assert len(list(out.glob("*.kitzip"))) == 1
    net.routes[f"{U}/responses/{sb}/"] = Resp(200, b)
    st = ka.archive(out, KEY, rows, now=NOW + ka.RETRY_SEC + 1, search=False)
    assert st["downloaded"] == 1 and len(list(out.glob("*.kitzip"))) == 2      # write-once: a second archive
    man = json.loads((out / ka.MANIFEST_JSON).read_text(encoding="utf-8"))
    assert len(man["samples"]) == 2 and len(man["archives"]) == 2


def test_limit_since_quota_reserve(monkeypatch, tmp_path):
    bl = [blob(i) for i in range(1, 5)]
    shas = [hashlib.sha256(x).hexdigest() for x in bl]
    setup(monkeypatch, dict(zip(shas, bl)))
    rows = ka._norm_rows([ioc(s, last=f"2027-01-0{i + 1}T00:00:00Z") for i, s in enumerate(shas)])
    st = ka.archive(tmp_path / "a", KEY, rows, now=NOW, limit=1, search=False)
    assert st["downloaded"] == 1
    man = json.loads((tmp_path / "a" / ka.MANIFEST_JSON).read_text(encoding="utf-8"))
    assert man["samples"][0]["sha256"] == shas[3]                       # newest first
    st = ka.archive(tmp_path / "b", KEY, rows, now=NOW, since="2027-01-03", search=False)
    assert st["downloaded"] == 2
    setup(monkeypatch, dict(zip(shas, bl)), {f"{U}/user/quotas/": quotas(retrieve=ka.RETRIEVE_RESERVE + 1)})
    st = ka.archive(tmp_path / "c", KEY, rows, now=NOW, search=False)
    assert st["downloaded"] == 1 and "reserve" in st["stopped"]


def test_refuses_repo_tree_and_key_not_logged(monkeypatch, tmp_path, caplog):
    with pytest.raises(ValueError):
        ka.archive(ka.REPO_ROOT / "kit-archive", KEY, [], now=NOW)
    assert not (ka.REPO_ROOT / "kit-archive").exists()

    def boom(*a, **k):
        raise requests.ConnectionError("failed with key " + KEY)
    monkeypatch.setattr(requests, "get", boom)
    st = ka.archive(tmp_path / "x", KEY, ka._norm_rows([ioc("ab" * 32)]), now=NOW)
    assert st["errors"] == 1 and KEY not in caplog.text


def test_cli_refuses_repo_tree(monkeypatch):
    from drainerwatch import cli
    monkeypatch.setenv("URLSCAN_API_KEY", KEY)
    with pytest.raises(SystemExit) as e:
        cli.main(["kitarchive", "--out", str(ka.REPO_ROOT / "kit-archive")])
    assert "refusing" in str(e.value)


def test_timestamp_query_and_offline_skip(monkeypatch, tmp_path):
    q = ka.timestamp_query(b"manifest", nonce=0x80)
    assert q[0] == 0x30 and hashlib.sha256(b"manifest").digest() in q and ka.SHA256_OID in q
    assert q.endswith(b"\x02\x02\x00\x80\x01\x01\xff")                  # nonce kept positive, certReq true
    p = tmp_path / "m.json"
    p.write_text("{}")

    def down(*a, **k):
        raise requests.ConnectionError("offline")
    monkeypatch.setattr(requests, "post", down)
    assert ka.timestamp(p) is False and not list(tmp_path.glob("*.ts*"))
    monkeypatch.setattr(requests, "post", lambda *a, **k: Resp(200, b"\x30\x03\x02\x01\x00"))
    assert ka.timestamp(p) is True and (tmp_path / "m.json.tsr").exists() and (tmp_path / "m.json.tsq").read_bytes()[0] == 0x30
