"""Private archive of kit files (`python -m drainerwatch kitarchive`). Local / private-server use only: never part of the public run.

Input: the published kit IOC list (kit-iocs.json, `sha256` rows of the kit pivot, research and brand watch) or, with --db, the
qualified kit files of a local database. Each file not archived yet is fetched from urlscan.io (GET /responses/<sha256>/, API key),
its sha256 is checked, and the bytes go straight into a password-protected ZIP: they are never written to disk in the clear (an
antivirus would quarantine a raw kit file, and nobody should open one by accident).

* Encryption: AES-256 (WinZip AE-2) when `pyzipper` is installed, else classic ZipCrypto (stdlib cannot write it, so this module
  does); password `infected`, the usual convention for malware samples. The manifest names the method used.
* One archive per run, write-once: kits-<UTC date>-<UTC time>Z.kitzip. A finished archive is never rewritten, so its sha256 (kept in
  the manifest) stays valid and an RFC 3161 timestamp over the manifest also pins every archive. Clusters are recomputed
  by the public run, so archives are not grouped by cluster; the cluster id / label of each file is in the manifest.
* kit-manifest.json / kit-manifest.csv next to the archives (sha256, size, mime, path, first / last seen, cluster, domains count,
  sample domains defanged, urlscan uuid of a page that loaded it, downloaded_at, archive + entry name). Idempotent: a file in the
  manifest is never fetched again; kit-archive-state.json remembers misses (retried after a week).
* Polite: paced like the rest of the urlscan traffic, honours 429 / Retry-After, stops above a reserve of the key's daily retrieve /
  search quota (GET /user/quotas/ costs nothing).
* --timestamp: a copy of the manifest is time-stamped by a free RFC 3161 TSA (freetsa.org); .tsq / .tsr are saved next to it.
  Verify: openssl ts -verify -data <manifest copy> -in <copy>.tsr -CAfile cacert.pem -untrusted tsa.crt (both from freetsa.org/files/).
* Refuses to write inside the repository working tree unless --force (the patterns are in .gitignore too)."""
import csv
import hashlib
import io
import json
import logging
import os
import secrets
import struct
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path

import requests

from . import domains as dm
from .constants import URLSCAN_SEARCH_RESERVE
from .util import load_env_file, redact as _redact

log = logging.getLogger("drainerwatch.kitarchive")

IOC_URL = "https://prettydeath.github.io/drainer-watch/kit-iocs.json"
TSA_URL = "https://freetsa.org/tsr"
PASSWORD = b"infected"
SOURCES = frozenset({"urlscan", "research", "brand_watch", "kit", "brand"})   # sha256 rows of page files (not intel malware hashes)
MANIFEST_JSON, MANIFEST_CSV, STATE_JSON = "kit-manifest.json", "kit-manifest.csv", "kit-archive-state.json"
ZIP_EXT = ".kitzip"
MAX_FILE_BYTES = 32 * 2 ** 20
MAX_IOC_BYTES = 64 * 2 ** 20
RETRIEVE_RESERVE = 2000             # of the key's daily retrieve quota, left to the public run and other work
SEARCH_RESERVE = URLSCAN_SEARCH_RESERVE + 100
RETRY_SEC = 7 * 24 * 3600           # a miss (404 / sha mismatch / error) is asked again after a week
SAMPLE_DOMAINS = 5
COLUMNS = ("sha256", "size", "mime", "path", "first_seen", "last_seen", "cluster", "cluster_name", "domains", "sample_domains",
           "urlscan_uuid", "source", "downloaded_at", "zip", "entry")
REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------- ZIP writing (AES via pyzipper, else ZipCrypto) ----------
def _crc_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        t.append(c)
    return t


_CRC = _crc_table()


class _ZipCrypto:
    """Traditional PKWARE stream cipher (APPNOTE 6.1)."""

    def __init__(self, pwd):
        self.k0, self.k1, self.k2 = 0x12345678, 0x23456789, 0x34567890
        for b in pwd:
            self._update(b)

    def _update(self, b):
        self.k0 = _CRC[(self.k0 ^ b) & 0xFF] ^ (self.k0 >> 8)
        self.k1 = ((self.k1 + (self.k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        self.k2 = _CRC[(self.k2 ^ (self.k1 >> 24)) & 0xFF] ^ (self.k2 >> 8)

    def encrypt(self, data):
        out = bytearray(len(data))
        k0, k1, k2, crc = self.k0, self.k1, self.k2, _CRC
        for i, p in enumerate(data):
            t = (k2 | 2) & 0xFFFF
            out[i] = p ^ (((t * (t ^ 1)) >> 8) & 0xFF)
            k0 = crc[(k0 ^ p) & 0xFF] ^ (k0 >> 8)
            k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
            k2 = crc[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)
        self.k0, self.k1, self.k2 = k0, k1, k2
        return bytes(out)


def _dos_time(ts):
    t = time.gmtime(ts)
    return (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec // 2), ((t.tm_year - 1980) << 9) | (t.tm_mon << 4) | t.tm_mday


class ZipCryptoWriter:
    """Minimal write-only ZIP (deflate + ZipCrypto); readable by zipfile / 7-Zip / Windows with the password."""

    method = "zipcrypto"

    def __init__(self, fh, pwd):
        self.fh, self.pwd, self.central, self.off = fh, pwd, [], 0

    def writestr(self, name, data, ts=None):
        nm = name.encode("ascii")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        co = zlib.compressobj(9, zlib.DEFLATED, -15)
        comp = co.compress(data) + co.flush()
        enc = _ZipCrypto(self.pwd)
        body = enc.encrypt(secrets.token_bytes(11) + bytes([crc >> 24])) + enc.encrypt(comp)
        if len(body) >= 0xFFFFFFFF or self.off >= 0xFFFFFFFF:
            raise ValueError("archive too large for a non-zip64 file")
        mt, md = _dos_time(ts or time.time())
        hdr = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 8, mt, md, crc, len(body), len(data), len(nm), 0) + nm
        self.fh.write(hdr)
        self.fh.write(body)
        self.central.append(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 8, mt, md, crc, len(body), len(data), len(nm),
                                        0, 0, 0, 0, 0, self.off) + nm)
        self.off += len(hdr) + len(body)

    def close(self):
        cd = b"".join(self.central)
        self.fh.write(cd)
        self.fh.write(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(self.central), len(self.central), len(cd), self.off, 0))


class _AesWriter:
    method = "aes256"

    def __init__(self, path, pwd):
        import pyzipper
        self.z = pyzipper.AESZipFile(path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES)
        self.z.setpassword(pwd)
        self.z.setencryption(pyzipper.WZ_AES, nbits=256)

    def writestr(self, name, data, ts=None):
        self.z.writestr(name, data)

    def close(self):
        self.z.close()


def encryption_method():
    try:
        import pyzipper  # noqa: F401
        return "aes256"
    except ImportError:
        return "zipcrypto"


def write_archive(path, items, pwd=PASSWORD):
    """[(entry name, bytes)] -> one encrypted archive at `path` (written as <path>.part, then renamed). Returns the method."""
    path = Path(path)
    part = path.with_name(path.name + ".part")
    try:
        if encryption_method() == "aes256":
            w = _AesWriter(part, pwd)
            for name, data in items:
                w.writestr(name, data)
            w.close()
        else:
            with open(part, "wb") as fh:
                w = ZipCryptoWriter(fh, pwd)
                for name, data in items:
                    w.writestr(name, data)
                w.close()
        os.replace(part, path)
    finally:
        if part.exists():
            part.unlink()
    return w.method


# ---------- RFC 3161 time-stamp request ----------
def _der(tag, content):
    n = len(content)
    ln = bytes([n]) if n < 128 else bytes([0x80 | len(n.to_bytes((n.bit_length() + 7) // 8, "big"))]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + ln + content


def _der_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")      # one spare bit: always positive
    return _der(0x02, b)


SHA256_OID = bytes.fromhex("0609608648016503040201")


def timestamp_query(data, nonce=None):
    """DER TimeStampReq (RFC 3161) for sha256(data), certReq = true."""
    imprint = _der(0x30, _der(0x30, SHA256_OID + b"\x05\x00") + _der(0x04, hashlib.sha256(data).digest()))
    nonce = nonce if nonce is not None else int.from_bytes(secrets.token_bytes(8), "big")
    return _der(0x30, _der_int(1) + imprint + _der_int(nonce) + b"\x01\x01\xff")


def timestamp(path, url=TSA_URL):
    """Time-stamp file `path`: writes <path>.tsq and <path>.tsr. Returns True, or False when the TSA is unreachable."""
    path = Path(path)
    q = timestamp_query(path.read_bytes())
    try:
        r = requests.post(url, data=q, headers={"Content-Type": "application/timestamp-query"}, timeout=(10, 30))
        if r.status_code != 200 or not r.content.startswith(b"\x30"):
            log.info("time stamp: HTTP %s", r.status_code)
            return False
    except requests.RequestException as e:
        log.info("time stamp skipped: %s", _redact(e))
        return False
    path.with_name(path.name + ".tsq").write_bytes(q)
    path.with_name(path.name + ".tsr").write_bytes(r.content)
    return True


# ---------- inputs ----------
def defang(d):
    return (d or "").replace(".", "[.]")


def _norm_rows(rows, all_sources=False):
    out = {}
    for r in rows:
        if not isinstance(r, dict) or r.get("type") != "sha256":
            continue
        sha = str(r.get("value") or "").lower()
        if not dm.SHA_RE.fullmatch(sha) or (not all_sources and r.get("source") not in SOURCES):
            continue
        out.setdefault(sha, dict(sha256=sha, size=r.get("size"), mime=r.get("mime") or "", path=r.get("path") or "",
                                 first_seen=r.get("first_seen") or "", last_seen=r.get("last_seen") or "", cluster=r.get("cluster") or "",
                                 cluster_name=r.get("cluster_name") or "", domains=r.get("domains"), source=r.get("source") or ""))
    return list(out.values())


def load_published(url=IOC_URL, all_sources=False):
    r = requests.get(url, timeout=(10, 60))
    if r.status_code != 200 or len(r.content) > MAX_IOC_BYTES:
        raise RuntimeError(f"IOC list HTTP {r.status_code}")
    return _norm_rows(r.json(), all_sources)


def load_db(path):
    """Qualified kit files of a local database, plus {sha: (uuid, [domains])} of the pages that loaded them."""
    from . import pivot
    from .db import connect
    conn = connect(Path(path))
    try:
        ind = pivot.indicators(conn)
        mime = {k["sha256"]: k["mime"] for k in ind["kits"]}
        rows = _norm_rows([dict(r, mime=mime.get(r["value"])) for r in pivot.ioc_rows(ind)], True)
        pages = {}
        for k in rows:
            for r in conn.execute("SELECT uuid,domain FROM scan_resources WHERE hash=? ORDER BY domain", (k["sha256"],)):
                e = pages.setdefault(k["sha256"], (r["uuid"], []))
                if r["domain"] not in e[1]:
                    e[1].append(r["domain"])
    finally:
        conn.close()
    return rows, pages


# ---------- archive run ----------
def _read_json(p, default):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_text(p, text):
    p = Path(p)
    tmp = p.with_name(p.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, p)


def inside_repo(out):
    try:
        Path(out).resolve().relative_to(REPO_ROOT)
        return True
    except ValueError:
        return False


def write_manifest(out, man):
    man["samples"].sort(key=lambda s: (s["downloaded_at"], s["sha256"]))
    _write_text(out / MANIFEST_JSON, json.dumps(man, ensure_ascii=False, indent=1) + "\n")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(COLUMNS)
    for s in man["samples"]:
        w.writerow(["" if s.get(c) is None else s.get(c) for c in COLUMNS])
    _write_text(out / MANIFEST_CSV, buf.getvalue())


def archive(out, key, rows, db_pages=None, since=None, limit=None, budget_sec=1800, search=True, stamp=False, now=None, force=False):
    """Fetch, verify and archive the new kit files of `rows`. Returns a counts dict; never writes a raw file."""
    out = Path(out)
    if inside_repo(out) and not force:
        raise ValueError("refusing to write kit files inside the repository working tree (use force)")
    out.mkdir(parents=True, exist_ok=True)
    now = now or int(time.time())
    utc = datetime.fromtimestamp(now, timezone.utc)
    man = _read_json(out / MANIFEST_JSON, None) or dict(password="infected", archives=[], samples=[])
    state = _read_json(out / STATE_JSON, {})
    have = {s["sha256"] for s in man["samples"]}
    todo = [r for r in rows if r["sha256"] not in have and not (since and (r["last_seen"] or "")[:10] < since)
            and now - int((state.get(r["sha256"]) or {}).get("at", 0)) >= RETRY_SEC]
    todo.sort(key=lambda r: (r["last_seen"] or "", r["sha256"]), reverse=True)
    st = dict(listed=len(rows), archived_before=len(have), todo=len(todo), downloaded=0, missing=0, mismatch=0, errors=0, stopped=None)
    if limit is not None:
        todo = todo[:limit]
    us = dm._Urlscan(dm._clock() + budget_sec, key)
    q = None
    try:
        q = us.quotas()
    except dm._Stop as e:
        st["stopped"] = str(e)
        todo = []
    except Exception as e:  # noqa: BLE001 - unknown: our own caps still hold
        log.info("urlscan quotas: %s", _redact(e).replace(key, "***") if key else _redact(e))
    left_r = int(((q or {}).get("retrieve") or {}).get("remaining") or 0) if q else None
    left_s = int(((q or {}).get("search") or {}).get("remaining") or 0) if q else None
    st["quota"] = dict(retrieve_left=left_r, search_left=left_s)
    items, new = [], []
    zname = f"kits-{utc:%Y%m%d-%H%M%S}Z{ZIP_EXT}"
    for r in todo:
        sha = r["sha256"]
        if left_r is not None and left_r <= RETRIEVE_RESERVE:
            st["stopped"] = "urlscan daily retrieve quota kept in reserve"
            break
        try:
            code, body = us._get(f"{dm.URLSCAN}/responses/{sha}/", max_bytes=MAX_FILE_BYTES)
            left_r = None if left_r is None else left_r - 1
            if code != 200:
                state[sha] = dict(status="missing", http=code, at=now)
                st["missing"] += 1
                continue
            if hashlib.sha256(body).hexdigest() != sha:
                state[sha] = dict(status="mismatch", size=len(body), at=now)
                st["mismatch"] += 1
                body = None
                continue
            uuid, doms = (db_pages or {}).get(sha, (None, []))
            if not uuid and search and (left_s is None or left_s > SEARCH_RESERVE):
                try:
                    _, res = us.search_hash(sha, 10, 2 * 2 ** 20)
                    left_s = None if left_s is None else left_s - 1
                    for x in res:
                        u = (x.get("task") or {}).get("uuid") or x.get("_id")
                        d = dm.normalize((x.get("page") or {}).get("domain"))
                        uuid = uuid or (u if dm.UUID_RE.fullmatch(u or "") else None)
                        if d and d not in doms:
                            doms.append(d)
                except dm._Stop:
                    raise
                except Exception as e:  # noqa: BLE001 - the sample is kept without page info
                    log.info("hash search %s: %s", sha[:12], _redact(e).replace(key, "***") if key else _redact(e))
            entry = f"{sha}.bin"
            items.append((entry, body))
            state.pop(sha, None)
            new.append(dict(sha256=sha, size=len(body), mime=r["mime"], path=r["path"], first_seen=r["first_seen"], last_seen=r["last_seen"],
                            cluster=r["cluster"], cluster_name=r["cluster_name"], domains=r["domains"],
                            sample_domains=";".join(defang(d) for d in doms[:SAMPLE_DOMAINS]), urlscan_uuid=uuid or "",
                            source=r["source"], downloaded_at=utc.strftime("%Y-%m-%dT%H:%M:%SZ"), zip=zname, entry=entry))
            st["downloaded"] += 1
        except dm._Stop as e:
            st["stopped"] = str(e)
            break
        except Exception as e:  # noqa: BLE001 - this file only
            state[sha] = dict(status="error", at=now)
            st["errors"] += 1
            log.info("kit file %s: %s", sha[:12], _redact(e).replace(key, "***") if key else _redact(e))
    if items:
        method = write_archive(out / zname, items)
        data = (out / zname).read_bytes()
        man["archives"].append(dict(file=zname, sha256=hashlib.sha256(data).hexdigest(), size=len(data), entries=len(items),
                                    encryption=method, created_at=utc.strftime("%Y-%m-%dT%H:%M:%SZ")))
        man["samples"].extend(new)
        st["zip"], st["zip_size"], st["encryption"] = zname, len(data), method
    items = None
    man["updated_at"] = utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    write_manifest(out, man)
    _write_text(out / STATE_JSON, json.dumps(state, indent=1, sort_keys=True) + "\n")
    if stamp:
        snap = out / "manifests" / f"kit-manifest-{utc:%Y%m%d-%H%M%S}Z.json"
        snap.parent.mkdir(exist_ok=True)
        snap.write_bytes((out / MANIFEST_JSON).read_bytes())
        st["timestamp"] = str(snap.name) if timestamp(snap) else None
    st["archived_total"] = len(man["samples"])
    return st


# ---------- CLI ----------
def register(sub):
    s = sub.add_parser("kitarchive", help="PRIVATE: download kit files from urlscan into password-protected archives (never in CI)")
    s.add_argument("--out", required=True, help="archive folder (outside the repository)")
    s.add_argument("--since", default=None, help="only files last seen on / after this date (YYYY-MM-DD)")
    s.add_argument("--limit", type=int, default=None, help="files fetched this run")
    s.add_argument("--db", default=None, help="read the kit files from this local database instead of the published kit-iocs.json")
    s.add_argument("--ioc-url", default=IOC_URL)
    s.add_argument("--all-sources", action="store_true", help="also sha256 rows of intel sources (malware hashes, mostly not on urlscan)")
    s.add_argument("--no-search", action="store_true", help="no urlscan hash search for the page uuid / sample domains")
    s.add_argument("--timestamp", action="store_true", help="RFC 3161 time stamp of a manifest copy (freetsa.org); skipped when offline")
    s.add_argument("--budget-sec", type=int, default=1800)
    s.add_argument("--force", action="store_true", help="allow an --out folder inside the repository working tree")
    s.add_argument("--env-file", default=None, help="KEY=VALUE file with URLSCAN_API_KEY (loaded into the process only)")
    s.set_defaults(fn=cmd_kitarchive)


def cmd_kitarchive(a):
    if a.env_file:
        load_env_file(a.env_file, names={"URLSCAN_API_KEY"})
    key = os.environ.get("URLSCAN_API_KEY")
    if not key:
        raise SystemExit("kitarchive needs URLSCAN_API_KEY (environment or --env-file)")
    if inside_repo(a.out) and not a.force:
        raise SystemExit(f"refusing to write kit files inside the repository ({REPO_ROOT}); use a folder outside it, or --force")
    if a.since and not (len(a.since) == 10 and a.since[4] == "-" and a.since[7] == "-"):
        raise SystemExit("--since must be YYYY-MM-DD")
    pages = None
    if a.db:
        rows, pages = load_db(a.db)
    else:
        rows = load_published(a.ioc_url, a.all_sources)
    st = archive(Path(a.out), key, rows, db_pages=pages, since=a.since, limit=a.limit, budget_sec=a.budget_sec,
                 search=not a.no_search, stamp=a.timestamp, force=a.force)
    print(json.dumps(st, indent=1))
