"""Parallel gap fill (fill.py): fill shard init, pending-minus-unapplied scanning, apply into the live shard (offline)."""
import json

from drainerwatch import cli, fill, gaps as G, scan, shards
from drainerwatch.db import add_evidence, connect, meta_get, meta_set
from drainerwatch.prices import Prices
from drainerwatch.seeds import SeedSet

NOW = 1_800_000_000
CH = "base"


def pend(conn):
    return [(g["from"], g["to"]) for g in G.load_gaps(conn, CH) if g["state"] == "pending"]


def live_shard(path, gaps=((100, 999), (2000, 2999))):
    c = connect(path)
    shards.init_shard(c, CH)
    add_evidence(c, CH, "0x" + "1" * 40, "split_pull", "0x" + "aa" * 32, 50, 50, {})
    c.execute("INSERT INTO approvals(chain,owner,spender,token,tx,block,ts) VALUES('base','0xo','0xs','0xt','0xa1',50,50)")
    for a, b in gaps:
        G.add_gap(c, CH, a, b, NOW)
    meta_set(c, f"head:{CH}", 10_000)
    c.commit()
    return c


class Rpc:
    """Probe side of gaps.run_backfill (receipts source): every block is there unless listed in `gone`."""
    def __init__(self, gone=()):
        self.errors, self.gone = 0, set(gone)

    def call(self, method, params, retries=5):
        return None if int(params[0], 16) in self.gone else {"number": params[0]}

    def receipts_of(self, n):
        return []


def fake_scan(monkeypatch, calls):
    """scan.scan_chain stand-in: records the slice and writes one evidence row per slice into the fill shard."""
    def f(conn, chain, sd, labels, prices, deadline=None, rpc=None, start=None, end=None, persist_cursor=True, **kw):
        assert persist_cursor is False
        calls.append((start, end))
        add_evidence(conn, chain, "0x" + "2" * 40, "split_xtx", "0x" + f"{start:064x}", start, start, {})
        return dict(done=end)
    monkeypatch.setattr(scan, "scan_chain", f)


def run_fill(tmp_path, rpc=None, now=NOW, budget=200):
    return fill.run(tmp_path / "fill.sqlite", tmp_path / "live.sqlite", CH, budget, rpc=rpc or Rpc(), sd=SeedSet(),
                    labels={}, prices=Prices(None, {}), now=now)


def test_init_copies_context_and_records_watermarks(tmp_path):
    live = live_shard(tmp_path / "live.sqlite")
    f = fill.init(tmp_path / "fill.sqlite", tmp_path / "live.sqlite", CH, NOW)
    assert meta_get(f, "shard_role") == "fill" and meta_get(f, "shard_chain") == CH and meta_get(f, "fill_id")
    assert f.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 1          # scanner context is there
    base = json.loads(meta_get(f, "fill_base"))
    assert base["evidence"] == 1 and base["approvals"] == 1 and json.loads(meta_get(f, "fill_ranges")) == []
    f.close()
    assert fill.apply(live, tmp_path / "fill.sqlite", CH) == dict(rows={}, filled=0, lost=0)   # pre-existing rows: never re-merged
    assert live.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1 and pend(live) == [(100, 999), (2000, 2999)]


def test_fill_scans_pending_minus_unapplied_newest_first(tmp_path, monkeypatch):
    live_shard(tmp_path / "live.sqlite").close()
    f = fill.init(tmp_path / "fill.sqlite", tmp_path / "live.sqlite", CH, NOW)
    meta_set(f, "fill_ranges", json.dumps([{"id": 1, "from": 2500, "to": 2999, "state": "filled"}]))   # scanned, not applied
    meta_set(f, "fill_next_id", 2)
    f.commit()
    f.close()
    calls = []
    fake_scan(monkeypatch, calls)
    res = run_fill(tmp_path)
    assert calls[0] == (2000, 2499)                                   # newest pending first, the unapplied range skipped
    assert all(b < 2500 for a, b in calls) and sorted(calls)[0][0] == 100
    assert res["filled"] == 1400 and res["lost"] == 0 and res["unapplied"] == 500
    f = connect(tmp_path / "fill.sqlite")
    rs = json.loads(meta_get(f, "fill_ranges"))
    assert [(r["id"], r["from"], r["to"], r["state"]) for r in rs] == [
        (1, 2500, 2999, "filled"), (2, 100, 999, "filled"), (3, 2000, 2499, "filled")]
    assert meta_get(f, f"cursor:{CH}") is None                        # never a head scan
    f.close()
    calls.clear()
    run_fill(tmp_path)
    assert calls == []                                                # everything is waiting for the scan job


def test_apply_copies_new_rows_settles_and_is_idempotent(tmp_path, monkeypatch):
    live = live_shard(tmp_path / "live.sqlite")
    fake_scan(monkeypatch, [])
    run_fill(tmp_path, rpc=Rpc(gone={999}))                           # 100-999: history gone (probe) -> lost
    res = fill.apply(live, tmp_path / "fill.sqlite", CH, NOW)
    assert res["filled"] == 1000 and res["lost"] == 900 and res["rows"]["evidence"] >= 2
    assert pend(live) == [] and [(g["from"], g["to"], g["state"]) for g in G.load_gaps(live, CH)] == [(100, 999, "lost")]
    assert G.counters(live, CH)["filled_blocks"] == 1000 and G.counters(live, CH)["lost_blocks"] == 900
    n = live.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
    assert fill.apply(live, tmp_path / "fill.sqlite", CH, NOW) == dict(rows={}, filled=0, lost=0)
    assert live.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == n
    assert G.counters(live, CH)["filled_blocks"] == 1000
    live.commit()
    calls = []
    fake_scan(monkeypatch, calls)
    res = run_fill(tmp_path)                                          # the live copy shows them applied: list trimmed
    f = connect(tmp_path / "fill.sqlite")
    assert json.loads(meta_get(f, "fill_ranges")) == [] and calls == [] and res["waiting"] == 0
    fid = meta_get(f, "fill_id")
    f.close()
    run_fill(tmp_path, now=NOW + fill.FILL_REFRESH_SEC + 1)           # fully applied and old: re-copied, new id
    f = connect(tmp_path / "fill.sqlite")
    assert meta_get(f, "fill_id") != fid and json.loads(meta_get(f, "fill_base"))["evidence"] == n
    f.close()
    assert fill.apply(live, tmp_path / "fill.sqlite", CH, NOW) == dict(rows={}, filled=0, lost=0)


def test_apply_only_rows_above_the_live_watermark(tmp_path, monkeypatch):
    live = live_shard(tmp_path / "live.sqlite", gaps=((100, 199), (300, 399)))
    fake_scan(monkeypatch, [])
    run_fill(tmp_path)
    fill.apply(live, tmp_path / "fill.sqlite", CH, NOW)
    f = connect(tmp_path / "fill.sqlite")                             # the fill shard grows after the apply
    add_evidence(f, CH, "0x" + "3" * 40, "split_xtx", "0x" + "cc" * 32, 1, 1, {})
    rs = json.loads(meta_get(f, "fill_ranges")) + [{"id": 9, "from": 5000, "to": 5009, "state": "filled"}]
    meta_set(f, "fill_ranges", json.dumps(rs))
    f.commit()
    f.close()
    G.add_gap(live, CH, 5000, 5099, NOW)
    res = fill.apply(live, tmp_path / "fill.sqlite", CH, NOW)
    assert res["rows"] == {"evidence": 1} and res["filled"] == 10 and pend(live) == [(5010, 5099)]


def test_corrupt_or_foreign_fill_shard_is_ignored(tmp_path):
    live = live_shard(tmp_path / "live.sqlite")
    bad = tmp_path / "fill.sqlite"
    bad.write_bytes(b"this is not a database" * 100)
    assert fill.apply(live, bad, CH) is None
    assert pend(live) == [(100, 999), (2000, 2999)]
    live.execute("INSERT INTO meta(k,v) VALUES('x','1')")             # the live connection still works normally
    live.commit()
    other = connect(tmp_path / "other.sqlite")                        # a plain chain shard is not a fill shard
    shards.init_shard(other, CH)
    other.close()
    assert fill.apply(live, tmp_path / "other.sqlite", CH) is None
    assert fill.apply(live, tmp_path / "missing.sqlite", CH) is None


def test_merge_skips_a_fill_shard(tmp_path):
    live_shard(tmp_path / "live.sqlite").close()
    fill.init(tmp_path / "fill.sqlite", tmp_path / "live.sqlite", CH, NOW).close()
    main = connect(tmp_path / "main.sqlite")
    assert shards.merge(main, [tmp_path / "fill.sqlite"]) == {}
    assert main.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0


def test_scan_no_backfill_flag_and_fill_apply(tmp_path, monkeypatch):
    from drainerwatch import retention, rollup, seeds
    seen = []
    monkeypatch.setattr(cli, "scan_chains", lambda conn, chains, mb, bs, **kw:
                        seen.append(kw["backfill"]) or ({chains[0]: RuntimeError("offline")}, {}, SeedSet(), {}, None))
    monkeypatch.setattr(retention, "run", lambda *a, **k: None)
    monkeypatch.setattr(retention, "load_protect", lambda *a, **k: set())
    monkeypatch.setattr(seeds, "refresh", lambda *a, **k: SeedSet())
    monkeypatch.setattr(rollup, "rollup", lambda *a, **k: [])
    applied = []
    monkeypatch.setattr(fill, "apply", lambda conn, p, chain, now=None: applied.append(p.name))
    db = str(tmp_path / "drainerwatch-base.sqlite")
    cli.main(["scan", "--chain", "base", "--db", db, "--no-backfill", "--fill-db", str(tmp_path / "f.sqlite")])
    cli.main(["scan", "--chain", "base", "--db", db])
    assert seen == [False, True] and applied == ["f.sqlite", "drainerwatch-base-fill.sqlite"]
    monkeypatch.setattr(fill, "apply", lambda *a, **k: 1 / 0)         # a failing apply never stops the head scan
    cli.main(["scan", "--chain", "base", "--db", db])
    assert seen[-1] is True
