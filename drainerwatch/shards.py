"""Per-chain database shards. Each chain is scanned by its own job into data/drainerwatch-<chain>.sqlite (scan state:
cursor, gaps, evidence, drains, payouts, approvals, codes, ...). A final job merges the shards into the main database
(data/drainerwatch.sqlite), which keeps the cross-chain and enrichment state (roll-up, deployers, Etherscan caches,
freezable balances, exposure, alerts), and renders the site from it.

Merge rules: scan-state tables are REPLACED per chain (rows of chain C come only from shard C); caches also written by
the finish step on the main database (codes, tokens) are UPSERTED (shard rows win, main-only rows stay, so the finish
step does not re-resolve them every run); tables also written by the enrichment step are UNIONED (INSERT OR IGNORE);
`meta` keys of the form name:<chain> are replaced; tron_contracts comes from the TRON shard. Tables only the scanner
reads (approvals, g_funds, flows, tron_fund: 3.8 of 4.5 GB in Nov 2026) stay in the shards and are not merged."""
import logging
import sqlite3
from pathlib import Path

from .db import connect, meta_get, meta_set

log = logging.getLogger("drainerwatch.shards")

# scan state: the shard is the only writer of these rows (per chain)
REPLACE_TABLES = ("evidence", "drains", "payouts", "creations")
# caches written by the shard and by the finish step (exposure / Tokens) on the main database: shard rows win
UPSERT_TABLES = ("tokens", "codes")
# also written by the enrichment step on the main database: keep both
UNION_TABLES = ("vasp_links", "contract_deployer")
# read only by the scanner: never merged, emptied in the main database
SHARD_ONLY_TABLES = ("approvals", "g_funds", "flows")
TRON_TABLES = ("tron_contracts",)
TRON_SHARD_ONLY = ("tron_fund",)
META_PREFIXES = ("cursor", "gaps", "gapfill", "head", "scan_at", "chunk", "keyless", "stats",
                 "lane", "lane_at", "lane_missed")


def shard_path(data_dir: Path, chain: str) -> Path:
    return data_dir / f"drainerwatch-{chain}.sqlite"


def _cols(conn, schema, table):
    return [r[1] for r in conn.execute(f"PRAGMA {schema}.table_info({table})")]


def _has(conn, schema, table):
    return bool(conn.execute(f"SELECT 1 FROM {schema}.sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())


def _key(conn, schema, table, cols):
    """Columns of a UNIQUE / PRIMARY KEY index of `table` that are all among `cols` (None if there is none)."""
    for r in conn.execute(f"PRAGMA {schema}.index_list({table})").fetchall():
        if not r[2]:                                    # r[2] = unique
            continue
        k = [x[2] for x in conn.execute(f"PRAGMA {schema}.index_info({r[1]})").fetchall()]
        if k and None not in k and set(k) <= set(cols):
            return k
    return None


def _same(a, b, cols, key):
    """SQL condition: row `a` equals row `b` on every column (key columns by =, so the unique index is used)."""
    return " AND ".join(f"{a}.{c} = {b}.{c}" if c in key else f"{a}.{c} IS {b}.{c}" for c in cols)


def _sync(conn, src, t, cols, where="", args=()):
    """Make main.t (rows matching `where`) equal to src.t (same rows): delete main rows that have no identical row in the
    source, insert source rows that have no identical row in main. Same result as DELETE + INSERT of every row, but only
    rows that changed are written, so a merge whose shard barely changed writes (and journals) almost nothing, and ids of
    unchanged rows stay. Returns the rows written, or None when the table has no usable unique key."""
    key = _key(conn, "main", t, cols)
    if key is None:
        return None
    cl = ",".join(cols)
    w_m = f"AND {where.format(t='m')}" if where else ""
    w_x = f"AND {where.format(t='x')}" if where else ""
    gone = conn.execute(f"DELETE FROM main.{t} WHERE rowid IN (SELECT m.rowid FROM main.{t} m WHERE 1=1 {w_m} AND NOT EXISTS "
                        f"(SELECT 1 FROM {src}.{t} x WHERE {_same('x', 'm', cols, key)}))", args).rowcount
    new = conn.execute(f"INSERT OR REPLACE INTO main.{t}({cl}) SELECT {cl} FROM {src}.{t} x WHERE 1=1 {w_x} AND NOT EXISTS "
                       f"(SELECT 1 FROM main.{t} m WHERE {_same('m', 'x', cols, key)})", args).rowcount
    return max(0, gone) + max(0, new)


def _upsert(conn, src, t, cols, chain):
    """INSERT OR REPLACE of the shard rows of `chain`, skipping rows main already holds unchanged."""
    key = _key(conn, "main", t, cols)
    cl = ",".join(cols)
    skip = f" AND NOT EXISTS (SELECT 1 FROM main.{t} m WHERE {_same('m', 'x', cols, key)})" if key else ""
    return conn.execute(f"INSERT OR REPLACE INTO main.{t}({cl}) SELECT {cl} FROM {src}.{t} x WHERE x.chain=?{skip}",
                        (chain,)).rowcount


def init_shard(conn, chain):
    """A shard started from a copy of the old single database keeps only its own chain (one-time migration)."""
    if meta_get(conn, "shard_chain") == chain:
        return False
    for t in REPLACE_TABLES + UPSERT_TABLES + UNION_TABLES + SHARD_ONLY_TABLES + ("contracts",):
        if _has(conn, "main", t) and "chain" in _cols(conn, "main", t):
            conn.execute(f"DELETE FROM {t} WHERE chain != ?", (chain,))
    if chain != "tron":
        for t in TRON_TABLES + TRON_SHARD_ONLY:
            if _has(conn, "main", t):
                conn.execute(f"DELETE FROM {t}")
    for r in conn.execute("SELECT k FROM meta").fetchall():
        k = r["k"]
        if ":" in k and k.split(":", 1)[0] in META_PREFIXES and k.split(":", 1)[1] != chain:
            conn.execute("DELETE FROM meta WHERE k=?", (k,))
    meta_set(conn, "shard_chain", chain)
    conn.commit()
    try:
        conn.execute("VACUUM")
    except sqlite3.OperationalError:
        pass
    return True


def drop_shard_only(conn):
    """Empty the scanner-only tables in the main database (DROP + recreate: instant even for millions of rows).
    Returns the tables emptied."""
    from .db import SCHEMA
    done = []
    for t in SHARD_ONLY_TABLES + TRON_SHARD_ONLY:
        if _has(conn, "main", t) and conn.execute(f"SELECT 1 FROM main.{t} LIMIT 1").fetchone():
            ddl = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()[0]
            idx = [r[0] for r in conn.execute("SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL",
                                              (t,))]
            conn.execute(f"DROP TABLE main.{t}")
            conn.execute(ddl)
            for q in idx:
                conn.execute(q)
            done.append(t)
    conn.executescript(SCHEMA)
    conn.commit()
    return done


def merge(conn, shard_paths):
    """Merge shard databases into `conn` (the main database). Returns {chain: rows copied}."""
    out = {}
    dropped = drop_shard_only(conn)
    if dropped:
        log.info("main database: emptied scanner-only tables %s", ", ".join(dropped))
    for p in shard_paths:
        p = Path(p)
        if not p.exists():
            log.warning("shard %s missing; that chain keeps its previous state", p)
            continue
        src = connect(p)            # make sure the shard has the current schema
        chain = meta_get(src, "shard_chain")
        role = meta_get(src, "shard_role")
        src.close()
        if role == "fill":               # a gap-fill shard (fill.py) is applied by the chain's scan job, never merged here
            log.warning("shard %s is a fill shard; skipped", p)
            continue
        if not chain:
            log.warning("shard %s has no shard_chain; skipped", p)
            continue
        conn.execute("ATTACH DATABASE ? AS s", (str(p),))
        n = 0
        try:
            for t in REPLACE_TABLES + UPSERT_TABLES + UNION_TABLES:
                if not _has(conn, "s", t):
                    continue
                if not _has(conn, "main", t):
                    ddl = conn.execute("SELECT sql FROM s.sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()[0]
                    conn.execute(ddl)
                cols = [c for c in _cols(conn, "s", t) if c in set(_cols(conn, "main", t)) and c != "id"]   # ids differ
                if "chain" not in cols:
                    continue
                cl = ",".join(cols)
                if t in REPLACE_TABLES:          # only the rows that changed are written (see _sync)
                    k = _sync(conn, "s", t, cols, "{t}.chain=?", (chain,))
                    if k is None:
                        conn.execute(f"DELETE FROM main.{t} WHERE chain=?", (chain,))
                        k = conn.execute(f"INSERT OR REPLACE INTO main.{t}({cl}) SELECT {cl} FROM s.{t} WHERE chain=?",
                                         (chain,)).rowcount
                elif t in UPSERT_TABLES:
                    k = _upsert(conn, "s", t, cols, chain)
                else:
                    k = conn.execute(f"INSERT OR IGNORE INTO main.{t}({cl}) SELECT {cl} FROM s.{t} WHERE chain=?", (chain,)).rowcount
                n += max(0, k)
            if chain == "tron":
                for t in TRON_TABLES:
                    if _has(conn, "s", t):
                        cols = [c for c in _cols(conn, "s", t) if c in set(_cols(conn, "main", t))]
                        k = _sync(conn, "s", t, cols)
                        if k is None:
                            cl = ",".join(cols)
                            conn.execute(f"DELETE FROM main.{t}")
                            k = conn.execute(f"INSERT INTO main.{t}({cl}) SELECT {cl} FROM s.{t}").rowcount
                        n += max(0, k)
            for pre in META_PREFIXES:
                conn.execute("DELETE FROM main.meta WHERE k=?", (f"{pre}:{chain}",))
                conn.execute("INSERT OR REPLACE INTO main.meta(k,v) SELECT k,v FROM s.meta WHERE k=?", (f"{pre}:{chain}",))
            conn.commit()
        finally:
            conn.execute("DETACH DATABASE s")
        out[chain] = n
        log.info("merged shard %s (%s): %d rows", p.name, chain, n)
    from .retention import maybe_vacuum
    if maybe_vacuum(conn):
        log.info("main database vacuumed")
    return out
