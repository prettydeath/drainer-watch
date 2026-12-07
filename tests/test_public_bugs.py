"""Regressions: Etherscan funder lookup must not cap endblock (BSC > 100M blocks) and must paginate;
rollup must not stamp NOW as first/last seen on subjects without drain timestamps."""
from drainerwatch import enrich, rollup
from drainerwatch.db import connect
from drainerwatch.util import iso, parse_iso
from tests.helpers import a

DEP, FUNDER = a(0xD1), a(0xF1)


class FakeEs:
    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def call(self, chain, params):
        self.calls.append(params)
        return self.pages.get((params["action"], params["page"]))


def tx(frm, to, ts, value="1"):
    return {"from": frm, "to": to, "value": value, "timeStamp": str(ts), "hash": "0x" + "%064x" % ts, "isError": "0"}


def test_funder_lookup_has_no_endblock_cap_and_paginates():
    noise = [tx(DEP, a(0xE0 + i), 100 + i) for i in range(enrich.FUNDER_PAGE)]      # outgoing only: no funder yet
    es = FakeEs({("txlist", 1): noise, ("txlist", 2): [tx(FUNDER, DEP, 500)]})
    rows = enrich.fetch_earliest_rows(es, "bsc", DEP, "txlist")
    assert enrich.pick_funder(DEP, rows, None)[0] == FUNDER
    assert [c["page"] for c in es.calls] == [1, 2]
    assert all("endblock" not in c for c in es.calls)


def test_funder_lookup_stops_at_max_pages_and_reports_failure():
    full = [tx(DEP, a(0xE0 + i), 100 + i) for i in range(enrich.FUNDER_PAGE)]
    es = FakeEs({("txlist", p): full for p in range(1, 10)})
    enrich.fetch_earliest_rows(es, "eth", DEP, "txlist")
    assert len(es.calls) == enrich.FUNDER_MAX_PAGES
    assert enrich.fetch_earliest_rows(FakeEs({}), "eth", DEP, "txlist") is None      # API unavailable -> retry later


def _row(chain, addr, first, last):
    return dict(chain=chain, address=addr, first=first, last=last)


def test_rollup_carries_previous_seen_and_never_stamps_now():
    conn = connect(":memory:")
    old_first, old_last = 1_700_000_000, 1_700_500_000
    conn.execute("INSERT INTO contracts(chain,address,tier,score,first_seen,last_seen) VALUES('eth',?,?,?,?,?)",
                 (a(1), "T2", 1, iso(old_first), iso(old_last)))
    rows = [_row("eth", a(1), None, None), _row("eth", a(2), None, None), _row("eth", a(3), 5, 9)]
    rollup.carry_seen(conn, rows)
    assert (rows[0]["first"], rows[0]["last"]) == (old_first, old_last)     # carried from the old row
    assert (rows[1]["first"], rows[1]["last"]) == (None, None)              # no evidence, no history: unknown
    assert (rows[2]["first"], rows[2]["last"]) == (5, 9)                    # own evidence wins
    assert iso(rows[1]["first"]) is None and parse_iso(iso(old_first)) == old_first
