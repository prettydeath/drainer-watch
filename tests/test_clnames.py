"""Readable cluster names (clnames.py): theme votes, brand suffix, manual override, payload / index / IOC fields. Offline."""
import json

import pytest

from drainerwatch import clnames, domains, pivot
from tests.test_pivot import KIT, NOW


def doms(*names):
    return [f"{n}.example" for n in names]


def test_vote_titles_give_votes():
    ds = doms("a1", "b2", "c3", "d4")
    titles = {d: "Governance vote: cast your vote on the proposal" for d in ds}
    assert clnames.cluster_theme(ds, titles) == "vote"


def test_allocation_domains():
    ds = doms("token-allocations", "x-allocation", "y-allocations-check", "zeta")
    assert clnames.cluster_theme(ds) == "allocation"


def test_listing_with_coinbase_brand():
    ds = doms("cb-listings", "coinbase-listing", "cb-listings-2", "coinbase-listings-x")
    titles = {d: "Coinbase listing" for d in ds}
    c = clnames.classify(ds, titles)
    assert c["theme"] == "listing" and c["brand"] == "Coinbase"
    n = clnames.cluster_name("k_d096d55e05", ds, titles, {})
    assert n == {"en": "Fake_listings_Coinbase", "uk": "Фейкові_лістинги_Coinbase"}
    assert clnames.cluster_label("k_d096d55e05", n)["en"] == "Fake_listings_Coinbase_d096d55e05"


def test_brand_needs_a_share_and_label_stays_short():
    ds = doms("claim-a", "claim-b", "claim-c", "claim-d", "claim-metamask")
    assert clnames.classify(ds)["brand"] is None                     # 1 of 5 is below 30 %
    long = doms(*(f"verify-metamask-{i}" for i in range(4)))
    n = clnames.cluster_name("p_1234567890", long, None, {})
    assert n["en"] == "Fake_wallet_checks_MetaMask" and all(len(v) + 11 <= clnames.MAX_LABEL for v in n.values())
    swap = doms(*(f"pancakeswap-claim-{i}" for i in range(3)))              # uk label would be too long with the brand: left out in both
    n2 = clnames.cluster_name("p_1234567890", swap, None, {})
    assert all(len(v) + 11 <= clnames.MAX_LABEL for v in n2.values()) and n2["en"].count("_") == n2["uk"].count("_")


def test_mixed_cluster_is_other():
    ds = doms("claim-x", "vote-y", "mint-z", "stake-w", "unrelated")
    c = clnames.classify(ds)
    assert c["theme"] == "other" and clnames.cluster_name("k_0", ds, None, {}) == {"en": "Phishing_kit", "uk": "Фішинговий_набір"}
    assert clnames.cluster_theme(doms("aaa", "bbb")) == "other"


def test_short_keywords_match_whole_tokens_only():
    assert clnames.cluster_theme(doms("handroid", "candy", "dodo")) == "other"          # dao / ido / drop never inside a word
    assert clnames.cluster_theme(doms("dao-a", "dao-b", "dao-c")) == "vote"


def test_override_wins_and_fills_missing_language(tmp_path, monkeypatch):
    f = tmp_path / "cluster_names.json"
    f.write_text(json.dumps({"k_04c7924891": {"en": "My_name", "uk": "Моя_назва"}, "k_0000000000": {"en": "Only_en"}}), encoding="utf-8")
    monkeypatch.setattr(clnames, "OVERRIDE_FILE", f)
    ds = doms("claim-a", "claim-b")
    assert clnames.cluster_name("k_04c7924891", ds) == {"en": "My_name", "uk": "Моя_назва"}
    assert clnames.cluster_name("k_0000000000", ds) == {"en": "Only_en", "uk": "Фейкові_airdrop/refund"}
    assert clnames.cluster_name("k_1111111111", ds)["en"] == "Fake_airdrop/refund"
    f.write_text("not json")
    assert clnames.cluster_name("k_04c7924891", ds)["en"] == "Fake_airdrop/refund"      # a broken file is ignored


def test_committed_override_file_is_empty():
    assert json.loads(clnames.OVERRIDE_FILE.read_text(encoding="utf-8")) == {}


def test_hash10():
    assert clnames.hash10("k_04c7924891") == "04c7924891" and clnames.hash10("p_ab") == "ab"


def full(monkeypatch):
    from tests.test_kit_iocs import run_full
    return run_full(monkeypatch)


def test_payload_index_and_iocs_carry_names(monkeypatch, tmp_path):
    from drainerwatch.render import build_payload
    conn = full(monkeypatch)
    cid = "k_" + KIT[:10]
    p = build_payload(conn, now=NOW)
    cl = next(c for c in p["domains_total"]["clusters"] if c["id"] == cid)
    assert set(cl["name"]) == {"en", "uk"} and cl["label"]["en"] == cl["name"]["en"] + "_" + KIT[:10]
    assert cl["label"]["uk"] == cl["name"]["uk"] + "_" + KIT[:10]
    rows = {d["domain"]: d for d in p["domains"]}
    assert rows["fresh-one.example"]["cluster_label"] == cl["label"]
    kit = next(k for k in p["domains_total"]["kit_files"] if k["cluster"] == cid)
    assert kit["cluster_label"] == cl["label"] and kit["cluster_name"] == cl["name"]
    assert all(x["cluster_label"] == cl["label"] for x in p["domains_total"]["project_ids"] if x["cluster"] == cid)
    json.dumps(p)
    domains.write_index(conn, tmp_path, NOW)
    line = next(ln for ln in (tmp_path / "domains-index.txt").read_text().splitlines() if ln.startswith("fresh-one.example\t")).split("\t")
    assert line[8] == cid and line[-1] == cl["label"]["en"]
    pivot.write_iocs(conn, tmp_path, NOW)
    csv_rows = (tmp_path / "kit-iocs.csv").read_text().splitlines()
    assert csv_rows[0].endswith(",cluster_name") and any(r.endswith("," + cl["label"]["en"]) for r in csv_rows[1:])


def test_index_is_rewritten_when_an_override_changes(monkeypatch, tmp_path):
    conn = full(monkeypatch)
    f = tmp_path / "ov.json"
    f.write_text("{}")
    monkeypatch.setattr(clnames, "OVERRIDE_FILE", f)
    domains.write_index(conn, tmp_path, NOW)
    cid = "k_" + KIT[:10]
    f.write_text(json.dumps({cid: {"en": "Renamed", "uk": "Перейменовано"}}))
    domains.write_index(conn, tmp_path, NOW + 5)
    assert f"Renamed_{KIT[:10]}" in (tmp_path / "domains-index.txt").read_text()
