"""Test isolation: the shipped research seed list and brand-watch config (drainerwatch/data/) are never used by a test."""
import pytest

from drainerwatch import brandwatch, research


@pytest.fixture(autouse=True)
def _no_shipped_research_seeds(tmp_path, monkeypatch):
    monkeypatch.setattr(research, "RESEARCH_FILE", tmp_path / "no_research_iocs.json")
    monkeypatch.setattr(brandwatch, "BRAND_FILE", tmp_path / "no_brand_watch.json")
