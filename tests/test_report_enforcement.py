"""The report must make un-enforced blocks obvious."""

from __future__ import annotations

from pathlib import Path

import pytest

from nids.config import Config
from nids.report import build_report
from nids.store import Store


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", nginx_bin="no-such-nginx-binary",
    )


@pytest.fixture
def store(tmp_path):
    return Store(_cfg(tmp_path))


def test_report_has_an_enforcement_section(store):
    assert "[enforcement]" in build_report(store, store.config)


def test_healthy_enforcement_is_reported(store):
    store.record_reload(ok=True, detail="")
    report = build_report(store, store.config)
    assert "OK" in report


def test_failing_reload_is_called_out_loudly(store):
    """The production failure mode: deny rules written, nginx never reloaded."""
    store.record_reload(ok=False, detail="nginx: [emerg] config test failed")
    report = build_report(store, store.config)
    assert "NOT ENFORCED" in report
    assert "config test failed" in report


def test_failure_count_is_shown(store):
    for _ in range(3):
        store.record_reload(ok=False, detail="boom")
    assert "3 failed" in build_report(store, store.config)


def test_never_reloaded_is_reported_without_crashing(store):
    assert "never" in build_report(store, store.config).lower()
