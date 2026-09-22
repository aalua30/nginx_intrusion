"""`report` must answer "is watch still seeing traffic?" on demand.

A warning in the watch process's own log only helps whoever is tailing it.
Putting the same fact in `report` is what makes it checkable -- the lesson from
the failed nginx reload, which was logged for two weeks and read by nobody.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from nids.config import Config
from nids.report import build_report
from nids.store import Store


def _cfg(tmp_path: Path, **kw) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", nginx_bin="no-such-nginx-binary", **kw,
    )


@pytest.fixture
def setup(tmp_path):
    cfg = _cfg(tmp_path)
    return Store(cfg), cfg


def _stamp(store: Store, seen_ago_seconds: float) -> None:
    """Write a heartbeat as though it happened ``seen_ago_seconds`` ago."""
    seen = datetime.now(timezone.utc) - timedelta(seconds=seen_ago_seconds)
    store.conn.execute(
        """INSERT INTO watch_activity (id, last_entry_ts, last_seen_at)
           VALUES (1, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
               last_entry_ts=excluded.last_entry_ts,
               last_seen_at=excluded.last_seen_at""",
        (seen.isoformat(), seen.isoformat()),
    )
    store.conn.commit()


def test_report_has_a_watch_section(setup):
    store, cfg = setup
    assert "[watch]" in build_report(store, cfg)


def test_never_run_is_stated_plainly(setup):
    store, cfg = setup
    report = build_report(store, cfg)
    assert "never" in report.lower()


def test_recent_traffic_reads_as_healthy(setup):
    store, cfg = setup
    _stamp(store, seen_ago_seconds=5)
    report = build_report(store, cfg)
    assert "OK" in report
    assert "STALE" not in report


def test_silence_past_the_threshold_reads_as_stale(setup):
    store, cfg = setup
    _stamp(store, seen_ago_seconds=cfg.stale_after_seconds + 600)
    assert "STALE" in build_report(store, cfg)


def test_the_stale_line_says_how_long_it_has_been_quiet(setup):
    store, cfg = setup
    _stamp(store, seen_ago_seconds=14 * 3600)
    assert "14h" in build_report(store, cfg)


def test_a_disabled_threshold_still_reports_last_seen(setup, tmp_path):
    """Disabling the warning must not blank out the fact itself."""
    store, _ = setup
    cfg = _cfg(tmp_path, stale_after_seconds=0)
    _stamp(store, seen_ago_seconds=99_999)
    report = build_report(store, cfg)
    assert "[watch]" in report
    assert "STALE" not in report, "no threshold means no staleness verdict"
