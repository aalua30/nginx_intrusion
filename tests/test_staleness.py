"""`watch` must say something when it stops seeing traffic.

The 6 Sep 2026 logrotate bug was invisible for a day because a blind tailer and
a quiet one look identical from outside: the process is up, the log is silent,
nothing complains. The reload-failure gap hid the same way for two weeks. A
warning plus a persisted heartbeat turns "silently broken" into "visibly quiet".

The monitor takes an injectable clock so these tests assert real elapsed-time
behaviour without sleeping through it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from nids.config import Config
from nids.parser import LogEntry
from nids.store import Store
from nids.tailer import ActivityMonitor

from datetime import datetime, timezone


class _Clock:
    """A hand-cranked clock; `advance` moves time without spending it."""

    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _cfg(tmp_path: Path, **kw) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", **kw,
    )


def _entry(offset_s: int = 0) -> LogEntry:
    return LogEntry(
        ip="10.0.0.1",
        ts=datetime(2026, 9, 22, 10, 0, offset_s, tzinfo=timezone.utc),
        method="GET", path="/App/Home.aspx", query="", protocol="HTTP/1.1",
        status=200, bytes=100, referer="-", user_agent="Mozilla/5.0", raw="",
    )


@pytest.fixture
def setup(tmp_path):
    cfg = _cfg(tmp_path)
    return Store(cfg), cfg


# --- the warning -----------------------------------------------------------


def test_quiet_below_the_threshold_does_not_warn(setup):
    store, cfg = setup
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)
    monitor.record(_entry())

    clock.advance(cfg.stale_after_seconds - 1)
    assert monitor.check() is False


def test_silence_past_the_threshold_warns(setup):
    store, cfg = setup
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)
    monitor.record(_entry())

    clock.advance(cfg.stale_after_seconds + 1)
    assert monitor.check() is True


def test_it_warns_only_once_per_quiet_period(setup):
    """A warning every poll would be 3,600 lines an hour and train the operator
    to ignore it."""
    store, cfg = setup
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)
    monitor.record(_entry())

    clock.advance(cfg.stale_after_seconds + 1)
    assert monitor.check() is True
    clock.advance(cfg.stale_after_seconds * 10)
    assert monitor.check() is False


def test_it_re_arms_after_traffic_resumes(setup):
    store, cfg = setup
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)
    monitor.record(_entry())

    clock.advance(cfg.stale_after_seconds + 1)
    assert monitor.check() is True

    monitor.record(_entry(1))          # traffic came back
    clock.advance(cfg.stale_after_seconds + 1)
    assert monitor.check() is True, "a second outage must warn again"


def test_a_zero_threshold_disables_the_check(setup, tmp_path):
    store, _ = setup
    cfg = _cfg(tmp_path, stale_after_seconds=0)
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)
    monitor.record(_entry())

    clock.advance(10 * 24 * 3600)
    assert monitor.check() is False


def test_startup_silence_is_measured_from_startup(setup):
    """A tailer that never sees a single line is the worst case -- it must not
    wait for a first request that may never arrive before warning."""
    store, cfg = setup
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)

    clock.advance(cfg.stale_after_seconds + 1)
    assert monitor.check() is True


# --- the persisted heartbeat ----------------------------------------------


def test_no_activity_recorded_yet_reads_as_none(setup):
    store, _ = setup
    assert store.last_activity() is None


def test_recording_activity_persists_it(setup):
    store, cfg = setup
    monitor = ActivityMonitor(store, cfg, clock=_Clock())
    monitor.record(_entry())

    row = store.last_activity()
    assert row is not None
    assert row["last_entry_ts"].startswith("2026-09-22T10:00:00")
    assert row["last_seen_at"]


def test_the_heartbeat_is_throttled(setup):
    """One DB write per request would be thousands of pointless writes an hour."""
    store, cfg = setup
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)

    monitor.record(_entry(0))
    first = store.last_activity()["last_entry_ts"]
    monitor.record(_entry(1))          # immediately after: must not rewrite
    assert store.last_activity()["last_entry_ts"] == first

    clock.advance(cfg.heartbeat_seconds + 1)
    monitor.record(_entry(2))
    assert store.last_activity()["last_entry_ts"] != first


def test_activity_is_a_single_row_not_an_append_log(setup):
    store, cfg = setup
    clock = _Clock()
    monitor = ActivityMonitor(store, cfg, clock=clock)
    for i in range(5):
        clock.advance(cfg.heartbeat_seconds + 1)
        monitor.record(_entry(i))

    rows = list(store.conn.execute("SELECT * FROM watch_activity"))
    assert len(rows) == 1


# --- follow() hands control back while idle -------------------------------


def test_follow_accepts_an_on_idle_callback(tmp_path):
    """follow() only yields real lines, so watch() would otherwise never get
    control during silence -- which is exactly when the check must run."""
    import threading
    import time as _time

    from nids.tailer import follow

    path = tmp_path / "a.log"
    path.write_text("", encoding="utf-8")
    ticks = []

    def run():
        for _ in follow(str(path), poll=0.01, on_idle=lambda: ticks.append(1)):
            pass

    threading.Thread(target=run, daemon=True).start()
    deadline = _time.monotonic() + 5.0
    while _time.monotonic() < deadline and len(ticks) < 3:
        _time.sleep(0.01)
    assert len(ticks) >= 3, "on_idle was never called during idle polls"
