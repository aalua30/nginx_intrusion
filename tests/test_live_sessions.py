"""Streaming session tracking + idempotent session rows.

The live tailer sees one request at a time, so a session is open-ended: it has
no "finished" moment at which to write a row. LiveSessionTracker keeps the open
session per IP (rolling over after the idle gap) and Store.upsert_session
rewrites that session's row in place as it grows, instead of appending a new
row per request.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from nids.config import Config
from nids.parser import LogEntry
from nids.sessions import LiveSessionTracker
from nids.store import Store

_T0 = datetime(2026, 7, 13, 16, 0, 0, tzinfo=timezone.utc)


def _entry(ip, path, offset_s, status=200):
    return LogEntry(
        ip=ip, ts=_T0 + timedelta(seconds=offset_s), method="GET", path=path,
        query="", protocol="HTTP/1.1", status=status, bytes=100,
        referer="-", user_agent="Mozilla/5.0", raw="",
    )


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
    )


# ------------------------------------------------------- LiveSessionTracker
def test_requests_within_the_gap_extend_one_session():
    t = LiveSessionTracker(gap_seconds=1800)
    first = t.update(_entry("1.1.1.1", "/a", 0))
    start = first.start_iso
    latest = t.update(_entry("1.1.1.1", "/b", 60))
    assert latest.start_iso == start
    assert latest.total_requests == 2
    assert [e.path for e in latest.entries] == ["/a", "/b"]


def test_idle_gap_starts_a_new_session():
    t = LiveSessionTracker(gap_seconds=1800)
    first = t.update(_entry("1.1.1.1", "/a", 0))
    later = t.update(_entry("1.1.1.1", "/b", 4000))  # gap > 1800s
    assert later.start_iso != first.start_iso
    assert later.total_requests == 1


def test_sessions_are_per_ip():
    t = LiveSessionTracker(gap_seconds=1800)
    t.update(_entry("1.1.1.1", "/a", 0))
    other = t.update(_entry("2.2.2.2", "/a", 5))
    assert other.total_requests == 1


def test_retained_entries_are_capped_but_totals_and_entry_page_survive():
    """A flood must not grow memory without bound, yet the row must still
    report the true request count and the page the session actually began on."""
    t = LiveSessionTracker(gap_seconds=1800, max_entries=3)
    sess = None
    for i in range(10):
        sess = t.update(_entry("1.1.1.1", f"/p{i}", i))
    assert sess.total_requests == 10
    assert len(sess.entries) == 3          # only the tail is retained
    assert sess.entry_page == "/p0"        # true session entry page preserved


def test_idle_sessions_are_pruned():
    t = LiveSessionTracker(gap_seconds=60, max_entries=10)
    t.update(_entry("1.1.1.1", "/a", 0))
    # Many later requests from other IPs must not retain the idle IP forever.
    for i in range(t._PRUNE_EVERY + 1):
        t.update(_entry(f"10.0.0.{i % 250}", "/b", 10_000 + i))
    assert "1.1.1.1" not in t._sessions


# ------------------------------------------------------ Store.upsert_session
def _upsert(store, **kw):
    base = dict(
        ip="1.1.1.1", start_ts="2026-07-13T16:00:00", end_ts="2026-07-13T16:01:00",
        n_requests=2, entry_page="/a", visited_login=0, country="MX",
        behavior_score=0.3, reason="",
    )
    base.update(kw)
    store.upsert_session(**base)


def test_upsert_rewrites_the_same_session_row(tmp_path):
    store = Store(_cfg(tmp_path))
    _upsert(store)
    _upsert(store, end_ts="2026-07-13T16:05:00", n_requests=9,
            behavior_score=0.8, reason="single-page-flood")

    rows = store.top_behavior_sessions(10)
    assert len(rows) == 1, "same session must not append a second row"
    assert rows[0]["n_requests"] == 9
    assert rows[0]["end_ts"] == "2026-07-13T16:05:00"
    assert rows[0]["behavior_score"] == 0.8
    assert rows[0]["reason"] == "single-page-flood"


def test_upsert_with_a_new_start_creates_a_second_row(tmp_path):
    store = Store(_cfg(tmp_path))
    _upsert(store)
    _upsert(store, start_ts="2026-07-13T18:00:00")
    assert len(store.top_behavior_sessions(10)) == 2


def test_upsert_keeps_sessions_of_different_ips_apart(tmp_path):
    store = Store(_cfg(tmp_path))
    _upsert(store)
    _upsert(store, ip="2.2.2.2")
    assert len(store.top_behavior_sessions(10)) == 2


# --------------------------------------------- streaming end-to-end (watch)
def _training_traffic():
    entries = []
    for i in range(12):
        ip = f"10.0.0.{i}"
        base = i * 4000
        entries += [
            _entry(ip, "/App/Acceso.aspx", base),
            _entry(ip, "/App/Home.aspx", base + 20),
            _entry(ip, "/App/Report.aspx", base + 40),
        ]
    return entries


def test_streaming_records_one_growing_session_row(tmp_path):
    """`watch` must populate behavior_sessions, not just `detect`."""
    from nids.behavior import load_behavior, train_behavior
    from nids.detector import Detector
    from nids.geoip import GeoIP
    from nids.models import RateDetector, load_models, train_models

    cfg = _cfg(tmp_path)
    store = Store(cfg)
    train_entries = _training_traffic()
    train_models(train_entries, cfg, store)
    train_behavior(train_entries, cfg, store)

    detector = Detector(
        load_models(store, cfg), store, cfg, RateDetector(cfg),
        behavior=load_behavior(store, cfg), geoip=GeoIP(cfg),
    )

    live = [
        _entry("203.0.113.9", "/App/Report.aspx", 900_000),
        _entry("203.0.113.9", "/App/Home.aspx", 900_010),
        _entry("203.0.113.9", "/App/Report.aspx", 900_020),
    ]
    recent = []
    for e in live:
        detector.evaluate_stream(e, recent)
        recent.append(e)

    rows = [r for r in store.top_behavior_sessions(20) if r["ip"] == "203.0.113.9"]
    assert len(rows) == 1, "three streamed requests must be one session row"
    assert rows[0]["n_requests"] == 3
    assert rows[0]["entry_page"] == "/App/Report.aspx"


def test_streaming_starts_a_new_row_after_the_idle_gap(tmp_path):
    from nids.behavior import load_behavior, train_behavior
    from nids.detector import Detector
    from nids.geoip import GeoIP
    from nids.models import RateDetector, load_models, train_models

    cfg = _cfg(tmp_path)
    store = Store(cfg)
    train_entries = _training_traffic()
    train_models(train_entries, cfg, store)
    train_behavior(train_entries, cfg, store)
    detector = Detector(
        load_models(store, cfg), store, cfg, RateDetector(cfg),
        behavior=load_behavior(store, cfg), geoip=GeoIP(cfg),
    )

    detector.evaluate_stream(_entry("203.0.113.9", "/App/Home.aspx", 900_000), [])
    # Far beyond session_gap_seconds (default 1800) -> a distinct session.
    detector.evaluate_stream(_entry("203.0.113.9", "/App/Home.aspx", 950_000), [])

    rows = [r for r in store.top_behavior_sessions(20) if r["ip"] == "203.0.113.9"]
    assert len(rows) == 2
