"""Tests for per-IP sessionization and behavioral session features."""

from datetime import datetime, timedelta, timezone

from nids.config import Config
from nids.geoip import GeoIP
from nids.parser import LogEntry
from nids.sessions import page_template, session_features, sessionize

_T0 = datetime(2026, 7, 13, 16, 0, 0, tzinfo=timezone.utc)


def _entry(ip, path, offset_s, status=200, method="GET"):
    return LogEntry(
        ip=ip, ts=_T0 + timedelta(seconds=offset_s), method=method, path=path,
        query="", protocol="HTTP/1.1", status=status, bytes=100,
        referer="-", user_agent="Mozilla/5.0", raw="",
    )


# ------------------------------------------------------------- page_template
def test_page_template_lowercases_and_drops_query():
    assert page_template("/Gas2026/SolGas.aspx") == "/gas2026/solgas.aspx"


def test_page_template_collapses_numeric_segments():
    # A pure-numeric id segment is templated to N; app tokens like gas2026 stay.
    assert page_template("/report/12345/view") == "/report/N/view"
    assert page_template("/gas2026/solgas.aspx") == "/gas2026/solgas.aspx"


# ---------------------------------------------------------------- sessionize
def test_sessionize_splits_on_idle_gap():
    cfg = Config(session_gap_seconds=1800)
    entries = [
        _entry("1.1.1.1", "/a", 0),
        _entry("1.1.1.1", "/b", 60),          # same session
        _entry("1.1.1.1", "/c", 60 + 4000),   # gap > 1800s -> new session
    ]
    sessions = sessionize(entries, cfg.session_gap_seconds)
    assert len(sessions) == 2
    assert [e.path for e in sessions[0]] == ["/a", "/b"]
    assert [e.path for e in sessions[1]] == ["/c"]


def test_sessionize_separates_ips():
    cfg = Config(session_gap_seconds=1800)
    entries = [_entry("1.1.1.1", "/a", 0), _entry("2.2.2.2", "/a", 5)]
    sessions = sessionize(entries, cfg.session_gap_seconds)
    assert len(sessions) == 2


# ----------------------------------------------------------- session_features
def _geo():
    return GeoIP(Config(geoip_db_path="none.mmdb"))


def test_entry_is_login_detected():
    session = [
        _entry("1.1.1.1", "/Req2026/Acceso.aspx", 0),
        _entry("1.1.1.1", "/Req2026/Home.aspx", 5),
    ]
    feats = session_features(session, _geo(), home_country="MX")
    assert feats["entry_is_login"] == 1
    assert feats["visited_login"] == 1
    assert feats["login_before_protected"] == 1


def test_no_login_before_protected_flagged():
    session = [
        _entry("1.1.1.1", "/Req2026/Poliza.aspx", 0),   # protected page first
        _entry("1.1.1.1", "/Req2026/Detalle.aspx", 5),
    ]
    feats = session_features(session, _geo(), home_country="MX")
    assert feats["entry_is_login"] == 0
    assert feats["login_before_protected"] == 0


def test_private_ip_feature():
    session = [_entry("10.10.3.25", "/a", 0)]
    feats = session_features(session, _geo(), home_country="MX")
    assert feats["is_private_ip"] == 1
    assert feats["is_foreign"] == 0
