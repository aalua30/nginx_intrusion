"""Per-IP recon vectors -- the aggregate level the IP-side DBSCAN clusters on.

A path-walking scan is defined by the shape of a whole session (many distinct
paths, nearly all failing, no Referer, often no User-Agent), not by any single
request. These features express that shape in one row per session.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from nids.parser import LogEntry
from nids.sessions import RECON_FEATURE_NAMES, recon_features

_T0 = datetime(2026, 8, 16, 4, 29, 14, tzinfo=timezone.utc)


def _entry(path, offset_s, status=200, ua="Mozilla/5.0", referer="-", ip="1.1.1.1"):
    return LogEntry(
        ip=ip, ts=_T0 + timedelta(seconds=offset_s), method="GET", path=path,
        query="", protocol="HTTP/1.1", status=status, bytes=100,
        referer=referer, user_agent=ua, raw="",
    )


def _scan_session():
    """The real shape: distinct .php paths, no UA, no Referer, all 404."""
    paths = ["/xx.php", "/ano.php", "/av.php", "/media.php", "/images.php",
             "/admin.php", "/mac.php", "/ops.php", "/coffee.php", "/h.php"]
    return [_entry(p, i, status=404, ua="-") for i, p in enumerate(paths)]


def _normal_session():
    """A real user: a few pages, repeated, with Referers and a User-Agent."""
    return [
        _entry("/App/Acceso.aspx", 0, referer="-"),
        _entry("/App/Home.aspx", 20, referer="https://site/App/Acceso.aspx"),
        _entry("/App/Report.aspx", 40, referer="https://site/App/Home.aspx"),
        _entry("/App/Home.aspx", 60, referer="https://site/App/Report.aspx"),
    ]


def test_vector_matches_the_declared_feature_names():
    feats = recon_features(_normal_session())
    assert set(feats) == set(RECON_FEATURE_NAMES)


def test_all_values_are_numeric():
    """The vector feeds StandardScaler, so every value must be a plain float."""
    for value in recon_features(_scan_session()).values():
        assert isinstance(value, float)


def test_scan_has_a_high_unique_path_ratio():
    assert recon_features(_scan_session())["unique_path_ratio"] == 1.0
    assert recon_features(_normal_session())["unique_path_ratio"] < 1.0


def test_scan_is_all_errors_and_the_normal_session_is_not():
    assert recon_features(_scan_session())["frac_4xx"] == 1.0
    assert recon_features(_normal_session())["frac_4xx"] == 0.0


def test_scan_carries_no_user_agent():
    assert recon_features(_scan_session())["frac_empty_ua"] == 1.0
    assert recon_features(_normal_session())["frac_empty_ua"] == 0.0


def test_scan_carries_no_referer():
    assert recon_features(_scan_session())["frac_no_referer"] == 1.0
    assert recon_features(_normal_session())["frac_no_referer"] < 1.0


def test_php_probe_fraction_separates_the_two():
    assert recon_features(_scan_session())["frac_php_probe"] == 1.0
    assert recon_features(_normal_session())["frac_php_probe"] == 0.0


def test_distinct_counts():
    feats = recon_features(_scan_session())
    assert feats["n_requests"] == 10.0
    assert feats["n_distinct_paths"] == 10.0
    assert feats["n_distinct_4xx_paths"] == 10.0


def test_request_rate_is_per_minute():
    """10 requests spanning 9 seconds is a fast walk."""
    assert recon_features(_scan_session())["req_rate"] > 60.0


def test_single_request_session_does_not_divide_by_zero():
    """A session of one has zero duration; every derived rate must stay finite."""
    feats = recon_features([_entry("/only.aspx", 0)])
    assert feats["req_rate"] >= 0.0
    assert feats["mean_interarrival"] == 0.0
    assert all(v == v for v in feats.values())  # no NaN


def test_empty_session_returns_a_zeroed_vector():
    feats = recon_features([])
    assert set(feats) == set(RECON_FEATURE_NAMES)
    assert all(v == 0.0 for v in feats.values())
