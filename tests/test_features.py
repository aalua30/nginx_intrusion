"""Tests for feature engineering."""

from datetime import datetime, timedelta, timezone

import pytest

from nids.features import FEATURE_NAMES, build_features
from nids.parser import LogEntry


def _entry(ip, path, query="", status=200, ua="Mozilla/5.0", ts=None, method="GET",
           referer="-"):
    return LogEntry(
        ip=ip,
        ts=ts or datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc),
        method=method,
        path=path,
        query=query,
        protocol="HTTP/1.1",
        status=status,
        bytes=100,
        referer=referer,
        user_agent=ua,
        raw="",
    )


def test_columns_match_feature_names():
    df = build_features([_entry("1.1.1.1", "/")])
    assert list(df.columns) == FEATURE_NAMES


def test_signature_features_flag_attacks():
    df = build_features([_entry("2.2.2.2", "/search", query="id=1' OR '1'='1")])
    row = df.iloc[0]
    assert row["has_sqli"] == 1
    assert row["suspicious_chars"] > 0


def test_scanner_ua_flagged():
    df = build_features([_entry("3.3.3.3", "/", ua="sqlmap/1.7")])
    assert df.iloc[0]["is_scanner_ua"] == 1


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/favicon.ico", 1),          # the single biggest false-positive source
        ("/Req2026/Images/Principal.jpg", 1),
        ("/SolAdq2026/WebResource.axd", 1),   # ASP.NET static resource handler
        ("/site.CSS", 1),                     # extension match is case-insensitive
        ("/CPres2026/Poliza.aspx", 0),        # a real application page
        ("/", 0),
    ],
)
def test_static_asset_feature(path, expected):
    df = build_features([_entry("1.1.1.1", path)])
    assert df.iloc[0]["is_static_asset"] == expected


def test_static_asset_ignores_the_query_string():
    df = build_features([_entry("1.1.1.1", "/app/page.aspx", query="x=/a.ico")])
    assert df.iloc[0]["is_static_asset"] == 0


def test_has_referer_treats_a_bare_dash_as_absent():
    """nginx/Apache log '-' when the header is missing."""
    assert build_features([_entry("1.1.1.1", "/", referer="-")]).iloc[0]["has_referer"] == 0
    assert build_features([_entry("1.1.1.1", "/", referer="")]).iloc[0]["has_referer"] == 0
    got = build_features([_entry("1.1.1.1", "/b", referer="https://x/a")]).iloc[0]["has_referer"]
    assert got == 1


def test_rolling_window_counts_burst():
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    # 30 requests from one IP within 3 seconds -> high window count + 4xx frac.
    entries = [
        _entry("9.9.9.9", f"/p{i}", status=404, ts=base + timedelta(milliseconds=100 * i))
        for i in range(30)
    ]
    df = build_features(entries)
    last = df.iloc[-1]
    assert last["reqs_in_window"] >= 20
    assert last["frac_4xx_window"] == 1.0
    assert last["distinct_paths_window"] >= 20
