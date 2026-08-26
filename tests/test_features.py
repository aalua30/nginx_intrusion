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


def test_empty_ua_feature():
    """The production scan sent no User-Agent on all 378 requests."""
    assert build_features([_entry("1.1.1.1", "/xx.php", ua="-")]).iloc[0]["is_empty_ua"] == 1
    assert build_features([_entry("1.1.1.1", "/", ua="")]).iloc[0]["is_empty_ua"] == 1
    normal = build_features([_entry("1.1.1.1", "/", ua="Mozilla/5.0")]).iloc[0]
    assert normal["is_empty_ua"] == 0


def test_php_probe_feature():
    df = build_features([_entry("1.1.1.1", "/4PJcpMFsD8B.php")])
    assert df.iloc[0]["is_php_probe"] == 1
    assert build_features([_entry("1.1.1.1", "/CPres2026/Poliza.aspx")]).iloc[0]["is_php_probe"] == 0


def test_foreign_ext_feature_uses_the_supplied_site_extension_set():
    site = ("aspx", "jpg")
    assert build_features(
        [_entry("1.1.1.1", "/xx.php")], site_extensions=site
    ).iloc[0]["is_foreign_ext"] == 1
    assert build_features(
        [_entry("1.1.1.1", "/App/Poliza.aspx")], site_extensions=site
    ).iloc[0]["is_foreign_ext"] == 0


def test_foreign_ext_is_zero_when_no_site_extensions_are_known():
    """Without a learned set we must not flag anything."""
    df = build_features([_entry("1.1.1.1", "/xx.php")], site_extensions=())
    assert df.iloc[0]["is_foreign_ext"] == 0


def test_recon_window_sees_a_scan_the_rate_window_cannot():
    """A path-walk spread beyond the 10s rate window is still one scan.

    Thirty-five distinct 404 paths at one request every 30s: no 10-second
    window ever holds more than one request, so reqs_in_window stays ~1, while
    the recon window sees the whole walk.
    """
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    entries = [
        _entry("7.7.7.7", f"/probe{i}.php", status=404, ts=base + timedelta(seconds=30 * i))
        for i in range(35)
    ]
    last = build_features(entries).iloc[-1]

    assert last["reqs_in_window"] <= 2, "the 10s rate window is structurally blind to this"
    assert last["distinct_4xx_paths_recon"] == 35
    assert last["reqs_in_recon"] == 35
    assert last["distinct_ext_recon"] == 1


def test_recon_window_counts_distinct_4xx_paths_not_successful_ones():
    """A busy legitimate user hits many pages successfully; that is not a scan.

    distinct_4xx_paths_recon must count only the paths that actually failed --
    keying the scan rule on the 4xx *fraction* instead is fragile, because the
    real scan's http->https 301 redirects diluted that fraction to 0.494
    against a 0.5 threshold.
    """
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    entries = [
        _entry("8.8.8.8", f"/App/Page{i}.aspx", status=200, ts=base + timedelta(seconds=5 * i))
        for i in range(40)
    ]
    last = build_features(entries).iloc[-1]
    assert last["reqs_in_recon"] == 40
    assert last["distinct_4xx_paths_recon"] == 0


def test_recon_window_excludes_requests_older_than_the_window():
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    entries = [
        _entry("9.9.9.9", "/old.php", status=404, ts=base),
        # 2 hours later: outside the default 3600s recon window.
        _entry("9.9.9.9", "/new.php", status=404, ts=base + timedelta(hours=2)),
    ]
    last = build_features(entries).iloc[-1]
    assert last["reqs_in_recon"] == 1
    assert last["distinct_4xx_paths_recon"] == 1


def test_recon_window_is_per_ip():
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    entries = [
        _entry(f"10.0.0.{i}", f"/p{i}.php", status=404, ts=base + timedelta(seconds=i))
        for i in range(20)
    ]
    df = build_features(entries)
    assert df["distinct_4xx_paths_recon"].max() == 1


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
