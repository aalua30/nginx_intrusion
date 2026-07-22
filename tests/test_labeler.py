"""Tests for rule-based auto-labeling."""

from datetime import datetime, timedelta, timezone

from nids.features import build_features
from nids.labeler import auto_label
from nids.parser import LogEntry


def _entry(ip, path, query="", status=200, ua="Mozilla/5.0", ts=None):
    return LogEntry(
        ip=ip, ts=ts or datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc),
        method="GET", path=path, query=query, protocol="HTTP/1.1",
        status=status, bytes=100, referer="-", user_agent=ua, raw="",
    )


def test_benign_is_zero():
    df = build_features([_entry("1.1.1.1", "/index.html")])
    assert auto_label(df).tolist() == [0]


def test_sqli_is_one():
    df = build_features([_entry("2.2.2.2", "/p", query="id=1 UNION SELECT password FROM users")])
    assert auto_label(df).tolist() == [1]


def test_scanner_and_sensitive_path_are_one():
    df = build_features([
        _entry("3.3.3.3", "/", ua="nikto/2.5"),
        _entry("4.4.4.4", "/.env"),
    ])
    assert auto_label(df).tolist() == [1, 1]


def test_404_burst_is_one():
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    entries = [
        _entry("9.9.9.9", f"/x{i}", status=404, ts=base + timedelta(milliseconds=50 * i))
        for i in range(40)
    ]
    labels = auto_label(build_features(entries))
    # The tail of the burst must be labelled malicious.
    assert labels[-1] == 1
