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


def test_php_probe_is_one():
    """A .php request is labelled through sensitive_path, giving the Random
    Forest training examples it previously never saw."""
    df = build_features([_entry("5.5.5.5", "/4PJcpMFsD8B.php", status=404)])
    assert auto_label(df).tolist() == [1]


def test_missing_user_agent_on_an_error_is_one():
    """No legitimate client omits a User-Agent. Paired with a 4xx it is a probe."""
    df = build_features([_entry("6.6.6.6", "/nope", status=404, ua="-")])
    assert auto_label(df).tolist() == [1]


def test_missing_user_agent_on_a_success_is_not_labelled():
    """A monitoring/health-check client with no UA that gets 200s is not an
    attacker; only the 4xx pairing makes it a probe."""
    df = build_features([_entry("6.6.6.6", "/health", status=200, ua="-")])
    assert auto_label(df).tolist() == [0]


def test_foreign_extension_on_an_error_is_one():
    """Uses /data.jsp deliberately: it matches no other signature, so this test
    fails unless the foreign-extension rule itself fires."""
    df = build_features(
        [_entry("7.7.7.7", "/data.jsp", status=404)], site_extensions=("aspx",)
    )
    assert auto_label(df).tolist() == [1]


def test_foreign_extension_returning_success_is_not_labelled():
    """Self-correcting: if a 'foreign' extension actually serves content, our
    learned extension set is wrong -- do not manufacture attack labels from it."""
    df = build_features(
        [_entry("7.7.7.7", "/data.jsp", status=200)], site_extensions=("aspx",)
    )
    assert auto_label(df).tolist() == [0]


def test_a_404ing_static_asset_is_not_a_foreign_technology_probe():
    """/favicon.ico is the single biggest false-positive source in this deployment.

    The site serves no favicon, so `ico` never appears on a 2xx response and
    never enters the learned extension set -- meaning every browser's automatic
    favicon fetch would otherwise be labelled an attack. Measured on real
    traffic, this accounted for 106 of 108 foreign-extension labels.
    """
    df = build_features(
        [_entry("1.2.3.4", "/favicon.ico", status=404)], site_extensions=("aspx",)
    )
    assert df.iloc[0]["is_foreign_ext"] == 1, "precondition: ico is not in the site set"
    assert auto_label(df).tolist() == [0]


def test_a_404ing_non_asset_foreign_extension_is_still_a_probe():
    """The exemption must be narrow: only browser-fetched asset types."""
    df = build_features(
        [_entry("1.2.3.4", "/data.jsp", status=404)], site_extensions=("aspx",)
    )
    assert auto_label(df).tolist() == [1]


def test_slow_path_walk_is_one_even_though_the_rate_window_is_blind():
    """35 distinct 404 paths at one request per 30s: no 10-second window holds
    more than one request, so the existing error-burst rule cannot fire."""
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    entries = [
        _entry("8.8.8.8", f"/probe{i}", status=404, ts=base + timedelta(seconds=30 * i))
        for i in range(35)
    ]
    X = build_features(entries)
    assert X["reqs_in_window"].max() <= 2, "precondition: the rate window sees nothing"
    assert auto_label(X)[-1] == 1


def test_a_busy_legitimate_user_is_not_a_scan():
    """Many successful page loads must not trip the recon rule."""
    base = datetime(2024, 10, 6, 18, 0, 0, tzinfo=timezone.utc)
    entries = [
        _entry("10.0.0.5", f"/App/Page{i}.aspx", status=200, ts=base + timedelta(seconds=3 * i))
        for i in range(60)
    ]
    assert auto_label(build_features(entries)).sum() == 0
