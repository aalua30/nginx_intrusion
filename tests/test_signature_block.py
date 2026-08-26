"""The signature block path: unambiguous attacks block without RF training.

Routing every signal through the Random Forest means an attack class the model
has never been trained on gets a free pass. Measured on the real incident: with
the RF trained on clean traffic, the production PHP scan was still not blocked
until request #40 -- the signature was present from request #1, but nothing
could act on it.

These rules are deliberately narrow. Each fires on **zero** of the 19,103
requests in ``logs/access.log`` except the empty-UA rule, which fires on 2
(0.01%), while together they cover 377 of the 378 requests in the recorded
production scan.

Excluded on purpose:
* ``is_scanner_ua`` -- fires on 44 clean requests (internal python-requests /
  curl tooling), so it stays RF-routed.
* ``sensitive_path`` -- its ``/config.`` pattern matches the site's own
  ``Config.aspx`` pages (5 clean requests).
* ``is_foreign_ext`` alone -- too dependent on the learned extension set being
  complete.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from nids.features import build_features
from nids.labeler import high_confidence_probe
from nids.parser import LogEntry


def _entry(path, query="", status=200, ua="Mozilla/5.0"):
    return LogEntry(
        ip="1.1.1.1", ts=datetime(2026, 8, 16, 4, 29, 14, tzinfo=timezone.utc),
        method="GET", path=path, query=query, protocol="HTTP/1.1",
        status=status, bytes=100, referer="-", user_agent=ua, raw="",
    )


def _fires(entry, site_extensions=("aspx",)) -> bool:
    X = build_features([entry], site_extensions=site_extensions)
    return bool(high_confidence_probe(X)[0])


@pytest.mark.parametrize(
    "entry",
    [
        _entry("/xx.php", status=404, ua="-"),
        _entry("/4PJcpMFsD8B.php", status=301, ua="-"),
        _entry("/wp-content/plugins/hellopress/wp_filemanager.php", status=404, ua="-"),
        _entry("/p", query="id=1 UNION SELECT password FROM users"),
        _entry("/p", query="q=<script>alert(1)</script>"),
        _entry("/p", query="file=../../../../etc/passwd"),
        _entry("/p", query="cmd=;cat /etc/passwd"),
        _entry("/nonexistent", status=404, ua="-"),   # empty UA on a failure
    ],
)
def test_unambiguous_attacks_fire(entry):
    assert _fires(entry) is True


@pytest.mark.parametrize(
    "entry",
    [
        _entry("/CPres2026/Poliza.aspx"),
        _entry("/Req2026/Images/Principal.jpg"),
        _entry("/"),
        _entry("/favicon.ico", status=404),                    # browser noise
        _entry("/App/Page.aspx", status=404),                  # ordinary 404
        _entry("/health", status=200, ua="-"),                 # UA-less monitor, succeeds
        _entry("/api/data", status=200, ua="python-requests/2.31"),  # internal tooling
    ],
)
def test_ordinary_traffic_does_not_fire(entry):
    assert _fires(entry) is False


def test_a_php_probe_fires_even_on_a_redirect():
    """nginx answers probes with a 301 before the 404; the first response we
    see must already be actionable."""
    assert _fires(_entry("/ano.php", status=301, ua="-")) is True


def test_empty_ua_rule_requires_a_failure():
    """A UA-less client getting 200s is a health-checker, not a probe."""
    assert _fires(_entry("/status", status=200, ua="-")) is False
    assert _fires(_entry("/status", status=404, ua="-")) is True


def test_empty_ua_rule_exempts_static_assets():
    assert _fires(_entry("/favicon.ico", status=404, ua="-")) is False


def test_scanner_user_agent_alone_does_not_fire():
    """44 clean requests carry a scanner-ish UA (internal tooling); this rule
    must not block them outright."""
    assert _fires(_entry("/App/Page.aspx", ua="curl/8.4.0")) is False


def test_empty_frame_returns_empty():
    import pandas as pd

    from nids.features import FEATURE_NAMES

    assert list(high_confidence_probe(pd.DataFrame(columns=FEATURE_NAMES))) == []
