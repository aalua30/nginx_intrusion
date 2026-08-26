"""Learning which file extensions this deployment legitimately serves.

The set must be learned from the site's *own successful* traffic, because
hardcoding one would flag every request on a site that genuinely serves those
extensions. It is stored in the model bundle so detect/watch use exactly what
training used.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from nids.config import Config
from nids.models import learn_site_extensions
from nids.parser import LogEntry

_T0 = datetime(2026, 8, 16, 4, 0, 0, tzinfo=timezone.utc)


def _entry(path, status=200, offset=0):
    return LogEntry(
        ip="10.0.0.1", ts=_T0 + timedelta(seconds=offset), method="GET",
        path=path, query="", protocol="HTTP/1.1", status=status, bytes=100,
        referer="-", user_agent="Mozilla/5.0", raw="",
    )


def _many(path, status, n, start=0):
    return [_entry(path, status, offset=start + i) for i in range(n)]


def test_extensions_served_successfully_are_learned():
    entries = _many("/App/Page.aspx", 200, 10) + _many("/img/logo.png", 200, 10, start=100)
    assert learn_site_extensions(entries, Config()) == ("aspx", "png")


def test_redirects_do_not_count_as_serving_the_extension():
    """The decisive case, from real production data.

    nginx answered every probe in the scan twice: a 301 http->https redirect,
    then a 404. Learning from `status < 400` would therefore have learned
    `php` as a legitimate site extension (169 such 301s in one day) and
    silently disabled the whole foreign-extension feature. Only 2xx counts.
    """
    entries = _many("/App/Page.aspx", 200, 10) + _many("/xx.php", 301, 50, start=100)
    assert learn_site_extensions(entries, Config()) == ("aspx",)


def test_errors_do_not_count():
    entries = _many("/App/Page.aspx", 200, 10) + _many("/shell.php", 404, 50, start=100)
    assert learn_site_extensions(entries, Config()) == ("aspx",)


def test_rare_extensions_are_ignored():
    """A one-off 200 should not admit an extension to the site's identity."""
    entries = _many("/App/Page.aspx", 200, 10) + [_entry("/odd.jsp", 200, offset=99)]
    assert learn_site_extensions(entries, Config(site_ext_min_count=5)) == ("aspx",)


def test_extensionless_paths_are_ignored():
    entries = _many("/", 200, 10) + _many("/App/Page.aspx", 200, 10, start=100)
    assert learn_site_extensions(entries, Config()) == ("aspx",)


def test_result_is_sorted_and_lowercased():
    entries = _many("/a.PNG", 200, 10) + _many("/b.AspX", 200, 10, start=100)
    assert learn_site_extensions(entries, Config()) == ("aspx", "png")


def test_explicit_config_overrides_learning():
    """An operator pinning the set must win, so a poisoned training log cannot
    teach NIDS that .php is normal."""
    entries = _many("/xx.php", 200, 50)
    cfg = Config(site_extensions=("aspx", "png"))
    assert learn_site_extensions(entries, cfg) == ("aspx", "png")


def test_empty_log_learns_nothing():
    assert learn_site_extensions([], Config()) == ()
