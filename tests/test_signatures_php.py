"""Signatures for PHP-recognition scans and foreign-technology probes.

Every path fixture in this file is a real path taken from the production scan
recorded in ``logs/access.log-20260817`` (source IPs 68.155.146.130 and
68.155.156.252, 16 Aug 2026). Before this module existed, 312 of that scan's
338 ``.php`` requests matched no signature at all, so the rule-based labeler
never labelled them and the Random Forest was never trained to recognise the
attack class.
"""

from __future__ import annotations

import pytest

from nids import signatures as sig


# --- is_php_probe ----------------------------------------------------------

@pytest.mark.parametrize(
    "path",
    [
        "/xx.php",                                          # bare probe
        "/4PJcpMFsD8B.php",                                 # random-name probe
        "/this_is_a_new_hello_world.php",                   # webshell canary
        "//av.php",                                         # doubled slash
        "/classwithtostring.php",                           # framework gadget probe
        "/wp-content/plugins/hellopress/wp_filemanager.php",
        "/wp-includes/x.php",
        "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        "/thinkphp/public/index.php",
        "/index.PHP",                                       # case-insensitive
    ],
)
def test_php_probe_paths_are_detected(path):
    assert sig.is_php_probe(path) is True


@pytest.mark.parametrize(
    "path",
    [
        "/CPres2026/Poliza.aspx",       # a real application page
        "/Req2026/Images/Principal.jpg",
        "/SolAdq2026/WebResource.axd",
        "/",
        "/phpsomething.aspx",           # "php" inside a name is not a .php file
    ],
)
def test_legitimate_paths_are_not_php_probes(path):
    assert sig.is_php_probe(path) is False


def test_php_probes_feed_the_sensitive_path_predicate():
    """The labeler keys off ``sensitive_path``; folding PHP probes into
    ``is_sensitive_path`` is what turns them into RF training examples."""
    assert sig.is_sensitive_path("/xx.php") is True
    assert sig.is_sensitive_path("/CPres2026/Poliza.aspx") is False


# --- path_extension --------------------------------------------------------

@pytest.mark.parametrize(
    "path,expected",
    [
        ("/xx.php", "php"),
        ("/CPres2026/Poliza.aspx", "aspx"),
        ("/site.CSS", "css"),                    # normalised to lowercase
        ("/k.php?p=", "php"),                    # query stripped
        ("/", ""),                               # no extension
        ("/admin/controller/extension/", ""),    # dot-free directory path
        ("/some.dir/file", ""),                  # dot is in a parent segment
        ("", ""),
    ],
)
def test_path_extension(path, expected):
    assert sig.path_extension(path) == expected


# --- is_foreign_ext --------------------------------------------------------

_SITE = ("aspx", "axd", "gif", "jpg", "png", "pdf")


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/xx.php", True),
        ("/shell.jsp", True),
        ("/cmd.cgi", True),
        ("/CPres2026/Poliza.aspx", False),
        ("/Req2026/Images/Principal.jpg", False),
        ("/", False),          # no extension is never foreign
        ("/App/Home", False),
    ],
)
def test_is_foreign_ext(path, expected):
    assert sig.is_foreign_ext(path, _SITE) is expected


def test_is_foreign_ext_is_inert_when_the_site_set_is_empty():
    """An unconfigured/unlearned extension set must never flag everything --
    that would mass-false-positive on a site whose traffic we haven't learned."""
    assert sig.is_foreign_ext("/xx.php", ()) is False
    assert sig.is_foreign_ext("/Poliza.aspx", ()) is False


def test_is_foreign_ext_ignores_case_of_the_site_set():
    assert sig.is_foreign_ext("/Poliza.ASPX", ("aspx",)) is False


# --- is_empty_ua -----------------------------------------------------------

@pytest.mark.parametrize("ua", ["-", "", "   ", None])
def test_empty_user_agents_are_detected(ua):
    """The scan sent a bare '-' for User-Agent on all 378 requests, while all
    3335 legitimate requests in the same log carried a real one."""
    assert sig.is_empty_ua(ua) is True


@pytest.mark.parametrize(
    "ua",
    [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "sqlmap/1.7",
    ],
)
def test_real_user_agents_are_not_empty(ua):
    assert sig.is_empty_ua(ua) is False


def test_empty_ua_is_distinct_from_scanner_ua():
    """SCANNER_UA_RE matches tool *names*; absence of a UA is a separate signal
    it structurally cannot catch."""
    assert sig.is_scanner_ua("-") is False
    assert sig.is_empty_ua("-") is True
