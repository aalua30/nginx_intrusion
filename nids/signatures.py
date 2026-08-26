"""Shared attack signatures and heuristics.

Both the feature extractor and the rule-based labeler use these, so keeping them
in one place avoids drift between "what we train on" and "what we measure".
All matching is done on the URL-decoded path + query and the user-agent.
"""

from __future__ import annotations

import re

# --- Signature regexes (case-insensitive) ----------------------------------

SQLI_RE = re.compile(
    r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|\binsert\b.*\binto\b|"
    r"\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*or\s*'|--\s|\bsleep\s*\(|"
    r"\bbenchmark\s*\(|\bwaitfor\b\s+delay|information_schema|\bdrop\b\s+table)",
    re.IGNORECASE,
)

XSS_RE = re.compile(
    r"(<script|%3cscript|javascript:|onerror\s*=|onload\s*=|<img[^>]+src|"
    r"document\.cookie|alert\s*\(|<svg|<iframe)",
    re.IGNORECASE,
)

TRAVERSAL_RE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|\bwin\.ini\b|boot\.ini|"
    r"/proc/self/environ)",
    re.IGNORECASE,
)

RCE_RE = re.compile(
    r"(;\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b|\|\s*(cat|ls|id|whoami)\b|"
    r"\$\(.*\)|`.*`|/bin/(ba)?sh|cmd\.exe|powershell)",
    re.IGNORECASE,
)

# Sensitive paths that legitimate users of a normal site never request.
SENSITIVE_PATH_RE = re.compile(
    r"(/\.env\b|/\.git\b|/\.aws\b|wp-login\.php|wp-admin|xmlrpc\.php|"
    r"/administrator\b|/admin\b|phpmyadmin|/pma\b|/config\.|/backup|\.sql\b|"
    r"/vendor/|/actuator\b|/solr\b|/shell|/cgi-bin/)",
    re.IGNORECASE,
)

# PHP-recognition scans: an attacker walking a list of candidate PHP entry
# points to fingerprint the stack and find a webshell. Kept as its own named
# regex (rather than folded into SENSITIVE_PATH_RE) so the PHP-scan rule stays
# auditable on its own, but OR'd into is_sensitive_path() below so the labeler
# picks it up with no change.
#
# Drawn from a real scan in logs/access.log-20260817: /xx.php, /ano.php,
# /4PJcpMFsD8B.php, /this_is_a_new_hello_world.php, /coffee.php ... 312 of
# those 338 requests matched no existing signature.
PHP_PROBE_RE = re.compile(
    r"(\.php\d?\b|/vendor/phpunit/|/wp-content/|/wp-includes/|"
    r"/thinkphp/|/laravel/|/telescope/|/_profiler/)",
    re.IGNORECASE,
)

# Known scanner / exploit tooling user-agents.
SCANNER_UA_RE = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|nessus|acunetix|dirbuster|gobuster|"
    r"wpscan|hydra|metasploit|havij|fimap|nuclei|feroxbuster|python-requests|"
    r"go-http-client|libwww-perl|curl/|wget/)",
    re.IGNORECASE,
)

# Static assets a browser fetches on its own (often 404ing harmlessly, e.g.
# /favicon.ico). Marking them lets the classifier learn they are routine
# browser noise rather than probing. ``.axd`` covers ASP.NET's WebResource /
# ScriptResource handlers, which serve bundled static resources in these apps.
STATIC_ASSET_RE = re.compile(
    r"\.(ico|css|js|map|jpe?g|png|gif|svg|webp|bmp|woff2?|ttf|eot|axd)$",
    re.IGNORECASE,
)

# Characters that are suspicious in a URL when they appear in bulk.
_SUSPICIOUS_CHARS = set("'\"<>;(){}%|&$`\\")

SIGNATURE_RES = {
    "sqli": SQLI_RE,
    "xss": XSS_RE,
    "traversal": TRAVERSAL_RE,
    "rce": RCE_RE,
}


def signature_hits(text: str) -> dict[str, int]:
    """Return a 0/1 flag per signature family for the given text."""
    return {name: int(bool(rx.search(text))) for name, rx in SIGNATURE_RES.items()}


def any_signature(text: str) -> bool:
    return any(rx.search(text) for rx in SIGNATURE_RES.values())


def is_sensitive_path(path: str) -> bool:
    """True for paths a legitimate user of this site never requests.

    Includes PHP-recognition probes: the labeler keys off ``sensitive_path``
    (see ``labeler._SIGNATURE_COLS``), so folding :data:`PHP_PROBE_RE` in here
    is what turns a PHP scan into Random-Forest training data.
    """
    return bool(SENSITIVE_PATH_RE.search(path) or PHP_PROBE_RE.search(path))


def is_php_probe(path: str) -> bool:
    """True when the path targets PHP specifically (file, or a PHP-stack dir)."""
    return bool(PHP_PROBE_RE.search(path or ""))


def path_extension(path: str) -> str:
    """Lowercase extension of a path's final segment, or "" when there is none.

    The query string is stripped first, and a dot in a *parent* segment does
    not count -- ``/some.dir/file`` has no extension.
    """
    last = (path or "").split("?", 1)[0].rsplit("/", 1)[-1]
    if "." not in last:
        return ""
    return last.rsplit(".", 1)[-1].lower()


def is_foreign_ext(path: str, site_extensions) -> bool:
    """True when the path requests a file type this deployment does not serve.

    ``site_extensions`` is the set of extensions the site legitimately serves
    (see ``models.learn_site_extensions``). A request for ``.php`` on an
    ASP.NET-only site is a technology-fingerprinting probe by construction.

    Returns False when ``site_extensions`` is empty -- an unlearned or
    unconfigured set must never flag every request -- and False for
    extensionless paths, which are normal for any site.
    """
    if not site_extensions:
        return False
    ext = path_extension(path)
    if not ext:
        return False
    return ext not in {e.strip().lower() for e in site_extensions}


def is_scanner_ua(user_agent: str) -> bool:
    return bool(SCANNER_UA_RE.search(user_agent or ""))


def is_empty_ua(user_agent: str | None) -> bool:
    """True when the request carried no User-Agent at all.

    Distinct from :func:`is_scanner_ua`, which matches tool *names* and so
    cannot catch an absent header. On the production scan this was the single
    cleanest signal available: 378 of 3335 requests had an empty UA, and all
    378 were the scanner -- no legitimate client omitted it.
    """
    return (user_agent or "").strip() in ("", "-")


def is_static_asset(path: str) -> bool:
    """True for a path whose extension marks it as a browser-fetched asset."""
    return bool(STATIC_ASSET_RE.search((path or "").split("?", 1)[0]))


def has_referer(referer: str) -> bool:
    """True when the request carried a real Referer.

    nginx/Apache write a bare ``-`` when the header is absent. In-app
    navigation normally carries one; direct probes often do not.
    """
    ref = (referer or "").strip()
    return bool(ref) and ref != "-"


def suspicious_char_count(text: str) -> int:
    return sum(1 for c in text if c in _SUSPICIOUS_CHARS)
