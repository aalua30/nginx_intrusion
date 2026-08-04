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
    return bool(SENSITIVE_PATH_RE.search(path))


def is_scanner_ua(user_agent: str) -> bool:
    return bool(SCANNER_UA_RE.search(user_agent or ""))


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
