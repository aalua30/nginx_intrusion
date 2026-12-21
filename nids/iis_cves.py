"""Request shapes of the December 2026 IIS CVEs, matched on the raw request.

* **NemesIIS, CVE-2026-142748**: unauthenticated code execution in classic
  ASP.NET, triggered by a single GET whose URL path carries encoded Unicode
  delimiters, multi-dot segments, a cookieless-session token, a ``..`` just
  before the query, or a path into WinSxS (VulnCheck, Unit 42, CERT-EU).
* **iis2bleed, CVE-2026-145705**: an HTTP/2-only http.sys over-read. nginx
  speaks HTTP/1.1 to IIS, so the over-read itself cannot pass through it; the
  step that can is the 8.3 short-name request (``WEB~1.CON``) used to pull
  ``web.config`` into the cache. Short names are also IIS tilde enumeration.

Every family fired on 0 of 77,000+ requests across the site's logs from
17 Aug to 17 Dec 2026. A hit blocks on its own, like ``signature``.

The parser decodes ``path``, which loses the encoding these attacks live in,
so the raw request target is read back from the log line. nginx writes a byte
the client sent unencoded (non-ASCII, backslash) as the text ``\\xHH``, so each
pattern accepts that form too. ``nginx/iis_cves.conf`` holds the same rules
for nginx itself; ``tests/test_iis_cves.py`` keeps the two in step.
"""

from __future__ import annotations

import re

from .parser import LogEntry, raw_request_target

# A path separator or a dot, in every spelling that reaches IIS.
_SEP = r"(?:/|\\|\\x5c|%2f|%5c)"
_DOT = r"(?:\.|%2e)"

IIS_CVE_PATTERNS: dict[str, re.Pattern] = {
    name: re.compile(rx, re.IGNORECASE)
    for name, rx in {
        # U+2028/U+2029 line separators: VulnCheck's payload delimiter.
        "nemesiis_unicode": r"^[^?]*(?:%e2%80%a[89]|\\xe2\\x80\\xa[89]|[\u2028\u2029])",
        # /.../, /..%20/ and friends: two dots then more dots or spaces.
        "nemesiis_multidot": rf"^[^?]*{_SEP}{_DOT}{{2}}(?:\.|%2e|%20| )+{_SEP}",
        # /(X(A))/, /(S(...))/: cookieless-session tokens. Remove this one if
        # the site ever turns cookieless sessions on.
        "nemesiis_cookieless": r"^[^?]*/\([safx]\([^)/]*\)\)",
        # A path ending in /.. right before the query (or the end).
        "nemesiis_dotdot_end": rf"^[^?]*{_SEP}{_DOT}{{2}}(?:\?|$)",
        "nemesiis_winsxs": r"^[^?]*winsxs",
        # 8.3 short names: WEB~1.CON, ADMINI~1.
        "iis_short_name": r"^[^?]*~[0-9]",
    }.items()
}


def iis_cve_hit(entry: LogEntry) -> str | None:
    """Name of the first family the request matches, or ``None``.

    Checks the raw target and the decoded path, so an entry built without a
    log line (``raw=""``) is still checked.
    """
    texts = [raw_request_target(entry.raw) or "",
             f"{entry.path}?{entry.query}" if entry.query else entry.path]
    for name, rx in IIS_CVE_PATTERNS.items():
        if any(t and rx.search(t) for t in texts):
            return name
    return None
