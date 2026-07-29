"""Reconstruct per-IP sessions and summarise navigation behavior.

The combined log has no session cookie, so a "session" is a run of requests
from one IP with no idle gap longer than ``session_gap_seconds``. From each
session we derive a numeric behavioral vector — how many pages, in what order,
how they transition, whether a login page was visited first — that feeds the
behavioral anomaly model (:mod:`nids.behavior`).
"""

from __future__ import annotations

import re
import statistics
from typing import Sequence

from .geoip import PRIVATE, UNKNOWN, GeoIP
from .parser import LogEntry

# A path segment that is purely numeric is an id; template it to N so distinct
# ids collapse to one page. App tokens like "gas2026" are alphanumeric and stay.
_NUM_SEG = re.compile(r"/\d+(?=/|$)")

# A login/authentication page. "Acceso" is the Spanish login page in these apps.
_LOGIN_RE = re.compile(r"(acceso|login|logon|signin|sign-in|auth)", re.IGNORECASE)


def page_template(path: str) -> str:
    """Normalise a path to a low-cardinality page template."""
    p = (path or "/").lower()
    return _NUM_SEG.sub("/N", p)


def is_login_page(path: str) -> bool:
    return bool(_LOGIN_RE.search(path or ""))


def _app_of(path: str) -> str:
    """First path segment — treated as the application the request belongs to."""
    parts = (path or "/").strip("/").split("/")
    return parts[0] if parts and parts[0] else "/"


def sessionize(
    entries: Sequence[LogEntry], gap_seconds: int
) -> list[list[LogEntry]]:
    """Group entries into per-IP, time-ordered sessions split on idle gaps."""
    by_ip: dict[str, list[LogEntry]] = {}
    for e in entries:
        by_ip.setdefault(e.ip, []).append(e)

    sessions: list[list[LogEntry]] = []
    for ip_entries in by_ip.values():
        ip_entries.sort(key=lambda e: e.ts.timestamp())
        current: list[LogEntry] = []
        prev_ts = None
        for e in ip_entries:
            t = e.ts.timestamp()
            if prev_ts is not None and (t - prev_ts) > gap_seconds:
                sessions.append(current)
                current = []
            current.append(e)
            prev_ts = t
        if current:
            sessions.append(current)
    return sessions


def session_features(
    session: Sequence[LogEntry], geoip: GeoIP, home_country: str
) -> dict[str, float]:
    """Compute the behavioral feature vector for one session.

    ``pages`` (the templated path sequence) is also returned so the caller can
    feed it to the Markov surprise model without re-deriving it.
    """
    n = len(session)
    pages = [page_template(e.path) for e in session]
    logins = [is_login_page(e.path) for e in session]
    apps = {_app_of(e.path) for e in session}
    statuses = [e.status for e in session]
    times = [e.ts.timestamp() for e in session]

    gaps = [b - a for a, b in zip(times, times[1:])]
    duration = (times[-1] - times[0]) if n > 1 else 0.0

    visited_login = int(any(logins))
    entry_is_login = int(logins[0]) if logins else 0
    # A login page appears at or before the first non-login page.
    first_login = next((i for i, x in enumerate(logins) if x), None)
    first_protected = next((i for i, x in enumerate(logins) if not x), None)
    if first_protected is None:                       # only login pages
        login_before_protected = 1
    elif first_login is not None and first_login <= first_protected:
        login_before_protected = 1
    else:
        login_before_protected = 0

    country = geoip.country(session[0].ip)
    is_private = int(country == PRIVATE)
    is_foreign = int(country not in (PRIVATE, UNKNOWN) and country != home_country)

    n_4xx = sum(1 for s in statuses if 400 <= s < 500)
    n_5xx = sum(1 for s in statuses if 500 <= s < 600)

    feats = {
        "n_requests": float(n),
        "n_distinct_pages": float(len(set(pages))),
        "n_distinct_apps": float(len(apps)),
        "duration_s": float(duration),
        "req_rate": float(n / (duration / 60.0)) if duration > 0 else float(n),
        "unique_page_ratio": float(len(set(pages)) / n) if n else 0.0,
        "entry_is_login": float(entry_is_login),
        "visited_login": float(visited_login),
        "login_before_protected": float(login_before_protected),
        "frac_4xx": float(n_4xx / n) if n else 0.0,
        "frac_5xx": float(n_5xx / n) if n else 0.0,
        "distinct_status": float(len(set(statuses))),
        "mean_interarrival": float(statistics.fmean(gaps)) if gaps else 0.0,
        "std_interarrival": float(statistics.pstdev(gaps)) if len(gaps) > 1 else 0.0,
        "is_private_ip": float(is_private),
        "is_foreign": float(is_foreign),
    }
    # Attach for the caller (not part of the numeric model vector).
    feats["_pages"] = pages  # type: ignore[assignment]
    feats["_country"] = country  # type: ignore[assignment]
    return feats
