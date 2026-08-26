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
from collections import deque
from dataclasses import dataclass, field
from typing import Sequence

from . import signatures as sig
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


DEFAULT_MAX_SESSION_ENTRIES = 1000


@dataclass
class LiveSession:
    """An open (still-growing) session for one IP in the live tailer."""

    ip: str
    start_iso: str          # identifies the session row in behavior_sessions
    start_ts: float
    last_ts: float
    entry_page: str         # kept separately: `entries` may be capped
    total_requests: int
    entries: deque


class LiveSessionTracker:
    """Track the open session per IP while tailing a log.

    :func:`sessionize` needs the whole log up front, which the tailer never
    has: it sees one request at a time and a session only ends when the IP
    goes quiet. This keeps each IP's open session in memory, rolls it over
    once the idle gap is exceeded, and bounds memory two ways — the retained
    entries per session are capped, and sessions idle past the gap are pruned.
    """

    _PRUNE_EVERY = 500  # updates between sweeps for closed sessions

    def __init__(
        self, gap_seconds: int, max_entries: int = DEFAULT_MAX_SESSION_ENTRIES
    ):
        self.gap_seconds = gap_seconds
        self.max_entries = max_entries
        self._sessions: dict[str, LiveSession] = {}
        self._since_prune = 0

    def update(self, entry: LogEntry) -> LiveSession:
        """Add ``entry`` to its IP's session and return that session."""
        t = entry.ts.timestamp()
        sess = self._sessions.get(entry.ip)
        if sess is None or (t - sess.last_ts) > self.gap_seconds:
            sess = LiveSession(
                ip=entry.ip, start_iso=entry.ts.isoformat(), start_ts=t, last_ts=t,
                entry_page=entry.path, total_requests=0,
                entries=deque(maxlen=self.max_entries),
            )
            self._sessions[entry.ip] = sess
        sess.last_ts = t
        sess.total_requests += 1
        sess.entries.append(entry)
        self._maybe_prune(t)
        return sess

    def _maybe_prune(self, now: float) -> None:
        """Drop sessions that have been idle longer than the gap (closed)."""
        self._since_prune += 1
        if self._since_prune < self._PRUNE_EVERY:
            return
        self._since_prune = 0
        cutoff = now - self.gap_seconds
        stale = [ip for ip, s in self._sessions.items() if s.last_ts < cutoff]
        for ip in stale:
            del self._sessions[ip]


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


# --- Recon vectors (per-IP scanning shape) ---------------------------------
#
# Separate from `session_features` above, which serves the observe-only
# behavioral model. These describe *scanning* shape specifically and feed the
# IP-level DBSCAN detector, which does affect verdicts (as a corroborating
# signal). Keeping the two vectors apart means tuning one cannot silently move
# the other.
RECON_FEATURE_NAMES: list[str] = [
    "n_requests",
    "n_distinct_paths",
    "n_distinct_4xx_paths",
    "n_distinct_exts",
    "unique_path_ratio",
    "frac_4xx",
    "frac_empty_ua",
    "frac_no_referer",
    "frac_php_probe",
    "frac_foreign_looking",
    "span_seconds",
    "req_rate",
    "mean_interarrival",
    "std_interarrival",
]


def recon_features(session: Sequence[LogEntry]) -> dict[str, float]:
    """Summarise one per-IP session as the numeric vector DBSCAN clusters on.

    Every value is a plain ``float`` so the frame feeds ``StandardScaler``
    directly. An empty session yields an all-zero vector rather than raising,
    and single-request sessions (zero duration) never divide by zero.
    """
    if not session:
        return {name: 0.0 for name in RECON_FEATURE_NAMES}

    n = len(session)
    times = sorted(e.ts.timestamp() for e in session)
    span = times[-1] - times[0]
    gaps = [b - a for a, b in zip(times, times[1:])]

    paths = [e.path for e in session]
    failed = [e for e in session if 400 <= e.status < 500]
    exts = {sig.path_extension(e.path) for e in session}
    exts.discard("")

    return {
        "n_requests": float(n),
        "n_distinct_paths": float(len(set(paths))),
        "n_distinct_4xx_paths": float(len({e.path for e in failed})),
        "n_distinct_exts": float(len(exts)),
        "unique_path_ratio": len(set(paths)) / n,
        "frac_4xx": len(failed) / n,
        "frac_empty_ua": sum(sig.is_empty_ua(e.user_agent) for e in session) / n,
        "frac_no_referer": sum(not sig.has_referer(e.referer) for e in session) / n,
        "frac_php_probe": sum(sig.is_php_probe(e.path) for e in session) / n,
        # Deployment-independent stand-in for is_foreign_ext: a session whose
        # requests carry many *different* extensions is fingerprinting the
        # stack. Used here instead of the learned set so the recon vector does
        # not change meaning when the site's extension set is relearned.
        "frac_foreign_looking": len(exts) / n,
        "span_seconds": float(span),
        # Requests per minute; a zero-duration session is reported as its own
        # request count rather than infinity.
        "req_rate": (n / (span / 60.0)) if span > 0 else float(n),
        "mean_interarrival": (sum(gaps) / len(gaps)) if gaps else 0.0,
        "std_interarrival": statistics.pstdev(gaps) if len(gaps) > 1 else 0.0,
    }
