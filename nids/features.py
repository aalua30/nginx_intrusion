"""Turn parsed log entries into a numeric feature matrix.

Two families of features:

* **Per-request** — properties of a single request (path shape, signature hits,
  status, user-agent, method).
* **Per-IP rolling window** — behavioural context computed over the requests
  from the same IP within ``rate_window_seconds`` (burst rate, error rates,
  path diversity). These give the Random Forest temporal context and feed the
  time-series rate detector.

The column order is fixed by :data:`FEATURE_NAMES` so a persisted model always
receives its features in the order it was trained on.
"""

from __future__ import annotations

from collections import Counter
from typing import Sequence

import numpy as np
import pandas as pd

from . import signatures as sig
from .config import CONFIG
from .parser import LogEntry

# Fixed, ordered list of feature columns.
FEATURE_NAMES: list[str] = [
    # per-request
    "path_len",
    "n_segments",
    "query_len",
    "suspicious_chars",
    "has_sqli",
    "has_xss",
    "has_traversal",
    "has_rce",
    "sensitive_path",
    "is_scanner_ua",
    "is_empty_ua",
    "is_php_probe",
    "is_foreign_ext",
    "is_static_asset",
    "has_referer",
    "ua_len",
    "bytes",
    "status_4xx",
    "status_5xx",
    "hour",
    "method_get",
    "method_post",
    "method_head",
    "method_other",
    # per-IP rolling window
    "reqs_in_window",
    "distinct_paths_window",
    "frac_4xx_window",
    "frac_5xx_window",
    "mean_interarrival",
    # per-IP recon window (long horizon)
    "reqs_in_recon",
    "distinct_4xx_paths_recon",
    "distinct_ext_recon",
]


def _per_request_row(e: LogEntry, site_extensions: Sequence[str]) -> dict[str, float]:
    text = f"{e.path}?{e.query}" if e.query else e.path
    hits = sig.signature_hits(text)
    method = e.method.upper()
    return {
        "path_len": len(e.path),
        "n_segments": e.path.count("/"),
        "query_len": len(e.query),
        "suspicious_chars": sig.suspicious_char_count(text),
        "has_sqli": hits["sqli"],
        "has_xss": hits["xss"],
        "has_traversal": hits["traversal"],
        "has_rce": hits["rce"],
        "sensitive_path": int(sig.is_sensitive_path(e.path)),
        "is_scanner_ua": int(sig.is_scanner_ua(e.user_agent)),
        "is_empty_ua": int(sig.is_empty_ua(e.user_agent)),
        "is_php_probe": int(sig.is_php_probe(e.path)),
        "is_foreign_ext": int(sig.is_foreign_ext(e.path, site_extensions)),
        "is_static_asset": int(sig.is_static_asset(e.path)),
        "has_referer": int(sig.has_referer(e.referer)),
        "ua_len": len(e.user_agent or ""),
        "bytes": e.bytes,
        "status_4xx": int(400 <= e.status < 500),
        "status_5xx": int(500 <= e.status < 600),
        "hour": e.ts.hour,
        "method_get": int(method == "GET"),
        "method_post": int(method == "POST"),
        "method_head": int(method == "HEAD"),
        "method_other": int(method not in {"GET", "POST", "HEAD"}),
    }


def _window_features(df: pd.DataFrame, window_seconds: int) -> pd.DataFrame:
    """Add per-IP rolling-window columns.

    For each request, look back ``window_seconds`` over prior requests from the
    same IP (inclusive of the current one) and summarise the burst.
    """
    n = len(df)
    reqs = np.ones(n)
    distinct = np.ones(n)
    # copy=True: pandas copy-on-write may hand back a read-only view otherwise,
    # and the window loop below writes into these arrays.
    frac4 = df["status_4xx"].to_numpy(dtype=float, copy=True)
    frac5 = df["status_5xx"].to_numpy(dtype=float, copy=True)
    interarrival = np.zeros(n)

    epoch = df["_epoch"].to_numpy()
    is4 = df["status_4xx"].to_numpy()
    is5 = df["status_5xx"].to_numpy()

    for _, idx in df.groupby("_ip").groups.items():
        rows = list(idx)  # already time-sorted (stable sort below)
        start = 0
        prev_ts = None
        gaps: list[float] = []
        for pos, ri in enumerate(rows):
            t = epoch[ri]
            # advance the window start pointer
            while epoch[rows[start]] < t - window_seconds:
                start += 1
            window = rows[start : pos + 1]
            cnt = len(window)
            reqs[ri] = cnt
            distinct[ri] = len({df.at[w, "_path"] for w in window})
            frac4[ri] = sum(is4[w] for w in window) / cnt
            frac5[ri] = sum(is5[w] for w in window) / cnt
            if prev_ts is not None:
                gaps.append(t - prev_ts)
            interarrival[ri] = float(np.mean(gaps)) if gaps else 0.0
            prev_ts = t

    out = df.copy()
    out["reqs_in_window"] = reqs
    out["distinct_paths_window"] = distinct
    out["frac_4xx_window"] = frac4
    out["frac_5xx_window"] = frac5
    out["mean_interarrival"] = interarrival
    return out


def _recon_features(df: pd.DataFrame, window_seconds: int) -> pd.DataFrame:
    """Add per-IP long-horizon (default 1h) scanning columns.

    Unlike :func:`_window_features`, which rebuilds a ``set`` per row, this
    maintains running ``Counter`` s and evicts as the window start advances.
    That difference matters: at 10 seconds a per-row rebuild is cheap, but at
    3600 seconds a busy IP's window holds thousands of requests and the
    rebuild would make training quadratic in the log size.

    ``distinct_4xx_paths_recon`` deliberately counts distinct *failed* paths
    rather than a 4xx *fraction*. In the production scan every probe was
    answered twice -- a 301 http->https redirect and then a 404 -- which pinned
    the 4xx fraction at 0.494 against a 0.5 threshold. The count of distinct
    failing paths is immune to that dilution.
    """
    n = len(df)
    reqs = np.ones(n)
    distinct_4xx = np.zeros(n)
    distinct_ext = np.zeros(n)

    epoch = df["_epoch"].to_numpy()
    is4 = df["status_4xx"].to_numpy()
    paths = df["_path"].tolist()
    exts = df["_ext"].tolist()

    for _, idx in df.groupby("_ip").groups.items():
        rows = list(idx)  # time-sorted by the caller
        start = 0
        path_4xx: Counter = Counter()
        ext_seen: Counter = Counter()
        for pos, ri in enumerate(rows):
            t = epoch[ri]
            # Evict everything that fell out of the window before adding the
            # current row, so the counters describe exactly rows[start:pos+1].
            while epoch[rows[start]] < t - window_seconds:
                old = rows[start]
                if is4[old]:
                    _decrement(path_4xx, paths[old])
                if exts[old]:
                    _decrement(ext_seen, exts[old])
                start += 1
            if is4[ri]:
                path_4xx[paths[ri]] += 1
            if exts[ri]:
                ext_seen[exts[ri]] += 1

            reqs[ri] = pos - start + 1
            distinct_4xx[ri] = len(path_4xx)
            distinct_ext[ri] = len(ext_seen)

    out = df.copy()
    out["reqs_in_recon"] = reqs
    out["distinct_4xx_paths_recon"] = distinct_4xx
    out["distinct_ext_recon"] = distinct_ext
    return out


def _decrement(counter: Counter, key: str) -> None:
    """Drop one occurrence, removing the key entirely at zero so ``len()``
    stays an accurate distinct-count."""
    remaining = counter[key] - 1
    if remaining > 0:
        counter[key] = remaining
    else:
        del counter[key]


def build_features(
    entries: Sequence[LogEntry],
    window_seconds: int | None = None,
    site_extensions: Sequence[str] | None = None,
    recon_window_seconds: int | None = None,
) -> pd.DataFrame:
    """Build the ordered feature matrix for a sequence of log entries.

    Returns a DataFrame whose columns are exactly :data:`FEATURE_NAMES`, indexed
    positionally to match ``entries``.
    """
    window_seconds = window_seconds or CONFIG.rate_window_seconds
    recon_window_seconds = recon_window_seconds or CONFIG.recon_window_seconds
    if site_extensions is None:
        site_extensions = CONFIG.site_extensions
    if not entries:
        return pd.DataFrame(columns=FEATURE_NAMES)

    rows = [_per_request_row(e, site_extensions) for e in entries]
    df = pd.DataFrame(rows)
    df["_ip"] = [e.ip for e in entries]
    df["_path"] = [e.path for e in entries]
    df["_ext"] = [sig.path_extension(e.path) for e in entries]
    df["_epoch"] = [e.ts.timestamp() for e in entries]

    # Stable time sort so window pointers move forward; keep original order back.
    df["_orig"] = np.arange(len(df))
    df = df.sort_values("_epoch", kind="stable").reset_index(drop=True)
    df = _window_features(df, window_seconds)
    df = _recon_features(df, recon_window_seconds)
    df = df.sort_values("_orig", kind="stable").reset_index(drop=True)

    return df[FEATURE_NAMES].astype(float)
