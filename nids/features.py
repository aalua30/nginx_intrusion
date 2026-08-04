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
]


def _per_request_row(e: LogEntry) -> dict[str, float]:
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


def build_features(
    entries: Sequence[LogEntry], window_seconds: int | None = None
) -> pd.DataFrame:
    """Build the ordered feature matrix for a sequence of log entries.

    Returns a DataFrame whose columns are exactly :data:`FEATURE_NAMES`, indexed
    positionally to match ``entries``.
    """
    window_seconds = window_seconds or CONFIG.rate_window_seconds
    if not entries:
        return pd.DataFrame(columns=FEATURE_NAMES)

    rows = [_per_request_row(e) for e in entries]
    df = pd.DataFrame(rows)
    df["_ip"] = [e.ip for e in entries]
    df["_path"] = [e.path for e in entries]
    df["_epoch"] = [e.ts.timestamp() for e in entries]

    # Stable time sort so window pointers move forward; keep original order back.
    df["_orig"] = np.arange(len(df))
    df = df.sort_values("_epoch", kind="stable").reset_index(drop=True)
    df = _window_features(df, window_seconds)
    df = df.sort_values("_orig", kind="stable").reset_index(drop=True)

    return df[FEATURE_NAMES].astype(float)
