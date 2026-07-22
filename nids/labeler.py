"""Rule-based auto-labeling.

The Random Forest is supervised, so it needs labels. Rather than depend on an
external labelled dataset, we derive labels from strong, human-auditable signals
already present in the logs. A request is labelled malicious (1) when it carries
an attack signature, targets a sensitive path, comes from a known scanner
user-agent, or belongs to an error-burst (scanning) from a single IP.

Labels are computed from the feature matrix so "what we label" and "what the
model sees" come from the same source of truth.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .config import CONFIG

# Feature columns that, if set, mean the request is a signature/target hit.
_SIGNATURE_COLS = [
    "has_sqli",
    "has_xss",
    "has_traversal",
    "has_rce",
    "sensitive_path",
    "is_scanner_ua",
]


def auto_label(features: pd.DataFrame, rate_min_count: int | None = None) -> np.ndarray:
    """Return a 0/1 label array (one per row of ``features``).

    Malicious (1) if ANY of:
      * a signature/sensitive-path/scanner-UA feature is set, OR
      * the request is part of an error-burst: many requests in the window from
        one IP with a high 4xx fraction (typical of path/vuln scanning).
    """
    if len(features) == 0:
        return np.zeros(0, dtype=int)

    rate_min_count = rate_min_count or CONFIG.rate_min_count

    signature_hit = features[_SIGNATURE_COLS].max(axis=1).to_numpy() > 0

    error_burst = (
        (features["reqs_in_window"].to_numpy() >= rate_min_count)
        & (features["frac_4xx_window"].to_numpy() >= 0.7)
    )

    return (signature_hit | error_burst).astype(int)
