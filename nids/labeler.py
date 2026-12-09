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


# Signatures unambiguous enough to act on without the classifier having been
# trained on them. Each fires on ZERO of the 19,103 requests in the reference
# clean log, while covering the recorded production scan from its first request.
_HARD_SIGNATURE_COLS = [
    "has_sqli",
    "has_xss",
    "has_traversal",
    "has_rce",
    "is_php_probe",
]


def high_confidence_probe(features: pd.DataFrame) -> np.ndarray:
    """Requests that may be blocked on the signature alone.

    Distinct from :func:`auto_label`, which decides what the Random Forest
    *trains* on and can afford to be broad. This decides what gets blocked
    without any model agreeing, so it must be far narrower.

    The gap it closes: routing every signal through the RF means an attack
    class the model was never trained on is never blocked. On the real incident
    the PHP signature was present from request #1, but with the RF trained on
    clean traffic nothing acted on it until the rate detector fired at #40.

    Deliberately excluded, each for a measured reason:

    * ``is_scanner_ua`` -- 44 clean requests carry one (internal
      python-requests / curl tooling).
    * ``sensitive_path`` -- its ``/config.`` pattern matches the site's own
      ``Config.aspx`` pages (5 clean requests).
    * ``is_foreign_ext`` on its own -- only as trustworthy as the learned
      extension set is complete.
    """
    if len(features) == 0:
        return np.zeros(0, dtype=bool)

    hard = features[_HARD_SIGNATURE_COLS].max(axis=1).to_numpy() > 0

    # No legitimate client omits a User-Agent. Gated on a failure (a UA-less
    # client getting 200s is a health-checker) and on the request not being a
    # browser-fetched asset (/favicon.ico is fetched automatically and 404s).
    anonymous_probe = (
        (features["is_empty_ua"].to_numpy() > 0)
        & (features["status_4xx"].to_numpy() > 0)
        & ~(features["is_static_asset"].to_numpy() > 0)
    )
    return hard | anonymous_probe


def auto_label(
    features: pd.DataFrame,
    rate_min_count: int | None = None,
    recon_min_paths: int | None = None,
    benign_mask: np.ndarray | None = None,
) -> np.ndarray:
    """Return a 0/1 label array (one per row of ``features``).

    Malicious (1) if ANY of:
      * a signature/sensitive-path/scanner-UA feature is set, OR
      * the request is part of an error-burst: many requests in the window from
        one IP with a high 4xx fraction (typical of path/vuln scanning), OR
      * it *failed* and carried no User-Agent at all, OR
      * it *failed* and asked for a file type this site does not serve, OR
      * it belongs to a path-walk: many distinct failing paths from one IP
        within the recon window.

    The last three rules are all gated on a 4xx because that is what makes them
    self-correcting. A UA-less client or an unfamiliar extension that gets a
    *200* is telling us our assumptions are wrong (a health-checker, a section
    of the site the training log never covered) -- not that it is an attacker.

    ``benign_mask`` (bool per row) marks rows an operator declared benign via an
    accepted label exception; they are forced to 0 (``labels & ~benign_mask``).
    """
    if len(features) == 0:
        return np.zeros(0, dtype=int)

    rate_min_count = rate_min_count or CONFIG.rate_min_count
    recon_min_paths = recon_min_paths or CONFIG.recon_min_paths

    signature_hit = features[_SIGNATURE_COLS].max(axis=1).to_numpy() > 0

    error_burst = (
        (features["reqs_in_window"].to_numpy() >= rate_min_count)
        & (features["frac_4xx_window"].to_numpy() >= 0.7)
    )

    failed = features["status_4xx"].to_numpy() > 0
    anonymous_probe = failed & (features["is_empty_ua"].to_numpy() > 0)

    # A browser-fetched asset that 404s is routine noise, not a technology
    # probe. This exemption is not optional: the site serves no favicon, so
    # `ico` never appears on a 2xx response and never enters the learned
    # extension set -- without it, every browser's automatic /favicon.ico fetch
    # is labelled an attack (106 of 108 such labels on real traffic).
    is_asset = features["is_static_asset"].to_numpy() > 0
    foreign_tech_probe = (
        failed & (features["is_foreign_ext"].to_numpy() > 0) & ~is_asset
    )

    # Long-horizon path walking. Counted in distinct *failing* paths rather than
    # a 4xx fraction: the production scan's http->https 301 redirects held that
    # fraction at 0.494 against a 0.5 threshold, which is far too fragile.
    path_walk = features["distinct_4xx_paths_recon"].to_numpy() >= recon_min_paths

    labels = (
        signature_hit | error_burst | anonymous_probe | foreign_tech_probe | path_walk
    )
    if benign_mask is not None:
        labels = labels & ~np.asarray(benign_mask, dtype=bool)
    return labels.astype(int)
