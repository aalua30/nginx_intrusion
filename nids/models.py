"""The three detectors: Random Forest, Isolation Forest, per-IP rate anomaly.

* :class:`Models` bundles the two scikit-learn estimators and the ordered
  feature names they were trained on, and is persisted with joblib.
* :func:`train_models` builds features, auto-labels, fits both estimators and
  reports metrics.
* :class:`RateDetector` is the time-series component. It keeps a per-IP baseline
  (Welford online mean/variance) of the rolling request-count and flags a burst
  when the current count is both large and a statistical outlier (high z-score).
  The same math runs in batch (:meth:`score_series`) and streaming
  (:meth:`update_and_score`) so training and live detection agree.
"""

from __future__ import annotations

import logging
import math
from collections import Counter
from dataclasses import dataclass
from typing import Sequence

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support
from sklearn.model_selection import train_test_split

from . import signatures as sig
from .config import CONFIG, Config
from .dbscan import DBScanDetector, fit_dbscan
from .features import FEATURE_NAMES, build_features
from .labeler import auto_label
from .learned_rules import MAX_MATCH_CHARS, compile_re2, field_text
from .model_version import SKLEARN_VERSION, load_checked
from .parser import LogEntry
from .sessions import RECON_FEATURE_NAMES, recon_features, sessionize
from .store import Store

log = logging.getLogger(__name__)


def learn_site_extensions(
    entries: Sequence[LogEntry], config: Config | None = None
) -> tuple[str, ...]:
    """Learn which file extensions this deployment legitimately serves.

    Counts only **2xx** responses. Anything else would be self-defeating: in
    real production data nginx answered every PHP probe with a 301 redirect
    (http->https) before the 404, so learning from ``status < 400`` would have
    admitted ``php`` to the site's own extension set -- disabling the very
    feature meant to catch the scan.

    An extension needs ``site_ext_min_count`` successful requests to count, so
    a single stray 200 cannot admit one. An explicit ``config.site_extensions``
    overrides learning entirely, so a poisoned training log cannot teach the
    system that a foreign technology is normal.
    """
    config = config or CONFIG
    if config.site_extensions:
        return tuple(config.site_extensions)

    counts: Counter = Counter()
    for e in entries:
        if not 200 <= e.status < 300:
            continue
        ext = sig.path_extension(e.path)
        if ext:
            counts[ext] += 1
    return tuple(
        sorted(x for x, c in counts.items() if c >= config.site_ext_min_count)
    )


@dataclass
class Models:
    rf: RandomForestClassifier
    iso: IsolationForest
    feature_names: list[str]
    # Added after the initial release. Accessed via `getattr(..., None)` at the
    # call sites so a bundle pickled before they existed still loads and runs
    # (degraded: the DBSCAN signal simply never fires until a retrain).
    dbscan_request: DBScanDetector | None = None
    dbscan_ip: DBScanDetector | None = None
    site_extensions: tuple[str, ...] = ()

    def rf_scores(self, X: pd.DataFrame) -> np.ndarray:
        """Attack probability in [0, 1] per row."""
        X = X[self.feature_names]
        # Column index of the positive (attack) class.
        classes = list(self.rf.classes_)
        if 1 not in classes:
            return np.zeros(len(X))
        return self.rf.predict_proba(X)[:, classes.index(1)]

    def iso_scores(self, X: pd.DataFrame) -> np.ndarray:
        """Anomaly score in [0, 1] per row (higher = more anomalous)."""
        X = X[self.feature_names]
        # decision_function: higher = more normal. Flip and squash to [0,1].
        raw = self.iso.decision_function(X)
        return 1.0 / (1.0 + np.exp(raw * 4.0))

    def save(self, path: str) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path: str) -> "Models":
        """Load a bundle for scoring, with each forest set to one job.

        The forests are trained with ``n_jobs=-1``, and that setting is
        pickled with them. Scoring with it made joblib start a thread pool on
        every predict call, and Python's ThreadPool creates a real
        multiprocessing lock: on Linux under Python 3.14, a named semaphore
        in /dev/shm, created and removed for each request `watch` scored.
        When those entries were removed from outside the process, the
        cleanup printed ``FileNotFoundError`` tracebacks from
        ``multiprocessing/synchronize.py`` to the console. One request at a
        time gains nothing from a pool anyway (see behavior.py, which scores
        with one job for the same reason).

        ``trained_sklearn_version`` is set to the scikit-learn version that
        saved the file (see model_version.py); callers warn when it differs.
        """
        models, trained = load_checked(path)
        models.trained_sklearn_version = trained
        for forest in (models.rf, models.iso):
            if hasattr(forest, "n_jobs"):
                forest.n_jobs = 1
        return models


def _label_exception_mask(
    entries: Sequence[LogEntry], store: Store | None
) -> tuple[np.ndarray | None, dict | None]:
    """Boolean mask of rows matched by an accepted label exception (RE2, the
    same engine and truncation as the proposal gate). A pattern that does not
    compile is skipped with a warning."""
    if store is None:
        return None, None
    rows = store.label_exceptions()
    if not rows:
        return None, None
    mask = np.zeros(len(entries), dtype=bool)
    for row in rows:
        try:
            rx = compile_re2(row["pattern"])
        except Exception as exc:  # noqa: BLE001 - a bad exception must not stop training
            log.warning("label exception %s skipped: pattern %r does not compile: %s",
                        row["id"], row["pattern"], exc)
            continue
        for i, e in enumerate(entries):
            if not mask[i] and rx.search(field_text(e, row["field"])[:MAX_MATCH_CHARS]):
                mask[i] = True
    return mask, {"rules": len(rows), "rows_relabelled": 0}


def train_models(
    entries: Sequence[LogEntry], config: Config | None = None, store: Store | None = None
) -> tuple[Models, dict]:
    """Fit the RF + Isolation Forest on the given entries; return metrics."""
    config = config or CONFIG
    # Learn the site's own extension set BEFORE building features: is_foreign_ext
    # is computed against it, so the order matters.
    site_extensions = learn_site_extensions(entries, config)
    X = build_features(entries, site_extensions=site_extensions)
    benign_mask, le_metrics = _label_exception_mask(entries, store)
    y = auto_label(X, benign_mask=benign_mask)
    if le_metrics is not None:
        # Rows the heuristics would have labelled malicious but an operator
        # exception turned benign.
        le_metrics["rows_relabelled"] = int((auto_label(X) & benign_mask).sum())

    metrics: dict = {
        "n_samples": int(len(X)),
        "n_attacks": int(y.sum()),
        "site_extensions": list(site_extensions),
        "sklearn_version": SKLEARN_VERSION,
    }
    if le_metrics is not None:
        metrics["label_exceptions"] = le_metrics

    rf = RandomForestClassifier(
        n_estimators=200, max_depth=None, class_weight="balanced",
        random_state=42, n_jobs=-1,
    )

    # Need at least two classes to train / evaluate the classifier.
    if len(np.unique(y)) < 2:
        rf.fit(X, y)
        metrics["rf"] = {"note": "single-class training data; RF is degenerate"}
    else:
        stratify = y if np.bincount(y).min() >= 2 else None
        X_tr, X_te, y_tr, y_te = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=stratify
        )
        rf.fit(X_tr, y_tr)
        pred = rf.predict(X_te)
        p, r, f, _ = precision_recall_fscore_support(
            y_te, pred, average="binary", zero_division=0
        )
        metrics["rf"] = {
            "precision": round(float(p), 4),
            "recall": round(float(r), 4),
            "f1": round(float(f), 4),
            "test_size": int(len(y_te)),
        }
        rf.fit(X, y)  # refit on all data for deployment

    iso = IsolationForest(
        n_estimators=200, contamination=config.iso_contamination,
        random_state=42, n_jobs=-1,
    )
    iso.fit(X)
    metrics["iso"] = {"contamination": config.iso_contamination}

    # Two DBSCAN views. The per-request one sees request shape; the per-IP one
    # sees session shape, which is the only level at which a path-walking scan
    # is visible at all. Both go inert on degenerate data rather than raising.
    dbscan_request = fit_dbscan(X, FEATURE_NAMES, config)
    sessions = sessionize(entries, config.session_gap_seconds)
    recon_X = pd.DataFrame(
        [recon_features(s) for s in sessions], columns=RECON_FEATURE_NAMES
    )
    dbscan_ip = fit_dbscan(recon_X, RECON_FEATURE_NAMES, config)
    metrics["dbscan"] = {
        "request": {
            "enabled": dbscan_request.enabled,
            "eps": round(dbscan_request.eps, 4),
            "core_samples": int(len(dbscan_request.core_samples)),
        },
        "ip": {
            "enabled": dbscan_ip.enabled,
            "eps": round(dbscan_ip.eps, 4),
            "core_samples": int(len(dbscan_ip.core_samples)),
            "n_sessions": int(len(sessions)),
        },
    }

    models = Models(
        rf=rf, iso=iso, feature_names=FEATURE_NAMES,
        dbscan_request=dbscan_request, dbscan_ip=dbscan_ip,
        site_extensions=site_extensions,
    )

    if store is not None:
        path = str(config.model_dir / "models.joblib")
        models.save(path)
        store.register_model("bundle", path, metrics, FEATURE_NAMES)

    return models, metrics


def missing_features(models: Models | None) -> list[str]:
    """Feature columns this bundle was NOT trained on.

    A bundle predating a feature keeps working -- ``rf_scores`` selects only the
    columns it knows -- but it silently ignores the new signals. Callers use
    this to tell the operator to retrain instead of quietly under-detecting.
    """
    known = set(getattr(models, "feature_names", None) or [])
    if not known:
        return []
    return [name for name in FEATURE_NAMES if name not in known]


def load_models(store: Store, config: Config | None = None) -> Models | None:
    config = config or CONFIG
    row = store.latest_model("bundle")
    if row is None:
        return None
    try:
        return Models.load(row["path"])
    except (OSError, KeyError):
        return None


class RateDetector:
    """Per-IP time-series anomaly detector over rolling request counts."""

    def __init__(self, config: Config | None = None):
        self.config = config or CONFIG

    @staticmethod
    def _z(value: float, mean: float, m2: float, count: int) -> float:
        if count < 2:
            return 0.0
        var = m2 / (count - 1)
        std = math.sqrt(var) if var > 0 else 0.0
        if std == 0:
            return 0.0
        return (value - mean) / std

    def score_series(
        self, ips: Sequence[str], counts: Sequence[float], frac4xx: Sequence[float]
    ) -> np.ndarray:
        """Batch: score each request's window against that IP's own history."""
        state: dict[str, list[float]] = {}  # ip -> [count, mean, m2]
        out = np.zeros(len(counts))
        for i, (ip, c) in enumerate(zip(ips, counts)):
            st = state.setdefault(ip, [0.0, 0.0, 0.0])
            n, mean, m2 = st
            z = self._z(c, mean, m2, int(n))
            # Update Welford AFTER scoring so the point is compared to its past.
            n += 1
            delta = c - mean
            mean += delta / n
            m2 += delta * (c - mean)
            state[ip] = [n, mean, m2]
            out[i] = self._normalize(c, z, float(frac4xx[i]))
        return out

    def update_and_score(self, store: Store, ip: str, count: float, frac4xx: float) -> float:
        """Streaming: score one request and persist the updated baseline."""
        row = store.get_rate_state(ip)
        n = row["count"] if row else 0
        mean = row["mean"] if row else 0.0
        m2 = row["m2"] if row else 0.0
        z = self._z(count, mean, m2, int(n))
        n += 1
        delta = count - mean
        mean += delta / n
        m2 += delta * (count - mean)
        store.save_rate_state(ip, int(n), mean, m2, last_ts=0.0)
        return self._normalize(count, z, frac4xx)

    def _normalize(self, count: float, z: float, frac4xx: float) -> float:
        """Combine statistical surprise and error-flood size into a [0,1] score.

        A request scores as anomalous when either:

        * **Per-IP surprise** — the window count is a strong outlier vs the IP's
          own recent history (``z >= rate_z_threshold``); or
        * **Error flood** — a burst (>= ``rate_min_count`` in the window) that is
          mostly 4xx (>= ``rate_err_frac``). A flood of *errors* from one IP is
          scanning/brute-forcing; a flood of 200s is just normal page loading,
          so gating on the error fraction avoids false positives on busy clients.

        Counts below ``rate_min_count`` always score 0 so a couple of requests
        from a fresh IP can never trigger a block.
        """
        if count < self.config.rate_min_count:
            return 0.0
        z_component = z / self.config.rate_z_threshold
        error_flood = (
            count / (2.0 * self.config.rate_min_count)
            if frac4xx >= self.config.rate_err_frac
            else 0.0
        )
        return float(max(0.0, min(1.0, max(z_component, error_flood))))

    def is_anomalous(self, score: float) -> bool:
        return score >= 1.0
