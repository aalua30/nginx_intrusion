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

import math
from dataclasses import dataclass
from typing import Sequence

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support
from sklearn.model_selection import train_test_split

from .config import CONFIG, Config
from .features import FEATURE_NAMES, build_features
from .labeler import auto_label
from .parser import LogEntry
from .store import Store


@dataclass
class Models:
    rf: RandomForestClassifier
    iso: IsolationForest
    feature_names: list[str]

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
        return joblib.load(path)


def train_models(
    entries: Sequence[LogEntry], config: Config | None = None, store: Store | None = None
) -> tuple[Models, dict]:
    """Fit the RF + Isolation Forest on the given entries; return metrics."""
    config = config or CONFIG
    X = build_features(entries)
    y = auto_label(X)

    metrics: dict = {"n_samples": int(len(X)), "n_attacks": int(y.sum())}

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

    models = Models(rf=rf, iso=iso, feature_names=FEATURE_NAMES)

    if store is not None:
        path = str(config.model_dir / "models.joblib")
        models.save(path)
        store.register_model("bundle", path, metrics, FEATURE_NAMES)

    return models, metrics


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
