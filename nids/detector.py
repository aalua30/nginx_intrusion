"""Combine the three detectors into an explainable per-request verdict.

Decision policy (matches the design): block the source IP when it is NOT on the
allowlist AND any detector fires —
    rf_score >= RF_THRESHOLD   OR   Isolation-Forest outlier   OR   rate anomaly.
The ``reason`` records which detector(s) fired so every block is auditable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np

from .config import CONFIG, Config
from .features import build_features
from .models import Models, RateDetector
from .parser import LogEntry
from .store import Store


@dataclass
class DetectionResult:
    entry: LogEntry
    rf_score: float
    iso_score: float
    rate_score: float
    verdict: int          # 1 = malicious/block, 0 = allow
    reason: str           # e.g. "rf,rate" or "" when benign


class Detector:
    def __init__(
        self,
        models: Models,
        store: Store,
        config: Config | None = None,
        rate_detector: RateDetector | None = None,
    ):
        self.models = models
        self.store = store
        self.config = config or CONFIG
        self.rate = rate_detector or RateDetector(self.config)

    def _allowlisted(self, ip: str) -> bool:
        return self.config.is_allowlisted(ip)

    def _decide(self, ip: str, rf: float, iso_outlier: bool, rate: float) -> tuple[int, str]:
        if self._allowlisted(ip):
            return 0, "allowlisted"
        reasons = []
        if rf >= self.config.rf_threshold:
            reasons.append("rf")
        if iso_outlier:
            reasons.append("iso")
        if self.rate.is_anomalous(rate):
            reasons.append("rate")
        return (1 if reasons else 0), ",".join(reasons)

    def evaluate(self, entries: Sequence[LogEntry]) -> list[DetectionResult]:
        """Batch evaluation over a set of entries (rate baseline per IP local)."""
        if not entries:
            return []
        X = build_features(entries)
        rf_scores = self.models.rf_scores(X)
        iso_scores = self.models.iso_scores(X)
        iso_flags = self.models.iso.predict(X[self.models.feature_names]) == -1
        rate_scores = self.rate.score_series(
            [e.ip for e in entries],
            X["reqs_in_window"].to_numpy(),
            X["frac_4xx_window"].to_numpy(),
        )

        results = []
        for i, e in enumerate(entries):
            verdict, reason = self._decide(
                e.ip, float(rf_scores[i]), bool(iso_flags[i]), float(rate_scores[i])
            )
            results.append(DetectionResult(
                entry=e, rf_score=float(rf_scores[i]), iso_score=float(iso_scores[i]),
                rate_score=float(rate_scores[i]), verdict=verdict, reason=reason,
            ))
        return results

    def evaluate_stream(
        self, entry: LogEntry, recent: Sequence[LogEntry]
    ) -> DetectionResult:
        """Streaming evaluation of one entry given a buffer of recent entries.

        Features (incl. the rolling window) are computed over ``recent`` + the
        new entry; the rate baseline is the persistent per-IP Welford state.
        """
        window = list(recent) + [entry]
        X = build_features(window)
        last = X.iloc[[-1]]
        rf = float(self.models.rf_scores(last)[0])
        iso_score = float(self.models.iso_scores(last)[0])
        iso_flag = bool(self.models.iso.predict(last[self.models.feature_names])[0] == -1)
        rate = self.rate.update_and_score(
            self.store, entry.ip,
            float(last["reqs_in_window"].iloc[0]),
            float(last["frac_4xx_window"].iloc[0]),
        )
        verdict, reason = self._decide(entry.ip, rf, iso_flag, rate)
        return DetectionResult(
            entry=entry, rf_score=rf, iso_score=iso_score, rate_score=rate,
            verdict=verdict, reason=reason,
        )
