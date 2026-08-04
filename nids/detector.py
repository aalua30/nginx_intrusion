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

from .behavior import BehaviorModel
from .config import CONFIG, Config
from .features import build_features
from .geoip import UNKNOWN, GeoIP
from .models import Models, RateDetector
from .parser import LogEntry
from .sessions import LiveSessionTracker, session_features, sessionize
from .store import Store


@dataclass
class DetectionResult:
    entry: LogEntry
    rf_score: float
    iso_score: float
    rate_score: float
    verdict: int          # 1 = malicious/block, 0 = allow
    reason: str           # e.g. "rf,rate" or "" when benign
    # Observe-only enrichment: never affects verdict/reason.
    behavior_score: float = 0.0
    behavior_reason: str = ""
    country: str = UNKNOWN


class Detector:
    def __init__(
        self,
        models: Models,
        store: Store,
        config: Config | None = None,
        rate_detector: RateDetector | None = None,
        behavior: BehaviorModel | None = None,
        geoip: GeoIP | None = None,
    ):
        self.models = models
        self.store = store
        self.config = config or CONFIG
        self.rate = rate_detector or RateDetector(self.config)
        # Optional observe-only behavioral model + country enrichment.
        self.behavior = behavior
        self.geoip = geoip or GeoIP(self.config)
        # Open per-IP sessions for the streaming path (see evaluate_stream).
        self.live_sessions = LiveSessionTracker(self.config.session_gap_seconds)

    def _allowlisted(self, ip: str) -> bool:
        return self.config.is_allowlisted(ip)

    def _decide(self, ip: str, rf: float, iso_outlier: bool, rate: float) -> tuple[int, str]:
        """Block when RF or the rate detector fires; the Isolation Forest may
        only corroborate, never decide alone.

        The IsolationForest's ``contamination`` is a *quota*, not a confidence
        threshold: it labels ~5% of all traffic as an outlier no matter how
        clean that traffic is. Letting it block unilaterally therefore
        guarantees a steady stream of false positives (measured on real
        traffic: 83% of all blocks were ISO-only, 96.7% of those from normal
        browsers hitting the site's own pages and favicon 404s). It stays in
        the verdict as a corroborating signal, and its score is still recorded
        and reported for every request either way.
        """
        if self._allowlisted(ip):
            return 0, "allowlisted"
        reasons = []
        if rf >= self.config.rf_threshold:
            reasons.append("rf")
        if self.rate.is_anomalous(rate):
            reasons.append("rate")
        if iso_outlier and reasons:  # corroborates an independent signal only
            reasons.append("iso")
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
                country=self.geoip.country(e.ip),
            ))

        self._attach_behavior(entries, results)
        return results

    def _attach_behavior(
        self, entries: Sequence[LogEntry], results: list[DetectionResult]
    ) -> None:
        """Observe-only: score each per-IP session and copy it onto its requests.

        Also records one ``behavior_sessions`` row per session so the report can
        surface the most anomalous navigation. Does nothing if no behavioral
        model is loaded.
        """
        if self.behavior is None:
            return
        by_id = {id(r.entry): r for r in results}
        sessions = sessionize(entries, self.config.session_gap_seconds)
        feats_list = [
            session_features(session, self.geoip, self.config.home_country)
            for session in sessions
        ]
        # One forest call for every session, not one call per session — see
        # BehaviorModel.score_sessions for why this matters on Windows.
        scored = self.behavior.score_sessions(feats_list)

        for session, feats, (score, reason) in zip(sessions, feats_list, scored):
            for e in session:
                r = by_id.get(id(e))
                if r is not None:
                    r.behavior_score = score
                    r.behavior_reason = reason
            self.store.upsert_session(
                ip=session[0].ip,
                start_ts=session[0].ts.isoformat(),
                end_ts=session[-1].ts.isoformat(),
                n_requests=len(session),
                entry_page=session[0].path,
                visited_login=int(feats.get("visited_login", 0.0)),
                country=feats.get("_country", UNKNOWN),
                behavior_score=score,
                reason=reason,
                commit=False,
            )
        self.store.commit()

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

        # Observe-only behavioral score over this IP's *open session*. The
        # caller's buffer only spans rate_window_seconds (10s by default), far
        # too short to be a session, so the tracker keeps the real one and the
        # session's row is rewritten in place as it grows.
        behavior_score, behavior_reason = 0.0, ""
        if self.behavior is not None:
            sess = self.live_sessions.update(entry)
            feats = session_features(
                list(sess.entries), self.geoip, self.config.home_country
            )
            behavior_score, behavior_reason = self.behavior.score_session(feats)
            self.store.upsert_session(
                ip=entry.ip,
                start_ts=sess.start_iso,
                end_ts=entry.ts.isoformat(),
                n_requests=sess.total_requests,
                entry_page=sess.entry_page,
                visited_login=int(feats.get("visited_login", 0.0)),
                country=feats.get("_country", UNKNOWN),
                behavior_score=behavior_score,
                reason=behavior_reason,
            )

        return DetectionResult(
            entry=entry, rf_score=rf, iso_score=iso_score, rate_score=rate,
            verdict=verdict, reason=reason, country=self.geoip.country(entry.ip),
            behavior_score=behavior_score, behavior_reason=behavior_reason,
        )
