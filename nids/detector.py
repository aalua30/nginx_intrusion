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
import pandas as pd

from .behavior import BehaviorModel
from .config import CONFIG, Config
from .features import build_features
from .geoip import UNKNOWN, GeoIP
from .iis_cves import iis_cve_hit
from .labeler import high_confidence_probe
from .learned_rules import LearnedRuleSet
from .models import Models, RateDetector
from .parser import LogEntry
from .sessions import (
    RECON_FEATURE_NAMES,
    LiveSessionTracker,
    recon_features,
    session_features,
    sessionize,
)
from .store import Store


@dataclass
class DetectionResult:
    entry: LogEntry
    rf_score: float
    iso_score: float
    rate_score: float
    verdict: int          # 1 = malicious/block, 0 = allow
    reason: str           # e.g. "rf,rate" or "" when benign
    dbscan_score: float = 0.0
    # Observe-only enrichment: never affects verdict/reason.
    behavior_score: float = 0.0
    behavior_reason: str = ""
    country: str = UNKNOWN
    # Comma-separated ids of shadow rules that matched. Recorded only; a shadow
    # rule never reaches _decide.
    shadow_rules: str = ""


class Detector:
    def __init__(
        self,
        models: Models,
        store: Store,
        config: Config | None = None,
        rate_detector: RateDetector | None = None,
        behavior: BehaviorModel | None = None,
        geoip: GeoIP | None = None,
        learned: LearnedRuleSet | None = None,
    ):
        self.models = models
        self.store = store
        self.config = config or CONFIG
        self.rate = rate_detector or RateDetector(self.config)
        # Optional observe-only behavioral model + country enrichment.
        self.behavior = behavior
        self.geoip = geoip or GeoIP(self.config)
        self.learned = learned if learned is not None else LearnedRuleSet.empty()
        # Open per-IP sessions for the streaming path (see evaluate_stream).
        self.live_sessions = LiveSessionTracker(self.config.session_gap_seconds)

    def _allowlisted(self, ip: str) -> bool:
        return self.config.is_allowlisted(ip)

    def _decide(
        self,
        ip: str,
        rf: float,
        iso_outlier: bool,
        rate: float,
        dbscan_noise: bool = False,
        signature_hit: bool = False,
        learned_hits: Sequence[int] = (),
        cve_hit: str | None = None,
    ) -> tuple[int, str]:
        """Block on an unambiguous signature, or when RF or the rate detector
        fires; the two unsupervised density detectors may only corroborate,
        never decide alone.

        ``signature_hit`` (see ``labeler.high_confidence_probe``) blocks without
        any model agreeing. Without it, an attack class the Random Forest was
        never trained on gets a free pass: on the real incident the PHP
        signature was present from request #1, but nothing acted on it until the
        rate detector fired at #40. The rules behind it are narrow enough to
        fire on 2 of 19,103 clean requests.

        The IsolationForest's ``contamination`` is a *quota*, not a confidence
        threshold: it labels ~5% of all traffic as an outlier no matter how
        clean that traffic is. Letting it block unilaterally therefore
        guarantees a steady stream of false positives (measured on real
        traffic: 83% of all blocks were ISO-only, 96.7% of those from normal
        browsers hitting the site's own pages and favicon 404s). It stays in
        the verdict as a corroborating signal, and its score is still recorded
        and reported for every request either way.

        DBSCAN has no such quota -- it marks a point as noise only when that
        point genuinely has no dense neighbourhood -- but it is held to the
        same corroboration-only rule so that a density artefact can never take
        an IP offline by itself.

        ``dbscan_noise`` defaults to False so a model bundle trained before the
        detector existed produces exactly the pre-DBSCAN verdict.

        ``learned_hits`` are the ids of enforced learned rules that matched.
        An enforced rule is a human-promoted signature, held to the same
        standing as ``signature_hit``: it blocks on its own and counts as an
        independent signal, so iso and dbscan may corroborate it. Shadow rules
        never arrive here. The allowlist is still checked first.

        ``cve_hit`` names an ``iis_cves`` family the raw request matched. It
        has the same standing as ``signature_hit`` and is recorded as
        ``cve:<family>`` so a block says which CVE shape it was.
        """
        if self._allowlisted(ip):
            return 0, "allowlisted"
        reasons = []
        if signature_hit:
            reasons.append("signature")
        if cve_hit:
            reasons.append(f"cve:{cve_hit}")
        for rule_id in learned_hits:
            reasons.append(f"learned:{rule_id}")
        if rf >= self.config.rf_threshold:
            reasons.append("rf")
        if self.rate.is_anomalous(rate):
            reasons.append("rate")
        # Both of the following corroborate an independent signal only.
        if dbscan_noise and reasons:
            reasons.append("dbscan")
        if iso_outlier and reasons:
            reasons.append("iso")
        return (1 if reasons else 0), ",".join(reasons)

    def refresh_learned(self) -> bool:
        """Reload learned rules if the store's rules version changed."""
        return self.learned.refresh(self.store)

    def _needs_live_session(self) -> bool:
        """True when any consumer needs this IP's open session this request.

        Kept as one predicate so the tracker is advanced exactly once, no
        matter how many consumers happen to be active.
        """
        ip_model = getattr(self.models, "dbscan_ip", None)
        return self.behavior is not None or (ip_model is not None and ip_model.enabled)

    def _site_extensions(self) -> tuple[str, ...]:
        """The extension set training learned, or the configured one.

        Read off the bundle so detection uses exactly what training used. Falls
        back to config for bundles trained before the field existed.
        """
        learned = getattr(self.models, "site_extensions", None)
        return tuple(learned) if learned else tuple(self.config.site_extensions)

    def _dbscan_batch(
        self, entries: Sequence[LogEntry], X
    ) -> tuple[np.ndarray, np.ndarray]:
        """Per-request DBSCAN scores/flags, OR'd with the per-IP session view.

        The per-IP model is what actually sees a path-walking scan: individually
        its requests are unremarkable, and only the session's shape gives it
        away. A session's verdict propagates to every request in it.

        Returns zeros/False when the bundle predates DBSCAN (``getattr`` guard)
        so an un-retrained deployment degrades quietly instead of crashing.
        """
        n = len(entries)
        scores = np.zeros(n)
        flags = np.zeros(n, dtype=bool)

        request_model = getattr(self.models, "dbscan_request", None)
        if request_model is not None and request_model.enabled:
            scores = request_model.score(X)
            flags = request_model.is_noise(X)

        ip_model = getattr(self.models, "dbscan_ip", None)
        if ip_model is not None and ip_model.enabled:
            index = {id(e): i for i, e in enumerate(entries)}
            sessions = sessionize(entries, self.config.session_gap_seconds)
            recon_X = pd.DataFrame(
                [recon_features(s) for s in sessions], columns=RECON_FEATURE_NAMES
            )
            sess_scores = ip_model.score(recon_X)
            sess_flags = ip_model.is_noise(recon_X)
            for s_i, session in enumerate(sessions):
                for e in session:
                    i = index.get(id(e))
                    if i is None:
                        continue
                    scores[i] = max(scores[i], float(sess_scores[s_i]))
                    flags[i] = flags[i] or bool(sess_flags[s_i])

        return scores, flags

    def evaluate(self, entries: Sequence[LogEntry]) -> list[DetectionResult]:
        """Batch evaluation over a set of entries (rate baseline per IP local)."""
        if not entries:
            return []
        X = build_features(entries, site_extensions=self._site_extensions())
        rf_scores = self.models.rf_scores(X)
        iso_scores = self.models.iso_scores(X)
        iso_flags = self.models.iso.predict(X[self.models.feature_names]) == -1
        rate_scores = self.rate.score_series(
            [e.ip for e in entries],
            X["reqs_in_window"].to_numpy(),
            X["frac_4xx_window"].to_numpy(),
        )
        db_scores, db_flags = self._dbscan_batch(entries, X)
        sig_flags = high_confidence_probe(X)

        results = []
        for i, e in enumerate(entries):
            enforced, shadow = self.learned.match(e)
            verdict, reason = self._decide(
                e.ip, float(rf_scores[i]), bool(iso_flags[i]), float(rate_scores[i]),
                dbscan_noise=bool(db_flags[i]), signature_hit=bool(sig_flags[i]),
                learned_hits=enforced, cve_hit=iis_cve_hit(e),
            )
            results.append(DetectionResult(
                entry=e, rf_score=float(rf_scores[i]), iso_score=float(iso_scores[i]),
                rate_score=float(rate_scores[i]), verdict=verdict, reason=reason,
                dbscan_score=float(db_scores[i]),
                country=self.geoip.country(e.ip),
                shadow_rules=",".join(str(x) for x in shadow),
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
        X = build_features(window, site_extensions=self._site_extensions())
        last = X.iloc[[-1]]
        rf = float(self.models.rf_scores(last)[0])
        iso_score = float(self.models.iso_scores(last)[0])
        iso_flag = bool(self.models.iso.predict(last[self.models.feature_names])[0] == -1)
        rate = self.rate.update_and_score(
            self.store, entry.ip,
            float(last["reqs_in_window"].iloc[0]),
            float(last["frac_4xx_window"].iloc[0]),
        )

        # Advance this IP's open session exactly once per request, then share
        # it with every consumer below. Calling update() per consumer would
        # count each request twice and inflate every session-derived rate.
        sess = None
        if self._needs_live_session():
            sess = self.live_sessions.update(entry)

        dbscan_score, dbscan_flag = 0.0, False
        request_model = getattr(self.models, "dbscan_request", None)
        if request_model is not None and request_model.enabled:
            dbscan_score = float(request_model.score(last)[0])
            dbscan_flag = bool(request_model.is_noise(last)[0])
        # The per-IP view uses the tracker's open session, not the caller's
        # buffer: that buffer only spans rate_window_seconds (10s by default),
        # far too short to show a scan's session shape.
        ip_model = getattr(self.models, "dbscan_ip", None)
        if sess is not None and ip_model is not None and ip_model.enabled:
            recon_X = pd.DataFrame(
                [recon_features(list(sess.entries))], columns=RECON_FEATURE_NAMES
            )
            dbscan_score = max(dbscan_score, float(ip_model.score(recon_X)[0]))
            dbscan_flag = dbscan_flag or bool(ip_model.is_noise(recon_X)[0])

        enforced, shadow = self.learned.match(entry)
        verdict, reason = self._decide(
            entry.ip, rf, iso_flag, rate, dbscan_noise=dbscan_flag,
            signature_hit=bool(high_confidence_probe(last)[0]),
            learned_hits=enforced, cve_hit=iis_cve_hit(entry),
        )

        # Observe-only behavioral score over this IP's *open session*. The
        # caller's buffer only spans rate_window_seconds (10s by default), far
        # too short to be a session, so the tracker keeps the real one and the
        # session's row is rewritten in place as it grows.
        behavior_score, behavior_reason = 0.0, ""
        if self.behavior is not None and sess is not None:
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
            verdict=verdict, reason=reason, dbscan_score=dbscan_score,
            country=self.geoip.country(entry.ip),
            behavior_score=behavior_score, behavior_reason=behavior_reason,
            shadow_rules=",".join(str(x) for x in shadow),
        )
