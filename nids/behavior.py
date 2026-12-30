"""Behavioral sequence model: page-transition surprise + session outliers.

Two cooperating parts, both fit on *normal* historical traffic:

* :class:`PageMarkov` — a first-order page->page transition model. A session's
  ``session_surprise`` is the mean negative-log probability of its transitions;
  navigation the model has rarely/never seen (e.g. skipping the login page,
  jumping between unrelated apps) scores high.
* An :class:`~sklearn.ensemble.IsolationForest` over the session-level feature
  vectors from :func:`nids.sessions.session_features` (enriched with the Markov
  surprise and unseen-transition fraction). It flags sessions whose *shape*
  (rate, page diversity, login behavior, errors, country) is unusual.

:class:`BehaviorModel` bundles both and maps a session to a ``behavior_score`` in
``[0, 1]`` plus a human-readable ``reason``. This is **observe-only**: the score
is persisted and reported but never changes a block verdict.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Sequence

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .config import CONFIG, Config
from .model_version import SKLEARN_VERSION, load_checked
from .parser import LogEntry
from .sessions import session_features, sessionize
from .store import Store

# The numeric columns of a session feature vector, in a fixed order. The two
# Markov-derived columns are appended by the model at fit/score time.
SESSION_FEATURE_NAMES: list[str] = [
    "n_requests",
    "n_distinct_pages",
    "n_distinct_apps",
    "duration_s",
    "req_rate",
    "unique_page_ratio",
    "entry_is_login",
    "visited_login",
    "login_before_protected",
    "frac_4xx",
    "frac_5xx",
    "distinct_status",
    "mean_interarrival",
    "std_interarrival",
    "is_private_ip",
    "is_foreign",
    "seq_surprise",
    "frac_unseen_transitions",
]

_START = "\x00START"  # virtual state before the first page of a session


@dataclass
class PageMarkov:
    """First-order transition model over templated page sequences.

    ``counts`` is a plain nested ``dict`` (not a ``defaultdict`` with a lambda)
    so the whole model pickles cleanly with joblib.
    """

    alpha: float = 0.5  # add-alpha smoothing
    counts: dict = field(default_factory=dict)
    vocab: set = field(default_factory=set)

    def fit(self, sessions: Sequence[Sequence[str]]) -> "PageMarkov":
        for pages in sessions:
            prev = _START
            for page in pages:
                row = self.counts.setdefault(prev, {})
                row[page] = row.get(page, 0.0) + 1.0
                self.vocab.add(page)
                prev = page
        return self

    def _logprob(self, a: str, b: str) -> float:
        row = self.counts.get(a, {})
        total = sum(row.values())
        v = max(len(self.vocab), 1)
        prob = (row.get(b, 0.0) + self.alpha) / (total + self.alpha * v)
        return math.log(prob)

    def session_surprise(self, pages: Sequence[str]) -> float:
        """Mean negative-log transition probability (higher = more surprising)."""
        if not pages:
            return 0.0
        prev = _START
        total = 0.0
        for page in pages:
            total += -self._logprob(prev, page)
            prev = page
        return total / len(pages)

    def frac_unseen_transitions(self, pages: Sequence[str]) -> float:
        """Fraction of transitions never observed during training."""
        if len(pages) < 2:
            return 0.0
        prev, unseen, n = pages[0], 0, 0
        for page in pages[1:]:
            n += 1
            if self.counts.get(prev, {}).get(page, 0.0) == 0.0:
                unseen += 1
            prev = page
        return unseen / n if n else 0.0


@dataclass
class BehaviorModel:
    markov: PageMarkov
    iso: IsolationForest
    feature_names: list[str]
    home_country: str

    def _row(self, feats: dict) -> list[float]:
        pages = feats.get("_pages", [])
        enriched = dict(feats)
        enriched["seq_surprise"] = self.markov.session_surprise(pages)
        enriched["frac_unseen_transitions"] = self.markov.frac_unseen_transitions(pages)
        return [float(enriched.get(name, 0.0)) for name in self.feature_names]

    def score_session(self, feats: dict) -> tuple[float, str]:
        """Return ``(behavior_score in [0,1], reason)`` for one session.

        For scoring many sessions at once (e.g. a whole batch ``detect`` run),
        use :meth:`score_sessions` instead — it calls the forest once instead
        of once per session, which matters because ``decision_function`` pays
        per-call multiprocess dispatch overhead when ``n_jobs`` != 1.
        """
        X = np.array([self._row(feats)])
        raw = float(self.iso.decision_function(X)[0])  # higher = more normal
        score = 1.0 / (1.0 + math.exp(raw * 4.0))       # squash+flip -> [0,1]
        reason = self._reason(feats, score) if score >= 0.5 else ""
        return score, reason

    def score_sessions(self, feats_list: Sequence[dict]) -> list[tuple[float, str]]:
        """Batch version of :meth:`score_session` — one forest call for all rows."""
        if not feats_list:
            return []
        X = np.array([self._row(feats) for feats in feats_list])
        raw = self.iso.decision_function(X)  # one call, higher = more normal
        out = []
        for feats, r in zip(feats_list, raw):
            score = 1.0 / (1.0 + math.exp(float(r) * 4.0))
            reason = self._reason(feats, score) if score >= 0.5 else ""
            out.append((score, reason))
        return out

    def _reason(self, feats: dict, score: float) -> str:
        pages = feats.get("_pages", [])
        bits: list[str] = []
        if feats.get("login_before_protected", 1.0) == 0.0:
            bits.append("no-login-before-protected")
        if feats.get("unique_page_ratio", 1.0) <= 0.2 and feats.get("n_requests", 0) >= 10:
            bits.append("single-page-flood")
        if self.markov.frac_unseen_transitions(pages) >= 0.5:
            bits.append("unusual-navigation")
        if feats.get("is_foreign", 0.0) == 1.0 and feats.get("frac_4xx", 0.0) >= 0.5:
            bits.append("foreign+errors")
        return ",".join(bits) if bits else "anomalous-behavior"

    def save(self, path: str) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path: str) -> "BehaviorModel":
        """Load, recording the scikit-learn version that saved the file."""
        model, trained = load_checked(path)
        model.trained_sklearn_version = trained
        return model


def train_behavior(
    entries: Sequence[LogEntry], config: Config | None = None, store: Store | None = None
) -> tuple[BehaviorModel, dict]:
    """Fit the Markov + IsolationForest behavioral model on ``entries``."""
    config = config or CONFIG
    from .geoip import GeoIP  # local import: keeps geoip optional at import time

    geoip = GeoIP(config)
    sessions = sessionize(entries, config.session_gap_seconds)

    page_seqs = []
    feat_dicts = []
    for s in sessions:
        feats = session_features(s, geoip, config.home_country)
        feat_dicts.append(feats)
        page_seqs.append(feats["_pages"])

    markov = PageMarkov().fit(page_seqs)

    # Build the numeric matrix with the two Markov columns filled in.
    rows = []
    for feats, pages in zip(feat_dicts, page_seqs):
        enriched = dict(feats)
        enriched["seq_surprise"] = markov.session_surprise(pages)
        enriched["frac_unseen_transitions"] = markov.frac_unseen_transitions(pages)
        rows.append([float(enriched.get(name, 0.0)) for name in SESSION_FEATURE_NAMES])
    X = np.array(rows) if rows else np.zeros((0, len(SESSION_FEATURE_NAMES)))

    # n_jobs=1: this forest scores small batches (one session at a time in the
    # live tailer, ~hundreds in a batch run). Multiprocess dispatch overhead
    # per decision_function() call outweighs any benefit at this scale — see
    # nids/behavior.py history for the ~10x detect slowdown this caused at -1.
    iso = IsolationForest(
        n_estimators=200, contamination=config.behavior_contamination,
        random_state=42, n_jobs=1,
    )
    if len(X) >= 2:
        iso.fit(X)
    else:  # not enough sessions to fit a meaningful forest
        iso.fit(np.zeros((2, len(SESSION_FEATURE_NAMES))))

    model = BehaviorModel(
        markov=markov, iso=iso, feature_names=SESSION_FEATURE_NAMES,
        home_country=config.home_country,
    )
    metrics = {
        "n_sessions": len(sessions),
        "markov_states": len(markov.vocab),
        "contamination": config.behavior_contamination,
        "sklearn_version": SKLEARN_VERSION,
    }

    if store is not None:
        path = str(config.model_dir / "behavior.joblib")
        model.save(path)
        store.register_model("behavior", path, metrics, SESSION_FEATURE_NAMES)

    return model, metrics


def load_behavior(store: Store, config: Config | None = None) -> BehaviorModel | None:
    config = config or CONFIG
    row = store.latest_model("behavior")
    if row is None:
        return None
    try:
        return BehaviorModel.load(row["path"])
    except (OSError, KeyError):
        return None
