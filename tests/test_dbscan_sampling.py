"""DBSCAN training must stay within bounded memory on a large log.

sklearn's DBSCAN keeps every point's neighbour list. On production traffic
each request had about 12,000 neighbours within the auto-tuned eps (78,707
requests: ~963 million pairs, ~7.7 GB of indices), and the count grows with
the log, so memory grows with its square: a 154,855-line training log was
killed by the OOM killer. ``fit_dbscan`` now fits on a fixed-seed sample of
at most ``dbscan_max_rows`` rows and finds the core points by counting
neighbours with a spatial index, which stores no neighbour lists.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler

import nids.dbscan as dbscan_mod
from nids.config import Config
from nids.dbscan import _auto_eps, fit_dbscan

COLS = ["a", "b", "c"]


def _frame(n, seed=0):
    rng = np.random.default_rng(seed)
    blobs = [rng.normal(c, 0.3, size=(n // 3, 3)) for c in (0.0, 4.0, 9.0)]
    noise = rng.uniform(-20, 20, size=(n - 3 * (n // 3), 3))
    return pd.DataFrame(np.vstack(blobs + [noise]), columns=COLS)


def test_default_cap_is_twenty_thousand_and_configurable(monkeypatch):
    assert Config().dbscan_max_rows == 20000
    monkeypatch.setenv("NIDS_DBSCAN_MAX_ROWS", "500")
    assert Config().dbscan_max_rows == 500


def test_under_the_cap_the_core_set_is_exactly_sklearns(monkeypatch):
    """Counting neighbours is DBSCAN's own core-point rule: same result."""
    X = _frame(900)
    cfg = Config(dbscan_max_rows=10_000)
    det = fit_dbscan(X, COLS, cfg)
    Xs = StandardScaler().fit_transform(X[COLS].to_numpy(float))
    eps = _auto_eps(Xs, cfg.dbscan_min_samples, cfg.dbscan_eps_percentile)
    ref = DBSCAN(eps=eps, min_samples=cfg.dbscan_min_samples).fit(Xs).components_
    assert det.eps == pytest.approx(eps)
    assert np.array_equal(np.sort(det.core_samples, axis=0), np.sort(ref, axis=0))


def test_sklearn_dbscan_is_not_used(monkeypatch):
    """Its neighbour lists are what ran out of memory."""
    def boom(*a, **k):
        raise AssertionError("sklearn DBSCAN must not be called")
    monkeypatch.setattr(dbscan_mod, "DBSCAN", boom, raising=False)
    assert fit_dbscan(_frame(600), COLS, Config()).enabled


def test_over_the_cap_it_fits_on_a_sample(monkeypatch):
    X = _frame(3000)
    seen = []
    real = dbscan_mod._core_mask
    def spy(Xs, eps, min_samples):
        seen.append(len(Xs))
        return real(Xs, eps, min_samples)
    monkeypatch.setattr(dbscan_mod, "_core_mask", spy)
    det = fit_dbscan(X, COLS, Config(dbscan_max_rows=1000))
    assert seen == [1000]
    assert 0 < len(det.core_samples) <= 1000


def test_sampling_is_deterministic():
    X = _frame(3000)
    a = fit_dbscan(X, COLS, Config(dbscan_max_rows=800))
    b = fit_dbscan(X, COLS, Config(dbscan_max_rows=800))
    assert a.eps == b.eps
    assert np.array_equal(a.core_samples, b.core_samples)


def test_a_sampled_fit_still_separates_clusters_from_outliers():
    det = fit_dbscan(_frame(6000), COLS, Config(dbscan_max_rows=600))
    inside = pd.DataFrame([[0.0] * 3, [4.0] * 3, [9.0] * 3], columns=COLS)
    far = pd.DataFrame([[200.0] * 3], columns=COLS)
    assert det.is_noise(inside).tolist() == [False, False, False]
    assert det.is_noise(far).tolist() == [True]


def test_the_scaler_sees_every_row_not_only_the_sample():
    X = _frame(3000)
    det = fit_dbscan(X, COLS, Config(dbscan_max_rows=500))
    full = StandardScaler().fit(X[COLS].to_numpy(float))
    assert np.allclose(det.scaler.mean_, full.mean_)
