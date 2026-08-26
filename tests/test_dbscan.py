"""The DBSCAN density detector.

sklearn's DBSCAN is transductive -- it has ``fit_predict`` but no ``predict``,
so it cannot score a request it was not fitted on. :class:`DBScanDetector`
makes it inductive the standard way: keep the fitted core samples, and call a
new point noise when it lies further than ``eps`` from every one of them.

Unlike the Isolation Forest, DBSCAN has no ``contamination`` quota -- it marks
a point as noise only when that point genuinely has no dense neighbourhood, so
it does not manufacture a fixed fraction of outliers on clean traffic.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from nids.config import Config
from nids.dbscan import DBScanDetector, fit_dbscan

_COLS = ["a", "b"]


def _frame(rows) -> pd.DataFrame:
    return pd.DataFrame(rows, columns=_COLS, dtype=float)


@pytest.fixture
def dense_cluster() -> pd.DataFrame:
    """60 points packed tightly around the origin."""
    rng = np.random.default_rng(0)
    return _frame(rng.normal(0.0, 0.05, size=(60, 2)))


def test_fit_returns_a_detector_with_core_samples(dense_cluster):
    det = fit_dbscan(dense_cluster, _COLS, Config())
    assert isinstance(det, DBScanDetector)
    assert len(det.core_samples) > 0
    assert det.eps > 0


def test_points_inside_the_cluster_are_not_noise(dense_cluster):
    det = fit_dbscan(dense_cluster, _COLS, Config())
    assert det.is_noise(_frame([[0.0, 0.0]])).tolist() == [False]


def test_a_distant_point_is_noise(dense_cluster):
    """The scanner case: a request unlike anything in the training data."""
    det = fit_dbscan(dense_cluster, _COLS, Config())
    assert det.is_noise(_frame([[500.0, 500.0]])).tolist() == [True]


def test_score_rises_with_distance_and_is_bounded(dense_cluster):
    det = fit_dbscan(dense_cluster, _COLS, Config())
    scores = det.score(_frame([[0.0, 0.0], [10.0, 10.0], [1e6, 1e6]]))
    assert scores[0] < scores[1] < 1.0 or scores[1] == 1.0
    assert scores[0] < scores[2]
    assert np.all((scores >= 0.0) & (scores <= 1.0))


def test_eps_is_auto_tuned_from_the_data(dense_cluster):
    """eps=0 in config means derive it via the k-distance heuristic. A tight
    cluster must yield a smaller eps than a diffuse one."""
    rng = np.random.default_rng(1)
    diffuse = _frame(rng.normal(0.0, 5.0, size=(60, 2)))
    tight = fit_dbscan(dense_cluster, _COLS, Config())
    loose = fit_dbscan(diffuse, _COLS, Config())
    assert tight.eps < loose.eps


def test_explicit_eps_overrides_auto_tuning(dense_cluster):
    det = fit_dbscan(dense_cluster, _COLS, Config(dbscan_eps=2.5))
    assert det.eps == 2.5


def test_features_are_scaled_before_clustering():
    """Euclidean distance is meaningless across raw columns of wildly different
    magnitude (``bytes`` in the thousands vs 0/1 flags), so the detector must
    standardise. Without scaling the tiny column below is invisible."""
    rng = np.random.default_rng(2)
    train = _frame(np.column_stack([
        rng.normal(10_000.0, 500.0, 80),   # large-magnitude column
        rng.normal(0.0, 0.01, 80),         # tiny column
    ]))
    det = fit_dbscan(train, _COLS, Config())
    # Normal in the big column, wildly abnormal in the tiny one.
    outlier = _frame([[10_000.0, 50.0]])
    assert det.is_noise(outlier).tolist() == [True]


# --- degenerate inputs: must go inert, never crash and never mass-block -----


def test_too_few_samples_yields_an_inert_detector():
    det = fit_dbscan(_frame([[1.0, 1.0], [1.1, 1.1]]), _COLS, Config())
    assert det.is_noise(_frame([[999.0, 999.0]])).tolist() == [False]
    assert det.score(_frame([[999.0, 999.0]])).tolist() == [0.0]


def test_empty_training_frame_yields_an_inert_detector():
    det = fit_dbscan(_frame([]), _COLS, Config())
    assert det.is_noise(_frame([[1.0, 2.0]])).tolist() == [False]


def test_inert_detector_reports_itself_as_disabled():
    det = fit_dbscan(_frame([]), _COLS, Config())
    assert det.enabled is False


def test_fitted_detector_reports_itself_as_enabled(dense_cluster):
    assert fit_dbscan(dense_cluster, _COLS, Config()).enabled is True


def test_scoring_an_empty_frame_returns_an_empty_array(dense_cluster):
    det = fit_dbscan(dense_cluster, _COLS, Config())
    assert det.score(_frame([])).tolist() == []
    assert det.is_noise(_frame([])).tolist() == []


def test_zero_variance_column_does_not_produce_nan(dense_cluster):
    """A feature that never varies (e.g. has_rce on clean traffic) must not
    blow up the scaler and poison every distance with NaN."""
    train = _frame(np.column_stack([np.random.default_rng(3).normal(0, 1, 50), np.zeros(50)]))
    det = fit_dbscan(train, _COLS, Config())
    scores = det.score(_frame([[0.0, 0.0], [99.0, 0.0]]))
    assert not np.isnan(scores).any()


def test_detector_selects_only_its_own_feature_columns(dense_cluster):
    """Callers pass the full feature frame; the detector must slice to the
    columns it was trained on so an added feature does not break a saved model."""
    det = fit_dbscan(dense_cluster, _COLS, Config())
    wider = _frame([[0.0, 0.0]])
    wider["c_added_later"] = 1234.0
    assert det.is_noise(wider).tolist() == [False]
