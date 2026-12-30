"""DBSCAN density-based outlier detection, made usable on unseen requests.

Why a fourth detector? The Isolation Forest's ``contamination`` is a *quota*:
it labels a fixed ~5% of traffic as anomalous no matter how clean that traffic
is, which is why it may only corroborate (see ``detector.Detector._decide``).
DBSCAN has no such parameter. It marks a point as noise only when the point
genuinely has no dense neighbourhood, so on clean traffic it can legitimately
flag nothing at all.

**The transductive problem.** ``sklearn.cluster.DBSCAN`` exposes ``fit`` and
``fit_predict`` but *no* ``predict`` -- clustering assigns labels to the points
it was fitted on and has no notion of scoring a new one. That makes it unusable
as-is for a detector that must score live traffic.

:class:`DBScanDetector` closes that gap the standard way: after fitting, keep
the **core samples** (``DBSCAN.components_`` -- the points that had at least
``min_samples`` neighbours within ``eps``). A new point belongs to a cluster
when it lies within ``eps`` of any core sample, and is noise otherwise. That is
exactly the rule DBSCAN itself uses to absorb border points into a cluster, so
extending it to unseen points is consistent with how the clustering was built.

Two instances are trained (see ``models.train_models``): one over per-request
features, and one over per-IP recon vectors, because a low-and-slow scan is
only visible in aggregate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

import numpy as np
import pandas as pd
from sklearn.neighbors import KDTree, NearestNeighbors
from sklearn.preprocessing import StandardScaler

from .config import CONFIG, Config


@dataclass
class DBScanDetector:
    """A fitted DBSCAN reduced to what is needed to score unseen points.

    ``core_samples`` are stored already scaled, so scoring only has to transform
    the incoming rows. An empty ``core_samples`` means the detector is **inert**:
    ``is_noise`` is all-False and ``score`` all-zero. That is the safe direction
    -- a degenerate fit must never cause every request to be flagged.
    """

    scaler: StandardScaler | None
    core_samples: np.ndarray
    eps: float
    feature_names: list[str] = field(default_factory=list)

    @property
    def enabled(self) -> bool:
        return self.scaler is not None and len(self.core_samples) > 0 and self.eps > 0

    def _neighbors(self) -> NearestNeighbors:
        """Spatial index over the core samples, built once and cached.

        Built lazily rather than stored as a field so the persisted artifact
        stays a plain array -- and so a bundle pickled before this existed still
        loads. A brute-force pairwise distance matrix here would be
        (n_rows x n_core), which on a full training log is tens of gigabytes.
        """
        nn = getattr(self, "_nn_cache", None)
        if nn is None:
            nn = NearestNeighbors(n_neighbors=1).fit(self.core_samples)
            object.__setattr__(self, "_nn_cache", nn)
        return nn

    def _distances(self, X: pd.DataFrame) -> np.ndarray:
        """Distance from each row to its nearest core sample."""
        # Select our own columns so a model saved before a feature was added
        # still scores correctly against a wider frame.
        Xs = self.scaler.transform(X[self.feature_names].to_numpy(dtype=float))
        dist, _ = self._neighbors().kneighbors(Xs, n_neighbors=1)
        return dist[:, 0]

    def is_noise(self, X: pd.DataFrame) -> np.ndarray:
        """True per row when the point has no core sample within ``eps``."""
        if not self.enabled or len(X) == 0:
            return np.zeros(len(X), dtype=bool)
        return self._distances(X) > self.eps

    def score(self, X: pd.DataFrame) -> np.ndarray:
        """Outlier score in [0, 1]: distance to the nearest core sample as a
        fraction of ``eps``, clipped. 0 means "sits on a dense region"."""
        if not self.enabled or len(X) == 0:
            return np.zeros(len(X), dtype=float)
        return np.clip(self._distances(X) / self.eps, 0.0, 1.0)


def _inert(feature_names: Sequence[str]) -> DBScanDetector:
    return DBScanDetector(
        scaler=None, core_samples=np.empty((0, 0)), eps=0.0,
        feature_names=list(feature_names),
    )


def _auto_eps(Xs: np.ndarray, min_samples: int, percentile: float) -> float:
    """k-distance heuristic: the ``percentile``-th percentile of every point's
    distance to its ``min_samples``-th nearest neighbour.

    This is the standard way to pick ``eps`` (the "knee" of the sorted
    k-distance curve), made deterministic by taking a fixed percentile instead
    of eyeballing a plot. It adapts per deployment, which matters because the
    right eps depends entirely on how tightly that site's traffic clusters.
    """
    n = len(Xs)
    k = min(min_samples, n - 1)
    # kneighbors returns the point itself first (distance 0), so ask for k+1
    # and take the last column. Uses a spatial index -- a full pairwise matrix
    # would be O(n^2) memory, ~90 GB on a 19k-request training log.
    nn = NearestNeighbors(n_neighbors=k + 1).fit(Xs)
    dists, _ = nn.kneighbors(Xs)
    kdist = dists[:, k]
    return float(np.percentile(kdist, percentile))


def _core_mask(Xs: np.ndarray, eps: float, min_samples: int) -> np.ndarray:
    """DBSCAN's core-point rule: at least ``min_samples`` points, the point
    itself included, within ``eps``.

    Same result as ``DBSCAN(eps, min_samples).fit(Xs).core_sample_indices_``,
    but the spatial index only counts neighbours, so no neighbour lists are
    stored. sklearn's DBSCAN keeps them all: on production traffic about
    12,000 per request, which ran a 154,855-line training log out of memory.
    The clusters themselves are not needed: the detector keeps only the core
    samples.
    """
    counts = KDTree(Xs).query_radius(Xs, r=eps, count_only=True)
    return counts >= min_samples


def fit_dbscan(
    X: pd.DataFrame, feature_names: Sequence[str], config: Config | None = None
) -> DBScanDetector:
    """Standardise, pick ``eps``, cluster, and keep the core samples.

    Returns an inert detector when the data cannot support a meaningful
    clustering (empty, or fewer rows than ``min_samples``) rather than raising,
    matching the graceful-degradation pattern used across this package.
    """
    config = config or CONFIG
    feature_names = list(feature_names)
    min_samples = config.dbscan_min_samples

    if len(X) <= min_samples:
        return _inert(feature_names)

    values = X[feature_names].to_numpy(dtype=float)
    scaler = StandardScaler()
    # StandardScaler sets scale_=1 for zero-variance columns, so a feature that
    # never varies contributes 0 distance instead of NaN. It sees every row;
    # only the density fit below is sampled.
    Xs = scaler.fit_transform(values)
    max_rows = max(config.dbscan_max_rows, min_samples + 1)
    if len(Xs) > max_rows:
        # Fixed seed, so retraining on the same log gives the same model.
        # DBSCAN only corroborates another signal (detector._decide), so a
        # rare legitimate pattern the sample leaves out cannot block anyone.
        pick = np.random.default_rng(0).choice(len(Xs), max_rows, replace=False)
        Xs = Xs[np.sort(pick)]

    eps = config.dbscan_eps or _auto_eps(
        Xs, min_samples, config.dbscan_eps_percentile
    )
    if not eps > 0:
        # Degenerate: every point identical. No meaningful density structure.
        return _inert(feature_names)

    core = Xs[_core_mask(Xs, eps, min_samples)]
    if len(core) == 0:
        return _inert(feature_names)

    return DBScanDetector(
        scaler=scaler, core_samples=core, eps=eps, feature_names=feature_names
    )
