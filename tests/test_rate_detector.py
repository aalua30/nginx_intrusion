"""Tests for the per-IP time-series rate detector."""

from nids.config import Config
from nids.models import RateDetector


def _cfg():
    return Config(rate_min_count=20, rate_z_threshold=3.0, rate_err_frac=0.5)


def test_error_flood_is_anomalous():
    rd = RateDetector(_cfg())
    # 40 requests in the window, all 4xx -> clear scanning flood.
    ips = ["1.1.1.1"] * 40
    counts = list(range(1, 41))
    frac4 = [1.0] * 40
    scores = rd.score_series(ips, counts, frac4)
    assert rd.is_anomalous(scores[-1]), scores[-1]


def test_large_but_successful_burst_not_flagged():
    rd = RateDetector(_cfg())
    # A busy client loading many assets (all 200s) must NOT be flagged.
    ips = ["2.2.2.2"] * 40
    counts = list(range(1, 41))
    frac4 = [0.0] * 40
    scores = rd.score_series(ips, counts, frac4)
    assert not rd.is_anomalous(scores[-1])


def test_small_bursts_never_fire():
    rd = RateDetector(_cfg())
    ips = ["3.3.3.3"] * 5
    counts = [1, 2, 3, 4, 5]  # below rate_min_count
    frac4 = [1.0] * 5
    scores = rd.score_series(ips, counts, frac4)
    assert not any(rd.is_anomalous(s) for s in scores)
