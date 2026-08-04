"""The block policy: RF or rate decides; the Isolation Forest only corroborates.

The IsolationForest's ``contamination`` is a quota, not a confidence
threshold -- it labels ~5% of traffic anomalous however clean that traffic
is. Measured on real traffic before this policy, 83% of all blocks were
ISO-only and 96.7% of those came from ordinary browsers hitting the site's
own pages, so ISO must never block on its own.
"""

from pathlib import Path

import pytest

from nids.config import Config
from nids.detector import Detector
from nids.store import Store


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
        allowlist=("127.0.0.1",), rf_threshold=0.6,
    )


@pytest.fixture
def detector(tmp_path):
    """A Detector with no models loaded -- _decide() is pure policy logic and
    doesn't touch them."""
    cfg = _cfg(tmp_path)
    return Detector(models=None, store=Store(cfg), config=cfg)


# rate=1.0 is at RateDetector.is_anomalous's threshold; 0.0 is quiet.
_RATE_FIRES, _RATE_QUIET = 1.0, 0.0


def test_iso_alone_never_blocks(detector):
    verdict, reason = detector._decide("9.9.9.9", rf=0.0, iso_outlier=True, rate=_RATE_QUIET)
    assert verdict == 0
    assert "iso" not in reason


def test_rf_alone_blocks(detector):
    verdict, reason = detector._decide("9.9.9.9", rf=0.95, iso_outlier=False, rate=_RATE_QUIET)
    assert verdict == 1
    assert reason == "rf"


def test_rate_alone_blocks(detector):
    verdict, reason = detector._decide("9.9.9.9", rf=0.0, iso_outlier=False, rate=_RATE_FIRES)
    assert verdict == 1
    assert reason == "rate"


def test_iso_corroborates_rf(detector):
    verdict, reason = detector._decide("9.9.9.9", rf=0.95, iso_outlier=True, rate=_RATE_QUIET)
    assert verdict == 1
    assert reason == "rf,iso", "iso should be recorded as corroborating, not dropped"


def test_iso_corroborates_rate(detector):
    verdict, reason = detector._decide("9.9.9.9", rf=0.0, iso_outlier=True, rate=_RATE_FIRES)
    assert verdict == 1
    assert reason == "rate,iso"


def test_nothing_fires_is_benign(detector):
    verdict, reason = detector._decide("9.9.9.9", rf=0.0, iso_outlier=False, rate=_RATE_QUIET)
    assert (verdict, reason) == (0, "")


def test_allowlisted_ip_is_never_blocked_even_with_every_signal(detector):
    verdict, reason = detector._decide("127.0.0.1", rf=1.0, iso_outlier=True, rate=_RATE_FIRES)
    assert verdict == 0
    assert reason == "allowlisted"


def test_rf_below_threshold_does_not_block(detector):
    verdict, _ = detector._decide("9.9.9.9", rf=0.59, iso_outlier=False, rate=_RATE_QUIET)
    assert verdict == 0
