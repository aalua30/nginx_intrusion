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


# --- Signature: blocks on its own, without RF training ---------------------


def test_signature_alone_blocks(detector):
    """The point of the path: an unambiguous attack the RF has never been
    trained on must still be stopped."""
    verdict, reason = detector._decide(
        "9.9.9.9", rf=0.0, iso_outlier=False, rate=_RATE_QUIET, signature_hit=True
    )
    assert verdict == 1
    assert reason == "signature"


def test_signature_is_recorded_alongside_other_signals(detector):
    verdict, reason = detector._decide(
        "9.9.9.9", rf=0.95, iso_outlier=False, rate=_RATE_QUIET, signature_hit=True
    )
    assert verdict == 1
    assert reason == "signature,rf"


def test_signature_lets_the_corroborating_detectors_attach(detector):
    _, reason = detector._decide(
        "9.9.9.9", rf=0.0, iso_outlier=True, rate=_RATE_QUIET,
        signature_hit=True, dbscan_noise=True,
    )
    assert reason == "signature,dbscan,iso"


def test_allowlisted_ip_is_never_blocked_by_a_signature(detector):
    verdict, reason = detector._decide(
        "127.0.0.1", rf=0.0, iso_outlier=False, rate=_RATE_QUIET, signature_hit=True
    )
    assert verdict == 0
    assert reason == "allowlisted"


def test_signature_defaults_to_absent(detector):
    assert detector._decide("9.9.9.9", rf=0.0, iso_outlier=False, rate=_RATE_QUIET) == (0, "")


# --- DBSCAN: corroborating signal, like the Isolation Forest ---------------
#
# DBSCAN has no contamination quota, so unlike ISO it does not manufacture a
# fixed fraction of outliers. It is still held to corroboration-only, so a
# density artefact alone can never take an IP offline.


def test_dbscan_alone_never_blocks(detector):
    verdict, reason = detector._decide(
        "9.9.9.9", rf=0.0, iso_outlier=False, rate=_RATE_QUIET, dbscan_noise=True
    )
    assert verdict == 0
    assert "dbscan" not in reason


def test_dbscan_corroborates_rf(detector):
    verdict, reason = detector._decide(
        "9.9.9.9", rf=0.95, iso_outlier=False, rate=_RATE_QUIET, dbscan_noise=True
    )
    assert verdict == 1
    assert reason == "rf,dbscan"


def test_dbscan_corroborates_rate(detector):
    verdict, reason = detector._decide(
        "9.9.9.9", rf=0.0, iso_outlier=False, rate=_RATE_FIRES, dbscan_noise=True
    )
    assert verdict == 1
    assert reason == "rate,dbscan"


def test_both_unsupervised_detectors_corroborate_together(detector):
    verdict, reason = detector._decide(
        "9.9.9.9", rf=0.95, iso_outlier=True, rate=_RATE_FIRES, dbscan_noise=True
    )
    assert verdict == 1
    assert reason == "rf,rate,dbscan,iso"


def test_neither_unsupervised_detector_can_block_alone(detector):
    """Both corroborating signals firing at once is still not evidence."""
    verdict, reason = detector._decide(
        "9.9.9.9", rf=0.0, iso_outlier=True, rate=_RATE_QUIET, dbscan_noise=True
    )
    assert (verdict, reason) == (0, "")


def test_allowlisted_ip_is_never_blocked_by_dbscan(detector):
    verdict, reason = detector._decide(
        "127.0.0.1", rf=1.0, iso_outlier=True, rate=_RATE_FIRES, dbscan_noise=True
    )
    assert verdict == 0
    assert reason == "allowlisted"


def test_dbscan_defaults_to_quiet_for_callers_that_do_not_pass_it(detector):
    """A model bundle trained before DBSCAN existed supplies no flag; the
    verdict must be exactly what it was before."""
    assert detector._decide("9.9.9.9", rf=0.95, iso_outlier=False, rate=_RATE_QUIET) == (1, "rf")
