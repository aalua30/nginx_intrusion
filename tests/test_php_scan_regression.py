"""Regression: the production PHP-recognition scan must be caught, and caught early.

Source incident (16 Aug 2026, ``logs/access.log-20260817``): two foreign IPs
walked several hundred candidate PHP paths against an ASP.NET-only site. NIDS
was watching that log and did not stop it. Post-mortem findings, each of which
this file pins:

* Only 34 of 284 requests were auto-labelled, so the Random Forest had never
  been trained on this attack class -- 312 of the scan's ``.php`` paths matched
  no signature at all.
* The rate detector did eventually score 1.0, but not until **request #40**
  (``error_flood`` needs ``2 * rate_min_count`` requests in the window), by
  which point the scan was essentially complete.
* Every request carried an empty User-Agent and an empty Referer -- the single
  cleanest signal in the log, and one nothing looked at.

``samples/php_scan_20260816.log`` holds the first 30 verbatim lines of that
scan, including the 301/404 redirect pairing that diluted the window's 4xx
fraction to 0.494 against a 0.5 threshold.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from nids.config import Config
from nids.detector import Detector
from nids.features import build_features
from nids.labeler import auto_label
from nids.models import RateDetector, learn_site_extensions, load_models, train_models
from nids.parser import LogEntry, parse_file
from nids.store import Store

_SCAN_LOG = Path(__file__).resolve().parent.parent / "samples" / "php_scan_20260816.log"


@pytest.fixture(scope="module")
def scan_entries() -> list[LogEntry]:
    entries = list(parse_file(str(_SCAN_LOG)))
    assert entries, "the recorded scan sample must parse"
    return entries


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
        nginx_bin="no-such-nginx-binary", allowlist=("127.0.0.1",),
    )


def _benign_traffic(reference: LogEntry, n: int = 400) -> list[LogEntry]:
    """Ordinary ASP.NET browsing, so the site's extension set can be learned."""
    pages = ["Acceso.aspx", "Home.aspx", "Poliza.aspx", "Reporte.aspx"]
    out = []
    for i in range(n):
        out.append(LogEntry(
            ip=f"10.10.3.{i % 40}",
            ts=reference.ts - timedelta(days=2) + timedelta(seconds=17 * i),
            method="GET", path=f"/CPres2026/{pages[i % len(pages)]}", query="",
            protocol="HTTP/1.1", status=200, bytes=9408,
            referer="https://site/CPres2026/Home.aspx",
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)", raw="",
        ))
    return out


# --- the log format itself -------------------------------------------------


def test_the_production_log_format_parses(scan_entries):
    """These lines carry a third quoted field after the UA; if the parser
    dropped them, nothing downstream would ever see the scan."""
    assert len(scan_entries) == 30
    e = scan_entries[0]
    assert e.ip == "68.155.156.252"
    assert e.user_agent == "-"
    assert e.referer == "-"


# --- the specific gaps that let it through ---------------------------------


def test_every_scan_request_is_now_auto_labelled(scan_entries):
    """Before: 34/284 labelled, so the RF never learned this attack class."""
    X = build_features(scan_entries, site_extensions=("aspx", "axd", "gif", "jpg", "png"))
    labels = auto_label(X)
    assert labels.sum() == len(scan_entries)


def test_the_rate_detector_alone_still_misses_the_opening_of_the_scan(scan_entries):
    """Pins *why* a new signal was needed rather than a threshold tweak.

    error_flood only reaches 1.0 at 2*rate_min_count requests in the window, so
    the first tranche of the scan scores zero however fast it arrives.
    """
    cfg = Config()
    X = build_features(scan_entries)
    rate = RateDetector(cfg).score_series(
        [e.ip for e in scan_entries],
        X["reqs_in_window"].to_numpy(),
        X["frac_4xx_window"].to_numpy(),
    )
    assert rate[0] == 0.0
    assert not RateDetector(cfg).is_anomalous(rate[:10].max())


def test_the_first_scan_request_is_labelled_immediately(scan_entries):
    """The whole point: detection at request #1, not #40."""
    X = build_features(scan_entries[:1], site_extensions=("aspx",))
    assert auto_label(X)[0] == 1


def test_redirects_do_not_teach_us_that_php_is_a_site_extension(scan_entries):
    """The scan's 301s must not enter the learned set (2xx-only learning)."""
    learned = learn_site_extensions(
        _benign_traffic(scan_entries[0]) + scan_entries, Config()
    )
    assert "php" not in learned
    assert "aspx" in learned


# --- end to end ------------------------------------------------------------


def test_trained_detector_blocks_the_scan(tmp_path, scan_entries):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    benign = _benign_traffic(scan_entries[0])

    train_models(benign + scan_entries, cfg, store)
    detector = Detector(load_models(store, cfg), store, cfg, RateDetector(cfg))

    results = detector.evaluate(benign + scan_entries)
    by_ip = {}
    for r in results:
        by_ip.setdefault(r.entry.ip, []).append(r)

    scan_results = by_ip["68.155.156.252"]
    blocked = [r for r in scan_results if r.verdict == 1]
    assert blocked, "the recorded production scan must be blocked"

    # And it must be caught near the start, not after the scan has finished.
    first_blocked = min(i for i, r in enumerate(scan_results) if r.verdict == 1)
    assert first_blocked < 5, (
        f"first block at request #{first_blocked + 1}; the whole point of the "
        "new signals is to fire before the scan completes"
    )


def test_a_never_before_seen_scan_is_blocked_from_its_first_request(tmp_path, scan_entries):
    """The hardest case, and the one that actually happened.

    The model is trained on clean traffic ONLY -- it has never seen a PHP probe,
    exactly like the production deployment on 16 Aug 2026. Routing the signature
    through the Random Forest cannot work here, because the RF has no such
    training example. The signature block path must stop it anyway.
    """
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    benign = _benign_traffic(scan_entries[0])

    train_models(benign, cfg, store)  # NO scan in the training data
    detector = Detector(load_models(store, cfg), store, cfg, RateDetector(cfg))

    results = detector.evaluate(benign + scan_entries)
    scan_results = [r for r in results if r.entry.ip == "68.155.156.252"]

    assert scan_results[0].verdict == 1, (
        "an untrained-for scan must still be blocked on its first request"
    )
    assert "signature" in scan_results[0].reason


def test_legitimate_traffic_is_not_blocked_by_the_new_signals(tmp_path, scan_entries):
    """The other half of the requirement: no new false positives."""
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    benign = _benign_traffic(scan_entries[0])

    train_models(benign + scan_entries, cfg, store)
    detector = Detector(load_models(store, cfg), store, cfg, RateDetector(cfg))

    results = detector.evaluate(benign + scan_entries)
    benign_blocked = [
        r for r in results if r.entry.ip.startswith("10.10.3.") and r.verdict == 1
    ]
    assert not benign_blocked, (
        f"{len(benign_blocked)} ordinary ASP.NET requests were blocked"
    )
