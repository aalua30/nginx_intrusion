"""The behavioral score is observe-only: it must never change a block verdict."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from nids.behavior import train_behavior
from nids.config import Config
from nids.detector import Detector
from nids.geoip import GeoIP
from nids.models import RateDetector, load_models, train_models
from nids.parser import LogEntry
from nids.store import Store

_T0 = datetime(2026, 7, 13, 16, 0, 0, tzinfo=timezone.utc)


def _entry(ip, path, offset_s, status=200):
    return LogEntry(
        ip=ip, ts=_T0 + timedelta(seconds=offset_s), method="GET", path=path,
        query="", protocol="HTTP/1.1", status=status, bytes=100,
        referer="-", user_agent="Mozilla/5.0", raw="",
    )


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        nginx_bin="no-such-nginx-binary", allowlist=("127.0.0.1",),
        geoip_db_path=tmp_path / "none.mmdb",
    )


def _traffic():
    entries = []
    for i in range(15):  # normal users: login -> home -> report
        ip = f"10.0.0.{i}"
        base = i * 4000
        entries += [
            _entry(ip, "/App/Acceso.aspx", base),
            _entry(ip, "/App/Home.aspx", base + 20),
            _entry(ip, "/App/Report.aspx", base + 40),
        ]
    # One IP with normal volume/paths/status but weird navigation: it skips the
    # login and reverses the order. Signature-clean, so rf/iso/rate see nothing
    # special, but it is behaviorally anomalous.
    entries += [
        _entry("10.0.5.5", "/App/Report.aspx", 500000),
        _entry("10.0.5.5", "/App/Home.aspx", 500020),
    ]
    return entries


def test_anomalous_behavior_does_not_change_verdict(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    entries = _traffic()

    train_models(entries, cfg, store)
    train_behavior(entries, cfg, store)
    models = load_models(store, cfg)

    # Two detectors over identical inputs: one behavior-blind, one behavior-aware.
    blind = Detector(models, store, cfg, RateDetector(cfg))
    from nids.behavior import load_behavior
    aware = Detector(models, store, cfg, RateDetector(cfg),
                     behavior=load_behavior(store, cfg), geoip=GeoIP(cfg))

    blind_results = blind.evaluate(entries)
    aware_results = aware.evaluate(entries)

    # The whole point: adding behavioral scoring changes NO verdict and NO
    # reason. Isolation Forest may still flag ~contamination outliers, but the
    # two detectors must agree request-for-request.
    assert [r.verdict for r in aware_results] == [r.verdict for r in blind_results]
    assert [r.reason for r in aware_results] == [r.reason for r in blind_results]

    # Behavior still *distinguishes* the odd navigation from a normal session.
    odd = max(r.behavior_score for r in aware_results if r.entry.ip == "10.0.5.5")
    normal = max(r.behavior_score for r in aware_results if r.entry.ip == "10.0.0.0")
    assert odd > normal
