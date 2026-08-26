"""The live session must advance exactly once per request.

``evaluate_stream`` has two consumers of the open per-IP session -- the IP-level
DBSCAN detector and the observe-only behavioral model. Each calling
``LiveSessionTracker.update`` independently would count every request twice,
inflating the session's request count and every rate derived from it.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from nids.behavior import load_behavior, train_behavior
from nids.config import Config
from nids.detector import Detector
from nids.models import RateDetector, load_models, train_models
from nids.parser import LogEntry
from nids.store import Store

_T0 = datetime(2026, 8, 16, 4, 0, 0, tzinfo=timezone.utc)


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


def _training_traffic():
    """Sessions of varying length/timing.

    The variation is required, not cosmetic: identical sessions collapse to a
    single point after standardisation, the k-distance heuristic derives
    eps = 0, and fit_dbscan correctly returns an *inert* IP detector -- which
    would make this test pass without ever exercising the path it guards.
    """
    entries = []
    for i in range(40):
        ip = f"10.0.0.{i}"
        base = i * 40_000
        # Both the request count and the inter-arrival gap vary per session, so
        # no two sessions land on the same point after standardisation.
        for j in range(2 + (i % 7)):
            entries.append(_entry(ip, f"/App/Page{j}.aspx", base + (5 + i) * j))
    return entries


def test_live_session_counts_each_request_once(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    entries = _training_traffic()
    models, _ = train_models(entries, cfg, store)
    assert models.dbscan_ip.enabled, "precondition: the IP-level detector must be active"
    train_behavior(entries, cfg, store)

    detector = Detector(
        load_models(store, cfg), store, cfg, RateDetector(cfg),
        behavior=load_behavior(store, cfg),
    )

    stream = [_entry("10.0.9.9", f"/App/Page{i}.aspx", 500_000 + i) for i in range(5)]
    for i, e in enumerate(stream):
        detector.evaluate_stream(e, stream[max(0, i - 3):i])

    session = detector.live_sessions.update(stream[-1])
    # 5 streamed requests + the one this assertion just added = 6.
    assert session.total_requests == 6, (
        "the open session advanced more than once per request -- DBSCAN and the "
        "behavioral model must share a single LiveSessionTracker.update() call"
    )
