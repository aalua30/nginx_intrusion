"""End-to-end: train on mixed traffic, then detect + block attackers."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from nids.blocker import Blocker
from nids.config import Config
from nids.detector import Detector
from nids.models import RateDetector, load_models, train_models
from nids.parser import LogEntry, parse_file
from nids.pipeline import handle_result
from nids.store import Store

SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "attacks.log"


def _benign(n: int) -> list[LogEntry]:
    base = datetime(2024, 10, 6, 12, 0, 0, tzinfo=timezone.utc)
    out = []
    for i in range(n):
        out.append(LogEntry(
            ip=f"10.0.0.{i % 20}", ts=base + timedelta(seconds=i * 7),
            method="GET", path=f"/page/{i % 5}.html", query="", protocol="HTTP/1.1",
            status=200, bytes=1000, referer="-",
            user_agent="Mozilla/5.0 (Windows NT 10.0; Firefox/131.0)", raw="",
        ))
    return out


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        nginx_bin="no-such-nginx-binary", allowlist=("127.0.0.1",),
    )


def test_train_detect_block(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)

    attacks = list(parse_file(str(SAMPLES)))
    assert attacks, "sample attack log should parse"
    train_entries = _benign(150) + attacks

    _, metrics = train_models(train_entries, cfg, store)
    assert metrics["n_attacks"] > 0
    # RF should have learned something (or be single-class if labeling was odd).
    assert "rf" in metrics

    # Reload models from disk (proves persistence + registry work).
    models = load_models(store, cfg)
    assert models is not None
    detector = Detector(models, store, cfg, RateDetector(cfg))

    results = detector.evaluate(attacks)
    for r in results:
        handle_result(store, blocker=Blocker(store, cfg), result=r)

    blocked = {r.entry.ip for r in results if r.verdict == 1}
    # All three attacker IPs must be caught.
    assert "203.0.113.66" in blocked
    assert "198.51.100.23" in blocked
    assert "192.0.2.99" in blocked

    content = (tmp_path / "nginx" / "blocklist.conf").read_text()
    assert "deny 203.0.113.66;" in content
    assert "deny 198.51.100.23;" in content


def test_benign_traffic_not_blocked(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    attacks = list(parse_file(str(SAMPLES)))
    train_models(_benign(150) + attacks, cfg, store)
    models = load_models(store, cfg)
    detector = Detector(models, store, cfg, RateDetector(cfg))

    benign = _benign(30)
    results = detector.evaluate(benign)
    assert all(r.verdict == 0 for r in results), \
        [(r.entry.ip, r.reason) for r in results if r.verdict == 1]
