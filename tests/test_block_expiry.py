"""``NIDS_BLOCK_TTL`` must actually expire blocks in a running deployment.

``Blocker.sweep()`` existed and worked, but nothing outside a unit test ever
called it: a block written with an expiry stayed in ``blocklist.conf`` forever,
so a TTL was silently the same as "permanent". These tests pin that both
runtime paths -- the long-running ``watch`` and a cron-driven ``detect`` --
lift expired blocks.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
import time
from pathlib import Path

import pytest

from nids.blocker import Blocker
from nids.config import Config
from nids.detector import DetectionResult
from nids.store import Store
from nids import tailer
from nids.tailer import watch

SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "attacks.log"
_LINE = ('10.0.0.5 - - [22/Sep/2026:10:00:{s:02d} -0600] "GET /App/Home.aspx HTTP/1.1" '
         '200 512 "-" "Mozilla/5.0"\n')


class _Clock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _cfg(tmp_path: Path, **kw) -> Config:
    kw.setdefault("nginx_bin", "no-such-nginx-binary")
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", **kw,
    )


def _expire(store: Store, blocker: Blocker, ip: str) -> None:
    """Put an already-expired block in force, as an earlier run would have."""
    store.upsert_block(ip, reason="rate", expires_at=time.time() - 1)
    blocker.write_file()


class _BenignDetector:
    """Scores everything benign, so only the sweep can change the blocklist."""

    def evaluate_stream(self, entry, recent):
        return DetectionResult(entry=entry, rf_score=0.0, iso_score=0.0,
                               rate_score=0.0, verdict=0, reason="")


# --- the throttled sweeper -------------------------------------------------


def test_sweeper_sweeps_on_first_call(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    blocker = Blocker(store, cfg)
    _expire(store, blocker, "203.0.113.7")

    tailer.BlockSweeper(blocker, clock=_Clock()).maybe_sweep()

    assert store.active_blocks() == []
    assert "203.0.113.7" not in cfg.blocklist_path.read_text()


def test_sweeper_is_throttled_between_intervals(tmp_path):
    """A busy log must not mean a blocklist query per request."""
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    blocker = Blocker(store, cfg)
    clock = _Clock()
    sweeper = tailer.BlockSweeper(blocker, clock=clock)
    sweeper.maybe_sweep()

    _expire(store, blocker, "203.0.113.7")
    clock.advance(tailer.BlockSweeper.INTERVAL_SECONDS - 1)
    sweeper.maybe_sweep()
    assert [b["ip"] for b in store.active_blocks()] == ["203.0.113.7"]

    clock.advance(1)
    sweeper.maybe_sweep()
    assert store.active_blocks() == []


def test_sweeper_leaves_unexpired_blocks_alone(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    blocker = Blocker(store, cfg)
    store.upsert_block("203.0.113.7", reason="rate", expires_at=time.time() + 3600)
    store.upsert_block("198.51.100.9", reason="rf", expires_at=None)

    tailer.BlockSweeper(blocker, clock=_Clock()).maybe_sweep()

    assert {b["ip"] for b in store.active_blocks()} == {"203.0.113.7", "198.51.100.9"}


# --- the runtime paths -----------------------------------------------------


def test_watch_lifts_an_expired_block(tmp_path):
    cfg = _cfg(tmp_path, block_ttl_seconds=60)
    store = Store(cfg)
    blocker = Blocker(store, cfg)
    _expire(store, blocker, "203.0.113.7")

    log = tmp_path / "access.log"
    log.write_text("".join(_LINE.format(s=i) for i in range(3)), encoding="utf-8")
    watch(str(log), _BenignDetector(), store, blocker, cfg,
          from_start=True, max_lines=3)

    assert store.active_blocks() == []
    assert "deny 203.0.113.7;" not in cfg.blocklist_path.read_text()


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """Import nids.py against an isolated data directory (see test_cli_block)."""
    for var, value in {
        "NIDS_DATA_DIR": tmp_path,
        "NIDS_DB_PATH": tmp_path / "nids.db",
        "NIDS_MODEL_DIR": tmp_path / "models",
        "NIDS_CHROMA_DIR": tmp_path / "chroma",
        "NIDS_BLOCKLIST_PATH": tmp_path / "nginx" / "blocklist.conf",
        "NIDS_GEOIP_DB": tmp_path / "none.mmdb",
        "NIDS_NGINX_BIN": "no-such-nginx-binary",
        "NIDS_BLOCK_TTL": "60",
    }.items():
        monkeypatch.setenv(var, str(value))

    import nids.config as config_module

    importlib.reload(config_module)
    spec = importlib.util.spec_from_file_location(
        "nids_cli", Path(__file__).resolve().parent.parent / "nids.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["nids_cli"] = module
    spec.loader.exec_module(module)
    yield module, config_module.CONFIG
    importlib.reload(config_module)


def test_detect_lifts_an_expired_block(cli, tmp_path):
    """A deployment that runs `detect` from cron, with no `watch`, must still
    see its blocks expire."""
    module, config = cli
    assert module.main(["train", "--log", str(SAMPLES)]) == 0

    store = Store(config)
    _expire(store, Blocker(store, config), "203.0.113.7")

    clean = tmp_path / "clean.log"
    clean.write_text(_LINE.format(s=0), encoding="utf-8")
    assert module.main(["detect", "--log", str(clean)]) == 0

    assert "deny 203.0.113.7;" not in config.blocklist_path.read_text()
