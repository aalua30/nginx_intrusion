"""An already-blocked attacker must not trigger an nginx reload per request.

nginx still *logs* a request it denies (as a 403), so a blocked scanner keeps
appearing in the access log ``watch`` is tailing. Every one of those lines
scores malicious again, and ``Blocker.block`` used to rewrite the blocklist and
run ``nginx -t`` + reload for each -- a 338-request PHP scan meant ~338 reloads
of the production nginx, for rules that were already in force.

Two things must still hold:

* the repeat hit is *recorded* (``hits``/``last_seen``), so the blocklist
  stays an honest account of who is still knocking;
* if the last reload **failed**, a repeat hit still retries it. Skipping it
  there would mean a broken-then-fixed sudoers setup never gets re-applied.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

from nids.blocker import Blocker
from nids.config import Config
from nids.detector import DetectionResult
from nids.store import Store
from nids.tailer import watch


def _cfg(tmp_path: Path, **kw) -> Config:
    kw.setdefault("nginx_bin", sys.executable)  # a real binary: reload() runs
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", allowlist=("127.0.0.1",), **kw,
    )


class _Nginx:
    """Stands in for subprocess.run; counts reload cycles, can be made to fail."""

    def __init__(self):
        self.calls: list[list[str]] = []
        self.fail = False

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        return subprocess.CompletedProcess(
            cmd, returncode=1 if self.fail else 0, stdout="",
            stderr="nginx: [emerg] test failure" if self.fail else "",
        )

    def reloads(self, cfg: Config) -> int:
        return sum(1 for c in self.calls if c == cfg.reload_cmd.split())

    def validations(self, cfg: Config) -> int:
        return sum(1 for c in self.calls if c == cfg.validate_cmd.split())


@pytest.fixture
def nginx(monkeypatch):
    fake = _Nginx()
    monkeypatch.setattr("nids.blocker.subprocess.run", fake)
    return fake


def _setup(tmp_path, **kw):
    cfg = _cfg(tmp_path, **kw)
    store = Store(cfg)
    return Blocker(store, cfg), store, cfg


def _row(store: Store, ip: str):
    return store.conn.execute("SELECT * FROM blocklist WHERE ip=?", (ip,)).fetchone()


# --- the storm -------------------------------------------------------------


def test_repeat_hits_on_a_blocked_ip_reload_nginx_once(tmp_path, nginx):
    blocker, store, cfg = _setup(tmp_path)
    for _ in range(10):
        blocker.block("203.0.113.7", reason="signature")

    assert nginx.validations(cfg) == 1
    assert nginx.reloads(cfg) == 1


def test_repeat_hit_reports_no_state_change_but_is_counted(tmp_path, nginx):
    blocker, store, cfg = _setup(tmp_path)
    assert blocker.block("203.0.113.7", reason="signature") is True
    assert blocker.block("203.0.113.7", reason="rf") is False

    row = _row(store, "203.0.113.7")
    assert row["hits"] == 2
    assert row["active"] == 1


def test_repeat_hit_still_extends_a_ttl_block(tmp_path, nginx, monkeypatch):
    """A scanner that keeps hammering stays blocked for as long as it does.

    Guards existing behaviour the fix must not lose: the old upsert path
    pushed expiry forward on every hit."""
    blocker, store, cfg = _setup(tmp_path, block_ttl_seconds=600)
    blocker.block("203.0.113.7", reason="signature")
    first = _row(store, "203.0.113.7")["expires_at"]

    real_time = time.time
    monkeypatch.setattr("nids.blocker.time.time", lambda: real_time() + 300)
    blocker.block("203.0.113.7", reason="signature")
    assert _row(store, "203.0.113.7")["expires_at"] > first


def test_hit_inside_an_active_subnet_block_does_not_reload(tmp_path, nginx):
    blocker, store, cfg = _setup(tmp_path)
    assert blocker.block_network("68.155.0.0/16", reason="php scan") is True
    cycles = nginx.reloads(cfg)

    for _ in range(5):
        blocker.block("68.155.146.130", reason="signature")

    assert nginx.reloads(cfg) == cycles


def test_hit_inside_an_active_subnet_block_adds_no_host_rule(tmp_path, nginx):
    """The /16 already denies the host; a host rule beside it is redundant,
    and reactivating a superseded row would overwrite its 'covered by' reason."""
    blocker, store, cfg = _setup(tmp_path)
    blocker.block_network("68.155.0.0/16", reason="php scan")
    blocker.block("68.155.146.130", reason="signature")

    assert [b["ip"] for b in store.active_blocks()] == ["68.155.0.0/16"]
    assert "deny 68.155.146.130;" not in cfg.blocklist_path.read_text()
    assert _row(store, "68.155.0.0/16")["hits"] == 2


def test_a_new_ip_is_still_blocked_and_reloaded(tmp_path, nginx):
    blocker, store, cfg = _setup(tmp_path)
    blocker.block("203.0.113.7", reason="signature")
    assert blocker.block("198.51.100.9", reason="rf") is True

    assert nginx.reloads(cfg) == 2
    assert "deny 198.51.100.9;" in cfg.blocklist_path.read_text()


def test_an_unblocked_ip_that_returns_is_blocked_again(tmp_path, nginx):
    blocker, store, cfg = _setup(tmp_path)
    blocker.block("203.0.113.7", reason="signature")
    blocker.unblock("203.0.113.7")
    cycles = nginx.reloads(cfg)

    assert blocker.block("203.0.113.7", reason="signature") is True
    assert nginx.reloads(cfg) == cycles + 1
    assert "deny 203.0.113.7;" in cfg.blocklist_path.read_text()


# --- enforcement that has not taken is retried ------------------------------


def test_repeat_hit_retries_a_reload_that_failed(tmp_path, nginx):
    blocker, store, cfg = _setup(tmp_path)
    nginx.fail = True
    blocker.block("203.0.113.7", reason="signature")
    assert store.last_reload()["ok"] == 0

    nginx.fail = False  # operator fixes sudoers / the nginx config
    blocker.block("203.0.113.7", reason="signature")

    assert store.last_reload()["ok"] == 1
    assert nginx.reloads(cfg) == 1  # the first attempt never got past nginx -t


def test_once_enforcement_recovers_repeat_hits_stop_reloading(tmp_path, nginx):
    blocker, store, cfg = _setup(tmp_path)
    nginx.fail = True
    blocker.block("203.0.113.7", reason="signature")
    nginx.fail = False
    blocker.block("203.0.113.7", reason="signature")  # retry succeeds
    cycles = nginx.reloads(cfg)

    for _ in range(5):
        blocker.block("203.0.113.7", reason="signature")
    assert nginx.reloads(cfg) == cycles


# --- end to end through the live tailer ------------------------------------


class _AlwaysMalicious:
    def evaluate_stream(self, entry, recent):
        return DetectionResult(entry=entry, rf_score=0.0, iso_score=0.0,
                               rate_score=0.0, verdict=1, reason="signature")


def test_watch_over_a_blocked_scan_reloads_nginx_once(tmp_path, nginx):
    """The incident shape: one scanner, many probes, most of them already 403s."""
    blocker, store, cfg = _setup(tmp_path)
    log = tmp_path / "access.log"
    log.write_text("".join(
        f'68.155.146.130 - - [16/Aug/2026:04:29:{i:02d} -0600] '
        f'"GET /probe{i}.php HTTP/1.1" 403 153 "-" "-"\n'
        for i in range(30)
    ), encoding="utf-8")

    blocks = watch(str(log), _AlwaysMalicious(), store, blocker, cfg,
                   from_start=True, max_lines=30)

    assert blocks == 30          # every malicious request is still reported
    assert nginx.reloads(cfg) == 1


def test_touch_block_never_shortens_or_ends_a_permanent_block(tmp_path):
    store = Store(_cfg(tmp_path))
    try:
        store.upsert_block("203.0.113.7", "manual", None)       # permanent
        store.touch_block("203.0.113.7", 1_000.0)
        assert _row(store, "203.0.113.7")["expires_at"] is None
        store.upsert_block("198.51.100.9", "rf", 5_000.0)
        store.touch_block("198.51.100.9", 1_000.0)               # shorter: ignored
        assert _row(store, "198.51.100.9")["expires_at"] == 5_000.0
        store.touch_block("198.51.100.9", None)                  # no TTL now: kept
        assert _row(store, "198.51.100.9")["expires_at"] == 5_000.0
        store.touch_block("198.51.100.9", 9_000.0)               # longer: extended
        row = _row(store, "198.51.100.9")
        assert row["expires_at"] == 9_000.0 and row["hits"] == 4
    finally:
        store.close()
