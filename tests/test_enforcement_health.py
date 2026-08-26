"""Enforcement health: a failed nginx reload must be visible, not just logged.

Motivating incident: over roughly two weeks of production running, NIDS wrote
deny rules for a PHP scanner but not one 403 was ever served -- because
``Blocker.write_file`` writes the rules unconditionally while ``reload()``
returns False on a failed ``nginx -t`` with nothing but a log line. If nobody
tails the log, blocks silently stop being enforced and the system looks healthy.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from nids.blocker import Blocker
from nids.config import Config
from nids.store import Store


def _cfg(tmp_path: Path, **kw) -> Config:
    kw.setdefault("nginx_bin", "no-such-nginx-binary")
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
        **kw,
    )


@pytest.fixture
def store(tmp_path):
    return Store(_cfg(tmp_path))


def test_no_reload_recorded_yet_reports_none(store):
    assert store.last_reload() is None


def test_successful_reload_is_recorded(store):
    store.record_reload(ok=True, detail="")
    row = store.last_reload()
    assert row["ok"] == 1
    assert row["ts"]


def test_failed_reload_is_recorded_with_its_error(store):
    store.record_reload(ok=False, detail="nginx: [emerg] unexpected end of file")
    row = store.last_reload()
    assert row["ok"] == 0
    assert "emerg" in row["detail"]


def test_last_reload_returns_the_most_recent(store):
    store.record_reload(ok=False, detail="first")
    store.record_reload(ok=True, detail="second")
    assert store.last_reload()["ok"] == 1


def test_failed_reload_count_since_last_success(store):
    store.record_reload(ok=True, detail="")
    store.record_reload(ok=False, detail="a")
    store.record_reload(ok=False, detail="b")
    assert store.failed_reloads_since_success() == 2


def test_failure_count_resets_after_a_success(store):
    store.record_reload(ok=False, detail="a")
    store.record_reload(ok=True, detail="")
    assert store.failed_reloads_since_success() == 0


def test_counts_all_failures_when_there_has_never_been_a_success(store):
    store.record_reload(ok=False, detail="a")
    store.record_reload(ok=False, detail="b")
    assert store.failed_reloads_since_success() == 2


# --- Blocker records the outcome ------------------------------------------


def test_blocker_records_a_reload_attempt_when_nginx_is_absent(tmp_path):
    """The dev-PC no-op path still counts as "not enforced" and must be
    recorded -- that is exactly the state that went unnoticed in production."""
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    blocker = Blocker(store, cfg)

    blocker.reload()

    row = store.last_reload()
    assert row is not None, "a reload attempt must always leave a record"
    assert row["ok"] == 0


def test_blocker_records_failure_when_validation_fails(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, nginx_bin="nginx")
    store = Store(cfg)
    blocker = Blocker(store, cfg)

    class _Result:
        returncode = 1
        stderr = "nginx: configuration file test failed"
        stdout = ""

    monkeypatch.setattr("nids.blocker.shutil.which", lambda _: "/usr/sbin/nginx")
    monkeypatch.setattr("nids.blocker.subprocess.run", lambda *a, **k: _Result())

    assert blocker.reload() is False
    row = store.last_reload()
    assert row["ok"] == 0
    assert "test failed" in row["detail"]


def test_blocker_records_success(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, nginx_bin="nginx")
    store = Store(cfg)
    blocker = Blocker(store, cfg)

    class _Result:
        returncode = 0
        stderr = ""
        stdout = ""

    monkeypatch.setattr("nids.blocker.shutil.which", lambda _: "/usr/sbin/nginx")
    monkeypatch.setattr("nids.blocker.subprocess.run", lambda *a, **k: _Result())

    assert blocker.reload() is True
    assert store.last_reload()["ok"] == 1
