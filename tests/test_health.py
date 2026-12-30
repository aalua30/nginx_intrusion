"""`nids.py health`: the checks `report` makes, as one SIEM event."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from nids.config import Config
from nids.health import health_checks, run_health
from nids.siem import EventLog
from nids.store import Store

ROOT = Path(__file__).resolve().parent.parent
HEARTBEAT = ROOT / "integrations" / "wazuh" / "nids-heartbeat-check"


def _cfg(tmp_path, **kw):
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", nginx_bin="no-such-nginx-binary",
        reference_logs=(), **kw,
    )


@pytest.fixture
def env(tmp_path):
    EventLog._shared.clear()
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    yield cfg, store
    store.close()
    EventLog._shared.clear()


def _events(cfg):
    return [json.loads(ln) for ln in cfg.siem_log.read_text(encoding="utf-8").splitlines()]


def test_fresh_install_is_healthy(env):
    cfg, store = env
    checks = health_checks(store, cfg)
    assert checks["watch"]["status"] == "never"
    assert checks["enforcement"]["status"] == "never"
    # Reference logs only matter when the agent runs.
    assert checks["reference_logs"]["status"] == "unused"
    assert run_health(store, cfg, emit=True) == 0
    [ev] = _events(cfg)
    assert (ev["nids"]["event_type"], ev["nids"]["origin"]) == ("health", "health")
    assert ev["nids"]["overall"] == "ok"


def test_failed_reload_is_a_problem(env):
    cfg, store = env
    store.record_reload(False, "config test failed")
    assert run_health(store, cfg, emit=True) == 1
    n = _events(cfg)[0]["nids"]
    assert n["overall"] == "problem"
    assert n["checks"]["enforcement"]["status"] == "not_enforced"
    assert "config test failed" in n["checks"]["enforcement"]["detail"]


def test_silent_watch_is_stale(env):
    cfg, store = env
    store.record_activity("2026-12-29T00:00:00-06:00")
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    store.conn.execute("UPDATE watch_activity SET last_seen_at=?", (old,))
    store.conn.commit()
    assert health_checks(store, cfg)["watch"]["status"] == "stale"


def test_missing_reference_logs_count_when_the_agent_runs(tmp_path):
    EventLog._shared.clear()
    cfg = _cfg(tmp_path, agent_enabled=True)
    store = Store(cfg)
    assert health_checks(store, cfg)["reference_logs"]["status"] == "unavailable"
    assert run_health(store, cfg, emit=False) == 1
    store.close()


def test_emit_touches_the_heartbeat_stamp(env):
    cfg, store = env
    run_health(store, cfg, emit=True)
    stamp = Path(str(cfg.siem_log) + ".heartbeat")
    assert stamp.exists() and time.time() - stamp.stat().st_mtime < 60


# ------------------------------------------------- Wazuh heartbeat checker
def _check(stamp, max_age):
    out = subprocess.run([sys.executable, "-I", str(HEARTBEAT), str(stamp), str(max_age)],
                         capture_output=True, text=True)
    return out.returncode, out.stdout.strip()


def test_heartbeat_checker_reports_ok_stale_and_missing(tmp_path):
    stamp = tmp_path / "events.json.heartbeat"
    code, out = _check(stamp, 900)
    assert out == "nids-heartbeat status=missing" and code == 0
    stamp.write_text("x")
    code, out = _check(stamp, 900)
    assert out.startswith("nids-heartbeat status=ok age=")
    old = time.time() - 1200
    os.utime(stamp, (old, old))
    code, out = _check(stamp, 900)
    assert out.startswith("nids-heartbeat status=stale age=12")


def test_heartbeat_checker_rejects_bad_arguments(tmp_path):
    code, out = _check(tmp_path / "x", "soon")
    assert code == 2
