"""Every WAF action writes exactly one SIEM event, whichever path took it."""

from __future__ import annotations

import importlib
import importlib.util
import json
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from nids.blocker import Blocker
from nids.config import Config
from nids.detector import DetectionResult
from nids.pipeline import handle_batch, handle_result
from nids.siem import EventLog
from nids.store import Store
from tests.test_observe_only import _entry

ATTACKER = "68.155.146.130"


def _cfg(tmp_path, **kw) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", nginx_bin="no-such-nginx-binary",
        allowlist=("127.0.0.1",), **kw,
    )


def _events(cfg):
    p = cfg.siem_log
    if not p.exists():
        return []
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()]


def _types(cfg):
    return [e["nids"]["event_type"] for e in _events(cfg)]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr("nids.blocker.subprocess.run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    EventLog._shared.clear()
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    monkeypatch.setattr(store, "add_fingerprint", lambda *a, **k: None)
    monkeypatch.setattr(store, "add_fingerprints_batch", lambda *a, **k: None)
    yield cfg, store, Blocker(store, cfg)
    store.close()
    EventLog._shared.clear()


def _result(ip=ATTACKER, path="/a/..%20/v.aspx", reason="cve:nemesiis_multidot"):
    e = replace(_entry(ip, path, 0, status=404))
    return DetectionResult(entry=e, rf_score=0.1, iso_score=0.6, rate_score=0.0,
                           verdict=1, reason=reason, country="MX")


def test_detector_block_writes_one_block_event_with_the_request(env):
    cfg, store, blocker = env
    handle_result(store, blocker, _result())
    [ev] = _events(cfg)
    n = ev["nids"]
    assert ev["srcip"] == ATTACKER
    assert (n["event_type"], n["origin"]) == ("block", "detector")
    assert n["reason"] == "cve:nemesiis_multidot"
    assert n["path"] == "/a/..%20/v.aspx" and n["status"] == 404
    assert n["country"] == "MX" and n["target"] == ATTACKER
    assert n["ttl_seconds"] == 0                       # permanent by default


def test_repeat_hits_from_a_blocked_ip_are_rolled_up(env):
    cfg, store, blocker = env
    for _ in range(30):
        handle_result(store, blocker, _result())
    assert _types(cfg) == ["block", "block_repeat"]


def test_batch_writes_one_block_per_ip(env):
    cfg, store, blocker = env
    handle_batch(store, blocker, [_result(), _result(), _result(ip="68.155.200.1")])
    evs = _events(cfg)
    assert sorted(e["srcip"] for e in evs) == [ATTACKER, "68.155.200.1"]
    assert all(e["nids"]["path"] for e in evs)


def test_escalation_writes_a_cidr_event(tmp_path, monkeypatch):
    monkeypatch.setattr("nids.blocker.subprocess.run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    EventLog._shared.clear()
    cfg = _cfg(tmp_path, cidr_min_ips=2)
    store = Store(cfg)
    b = Blocker(store, cfg)
    b.block("68.155.146.1", "rf")
    b.block("68.155.146.2", "rf")
    evs = _events(cfg)
    esc = [e for e in evs if e["nids"]["event_type"] == "cidr_escalation"]
    assert len(esc) == 1
    assert esc[0]["nids"]["target"] == "68.155.146.0/24"
    assert sorted(esc[0]["nids"]["members"].split(",")) == ["68.155.146.1", "68.155.146.2"]
    store.close()


def test_soar_network_block_records_origin_and_ttl(env):
    cfg, store, blocker = env
    before = time.time()
    assert blocker.block_network(ATTACKER, "wazuh rule 5712", origin="soar",
                                 ttl_seconds=3600)
    [ev] = _events(cfg)
    assert (ev["nids"]["event_type"], ev["nids"]["origin"]) == ("block", "soar")
    assert ev["nids"]["ttl_seconds"] == 3600
    row = store.active_blocks()[0]
    assert before + 3500 < row["expires_at"] < time.time() + 3700


def test_refused_block_writes_block_refused(env):
    cfg, store, blocker = env
    assert not blocker.block_network("10.0.0.0/8", "x", origin="soar")
    [ev] = _events(cfg)
    assert ev["nids"]["event_type"] == "block_refused"
    assert ev["nids"]["origin"] == "soar"
    assert ev["nids"]["target"] == "10.0.0.0/8" and ev["nids"]["refusal"]


def test_unblock_and_expiry_write_unblock_events(env):
    cfg, store, blocker = env
    blocker.block_network(ATTACKER, "x", origin="operator")
    blocker.unblock(ATTACKER, origin="soar")
    blocker.block_network("68.155.200.1", "x", origin="soar", ttl_seconds=1)
    store.conn.execute("UPDATE blocklist SET expires_at=1")
    store.conn.commit()
    blocker.sweep()
    evs = [e["nids"] for e in _events(cfg)]
    unblocks = [(e["target"], e["origin"]) for e in evs if e["event_type"] == "unblock"]
    assert unblocks == [(ATTACKER, "soar"), ("68.155.200.1", "expiry")]
    assert not blocker.unblock("68.155.9.9")       # not blocked: no event
    assert len([e for e in _events(cfg) if e["nids"]["event_type"] == "unblock"]) == 2


def test_case_report_writes_a_case_event(env):
    cfg, store, _ = env
    cid = store.open_case(ATTACKER, "block")
    store.set_case_report(cid, json.dumps({"classification": "Vulnerability Scanning",
                                           "confidence": "high"}), "ok")
    [ev] = _events(cfg)
    assert ev["srcip"] == ATTACKER
    n = ev["nids"]
    assert (n["event_type"], n["origin"], n["case_id"]) == ("case", "agent", cid)
    assert n["classification"] == "vulnerability_scanning"
    assert n["agent_status"] == "ok" and n["confidence"] == "high"


def test_rule_changes_write_rule_events(env):
    cfg, store, _ = env
    rid = store.add_learned_rule("path", "x", "d", "r", [], "proposed", {}, "k")
    store.add_learned_rule("path", "y", "d", "r", [], "gate_failed", {}, "k2")
    store.set_rule_status(rid, "shadow")
    evs = [e["nids"] for e in _events(cfg)]
    assert [(e["rule_id"], e["old_status"], e["new_status"]) for e in evs] == [
        (rid, None, "proposed"), (rid, "proposed", "shadow")]
    assert all(e["event_type"] == "rule" for e in evs)


# --------------------------------------------------------------------- CLI
@pytest.fixture
def cli(tmp_path, monkeypatch):
    for var, value in {
        "NIDS_DATA_DIR": tmp_path, "NIDS_DB_PATH": tmp_path / "nids.db",
        "NIDS_MODEL_DIR": tmp_path / "models", "NIDS_CHROMA_DIR": tmp_path / "chroma",
        "NIDS_BLOCKLIST_PATH": tmp_path / "nginx" / "blocklist.conf",
        "NIDS_GEOIP_DB": tmp_path / "none.mmdb", "NIDS_NGINX_BIN": "no-such-nginx-binary",
        "NIDS_SIEM_LOG": tmp_path / "events.json",
    }.items():
        monkeypatch.setenv(var, str(value))
    monkeypatch.delenv("NIDS_SOAR_BLOCK_TTL", raising=False)
    import nids.config as config_module
    importlib.reload(config_module)
    EventLog._shared.clear()
    spec = importlib.util.spec_from_file_location(
        "nids_cli", Path(__file__).resolve().parent.parent / "nids.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["nids_cli"] = module
    spec.loader.exec_module(module)
    yield module, config_module.CONFIG
    importlib.reload(config_module)
    EventLog._shared.clear()


def test_cli_soar_block_uses_the_soar_ttl(cli):
    module, config = cli
    assert module.main(["block", "--cidr", ATTACKER, "--origin", "soar"]) == 0
    [ev] = _events(config)
    assert ev["nids"]["origin"] == "soar" and ev["nids"]["ttl_seconds"] == 86400


def test_cli_ttl_overrides_and_operator_is_the_default_origin(cli):
    module, config = cli
    assert module.main(["block", "--cidr", ATTACKER, "--ttl", "600"]) == 0
    [ev] = _events(config)
    assert ev["nids"]["origin"] == "operator" and ev["nids"]["ttl_seconds"] == 600


def test_cli_refusal_is_recorded_and_fails(cli, capsys):
    module, config = cli
    assert module.main(["block", "--cidr", "192.168.1.5", "--origin", "soar"]) == 1
    [ev] = _events(config)
    assert ev["nids"]["event_type"] == "block_refused"
    assert "Refusing" in capsys.readouterr().err


def test_cli_unblock_records_origin(cli):
    module, config = cli
    module.main(["block", "--cidr", ATTACKER, "--origin", "soar"])
    assert module.main(["unblock", "--ip", ATTACKER, "--origin", "soar"]) == 0
    assert [(e["nids"]["event_type"], e["nids"]["origin"]) for e in _events(config)] == [
        ("block", "soar"), ("unblock", "soar")]
