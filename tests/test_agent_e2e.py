"""End-to-end agent scenarios. Fakes only: no model server, no production logs.

The CLI is driven through ``nids.main`` against a throwaway data dir and a
synthetic reference log; the model is a ``FakeStructuredLLM``.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from nids.agents.memory import AgentMemory
from nids.agents.runner import run_agent
from nids.features import build_features
from nids.labeler import high_confidence_probe
from nids.parser import LogEntry
from nids.store import Store
from tests.agent_fakes import FakeFactExtractor, FakeStructuredLLM

_T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
NOVEL_PATH = "/wp-xyz/novel-probe-{n}.cgi"
NOVEL_IPS = ("10.7.7.1", "10.7.7.2", "10.7.7.3")


def _entry(ip, path, offset_s, status=200, ua="Mozilla/5.0"):
    return LogEntry(ip=ip, ts=_T0 + timedelta(seconds=offset_s), method="GET",
                    path=path, query="", protocol="HTTP/1.1", status=status,
                    bytes=100, referer="-", user_agent=ua, raw="")


def _write_log(path: Path, entries) -> Path:
    path.write_text("".join(
        f'{e.ip} - - [{e.ts.strftime("%d/%b/%Y:%H:%M:%S")} +0000] '
        f'"{e.method} {e.path} HTTP/1.1" {e.status} {e.bytes} "-" "{e.user_agent}"\n'
        for e in entries))
    return path


def _normal_traffic(base=0):
    out = []
    for i in range(15):  # login -> home -> report
        ip = f"10.0.0.{i}"
        t = base + i * 4000
        out += [_entry(ip, "/App/Acceso.aspx", t), _entry(ip, "/App/Home.aspx", t + 20),
                _entry(ip, "/App/Report.aspx", t + 40)]
    return out


def _poller_traffic():
    pages = ["/", "/about", "/contact", "/news", "/index.html"]
    out = [_entry(f"10.1.{i % 30}.{i % 7 + 1}", pages[i % 5], i * 30) for i in range(240)]
    # Failing requests for a file type the site does not serve: the labeler
    # calls them attacks, but no hard signature fires, so a retrain can clear them.
    out += [_entry("192.0.2.50", "/monitor/ping.cgi", 300 * 30 + i * 30, 404,
                   "UptimePoller/1.0") for i in range(12)]
    return out


@pytest.fixture
def cli(tmp_path, monkeypatch):
    ref = _write_log(tmp_path / "reference.log", [
        _entry("10.0.0.1", "/App/Home.aspx", 0), _entry("10.0.0.2", "/App/Report.aspx", 5),
        _entry("10.0.0.3", "/index.html", 9)])
    env = {
        "NIDS_DATA_DIR": tmp_path, "NIDS_DB_PATH": tmp_path / "nids.db",
        "NIDS_MODEL_DIR": tmp_path / "models", "NIDS_CHROMA_DIR": tmp_path / "chroma",
        "NIDS_BLOCKLIST_PATH": tmp_path / "nginx" / "blocklist.conf",
        "NIDS_GEOIP_DB": tmp_path / "none.mmdb", "NIDS_NGINX_BIN": "no-such-nginx-binary",
        "NIDS_REFERENCE_LOG": ref, "NIDS_AGENT_ENABLED": "true",
        "NIDS_AGENT_MODEL": "fake-model", "NIDS_AGENT_MEMORY_DB": tmp_path / "mem.db",
        "NIDS_SITE_EXTENSIONS": "aspx,html",
        # Only the seeded dbscan signal makes a leftover; normal rows the tiny
        # model happens to score high must not form clusters of their own.
        "NIDS_AGENT_ISO_CUT": "0.999",
    }
    for var, value in env.items():
        monkeypatch.setenv(var, str(value))
    monkeypatch.setattr("nids.blocker.subprocess.run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    # Fingerprinting embeds each blocked request (slow); not under test.
    monkeypatch.setattr(Store, "add_fingerprint", lambda *a, **k: None)
    monkeypatch.setattr(Store, "add_fingerprints_batch", lambda *a, **k: None)

    import nids.config as config_module

    importlib.reload(config_module)
    spec = importlib.util.spec_from_file_location(
        "nids_cli", Path(__file__).resolve().parent.parent / "nids.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["nids_cli"] = module
    spec.loader.exec_module(module)
    config = config_module.CONFIG
    store = Store(config)
    yield module, config, store, tmp_path
    store.conn.close()
    importlib.reload(config_module)


def _detections(store, ip=None, path_like=None):
    sql = ("SELECT d.id, d.ip, d.verdict, d.reason, d.shadow_rules FROM detections d "
           "JOIN events e ON e.id = d.event_id WHERE 1=1")
    args = []
    if ip:
        sql += " AND d.ip=?"
        args.append(ip)
    if path_like:
        sql += " AND e.path LIKE ?"
        args.append(path_like)
    return list(store.conn.execute(sql + " ORDER BY d.id", args))


def _agent(store, config, only, responses, extractor=None):
    memory = AgentMemory.memory_for_test()
    try:
        return run_agent(store, config, only=only, llm=FakeStructuredLLM(responses),
                         extractor=extractor, memory=memory)
    finally:
        memory.close()


def test_novel_attack_to_enforced_rule(cli, capsys):
    """A probe class no built-in signature knows, from three IPs, becomes an
    enforced learned rule only through the human steps.

    The probes score benign on the trained models, so they would not show up
    as leftovers by themselves; the test seeds ``dbscan_score = 1.0`` on their
    detections (a leftover signal the proposer accepts) and clears the other
    leftover signals (dbscan, behavior) on every other row, so the cluster set is exactly the probes. It does not depend on
    what a small model happens to flag.
    """
    module, config, store, tmp = cli
    train = _write_log(tmp / "train.log", _normal_traffic())
    assert module.main(["train", "--log", str(train)]) == 0

    probes = [_entry(ip, NOVEL_PATH.format(n=i * 3 + j), 700000 + i * 100 + j * 10)
              for i, ip in enumerate(NOVEL_IPS) for j in range(3)]
    for p in probes:
        assert not bool(high_confidence_probe(build_features([p]))[0]), \
            "novel class must not be a built-in signature"
    day = _write_log(tmp / "day1.log", _normal_traffic(1000000) + probes)
    assert module.main(["detect", "--log", str(day)]) == 0
    first = _detections(store, path_like="%novel-probe-%")
    assert len(first) == 9 and {r["verdict"] for r in first} == {0}
    store.conn.execute("UPDATE detections SET dbscan_score=0.0")
    store.conn.execute("UPDATE behavior_sessions SET behavior_score=0.0")
    store.conn.execute(
        "UPDATE detections SET dbscan_score=1.0 WHERE id IN (%s)"
        % ",".join(str(r["id"]) for r in first))
    store.conn.commit()

    proposal = {"field": "path", "pattern": r"/novel-probe-\d+\.cgi$",
                "description": "novel cgi probe", "example_event_ids": [],
                "rationale": "same probe from three hosts", "no_rule": False}
    assert _agent(store, config, "propose", [proposal]) == 0
    rules = store.learned_rules(["proposed"])
    assert len(rules) == 1, [(r["pattern"], r["check_report"], r["cluster_key"]) for r in store.learned_rules(["gate_failed"])]
    rid = rules[0]["id"]
    assert json.loads(rules[0]["check_report"])["reasons"] == []

    assert module.main(["rule", "approve", str(rid)]) == 0
    assert module.main(["detect", "--log", str(day)]) == 0
    second = _detections(store, path_like="%novel-probe-%")[len(first):]
    assert [r["verdict"] for r in second] == [r["verdict"] for r in first]
    assert {r["shadow_rules"] for r in second} == {str(rid)}
    assert store.shadow_stats(rid)["matches"] == 9
    assert store.shadow_stats(rid)["distinct_ips"] == 3

    assert module.main(["rule", "promote", str(rid), "--yes"]) == 0
    fresh = _write_log(tmp / "fresh.log", [_entry("10.8.8.8", NOVEL_PATH.format(n=99), 800000)])
    assert module.main(["detect", "--log", str(fresh)]) == 0
    hit = _detections(store, ip="10.8.8.8")
    assert hit and hit[0]["verdict"] == 1 and f"learned:{rid}" in hit[0]["reason"]
    assert "10.8.8.8" in config.blocklist_path.read_text()
    capsys.readouterr()


def test_fp_verdict_to_benign_after_retrain(cli, capsys):
    """A blocked monitoring poller: operator verdict fp -> site fact and a
    label-exception proposal -> accepted -> retrain -> the poller is benign."""
    module, config, store, tmp = cli
    traffic = _poller_traffic()
    train = _write_log(tmp / "train.log", traffic)
    assert module.main(["train", "--log", str(train)]) == 0
    assert module.main(["detect", "--log", str(train)]) == 0
    before = _detections(store, ip="192.0.2.50")
    assert before and all(r["verdict"] == 1 for r in before)
    assert "192.0.2.50" in config.blocklist_path.read_text()

    report = {"classification": "monitoring", "summary": "regular pings",
              "confidence": "med", "evidence": [], "similar_cases": [],
              "suggested_followups": ["likely_false_positive"]}
    assert _agent(store, config, "investigate", [report]) == 0
    case = next(c for c in store.list_cases() if c["target"] == "192.0.2.50")
    assert module.main(["case", "verdict", str(case["id"]), "fp", "--note",
                        "192.0.2.50 is our uptime poller hitting /monitor/ping.cgi"]) == 0

    proposals = {"allowlist": [], "site_extensions": [],
                 "label_exceptions": [{"field": "path", "pattern": r"^/monitor/ping\.cgi$"}]}
    ext = FakeFactExtractor(["192.0.2.50 is the uptime poller"])
    assert _agent(store, config, "feedback", [proposals], extractor=ext) == 0
    pending = store.list_proposals(pending_only=True)
    assert [p["kind"] for p in pending] == ["label_exception"]
    assert module.main(["proposal", "accept", str(pending[0]["id"])]) == 0

    assert module.main(["train", "--log", str(train)]) == 0
    mark = store.conn.execute("SELECT MAX(id) AS m FROM detections").fetchone()["m"]
    assert module.main(["detect", "--log", str(train)]) == 0
    after = [r for r in _detections(store, ip="192.0.2.50") if r["id"] > mark]
    assert after and all(r["verdict"] == 0 for r in after), [r["reason"] for r in after]
    capsys.readouterr()
