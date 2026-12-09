"""Feature 2: the signature proposer (LLM faked, no network)."""
from __future__ import annotations

import json
import logging
from datetime import datetime

import pytest

from nids.agents import proposer
from nids.agents.checks import ReferenceCorpus
from nids.agents.cluster import cluster, leftovers
from nids.agents.memory import AgentMemory
from nids.agents.proposer import propose_for_cluster, run_proposals
from nids.config import Config
from nids.parser import LogEntry
from nids.store import Store
from tests.agent_fakes import FakeStructuredLLM

T0 = datetime(2026, 12, 5, 10, 0, 0)
GOOD = {"field": "path", "pattern": r"/zz/probe\d+\.cgi", "description": "cgi probe",
        "example_event_ids": [], "rationale": "same probe", "no_rule": False}


def _line(path, ip="10.0.0.1"):
    return (f'{ip} - - [05/Dec/2026:10:00:00 +0000] "GET {path} HTTP/1.1" '
            f'200 100 "-" "Mozilla/5.0"\n')


@pytest.fixture
def cfg(tmp_path):
    ref = tmp_path / "ref.log"
    ref.write_text("".join([_line("/index.php"), _line("/about")] * 3))
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", reference_logs=(ref,))


@pytest.fixture
def store(cfg):
    return Store(cfg)


@pytest.fixture
def mem():
    m = AgentMemory.memory_for_test()
    yield m
    m.close()


def _add(store, path, ip, query=""):
    eid = store.add_event(LogEntry(
        ip=ip, ts=T0, method="GET", path=path, query=query, protocol="HTTP/1.1",
        status=404, bytes=0, referer="-", user_agent="curl/8.0", raw=""))
    return store.add_detection(eid, ip, T0.isoformat(), 0.0, 0.0, 0.0, 0,
                               "r", "none", dbscan_score=1.0)


def _seed(store, prefix="/zz/probe", n=6, start=0):
    return [_add(store, f"{prefix}{start + i}.cgi", f"10.0.0.{i % 3 + 1}")
            for i in range(n)]


def test_passing_proposal_stored_as_proposed(store, mem, cfg):
    _seed(store)
    llm = FakeStructuredLLM([GOOD])
    counts, wm = run_proposals(store, mem, llm, cfg, 0)
    rows = store.learned_rules(["proposed"])
    assert len(rows) == 1 and counts["proposed"] == 1
    assert rows[0]["pattern"] == GOOD["pattern"] and rows[0]["cluster_key"]
    report = json.loads(rows[0]["check_report"])
    assert report["reasons"] == [] and "stats" in report


def test_failing_proposal_stored_gate_failed_with_reasons(store, mem, cfg):
    _seed(store)
    bad = dict(GOOD, pattern=r"about")
    counts, _ = run_proposals(store, mem, FakeStructuredLLM([bad]), cfg, 0)
    rows = store.learned_rules(["gate_failed"])
    assert len(rows) == 1 and counts["gate_failed"] == 1
    assert json.loads(rows[0]["check_report"])["reasons"]
    assert store.learned_rules(["proposed"]) == []


def test_missing_reference_makes_no_calls_and_holds_watermark(store, mem, cfg, tmp_path, caplog):
    _seed(store)
    cfg.reference_logs = (tmp_path / "gone.log",)
    llm = FakeStructuredLLM([])
    with caplog.at_level(logging.WARNING):
        counts, wm = run_proposals(store, mem, llm, cfg, 0)
    assert llm.calls == [] and wm == 0
    assert store.learned_rules(["proposed", "gate_failed"]) == []
    assert counts["deferred"] == 1 and "reference log missing" in counts["corpus_error"]
    assert "reference log missing" in caplog.text


def test_no_rule_answer_stores_nothing(store, mem, cfg):
    _seed(store)
    counts, _ = run_proposals(
        store, mem, FakeStructuredLLM([dict(GOOD, no_rule=True)]), cfg, 0)
    assert store.learned_rules(["proposed", "gate_failed"]) == []
    assert counts["no_rule"] == 1


def test_known_cluster_not_reproposed(store, mem, cfg):
    _seed(store)
    run_proposals(store, mem, FakeStructuredLLM([GOOD]), cfg, 0)
    llm = FakeStructuredLLM([])
    counts, _ = run_proposals(store, mem, llm, cfg, 0)
    assert llm.calls == [] and counts["skipped_known"] == 1
    assert len(store.learned_rules(["proposed"])) == 1


def test_rejected_rules_offered_to_model(store, mem, cfg):
    _seed(store)
    mem.put_rejected_rule({"id": 9, "status": "rejected", "field": "path",
                           "pattern": r"zzmarker\d+", "description": "probe cgi",
                           "note": "too broad"})
    llm = FakeStructuredLLM([dict(GOOD, no_rule=True)])
    run_proposals(store, mem, llm, cfg, 0)
    user = llm.calls[0][2]
    assert "zzmarker" in user and "<untrusted-rejected-before>" in user
    assert "<untrusted-cluster-events>" in user


def test_cap_holds_watermark_below_cut_cluster(store, mem, cfg):
    first = _seed(store, "/beta/xmlrpc", 8)
    cut = _seed(store, "/zz/probe", 6)
    cfg.agent_max_clusters = 1
    llm = FakeStructuredLLM([dict(GOOD, no_rule=True)])
    counts, wm = run_proposals(store, mem, llm, cfg, 0)
    assert len(llm.calls) == 1 and counts["clusters"] == 1
    assert counts["deferred"] == 1
    assert wm == min(cut) - 1 == max(first)


def test_watermark_is_max_when_nothing_deferred(store, mem, cfg):
    ids = _seed(store) + _seed(store, "/alpha/wp-login", 6)
    llm = FakeStructuredLLM([dict(GOOD, no_rule=True)] * 2)
    counts, wm = run_proposals(store, mem, llm, cfg, 0)
    assert counts["deferred"] == 0 and wm == max(ids)


def test_exception_in_one_cluster_is_isolated(store, mem, cfg, monkeypatch, caplog):
    _seed(store, "/zz/probe", 6)
    b_ids = _seed(store, "/alpha/wp-login", 8)  # larger, handled first
    real = proposer.propose_for_cluster
    calls = []

    def flaky(*args, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return real(*args, **kw)

    monkeypatch.setattr(proposer, "propose_for_cluster", flaky)
    llm = FakeStructuredLLM([dict(GOOD, no_rule=True)])
    with caplog.at_level(logging.ERROR):
        counts, wm = run_proposals(store, mem, llm, cfg, 0)
    assert counts["error"] == 1 and counts["no_rule"] == 1
    assert counts["deferred"] == 1 and wm == min(b_ids) - 1
    assert counts["last_error"] == "RuntimeError: boom"
    assert "boom" in caplog.text and "Traceback" in caplog.text
    assert store.learned_rules(["proposed", "gate_failed"]) == []


def test_poison_cluster_gate_failed_on_third_failure(store, mem, cfg):
    _seed(store)
    for n in (1, 2):
        counts, wm = run_proposals(store, mem, FakeStructuredLLM([RuntimeError("x")]), cfg, 0)
        assert counts["deferred"] == 1 and wm == 0
        assert store.learned_rules(["gate_failed"]) == []
    counts, wm = run_proposals(store, mem, FakeStructuredLLM([RuntimeError("x")]), cfg, 0)
    rows = store.learned_rules(["gate_failed"])
    assert len(rows) == 1 and counts["deferred"] == 0
    assert json.loads(rows[0]["check_report"])["reasons"] == ["model failed 3 times: error"]
    llm = FakeStructuredLLM([])
    counts, _ = run_proposals(store, mem, llm, cfg, 0)
    assert llm.calls == [] and counts["skipped_known"] == 1


def test_success_clears_attempt_counter(store, mem, cfg):
    _seed(store)
    for _ in range(2):
        run_proposals(store, mem, FakeStructuredLLM([RuntimeError("x")]), cfg, 0)
    (key,) = [r["key"] for r in store.conn.execute(
        "SELECT key FROM agent_state WHERE key LIKE 'propose_attempts:%'")]
    assert store.get_state(key) == "2"
    run_proposals(store, mem, FakeStructuredLLM([dict(GOOD, no_rule=True)]), cfg, 0)
    # A success resets the counter (and a no_rule answer makes the cluster known).
    assert store.get_state(key) == "0"
    assert store.learned_rules(["gate_failed"]) == []


def test_example_ids_filtered_to_cluster(store, mem, cfg):
    ids = _seed(store)
    rows = leftovers(store, cfg, 0)
    cl = cluster(rows, cfg)[0]
    eid = cl.rows[0]["event_id"]
    llm = FakeStructuredLLM([dict(GOOD, example_event_ids=[eid, 99999])])
    corpus = ReferenceCorpus.load(cfg.reference_logs)
    outcome, rid = propose_for_cluster(store, mem, llm, corpus, cl, cfg)
    assert outcome.status == "ok"
    row = store.learned_rules(["proposed"])[0]
    assert json.loads(row["example_event_ids"]) == [eid]


def test_model_failure_inserts_nothing(store, mem, cfg):
    _seed(store)
    counts, _ = run_proposals(
        store, mem, FakeStructuredLLM([{"field": "bogus"}] * 2), cfg, 0)
    assert counts["invalid_output"] == 1
    assert store.learned_rules(["proposed", "gate_failed"]) == []


def test_grown_cluster_repropose_is_duplicate(store, mem, cfg):
    _seed(store)
    run_proposals(store, mem, FakeStructuredLLM([GOOD]), cfg, 0)
    _add(store, "/zz/probe77.cgi", "10.0.0.9", query="v=1")  # new template variant
    counts, _ = run_proposals(store, mem, FakeStructuredLLM([GOOD]), cfg, 0)
    assert counts["gate_failed"] == 1
    gf = store.learned_rules(["gate_failed"])[0]
    assert any("duplicate" in r for r in json.loads(gf["check_report"])["reasons"])


def test_no_rule_cluster_remembered_so_watermark_advances(store, mem, cfg):
    """A no_rule answer must make the cluster known, or with more clusters than
    the cap the same largest cluster is asked forever and the watermark stalls."""
    cut = _seed(store, "/zz/probe", 6)              # smaller, lower ids
    big = _seed(store, "/beta/xmlrpc", 8)           # larger, handled first
    cfg.agent_max_clusters = 1
    llm = FakeStructuredLLM([dict(GOOD, no_rule=True)])
    counts, wm = run_proposals(store, mem, llm, cfg, 0)
    assert counts["no_rule"] == 1 and counts["deferred"] == 1
    assert wm == min(cut) - 1
    keys = [r["key"] for r in store.conn.execute(
        "SELECT key FROM agent_state WHERE key LIKE 'propose_no_rule:%'")]
    assert len(keys) == 1
    stamp = store.get_state(keys[0])
    datetime.fromisoformat(stamp)  # ISO timestamp
    llm2 = FakeStructuredLLM([GOOD])
    counts, wm = run_proposals(store, mem, llm2, cfg, wm)
    assert len(llm2.calls) == 1 and "xmlrpc" not in llm2.calls[0][2]
    assert counts["skipped_known"] == 1 and counts["deferred"] == 0
    assert wm == max(big)
