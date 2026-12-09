"""Feature 3: feedback memory, proposals (LLM faked, no network)."""
from __future__ import annotations

import importlib
import importlib.util
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path

import pytest

from nids.agents.checks import ReferenceCorpus
from nids.agents.feedback import process_verdict, run_feedback
from nids.agents.memory import AgentMemory
from nids.config import Config
from nids.parser import LogEntry
from nids.store import Store
from tests.agent_fakes import FakeFactExtractor, FakeStructuredLLM

T0 = datetime(2026, 12, 5, 10, 0, 0)


def _entry(path="/about", ip="10.0.0.1", ua="Mozilla/5.0", status=200, query=""):
    return LogEntry(ip=ip, ts=T0, method="GET", path=path, query=query,
                    protocol="HTTP/1.1", status=status, bytes=0, referer="-",
                    user_agent=ua, raw="")


@pytest.fixture
def cfg(tmp_path):
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
        allowlist=("127.0.0.1", "::1"), site_extensions=())


@pytest.fixture
def store(cfg):
    s = Store(cfg)
    yield s
    s.close()


@pytest.fixture
def mem():
    m = AgentMemory.memory_for_test()
    yield m
    m.close()


@pytest.fixture
def corpus():
    return ReferenceCorpus([_entry("/about"), _entry("/index.php"), _entry("/about")])


def _case(store, target, verdict, note="", report=None):
    cid = store.open_case(target, "block")
    if report is not None:
        store.set_case_report(cid, json.dumps(report), "ok")
    store.set_verdict(cid, verdict, note)
    return cid


def _event(store, ip, path="/x", ua="curl/8.0"):
    return store.add_event(_entry(path, ip=ip, ua=ua, status=404))


def _fp_case(store, target="203.0.113.9", note="203.0.113.9 is our monitoring poller"):
    return _case(store, target, "fp", note)


NONE = {"allowlist": [], "site_extensions": [], "label_exceptions": []}


def test_fp_note_becomes_site_fact(store, mem, cfg, corpus):
    cid = _fp_case(store)
    ext = FakeFactExtractor(["203.0.113.9 is the monitoring poller"])
    llm = FakeStructuredLLM([NONE])
    res = process_verdict(store, mem, ext, llm, store.get_case(cid), corpus, cfg)
    assert ext.notes == ["203.0.113.9 is our monitoring poller"]
    hits = mem.search(("site_facts",), "monitoring poller")
    assert [h["value"]["text"] for h in hits] == ["203.0.113.9 is the monitoring poller"]
    assert mem.search(("cases",), "case")  # closed-case memory written too
    assert res["facts"] == 1
    # the operator note reaches the model inside an escaped, operator-marked
    # block; the case evidence stays untrusted
    user = llm.calls[0][2]
    assert "<operator-note>" in user and "</operator-note>" in user
    assert "<untrusted-operator-note>" not in user
    assert "<untrusted-case-evidence>" in user


def test_tp_verdict_writes_closed_case_only(store, mem, cfg, corpus):
    cid = _case(store, "198.51.100.7", "tp", "scanner", report={"summary": "php scan"})
    ext = FakeFactExtractor(["x"])
    llm = FakeStructuredLLM([])
    res = process_verdict(store, mem, ext, llm, store.get_case(cid), corpus, cfg)
    assert ext.notes == [] and llm.calls == []
    assert mem.search(("site_facts",), "scanner") == []
    hits = mem.search(("cases",), "php scan")
    assert hits and hits[0]["value"]["verdict"] == "tp"
    assert store.list_proposals() == [] and res["proposals"] == 0


def test_public_allowlist_suggestion_dropped(store, mem, cfg, corpus):
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, allowlist=[
        "8.8.8.8", "10.0.0.5", "203.0.113.9", "not-an-ip", "10.1.2.0/24"])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          corpus, cfg)
    (p,) = store.list_proposals()
    assert p["kind"] == "allowlist" and p["source_case_id"] == cid
    payload = json.loads(p["payload_json"])
    assert payload["env_line"] == "NIDS_ALLOWLIST=127.0.0.1,::1,10.0.0.5,203.0.113.9,10.1.2.0/24"
    assert set(res["dropped"]) >= {"8.8.8.8", "not-an-ip"}
    assert "8.8.8.8" not in p["payload_json"]


def test_site_extensions_proposal_env_line(store, mem, cfg, corpus):
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, site_extensions=["docx", "BAD!", "docx", "pdf"])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          corpus, cfg)
    (p,) = store.list_proposals()
    assert p["kind"] == "site_extensions"
    assert json.loads(p["payload_json"])["env_line"] == "NIDS_SITE_EXTENSIONS=docx,pdf"
    assert "BAD!" in res["dropped"]


def test_site_extensions_env_line_extends_configured(store, mem, cfg, corpus):
    cfg.site_extensions = ("html", "docx")
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, site_extensions=["docx", "pdf"])])
    process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid), corpus, cfg)
    (p,) = store.list_proposals()
    assert json.loads(p["payload_json"])["env_line"] == "NIDS_SITE_EXTENSIONS=html,docx,pdf"


def test_label_exception_proposed_when_clean(store, mem, cfg, corpus):
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, label_exceptions=[
        {"field": "path", "pattern": "^/monitor/ping$"}])])
    process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid), corpus, cfg)
    (p,) = store.list_proposals()
    assert p["kind"] == "label_exception"
    assert json.loads(p["payload_json"]) == {"field": "path", "pattern": "^/monitor/ping$"}


def test_label_exception_matching_tp_event_dropped(store, mem, cfg, corpus):
    _event(store, "198.51.100.7", ua="evilbot/1.0")
    _case(store, "198.51.100.7", "tp", "attacker")
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, label_exceptions=[
        {"field": "user_agent", "pattern": "evilbot"},
        {"field": "path", "pattern": r"^/about$"}])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          corpus, cfg)
    assert store.list_proposals() == []
    reasons = [d for d in res["dropped"] if isinstance(d, dict)]
    assert any("true-positive" in r for d in reasons for r in d["reasons"])
    assert len(reasons) == 2  # the common-page one is dropped too


def test_label_exception_dropped_without_corpus(store, mem, cfg):
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, label_exceptions=[
        {"field": "path", "pattern": "^/monitor/ping$"}])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          None, cfg)
    assert store.list_proposals() == [] and res["dropped"]


def test_retire_rule_proposed_for_learned_fp(store, mem, cfg, corpus):
    rid = store.add_learned_rule("path", "zz", "d", "r", [], "proposed", {}, "k")
    store.set_rule_status(rid, "shadow")
    store.set_rule_status(rid, "enforced")
    store.upsert_block("203.0.113.9", f"signature,learned:{rid}", None)
    cid = _fp_case(store)
    process_verdict(store, mem, FakeFactExtractor([]), FakeStructuredLLM([NONE]),
                    store.get_case(cid), corpus, cfg)
    (p,) = store.list_proposals()
    assert p["kind"] == "retire_rule"
    assert json.loads(p["payload_json"]) == {"rule_id": rid}


def test_model_failure_still_writes_memory(store, mem, cfg, corpus):
    cid = _fp_case(store)
    ext = FakeFactExtractor(["fact one"])
    res = process_verdict(store, mem, ext, FakeStructuredLLM([RuntimeError("down")]),
                          store.get_case(cid), corpus, cfg)
    assert mem.search(("site_facts",), "fact one")
    assert res["status"] == "error" and store.list_proposals() == []


def test_feedback_cursor_resumes(store, mem, cfg, corpus, monkeypatch):
    import nids.agents.feedback as fb
    monkeypatch.setattr(fb.ReferenceCorpus, "load", classmethod(lambda cls, p: corpus))
    _case(store, "198.51.100.1", "tp")
    _case(store, "198.51.100.2", "tp")
    out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([]), cfg)
    assert out["processed"] == 2
    cursor = store.get_state("feedback_cursor")
    assert cursor and "|" in cursor
    out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([]), cfg)
    assert out["processed"] == 0 and store.get_state("feedback_cursor") == cursor
    _case(store, "198.51.100.3", "tp")
    out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([]), cfg)
    assert out["processed"] == 1


def test_failed_case_stops_run_and_is_retried(store, mem, cfg, corpus, monkeypatch, caplog):
    import nids.agents.feedback as fb
    monkeypatch.setattr(fb.ReferenceCorpus, "load", classmethod(lambda cls, p: corpus))
    c1 = _case(store, "198.51.100.1", "tp")
    c2 = _fp_case(store)
    c3 = _case(store, "198.51.100.3", "tp")

    real = fb.process_verdict
    calls = []

    def flaky(store_, memory, extractor, llm, row, corpus_, config):
        if row["id"] == c2 and not calls:
            calls.append(1)
            raise RuntimeError("store hiccup")
        return real(store_, memory, extractor, llm, row, corpus_, config)

    monkeypatch.setattr(fb, "process_verdict", flaky)
    with caplog.at_level(logging.ERROR):
        out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([]), cfg)
    assert out["processed"] == 1 and out["error"] == 1
    assert store.get_state("feedback_cursor").endswith(f"|{c1}")
    assert "store hiccup" in caplog.text
    out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([NONE]), cfg)
    assert out["processed"] == 2 and out["error"] == 0
    assert store.get_state("feedback_cursor").endswith(f"|{c3}")


def test_model_non_ok_advances_cursor(store, mem, cfg, corpus, monkeypatch):
    import nids.agents.feedback as fb
    monkeypatch.setattr(fb.ReferenceCorpus, "load", classmethod(lambda cls, p: corpus))
    c = _fp_case(store)
    out = run_feedback(store, mem, FakeFactExtractor(["f"]),
                       FakeStructuredLLM([RuntimeError("x")]), cfg)
    assert out["processed"] == 1 and out["error"] == 0 and out["error_model"] == 1
    assert store.get_state("feedback_cursor").endswith(f"|{c}")


# ------------------------------------------------------------------ CLI
@pytest.fixture
def cli(tmp_path, monkeypatch):
    for var, value in {
        "NIDS_DATA_DIR": tmp_path, "NIDS_DB_PATH": tmp_path / "nids.db",
        "NIDS_MODEL_DIR": tmp_path / "models", "NIDS_CHROMA_DIR": tmp_path / "chroma",
        "NIDS_BLOCKLIST_PATH": tmp_path / "nginx" / "blocklist.conf",
        "NIDS_GEOIP_DB": tmp_path / "none.mmdb", "NIDS_NGINX_BIN": "no-such-nginx-binary",
        "NIDS_AGENT_MEMORY_DB": tmp_path / "mem.db",
    }.items():
        monkeypatch.setenv(var, str(value))
    import nids.config as config_module
    importlib.reload(config_module)
    spec = importlib.util.spec_from_file_location(
        "nids_cli", Path(__file__).resolve().parent.parent / "nids.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["nids_cli"] = module
    spec.loader.exec_module(module)
    store = Store(config_module.CONFIG)
    yield module, config_module.CONFIG, store
    store.close()
    importlib.reload(config_module)


def test_allowlist_accept_prints_env_line_and_never_touches_env(cli, capsys, tmp_path,
                                                                monkeypatch):
    module, config, store = cli
    import nids.config as config_module
    monkeypatch.setattr(config_module, "ROOT", tmp_path)
    env = tmp_path / ".env"
    env.write_text("NIDS_ALLOWLIST=127.0.0.1\n")
    os.utime(env, (1_000_000_000, 1_000_000_000))
    before = (env.stat().st_mtime_ns, env.read_text())
    pid = store.add_proposal("allowlist", {"env_line": "NIDS_ALLOWLIST=127.0.0.1,10.0.0.5"}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "Add this line to .env, then restart watch:"
    assert out[1] == "NIDS_ALLOWLIST=127.0.0.1,10.0.0.5"
    assert (env.stat().st_mtime_ns, env.read_text()) == before
    assert store.list_proposals()[0]["status"] == "accepted"
    assert module.main(["proposal", "accept", str(pid)]) == 1
    assert "accepted" in capsys.readouterr().err


def test_site_extensions_accept_prints_env_line(cli, capsys):
    module, config, store = cli
    pid = store.add_proposal("site_extensions", {"env_line": "NIDS_SITE_EXTENSIONS=aspx"}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == ["Add this line to .env, then restart watch:", "NIDS_SITE_EXTENSIONS=aspx"]


def test_label_exception_accept_applies_at_next_train(cli, capsys):
    module, config, store = cli
    pid = store.add_proposal("label_exception", {"field": "path", "pattern": "^/p$"}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 0
    assert "Applied at next train." in capsys.readouterr().out
    (ex,) = store.label_exceptions()
    assert (ex["field"], ex["pattern"], ex["proposal_id"]) == ("path", "^/p$", pid)


def test_retire_rule_accept_retires(cli, capsys):
    module, config, store = cli
    rid = store.add_learned_rule("path", "zz", "d", "r", [], "proposed", {}, "k")
    store.set_rule_status(rid, "shadow")
    pid = store.add_proposal("retire_rule", {"rule_id": rid}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 0
    assert store.learned_rules(["retired"])[0]["id"] == rid


def test_proposal_reject_sets_status_only(cli, capsys):
    module, config, store = cli
    pid = store.add_proposal("label_exception", {"field": "path", "pattern": "^/p$"}, None)
    assert module.main(["proposal", "reject", str(pid), "--note", "no"]) == 0
    row = store.list_proposals()[0]
    assert row["status"] == "rejected" and row["note"] == "no"
    assert store.label_exceptions() == []
    assert module.main(["proposal", "reject", str(pid)]) == 1
    assert "rejected" in capsys.readouterr().err


def test_proposal_list_and_show(cli, capsys):
    module, config, store = cli
    a = store.add_proposal("allowlist", {"env_line": "NIDS_ALLOWLIST=1.2.3.4"}, None)
    b = store.add_proposal("retire_rule", {"rule_id": 3}, None)
    store.set_proposal_status(b, "rejected")
    assert module.main(["proposal", "list", "--pending"]) == 0
    out = capsys.readouterr().out
    assert "allowlist" in out and "retire_rule" not in out
    assert module.main(["proposal", "list"]) == 0
    assert "retire_rule" in capsys.readouterr().out
    assert module.main(["proposal", "show", str(a)]) == 0
    shown = capsys.readouterr().out
    assert "allowlist" in shown and "NIDS_ALLOWLIST=1.2.3.4" in shown and "pending" in shown
    assert module.main(["proposal", "show", "999"]) == 1


def test_allowlist_prefix_floor(store, mem, cfg, corpus):
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, allowlist=["10.0.0.0/8", "10.1.2.0/24", "fd00::/48"])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          corpus, cfg)
    payload = json.loads(store.list_proposals()[0]["payload_json"])
    assert payload["env_line"] == "NIDS_ALLOWLIST=127.0.0.1,::1,10.1.2.0/24"
    assert {"10.0.0.0/8", "fd00::/48"} <= set(res["dropped"])


def test_allowlist_dedup_by_coverage(store, mem, cfg, corpus):
    cfg.allowlist = ("127.0.0.1", "10.0.0.0/16")
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, allowlist=[
        "10.0.5.5", "127.0.0.1/32", "10.0.0.0/24", "10.2.0.7/32", "10.2.0.7"])])
    process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid), corpus, cfg)
    payload = json.loads(store.list_proposals()[0]["payload_json"])
    assert payload["env_line"] == "NIDS_ALLOWLIST=127.0.0.1,10.0.0.0/16,10.2.0.7"


def test_allowlist_all_covered_makes_no_proposal(store, mem, cfg, corpus):
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, allowlist=["127.0.0.1/32"])])
    process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid), corpus, cfg)
    assert store.list_proposals() == []


def test_foreign_technology_extensions_refused(store, mem, cfg, corpus):
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, site_extensions=["php", "jsp", "cgi", "pdf"])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          corpus, cfg)
    payload = json.loads(store.list_proposals()[0]["payload_json"])
    assert payload["env_line"] == "NIDS_SITE_EXTENSIONS=pdf"
    assert {"php", "jsp", "cgi"} <= set(res["dropped"])


def test_reprocessing_same_case_creates_no_duplicates(store, mem, cfg, corpus):
    cid = _fp_case(store)
    resp = dict(NONE, allowlist=["10.0.0.5"], site_extensions=["pdf"],
                label_exceptions=[{"field": "path", "pattern": "^/monitor/ping$"}])
    for _ in range(2):
        process_verdict(store, mem, FakeFactExtractor([]), FakeStructuredLLM([resp]),
                        store.get_case(cid), corpus, cfg)
    assert sorted(p["kind"] for p in store.list_proposals()) == [
        "allowlist", "label_exception", "site_extensions"]


def test_corpus_outage_defers_fp_and_keeps_cursor(store, mem, cfg, tmp_path, caplog):
    cfg.reference_logs = (tmp_path / "gone.log",)
    c1 = _case(store, "198.51.100.1", "tp")
    _fp_case(store)
    c3 = _case(store, "198.51.100.3", "tp")
    ext = FakeFactExtractor(["fact"])
    with caplog.at_level(logging.WARNING):
        out = run_feedback(store, mem, ext, FakeStructuredLLM([]), cfg)
    assert out["processed"] == 1 and out["deferred"] == 2
    assert "reference log missing" in out["corpus_error"]
    assert "reference log missing" in caplog.text
    assert ext.notes == [] and mem.search(("site_facts",), "fact") == []
    assert store.get_state("feedback_cursor").endswith(f"|{c1}")
    ref = tmp_path / "ref.log"
    ref.write_text('10.0.0.1 - - [05/Dec/2026:10:00:00 +0000] "GET /about HTTP/1.1" '
                   '200 1 "-" "M"\n')
    cfg.reference_logs = (ref,)
    out = run_feedback(store, mem, ext, FakeStructuredLLM([NONE]), cfg)
    assert out["processed"] == 2 and out["deferred"] == 0
    assert ext.notes and store.get_state("feedback_cursor").endswith(f"|{c3}")


def test_corpus_not_loaded_for_tp_only(store, mem, cfg, monkeypatch):
    import nids.agents.feedback as fb

    def boom(cls, p):
        raise AssertionError("corpus must not be loaded")

    monkeypatch.setattr(fb.ReferenceCorpus, "load", classmethod(boom))
    _case(store, "198.51.100.1", "tp")
    out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([]), cfg)
    assert out["processed"] == 1


def test_label_exception_accept_malformed_payload_stays_pending(cli, capsys):
    module, config, store = cli
    pid = store.add_proposal("label_exception", {"field": "path"}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 1
    assert store.list_proposals()[0]["status"] == "pending"
    assert store.label_exceptions() == []


# ------------------------------------------------- final-review fix wave
def test_extractor_failure_recorded_and_proposals_still_made(store, mem, cfg, corpus,
                                                            monkeypatch, caplog):
    import nids.agents.feedback as fb
    monkeypatch.setattr(fb.ReferenceCorpus, "load", classmethod(lambda cls, p: corpus))
    c = _fp_case(store)

    class Boom:
        def extract(self, note):
            raise RuntimeError("extractor down")

    llm = FakeStructuredLLM([dict(NONE, allowlist=["10.0.0.5"])])
    with caplog.at_level(logging.WARNING):
        out = run_feedback(store, mem, Boom(), llm, cfg)
    assert out["processed"] == 1 and out["error"] == 0 and out["facts"] == 0
    assert out["extract_error"] == 1
    assert [p["kind"] for p in store.list_proposals()] == ["allowlist"]
    assert mem.search(("site_facts",), "poller") == []
    assert "extractor down" in caplog.text
    assert store.get_state("feedback_cursor").endswith(f"|{c}")


def test_poisoned_case_skipped_after_third_failure(store, mem, cfg, corpus, monkeypatch,
                                                   caplog):
    import nids.agents.feedback as fb
    monkeypatch.setattr(fb.ReferenceCorpus, "load", classmethod(lambda cls, p: corpus))
    c1 = _case(store, "198.51.100.1", "tp")
    c2 = _case(store, "198.51.100.2", "tp")
    c3 = _case(store, "198.51.100.3", "tp")
    real = fb.process_verdict

    def poison(store_, memory, extractor, llm, row, corpus_, config):
        if row["id"] == c2:
            raise RuntimeError("poison")
        return real(store_, memory, extractor, llm, row, corpus_, config)

    monkeypatch.setattr(fb, "process_verdict", poison)
    for n in (1, 2):
        out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([]), cfg)
        assert out["error"] == 1 and out.get("poisoned", 0) == 0
        assert store.get_state("feedback_cursor").endswith(f"|{c1}")
        assert store.get_state(f"feedback_attempts:{c2}") == str(n)
    with caplog.at_level(logging.ERROR):
        out = run_feedback(store, mem, FakeFactExtractor([]), FakeStructuredLLM([]), cfg)
    assert out["poisoned"] == 1 and out["processed"] == 1
    assert store.get_state("feedback_cursor").endswith(f"|{c3}")
    assert f"case {c2}" in caplog.text


def test_site_facts_idempotent_across_retries(store, mem, cfg, corpus):
    cid = _fp_case(store)
    for facts in (["203.0.113.9 is the poller"], ["203.0.113.9  IS the poller ", "new fact"]):
        process_verdict(store, mem, FakeFactExtractor(facts), FakeStructuredLLM([NONE]),
                        store.get_case(cid), corpus, cfg)
    texts = sorted(h["value"]["text"] for h in mem.search(("site_facts",), "poller", limit=10))
    assert texts == ["203.0.113.9 is the poller", "new fact"]
    # another case may state the same fact: it is stored for that case too
    other = _fp_case(store, "203.0.113.10", "203.0.113.10 is our poller too")
    res = process_verdict(store, mem, FakeFactExtractor(["203.0.113.9 is the poller"]),
                          FakeStructuredLLM([NONE]), store.get_case(other), corpus, cfg)
    assert res["facts"] == 1


def test_retire_rule_proposed_for_fp_without_note(store, mem, cfg, corpus):
    rid = store.add_learned_rule("path", "zz", "d", "r", [], "proposed", {}, "k")
    store.set_rule_status(rid, "shadow")
    store.set_rule_status(rid, "enforced")
    store.upsert_block("203.0.113.9", f"signature,learned:{rid}", None)
    cid = _case(store, "203.0.113.9", "fp", "")
    llm = FakeStructuredLLM([])
    ext = FakeFactExtractor(["x"])
    res = process_verdict(store, mem, ext, llm, store.get_case(cid), corpus, cfg)
    (p,) = store.list_proposals()
    assert p["kind"] == "retire_rule" and json.loads(p["payload_json"]) == {"rule_id": rid}
    assert res["proposals"] == 1
    assert llm.calls == [] and ext.notes == []  # no note: no model call, no facts


@pytest.mark.parametrize("ext", ["phtml", "phar", "php3", "php5", "php8"])
def test_php_variant_extensions_refused(store, mem, cfg, corpus, ext):
    from nids.agents.feedback import _foreign_tech
    assert _foreign_tech(ext)
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, site_extensions=[ext])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          corpus, cfg)
    assert store.list_proposals() == [] and ext in res["dropped"]


def test_evidence_is_newest_events_across_network(store, mem, cfg, corpus):
    a, b = "10.9.0.1", "10.9.0.2"
    _event(store, a, "/a-old")
    for i in range(30):
        _event(store, b, f"/b{i}")
    for i in range(10):
        _event(store, a, f"/a-new{i}")
    cid = _case(store, "10.9.0.0/24", "fp", "10.9.0.0/24 is our office")
    llm = FakeStructuredLLM([NONE])
    process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid), corpus, cfg)
    user = llm.calls[0][2]
    evidence = user.split("<untrusted-case-evidence>")[1]
    paths = [json.loads(l)["path"] for l in evidence.strip().splitlines()[:-1]]
    assert len(paths) == 20
    assert set(paths) == {f"/a-new{i}" for i in range(10)} | {f"/b{i}" for i in range(20, 30)}


def test_tp_texts_capped_to_recent_events(store, mem, cfg, corpus, monkeypatch):
    import nids.agents.feedback as fb
    monkeypatch.setattr(fb, "_TP_EVENTS", 3)
    _event(store, "198.51.100.7", ua="oldbot/1.0")      # oldest: beyond the cap
    for _ in range(3):
        _event(store, "198.51.100.7", ua="evilbot/1.0")
    _case(store, "198.51.100.7", "tp", "attacker")
    cid = _fp_case(store)
    llm = FakeStructuredLLM([dict(NONE, label_exceptions=[
        {"field": "user_agent", "pattern": "^oldbot"},
        {"field": "user_agent", "pattern": "^evilbot"}])])
    res = process_verdict(store, mem, FakeFactExtractor([]), llm, store.get_case(cid),
                          corpus, cfg)
    (p,) = store.list_proposals()
    assert json.loads(p["payload_json"])["pattern"] == "^oldbot"
    assert [d["pattern"] for d in res["dropped"] if isinstance(d, dict)] == ["^evilbot"]


def test_allowlist_accept_rebuilds_line_from_current_config(cli, capsys, monkeypatch):
    module, config, store = cli
    monkeypatch.setattr(config, "allowlist", ("127.0.0.1", "10.0.0.5"))
    # proposal 2 was built when only 127.0.0.1 was configured; 10.0.0.5 came
    # from proposal 1, since accepted and added to .env
    pid = store.add_proposal("allowlist", {"env_line": "NIDS_ALLOWLIST=127.0.0.1,10.0.0.7",
                                           "added": ["10.0.0.7"]}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "Add this line to .env, then restart watch:"
    assert out[1] == "NIDS_ALLOWLIST=127.0.0.1,10.0.0.5,10.0.0.7"
    assert "adds: 10.0.0.7" in out


def test_allowlist_accept_skips_entries_now_covered(cli, capsys, monkeypatch):
    module, config, store = cli
    monkeypatch.setattr(config, "allowlist", ("127.0.0.1", "10.0.0.0/24"))
    pid = store.add_proposal("allowlist", {"env_line": "NIDS_ALLOWLIST=127.0.0.1,10.0.0.7",
                                           "added": ["10.0.0.7", "10.1.0.0/24"]}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1] == "NIDS_ALLOWLIST=127.0.0.1,10.0.0.0/24,10.1.0.0/24"
    assert "adds: 10.1.0.0/24" in out


def test_site_extensions_accept_rebuilds_from_current_config(cli, capsys, monkeypatch):
    module, config, store = cli
    monkeypatch.setattr(config, "site_extensions", ("html", "docx"))
    pid = store.add_proposal("site_extensions", {"env_line": "NIDS_SITE_EXTENSIONS=html,pdf",
                                                 "added": ["pdf"]}, None)
    assert module.main(["proposal", "accept", str(pid)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1] == "NIDS_SITE_EXTENSIONS=html,docx,pdf"
    assert "adds: pdf" in out


def test_two_pending_allowlist_proposals_both_land(store, mem, cfg, corpus):
    from nids.proposals_view import allowlist_env_line
    c1 = _fp_case(store)
    c2 = _fp_case(store, "203.0.113.10", "203.0.113.10 is ours too")
    for cid, entry in ((c1, "10.0.0.5"), (c2, "10.0.0.7")):
        process_verdict(store, mem, FakeFactExtractor([]),
                        FakeStructuredLLM([dict(NONE, allowlist=[entry])]),
                        store.get_case(cid), corpus, cfg)
    first, second = store.list_proposals()
    # the operator accepts the first and adds its line to .env...
    cfg.allowlist = (*cfg.allowlist, *json.loads(first["payload_json"])["added"])
    # ...then the second's line, rebuilt at accept time, keeps both
    line, adds = allowlist_env_line(cfg.allowlist, json.loads(second["payload_json"])["added"])
    assert line == "NIDS_ALLOWLIST=127.0.0.1,::1,10.0.0.5,10.0.0.7" and adds == ["10.0.0.7"]
