"""The `agent` command runner: guards, lock, isolated stages, summary."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from nids.agents import runner
from nids.agents.llm import EndpointRefused, ModelRefused, TracingRefused
from nids.agents.memory import AgentMemory
from nids.blocker import Blocker
from nids.config import Config
from nids.detector import DetectionResult
from nids.report import build_report
from nids.store import Store
from nids.tailer import watch

from tests.agent_fakes import FakeFactExtractor, FakeStructuredLLM, fake_tags


def _cfg(tmp_path: Path, **kw) -> Config:
    kw.setdefault("agent_enabled", True)
    kw.setdefault("agent_model", "m")
    kw.setdefault("nginx_bin", "no-such-nginx-binary")
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
        agent_memory_db=tmp_path / "mem.db", **kw,
    )


@pytest.fixture
def env(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    memory = AgentMemory.memory_for_test()
    yield store, cfg, memory
    memory.close()
    store.conn.close()


@pytest.fixture
def stages(monkeypatch):
    """Replace the three stage functions with recorders."""
    calls: list = []

    def inv(store, memory, llm, config):
        calls.append("investigate")
        return {"opened": 1}

    def prop(store, memory, llm, config, after_detection_id):
        calls.append(("propose", after_detection_id))
        return {"proposed": 2}, after_detection_id + 7

    def fb(store, memory, extractor, llm, config):
        calls.append("feedback")
        return {"processed": 3}

    monkeypatch.setattr(runner, "run_investigations", inv)
    monkeypatch.setattr(runner, "run_proposals", prop)
    monkeypatch.setattr(runner, "run_feedback", fb)
    return calls


def _run(env, **kw):
    store, cfg, memory = env
    kw.setdefault("llm", FakeStructuredLLM([]))
    kw.setdefault("extractor", FakeFactExtractor([]))
    kw.setdefault("memory", memory)
    return runner.run_agent(store, cfg, **kw)


def test_disabled_is_noop(tmp_path, monkeypatch, capsys, stages):
    cfg = _cfg(tmp_path, agent_enabled=False)
    store = Store(cfg)

    def boom(config):
        raise AssertionError("open_llm must not be called")

    monkeypatch.setattr(runner, "open_llm", boom)
    assert runner.run_agent(store, cfg) == 0
    assert "agents disabled (NIDS_AGENT_ENABLED=false)" in capsys.readouterr().out
    assert stages == []
    store.conn.close()


@pytest.mark.parametrize("exc", [EndpointRefused("public addr"), ModelRefused("cloud model"),
                                 TracingRefused("LANGSMITH_TRACING is set")])
def test_guard_refusal_exits_2_without_running_stages(env, monkeypatch, capsys, stages, exc):
    store, cfg, _ = env

    def refuse(config):
        raise exc

    monkeypatch.setattr(runner, "open_llm", refuse)
    assert runner.run_agent(store, cfg) == 2
    assert str(exc) in capsys.readouterr().err
    assert stages == []
    assert store.get_state("agent_lock") is None
    assert store.get_state("last_run") is None


def test_tracing_env_exits_2_with_real_guards(env, monkeypatch, capsys, stages):
    """The real open_llm refuses on tracing env before any network call."""
    store, cfg, _ = env
    import nids.agents.llm as llm_mod

    def no_net(*a, **k):
        raise AssertionError("network touched")
    monkeypatch.setattr(llm_mod.socket, "getaddrinfo", no_net)
    monkeypatch.setattr(llm_mod, "_http_get_json", no_net)
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    assert runner.run_agent(store, cfg) == 2
    assert "LANGCHAIN_TRACING_V2" in capsys.readouterr().err
    assert stages == []
    assert store.get_state("last_run") is None


def test_lock_held_skips(env, capsys, stages):
    store, _, _ = env
    assert store.acquire_agent_lock("other:1")
    assert _run(env) == 0
    assert "another agent run is in progress" in capsys.readouterr().out
    assert stages == []


def test_lock_released_after_run(env, stages):
    store, _, _ = env
    assert _run(env) == 0
    assert store.acquire_agent_lock("someone:2")


def test_stage_exception_isolated(env, monkeypatch, stages):
    store, _, _ = env

    def inv(store, memory, llm, config):
        raise RuntimeError("investigator blew up")

    monkeypatch.setattr(runner, "run_investigations", inv)
    assert _run(env) == 1
    assert [c if isinstance(c, str) else c[0] for c in stages] == ["propose", "feedback"]
    assert store.get_state("last_error_investigate") == "RuntimeError: investigator blew up"
    summary = json.loads(store.get_state("last_run_summary"))
    assert summary["investigate"] == "error"
    assert summary["propose"] == {"proposed": 2}
    # lock still released
    assert store.acquire_agent_lock("someone:2")


def test_error_cleared_by_later_success(env, monkeypatch, stages):
    store, _, _ = env
    store.set_state("last_error_feedback", "OldError: x")
    assert _run(env) == 0
    assert store.get_state("last_error_feedback") == ""


def test_propose_watermark_read_and_stored(env, stages):
    store, _, _ = env
    store.set_state("propose_after_detection", "5")
    assert _run(env) == 0
    assert ("propose", 5) in stages
    assert store.get_state("propose_after_detection") == "12"


def test_propose_watermark_unmoved_on_failure(env, monkeypatch, stages):
    store, _, _ = env
    store.set_state("propose_after_detection", "5")

    def prop(*a, **k):
        raise ValueError("bad")

    monkeypatch.setattr(runner, "run_proposals", prop)
    assert _run(env) == 1
    assert store.get_state("propose_after_detection") == "5"


@pytest.mark.parametrize("only", ["investigate", "propose", "feedback"])
def test_only_runs_single_stage(env, stages, only):
    assert _run(env, only=only) == 0
    names = [c if isinstance(c, str) else c[0] for c in stages]
    assert names == [only]
    store, _, _ = env
    assert list(json.loads(store.get_state("last_run_summary"))) == [only]


def test_summary_and_last_run_written(env, stages):
    store, _, _ = env
    _run(env)
    assert store.get_state("last_run")
    assert json.loads(store.get_state("last_run_summary")) == {
        "investigate": {"opened": 1}, "propose": {"proposed": 2},
        "feedback": {"processed": 3}}


def test_only_rejected_by_argparse(capsys):
    import argparse
    from nids import cli_agent

    parser = argparse.ArgumentParser()
    cli_agent.register(parser.add_subparsers(dest="command"))
    with pytest.raises(SystemExit):
        parser.parse_args(["agent", "--only", "bogus"])
    assert parser.parse_args(["agent", "--only", "propose"]).only == "propose"


def test_extractor_reuses_the_guarded_chat_model(env, monkeypatch, stages):
    """open_llm builds exactly one ChatOllama; the extractor gets that one."""
    store, cfg, memory = env
    import nids.agents.llm as llm_mod

    built: list = []

    class FakeChat:
        def __init__(self, **kw):
            built.append(kw)

    seen: list = []

    class Ext:
        def __init__(self, chat_model, manager=None):
            seen.append(chat_model)

    monkeypatch.setattr(llm_mod, "ChatOllama", FakeChat)
    monkeypatch.setattr(llm_mod, "check_endpoint", lambda url: None)
    monkeypatch.setattr(llm_mod, "_http_get_json", fake_tags(
        {"name": "m", "capabilities": ["tools"]}))
    monkeypatch.setattr(llm_mod, "check_model", lambda *a, **k: None)
    monkeypatch.setattr(runner, "LangMemFactExtractor", Ext)
    assert runner.run_agent(store, cfg, memory=memory) == 0
    assert len(built) == 1
    assert built[0]["client_kwargs"]["trust_env"] is False
    assert len(seen) == 1 and isinstance(seen[0], FakeChat)


def test_memory_opened_after_guards_and_lock(tmp_path, monkeypatch, stages):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    opened: list = []

    class Mem:
        def __init__(self, path):
            opened.append(path)
            self.closed = False

        def close(self):
            self.closed = True

    monkeypatch.setattr(runner, "AgentMemory", Mem)

    def refuse(config):
        raise EndpointRefused("no")

    monkeypatch.setattr(runner, "open_llm", refuse)
    assert runner.run_agent(store, cfg) == 2
    assert opened == []
    store.acquire_agent_lock("other:1")
    assert runner.run_agent(store, cfg, llm=FakeStructuredLLM([]),
                            extractor=FakeFactExtractor([])) == 0
    assert opened == []
    store.release_agent_lock("other:1")
    assert runner.run_agent(store, cfg, llm=FakeStructuredLLM([]),
                            extractor=FakeFactExtractor([])) == 0
    assert opened == [cfg.agent_memory_db]
    store.conn.close()


# --- report ----------------------------------------------------------------


def test_report_agents_section(env, stages):
    store, cfg, _ = env
    assert "[agents]" in build_report(store, cfg)
    assert "never run" in build_report(store, cfg)
    _run(env)
    store.set_state("last_error_feedback", "KeyError: 'x'")
    text = build_report(store, cfg)
    assert "last run " in text and "investigate" in text
    assert "last_error_feedback" in text and "KeyError" in text


def test_report_surfaces_corpus_error_and_deferred(env):
    store, cfg, _ = env
    store.set_state("last_run", "2026-12-08T00:00:00+00:00")
    store.set_state("last_run_summary", json.dumps(
        {"propose": {"corpus_error": "reference log missing", "deferred": 3}}))
    text = build_report(store, cfg)
    assert "corpus_error" in text and "reference log missing" in text
    assert "deferred" in text and "3" in text


# --- isolation from watch --------------------------------------------------


class _AlwaysMalicious:
    def evaluate_stream(self, entry, recent):
        return DetectionResult(entry=entry, rf_score=0.0, iso_score=0.0,
                               rate_score=0.0, verdict=1, reason="signature")


def _watch_blocks(cfg, store, name) -> int:
    blocker = Blocker(store, cfg)
    log = cfg.data_dir / name
    log.write_text("".join(
        f'68.155.146.130 - - [16/Aug/2026:04:29:{i:02d} -0600] '
        f'"GET /probe{i}.php HTTP/1.1" 403 153 "-" "-"\n' for i in range(10)),
        encoding="utf-8")
    return watch(str(log), _AlwaysMalicious(), store, blocker, cfg,
                 from_start=True, max_lines=10)


def test_agent_failure_leaves_watch_unaffected(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.setattr("nids.blocker.subprocess.run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    cfg_a = _cfg(tmp_path / "a", nginx_bin=sys.executable)
    store_a = Store(cfg_a)
    before = _watch_blocks(cfg_a, store_a, "access.log")
    store_a.conn.close()

    # The failing agent run and the second watch share ONE config/DB.
    cfg = _cfg(tmp_path / "b", nginx_bin=sys.executable)
    store = Store(cfg)

    def boom(*a, **k):
        raise RuntimeError("agent down")

    monkeypatch.setattr(runner, "run_investigations", boom)
    monkeypatch.setattr(runner, "run_proposals", boom)
    monkeypatch.setattr(runner, "run_feedback", boom)
    memory = AgentMemory.memory_for_test()
    try:
        store.acquire_agent_lock("dead:1", now=0)  # stale lock from a dead run
        assert runner.run_agent(store, cfg, llm=FakeStructuredLLM([]),
                                extractor=FakeFactExtractor([]), memory=memory) == 1
        store.acquire_agent_lock("dead:2", now=0)  # leave a stale lock row behind
        after = _watch_blocks(cfg, store, "access.log")
    finally:
        memory.close()
        store.conn.close()

    assert after == before == 10


# --- review round 1 ---------------------------------------------------------


def test_run_prints_summary_line(env, stages, capsys):
    _run(env)
    out = capsys.readouterr().out
    assert "investigate=opened=1" in out and "propose=proposed=2" in out


def test_corpus_error_prints_warning(env, monkeypatch, stages, capsys):
    monkeypatch.setattr(runner, "run_proposals",
                        lambda *a, **k: ({"corpus_error": "reference log missing"}, 0))
    _run(env)
    out = capsys.readouterr().out
    assert "WARNING: reference logs unavailable: reference log missing" in out
    assert "proposals deferred" in out


def test_lock_stale_after_scales_with_caps(tmp_path, stages):
    cfg = _cfg(tmp_path, agent_max_cases=20, agent_max_clusters=5, agent_call_timeout=180)
    store = Store(cfg)
    seen = {}
    real = store.acquire_agent_lock

    def spy(owner, stale_after=3600, now=None):
        seen["stale_after"] = stale_after
        return real(owner, stale_after=stale_after, now=now)

    store.acquire_agent_lock = spy
    memory = AgentMemory.memory_for_test()
    try:
        runner.run_agent(store, cfg, llm=FakeStructuredLLM([]),
                         extractor=FakeFactExtractor([]), memory=memory)
    finally:
        memory.close()
        store.conn.close()
    assert seen["stale_after"] == max(3600, 2 * (20 + 5) * 180 + 1800)


def test_report_corpus_error_printed_once(env):
    store, cfg, _ = env
    store.set_state("last_run", "2026-12-08T00:00:00+00:00")
    store.set_state("last_run_summary", json.dumps(
        {"propose": {"corpus_error": "reference log missing", "deferred": 3}}))
    assert build_report(store, cfg).count("reference log missing") == 1


def test_error_recording_failure_does_not_skip_stages(env, monkeypatch, stages):
    store, _, _ = env

    def inv(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(runner, "run_investigations", inv)
    real = store.set_state
    state = {"raised": False}

    def flaky(key, value):
        if key == "last_error_investigate" and not state["raised"]:
            state["raised"] = True
            raise RuntimeError("db locked")
        return real(key, value)

    store.set_state = flaky
    assert _run(env) == 1
    assert [c if isinstance(c, str) else c[0] for c in stages] == ["propose", "feedback"]
