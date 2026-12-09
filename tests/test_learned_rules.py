"""Learned rule matching: LLM-free, status-aware, kill-switch aware."""

from __future__ import annotations

import ast
import logging
import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from nids.config import Config
from nids.learned_rules import FIELDS, LearnedRuleSet, field_text
from nids.parser import LogEntry
from nids.store import Store


def _cfg(tmp_path: Path, enabled: bool = True) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
        learned_rules_enabled=enabled,
    )


@pytest.fixture
def store(tmp_path):
    return Store(_cfg(tmp_path))


def _entry(path="/a", query="", ua="curl/8"):
    return LogEntry(ip="1.2.3.4", ts=datetime(2026, 1, 1), method="GET", path=path,
                    query=query, protocol="HTTP/1.1", status=200, bytes=1,
                    referer="-", user_agent=ua, raw="")


def _add(store, field, pattern, status="shadow"):
    rid = store.add_learned_rule(field, pattern, "d", "r", [], "proposed", {}, "k")
    if status == "shadow":
        store.set_rule_status(rid, "shadow")
    elif status == "enforced":
        store.set_rule_status(rid, "shadow")
        store.set_rule_status(rid, "enforced")
    elif status == "retired":
        store.set_rule_status(rid, "shadow")
        store.set_rule_status(rid, "retired")
    return rid


def test_field_text_variants():
    e = _entry(path="/x.php", query="a=1", ua="UA")
    assert FIELDS == ("path", "query", "path_and_query", "user_agent")
    assert field_text(e, "path") == "/x.php"
    assert field_text(e, "query") == "a=1"
    assert field_text(e, "path_and_query") == "/x.php?a=1"
    assert field_text(e, "user_agent") == "UA"
    assert field_text(_entry(path="/x"), "path_and_query") == "/x"
    with pytest.raises(ValueError):
        field_text(e, "referer")


def test_match_splits_enforced_and_shadow(store, tmp_path):
    r_enf2 = _add(store, "path", r"\.env$", "enforced")
    r_shadow = _add(store, "query", r"union\s+select", "shadow")
    r_enf1 = _add(store, "user_agent", r"sqlmap", "enforced")
    rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    enf, sh = rs.match(_entry(path="/.env", query="x=union  select", ua="sqlmap/1"))
    assert enf == sorted([r_enf2, r_enf1])
    assert sh == [r_shadow]
    assert rs.match(_entry()) == ([], [])


def test_proposed_and_retired_rules_ignored(store, tmp_path):
    _add(store, "path", "a", "proposed")
    _add(store, "path", "a", "retired")
    store.add_learned_rule("path", "a", "d", "r", [], "gate_failed", {}, "k2")
    rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    assert rs.match(_entry(path="/a")) == ([], [])


def test_bad_pattern_skipped_not_raised(store, tmp_path, caplog):
    _add(store, "path", "(unclosed", "enforced")
    good = _add(store, "path", "good", "enforced")
    with caplog.at_level(logging.WARNING, logger="nids.learned_rules"):
        rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    assert "does not compile" in caplog.text and "unclosed" in caplog.text
    assert rs.match(_entry(path="/good")) == ([good], [])


def test_unknown_field_row_skipped(store, tmp_path, caplog):
    _add(store, "referer", "a", "enforced")
    with caplog.at_level(logging.WARNING, logger="nids.learned_rules"):
        rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    assert "unknown field" in caplog.text
    assert rs.match(_entry(path="/a")) == ([], [])


class _BrokenStore:
    def __init__(self, real, fail_version=False, fail_rules=False):
        self.real, self.fail_version, self.fail_rules = real, fail_version, fail_rules

    def rules_version(self):
        if self.fail_version:
            raise sqlite3.OperationalError("database is locked")
        return self.real.rules_version()

    def learned_rules(self, statuses):
        if self.fail_rules:
            raise sqlite3.OperationalError("database is locked")
        return self.real.learned_rules(statuses)


@pytest.mark.parametrize("which", ["fail_version", "fail_rules"])
def test_store_errors_keep_previous_rules(store, tmp_path, which):
    rid = _add(store, "path", "keep", "enforced")
    cfg = _cfg(tmp_path)
    rs = LearnedRuleSet.from_store(store, cfg)
    old_version = rs.version
    _add(store, "path", "new", "enforced")
    assert rs.refresh(_BrokenStore(store, **{which: True})) is False
    assert rs.version == old_version
    assert rs.match(_entry(path="/keep")) == ([rid], [])
    assert rs.refresh(store) is True  # next call retries
    assert rs.match(_entry(path="/new"))[0]


def test_from_store_with_raising_store_is_empty_and_retries(store, tmp_path):
    rid = _add(store, "path", "a", "enforced")
    rs = LearnedRuleSet.from_store(_BrokenStore(store, fail_version=True), _cfg(tmp_path))
    assert rs.match(_entry(path="/a")) == ([], [])
    assert rs.refresh(store) is True
    assert rs.match(_entry(path="/a")) == ([rid], [])


def test_kill_switch_loads_nothing(store, tmp_path):
    _add(store, "path", "a", "enforced")
    cfg = _cfg(tmp_path, enabled=False)
    rs = LearnedRuleSet.from_store(store, cfg)
    assert rs.match(_entry(path="/a")) == ([], [])
    _add(store, "path", "b", "enforced")
    assert rs.refresh(store) is False
    assert rs.match(_entry(path="/b")) == ([], [])


def test_refresh_only_on_version_change(store, tmp_path):
    rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    assert rs.refresh(store) is False
    rid = _add(store, "path", "zzz", "shadow")
    assert rs.match(_entry(path="/zzz")) == ([], [])
    assert rs.refresh(store) is True
    assert rs.version == store.rules_version()
    assert rs.match(_entry(path="/zzz")) == ([], [rid])
    assert rs.refresh(store) is False
    assert LearnedRuleSet.empty().match(_entry()) == ([], [])


def test_module_has_no_llm_imports():
    root = Path(__file__).resolve().parent.parent / "nids"
    forbidden = ("nids.agents", "langchain", "langgraph", "langmem", "ollama",
                 "anthropic", "openai")
    for name in ("learned_rules.py", "detector.py", "pipeline.py", "tailer.py"):
        tree = ast.parse((root / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = ("nids." if node.level else "") + (node.module or "")
                mods = [base] + [f"{base}.{a.name}".strip(".") for a in node.names]
            for m in mods:
                assert not m.startswith(forbidden), f"{name} imports {m}"


def test_match_truncates_field_text(store, tmp_path):
    from nids.learned_rules import MAX_MATCH_CHARS
    _add(store, "path", r"TAILMARK", "enforced")
    rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    far = _entry(path="/" + "x" * MAX_MATCH_CHARS + "TAILMARK")
    near = _entry(path="/TAILMARK")
    assert rs.match(far) == ([], [])
    assert len(rs.match(near)[0]) == 1


def test_match_window_exceeds_nginx_request_limits(store, tmp_path):
    """nginx accepts request lines/headers up to ~8 KiB; padding a request
    to push the attack past the match window must not bypass a rule."""
    from nids.learned_rules import MAX_MATCH_CHARS
    assert MAX_MATCH_CHARS == 16384
    rid = _add(store, "path", r"TAILMARK", "enforced")
    rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    padded = _entry(path="/" + "x" * 9000 + "TAILMARK")
    assert rs.match(padded)[0] == [rid]


def test_catastrophic_pattern_matches_fast(store, tmp_path):
    import time
    from nids.learned_rules import MAX_MATCH_CHARS
    _add(store, "path", r"/q(?:(?:ab)?(?:ab)?)+z", "enforced")
    rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    hostile = _entry(path="/q" + "ab" * (MAX_MATCH_CHARS // 2))
    t0 = time.monotonic()
    assert rs.match(hostile) == ([], [])
    assert time.monotonic() - t0 < 0.1


def test_lookaround_pattern_is_skipped_with_warning(store, tmp_path, caplog, capfd):
    _add(store, "path", r"(?=x)y", "enforced")
    good = _add(store, "path", r"evil", "enforced")
    with caplog.at_level(logging.WARNING, logger="nids.learned_rules"):
        rs = LearnedRuleSet.from_store(store, _cfg(tmp_path))
    assert rs.match(_entry(path="/evil")) == ([good], [])
    assert "does not compile" in caplog.text
    assert capfd.readouterr().err == ""
