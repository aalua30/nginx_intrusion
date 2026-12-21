"""Config fields for the offline agents (self-hosted Ollama only)."""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

_AGENT_VARS = (
    "NIDS_AGENT_ENABLED", "NIDS_LEARNED_RULES", "NIDS_AGENT_OLLAMA_URL",
    "NIDS_AGENT_MODEL", "NIDS_AGENT_MAX_CASES", "NIDS_AGENT_MAX_CLUSTERS",
    "NIDS_AGENT_CALL_TIMEOUT", "NIDS_AGENT_TEMPERATURE", "NIDS_AGENT_NUM_CTX",
    "NIDS_AGENT_THINK", "NIDS_AGENT_ISO_CUT",
    "NIDS_AGENT_MIN_CLUSTER", "NIDS_AGENT_MIN_CLUSTER_IPS", "NIDS_AGENT_COVERAGE",
    "NIDS_AGENT_CHECK_BUDGET", "NIDS_AGENT_COMMON_PAGES", "NIDS_AGENT_MEMORY_DB",
    "NIDS_REFERENCE_LOG", "NIDS_REFERENCE_MAX_AGE_DAYS",
)


@pytest.fixture
def cfgmod(monkeypatch):
    """nids.config reloaded with every agent variable cleared (a real .env may set some)."""
    for var in _AGENT_VARS:
        monkeypatch.delenv(var, raising=False)
    import nids.config as config_module

    # load_dotenv(override=False) in reload could re-add .env values; clear after.
    importlib.reload(config_module)
    for var in _AGENT_VARS:
        monkeypatch.delenv(var, raising=False)
    yield config_module
    importlib.reload(config_module)


def test_agent_defaults(cfgmod):
    cfg = cfgmod.Config()
    root = cfgmod.ROOT
    assert cfg.agent_enabled is False
    assert cfg.learned_rules_enabled is True
    assert cfg.agent_ollama_url == "http://127.0.0.1:11434"
    assert cfg.agent_model == ""
    assert cfg.agent_max_cases == 20
    assert cfg.agent_max_clusters == 5
    assert cfg.agent_call_timeout == 180
    assert cfg.agent_temperature == 0.1
    assert cfg.agent_num_ctx == 16384
    assert cfg.agent_think is False
    assert cfg.agent_iso_cut == 0.7
    assert cfg.agent_min_cluster == 5
    assert cfg.agent_min_cluster_ips == 2
    assert cfg.agent_coverage == 0.8
    assert cfg.agent_check_budget == 30
    assert cfg.agent_common_pages == 50
    assert cfg.agent_memory_db == root / "data" / "agent_memory.db"
    assert cfg.reference_max_age_days == 30
    assert cfg.reference_logs == tuple(
        root / "logs" / f"access.log-202612{d:02d}" for d in (5, 6, 7, 8, 9, 10, 11)
    )


def test_reference_log_env_list(cfgmod, monkeypatch):
    monkeypatch.setenv("NIDS_REFERENCE_LOG", " a.log , /abs/b.log ")
    cfg = cfgmod.Config()
    assert cfg.reference_logs == (cfgmod.ROOT / "a.log", Path("/abs/b.log"))


def test_learned_rules_kill_switch(cfgmod, monkeypatch):
    for value in ("off", "0", "false", "no"):
        monkeypatch.setenv("NIDS_LEARNED_RULES", value)
        assert cfgmod.Config().learned_rules_enabled is False
    monkeypatch.setenv("NIDS_LEARNED_RULES", "on")
    assert cfgmod.Config().learned_rules_enabled is True


def test_agent_enabled_opt_in(cfgmod, monkeypatch):
    monkeypatch.setenv("NIDS_AGENT_ENABLED", "true")
    assert cfgmod.Config().agent_enabled is True


def test_context_and_thinking_env(cfgmod, monkeypatch):
    monkeypatch.setenv("NIDS_AGENT_NUM_CTX", "32768")
    monkeypatch.setenv("NIDS_AGENT_THINK", "true")
    cfg = cfgmod.Config()
    assert cfg.agent_num_ctx == 32768
    assert cfg.agent_think is True
