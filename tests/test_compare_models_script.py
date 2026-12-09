"""Pure helpers of scripts/compare_agent_models.py (no model server)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "compare_agent_models.py"


def _load():
    spec = importlib.util.spec_from_file_location("compare_agent_models", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_summarize_rates_and_percentiles():
    s = _load().summarize([1.0, 2.0, 3.0, 4.0, 100.0], valid=4)
    assert s["valid_rate"] == 0.8
    assert s["median"] == 3.0
    assert 4.0 < s["p95"] <= 100.0


def test_summarize_empty():
    s = _load().summarize([], valid=0)
    assert s["valid_rate"] == 0.0 and s["median"] is None and s["p95"] is None


def test_default_models_and_prompt_is_synthetic():
    mod = _load()
    assert mod.DEFAULT_MODELS == ("qwen3.8:latest", "qwen3.5:27b", "gemma4:26b-a4b",
                                  "qwen3-coder:30b")
    system, user = mod.synthetic_case_prompt()
    assert "<untrusted-events>" in user and "198.51.100." in user


def test_one_failing_model_is_skipped_and_the_rest_run(capsys, monkeypatch):
    from nids.agents.llm import ModelRefused

    mod = _load()
    seen = []

    def fake_open(config):
        seen.append(config.agent_model)
        if config.agent_model == "boom":
            raise OSError("network down")
        if config.agent_model == "cloudy":
            raise ModelRefused("is a cloud model")
        raise RuntimeError("stop")  # 'ok' also fails; only the flow matters

    monkeypatch.setattr(mod, "open_llm", fake_open)
    assert mod.main(["boom", "cloudy", "ok"]) == 0
    out = capsys.readouterr().out
    assert seen == ["boom", "cloudy", "ok"]
    assert "boom: skipped (OSError)" in out and "refused" in out
    assert "ok: skipped (RuntimeError)" in out
