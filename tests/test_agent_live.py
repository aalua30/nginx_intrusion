"""Optional live smoke test: NIDS_TEST_OLLAMA=1 pytest tests/test_agent_live.py

Sends SYNTHETIC data only, through ``open_llm`` (all three guards included), to the
server configured by NIDS_AGENT_OLLAMA_URL / NIDS_AGENT_MODEL.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from nids.agents.llm import call_structured, open_llm
from nids.agents.schemas import CaseReport
from nids.config import Config

pytestmark = pytest.mark.skipif(os.environ.get("NIDS_TEST_OLLAMA") != "1",
                                reason="set NIDS_TEST_OLLAMA=1 to call the live model")

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "compare_agent_models.py"


def test_live_case_report_is_schema_valid():
    spec = importlib.util.spec_from_file_location("compare_agent_models", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    system, user = mod.synthetic_case_prompt()
    llm = open_llm(Config())
    outcome = call_structured(llm, CaseReport, system, user)
    assert outcome.status == "ok", outcome.detail
    assert isinstance(outcome.value, CaseReport)
