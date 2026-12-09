"""One `agent` pass: guards, lock, then three isolated stages."""

from __future__ import annotations

import json
import logging
import os
import socket
import sys
from datetime import datetime, timezone

from nids.agents.feedback import run_feedback
from nids.agents.investigator import run_investigations
from nids.agents.llm import EndpointRefused, ModelRefused, TracingRefused, open_llm
from nids.agents.memory import AgentMemory, LangMemFactExtractor
from nids.agents.proposer import run_proposals
from nids.report import compact_summary

log = logging.getLogger(__name__)

STAGES = ("investigate", "propose", "feedback")


def _record(store, stage: str, message: str) -> None:
    """Store (or clear) last_error_<stage>; a failing write must not stop the run."""
    try:
        store.set_state(f"last_error_{stage}", message)
    except Exception:  # noqa: BLE001
        log.exception("could not record last_error_%s", stage)


def run_agent(store, config, only: str | None = None, llm=None, extractor=None,
              memory: AgentMemory | None = None) -> int:
    """Run one pass and return an exit code (0 ok, 1 a stage failed, 2 refused)."""
    if not config.agent_enabled:
        print("agents disabled (NIDS_AGENT_ENABLED=false)")
        return 0
    if llm is None:
        try:
            llm = open_llm(config)
        except (TracingRefused, EndpointRefused, ModelRefused) as exc:
            print(str(exc), file=sys.stderr)
            return 2

    owner = f"{socket.gethostname()}:{os.getpid()}"
    # Each call may be retried once (call_structured), so a live run can take
    # up to 2 calls per capped item; plus slack for the checks and feedback.
    stale_after = max(3600, 2 * (config.agent_max_cases + config.agent_max_clusters)
                      * config.agent_call_timeout + 1800)
    if not store.acquire_agent_lock(owner, stale_after=stale_after):
        print("another agent run is in progress")
        return 0

    own_memory = memory is None
    failed = False
    try:
        if own_memory:
            memory = AgentMemory(config.agent_memory_db)
        summary: dict = {}

        def _propose():
            after = int(store.get_state("propose_after_detection", "0") or 0)
            counts, new_mark = run_proposals(store, memory, llm, config, after)
            store.set_state("propose_after_detection", str(new_mark))
            return counts

        def _feedback():
            ext = extractor
            if ext is None:
                ext = LangMemFactExtractor(llm.chat_model)
            return run_feedback(store, memory, ext, llm, config)

        runners = {
            "investigate": lambda: run_investigations(store, memory, llm, config),
            "propose": _propose,
            "feedback": _feedback,
        }
        for stage in STAGES:
            if only and stage != only:
                continue
            try:
                summary[stage] = runners[stage]()
            except Exception as exc:  # noqa: BLE001 - isolate stages
                failed = True
                log.exception("agent stage %s failed", stage)
                summary[stage] = "error"
                _record(store, stage, f"{type(exc).__name__}: {exc}"[:500])
            else:
                _record(store, stage, "")
        store.set_state("last_run", datetime.now(timezone.utc).isoformat())
        store.set_state("last_run_summary", json.dumps(summary, default=str))
        print("agent run: " + compact_summary(summary))
        for counts in summary.values():
            if isinstance(counts, dict) and counts.get("corpus_error"):
                print("WARNING: reference logs unavailable: "
                      f"{counts['corpus_error']} — proposals deferred")
        return 1 if failed else 0
    finally:
        try:
            if own_memory and memory is not None:
                memory.close()
        finally:
            store.release_agent_lock(owner)
