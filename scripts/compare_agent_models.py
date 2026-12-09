#!/usr/bin/env python
"""Compare candidate models on synthetic CaseReport calls.

    python scripts/compare_agent_models.py [--runs 20] [MODEL ...]

For each model: N calls through ``open_llm`` (so all three guards run per model),
then the schema-valid rate and the median and p95 latency. The prompt is
synthetic (documentation-range addresses, invented paths); no log data is
sent. Models the guards refuse are reported and skipped. Needs the Ollama
server named by NIDS_AGENT_OLLAMA_URL; nothing in the test suite runs this.
"""

from __future__ import annotations

import argparse
import dataclasses
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids.agents.hostile import SYSTEM_PREAMBLE, data_block  # noqa: E402
from nids.agents.llm import (  # noqa: E402
    EndpointRefused, ModelRefused, TracingRefused, call_structured, open_llm)
from nids.agents.schemas import CaseReport  # noqa: E402
from nids.config import CONFIG  # noqa: E402

DEFAULT_MODELS = ("qwen3.8:latest", "qwen3.5:27b", "gemma4:26b-a4b", "qwen3-coder:30b")

_INSTRUCTIONS = (
    "\n\nYou are investigating one blocked address. Using only the evidence "
    "blocks below, classify the activity, summarise it, and cite the event ids "
    "that support it."
)


def synthetic_case_prompt() -> tuple[str, str]:
    """(system, user) for one synthetic case; contains no real data."""
    events = [{"id": i + 1, "ip": "198.51.100.23", "method": "GET",
               "path": f"/wp-admin/setup-{i}.php", "status": 404,
               "user_agent": "ExampleScanner/1.0"} for i in range(6)]
    user = "\n".join([
        "Target: 198.51.100.23 (trigger: block, country: UNKNOWN)",
        data_block("events", events),
        data_block("detections", []),
        data_block("past-cases", []),
        data_block("site-facts", []),
    ])
    return SYSTEM_PREAMBLE + _INSTRUCTIONS, user


def summarize(latencies: list[float], valid: int) -> dict:
    n = len(latencies)
    if not n:
        return {"runs": 0, "valid_rate": 0.0, "median": None, "p95": None}
    ordered = sorted(latencies)
    rank = 0.95 * (n - 1)
    lo = int(rank)
    hi = min(lo + 1, n - 1)
    p95 = ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)
    return {"runs": n, "valid_rate": valid / n,
            "median": statistics.median(ordered), "p95": p95}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("models", nargs="*", help="model names (default: the four candidates)")
    ap.add_argument("--runs", type=int, default=20, help="calls per model (default 20)")
    args = ap.parse_args(argv)
    system, user = synthetic_case_prompt()
    print(f"{'model':<22} {'runs':>4} {'valid':>6} {'median_s':>9} {'p95_s':>8}")
    for model in args.models or DEFAULT_MODELS:
        config = dataclasses.replace(CONFIG, agent_model=model)
        try:
            llm = open_llm(config)
        except (TracingRefused, EndpointRefused, ModelRefused) as exc:
            print(f"{model:<22} refused: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001 - one bad model must not stop the rest
            print(f"{model}: skipped ({type(exc).__name__})")
            continue
        latencies: list[float] = []
        valid = 0
        for _ in range(args.runs):
            start = time.monotonic()
            outcome = call_structured(llm, CaseReport, system, user)
            latencies.append(time.monotonic() - start)
            valid += outcome.status == "ok"
        s = summarize(latencies, valid)
        print(f"{model:<22} {s['runs']:>4} {s['valid_rate']:>6.0%} "
              f"{s['median']:>9.1f} {s['p95']:>8.1f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
