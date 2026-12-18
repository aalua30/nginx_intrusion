"""Feature 2: the signature proposer.

For each cluster of non-blocked anomalies the model makes ONE structured call
proposing a regex rule. Deterministic checks decide ``proposed`` (shown to a
human) or ``gate_failed`` (never shown). Nothing is enforced here.
"""
from __future__ import annotations

import logging
from collections import Counter
from datetime import datetime, timezone

from nids.agents.checks import ReferenceCorpus, ReferenceUnavailable, check_rule
from nids.agents.cluster import Cluster, row_entry, cluster, leftovers
from nids.agents.hostile import SYSTEM_PREAMBLE, data_block
from nids.agents.llm import CallOutcome, StructuredLLM, call_structured
from nids.agents.memory import AgentMemory
from nids.agents.schemas import RuleProposal
from nids.learned_rules import FIELDS, field_text
from nids.pipeline import fingerprint_text

_INSTRUCTIONS = (
    "\n\nYou are proposing ONE detection rule for a cluster of suspicious web "
    "requests that were not blocked. Propose a single regular expression over "
    "exactly one field from: " + ", ".join(FIELDS) + ". It must match this "
    "cluster's attack pattern but not normal site traffic. Use "
    "Python/RE2-compatible syntax: no backreferences and no lookarounds. Cite "
    "example_event_ids only from the cluster-events block. Keep description "
    "to one short sentence about the attack; do not list event ids in it, "
    "they belong in example_event_ids. The "
    "rejected-before block lists rules an operator already rejected; do not "
    "propose them again. Set no_rule=true if the cluster looks benign or "
    "cannot be expressed as a rule."
)
_SAMPLE = 30
_MAX_ATTEMPTS = 3
log = logging.getLogger(__name__)
_EXISTING_STATUSES = ("proposed", "shadow", "enforced")
_NO_RULE_PREFIX = "propose_no_rule:"


def _event_rows(rows) -> list[dict]:
    return [{"event_id": r["event_id"], "ip": r["ip"], "method": r["method"],
             "path": r["path"], "query": r["query"], "status": r["status"],
             "user_agent": r["user_agent"]} for r in rows[:_SAMPLE]]


def _rejected_rows(memory: AgentMemory, query: str) -> list[dict]:
    out = []
    for h in memory.search(("rejected_proposals",), query, limit=5):
        v = h["value"]
        out.append({"pattern": str(v.get("pattern", "")), "field": str(v.get("field", "")),
                    "note": str(v.get("note", ""))})
    return out


def propose_for_cluster(store, memory: AgentMemory, llm: StructuredLLM,
                        corpus: ReferenceCorpus | None, cl: Cluster, config,
                        corpus_error: str = "") -> tuple[CallOutcome, int | None]:
    top = Counter(fingerprint_text(row_entry(r)) for r in cl.rows).most_common(1)
    query = top[0][0] if top else ""
    user = "\n".join([
        data_block("cluster-events", _event_rows(cl.rows)),
        data_block("rejected-before", _rejected_rows(memory, query)),
    ])
    outcome = call_structured(llm, RuleProposal, SYSTEM_PREAMBLE + _INSTRUCTIONS, user)
    if outcome.status != "ok" or outcome.value.no_rule:
        return outcome, None
    p = outcome.value
    shown = {r["event_id"] for r in cl.rows}
    examples = [e for e in p.example_event_ids if e in shown]
    if corpus is None:
        status = "gate_failed"
        report = {"reasons": ["reference corpus unavailable"], "stats": {},
                  "error": corpus_error}
    else:
        texts = [field_text(row_entry(r), p.field) for r in cl.rows]
        existing = [(r["field"], r["pattern"])
                    for r in store.learned_rules(_EXISTING_STATUSES)]
        result = check_rule(p.field, p.pattern, texts, corpus, existing, config)
        status = "proposed" if result.passed else "gate_failed"
        report = {"reasons": result.reasons, "stats": result.stats}
    rid = store.add_learned_rule(p.field, p.pattern, p.description, p.rationale,
                                 examples, status, report, cl.key)
    return outcome, rid


def run_proposals(store, memory: AgentMemory, llm: StructuredLLM, config,
                  after_detection_id: int) -> tuple[dict, int]:
    """Returns (counts, new watermark).

    A cluster is deferred when handling it raised, its model outcome was
    timeout/error/invalid_output, or the cluster cap cut it. With deferred
    clusters the watermark is (lowest detection id among them) - 1, so their
    rows are fetched again next run; otherwise it is the max id fetched. After
    three failed attempts a cluster is stored as gate_failed (so it becomes
    known and stops retrying). A no_rule answer is remembered in agent_state
    ("propose_no_rule:<cluster_key>" -> ISO timestamp) so that cluster is known
    too; otherwise, with more clusters than the cap, the same largest cluster
    would be asked every run and the watermark would never move. If the
    reference corpus is unavailable nothing is called or stored and the
    watermark does not move.
    """
    rows = leftovers(store, config, after_detection_id)
    counts: dict = {"proposed": 0, "gate_failed": 0, "no_rule": 0,
                    "skipped_known": 0, "clusters": 0, "deferred": 0}
    if not rows:
        return counts, after_detection_id
    known = {r["cluster_key"] for r in store.conn.execute(
        "SELECT cluster_key FROM learned_rules")}
    known |= {r["key"][len(_NO_RULE_PREFIX):] for r in store.conn.execute(
        "SELECT key FROM agent_state WHERE substr(key, 1, ?) = ?",
        (len(_NO_RULE_PREFIX), _NO_RULE_PREFIX))}
    todo = []
    for cl in cluster(rows, config):
        if cl.key in known:
            counts["skipped_known"] += 1
        else:
            todo.append(cl)
    try:
        corpus = ReferenceCorpus.load(config.reference_logs)
    except ReferenceUnavailable as exc:
        log.warning("proposer: reference corpus unavailable, nothing proposed: %s", exc)
        counts["deferred"] = len(todo)
        counts["corpus_error"] = str(exc)
        return counts, after_detection_id
    deferred_ids: list[int] = []

    def defer(cl: Cluster) -> None:
        counts["deferred"] += 1
        deferred_ids.append(min(r["id"] for r in cl.rows))

    for i, cl in enumerate(todo):
        if counts["clusters"] >= config.agent_max_clusters:
            for rest in todo[i:]:
                defer(rest)
            break
        counts["clusters"] += 1
        attempts_key = f"propose_attempts:{cl.key}"
        failure = ""
        try:
            outcome, rid = propose_for_cluster(store, memory, llm, corpus, cl, config)
        except Exception as exc:  # noqa: BLE001 - one bad cluster must not stop the run
            log.exception("proposer: cluster %s failed", cl.key)
            counts["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
            failure = "error"
        else:
            if outcome.status != "ok":
                failure = outcome.status
        if failure:
            counts[failure] = counts.get(failure, 0) + 1
            attempts = int(store.get_state(attempts_key, "0") or 0) + 1
            store.set_state(attempts_key, str(attempts))
            if attempts >= _MAX_ATTEMPTS:
                store.add_learned_rule(
                    "path", "", "", "", [], "gate_failed",
                    {"reasons": [f"model failed {_MAX_ATTEMPTS} times: {failure}"],
                     "stats": {}}, cl.key)
                counts["gate_failed"] += 1
            else:
                defer(cl)
            continue
        store.set_state(attempts_key, "0")
        if rid is None:
            counts["no_rule"] += 1
            store.set_state(_NO_RULE_PREFIX + cl.key,
                            datetime.now(timezone.utc).isoformat(timespec="seconds"))
        else:
            row = store.conn.execute(
                "SELECT status FROM learned_rules WHERE id=?", (rid,)).fetchone()
            counts[row["status"]] += 1
    if deferred_ids:
        return counts, max(after_detection_id, min(deferred_ids) - 1)
    return counts, max(r["id"] for r in rows)
