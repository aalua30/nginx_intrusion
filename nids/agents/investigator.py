"""Feature 1: the incident investigator.

Python gathers the evidence; the model gets ONE structured call (no tool
loop). The result is stored on a case row and an operator gives the verdict
through the CLI. Nothing here changes the blocklist: there is no unblock path.
"""
from __future__ import annotations

import ipaddress
import json
from collections import Counter
from datetime import datetime

from nids.agents.hostile import SYSTEM_PREAMBLE, data_block
from nids.agents.llm import CallOutcome, StructuredLLM, call_structured
from nids.agents.memory import NS_CASES, NS_SITE_FACTS, AgentMemory
from nids.agents.schemas import CaseReport
from nids.geoip import GeoIP
from nids.netblock import is_network
from nids.parser import LogEntry
from nids.pipeline import fingerprint_text

_INSTRUCTIONS = (
    "\n\nYou are investigating one blocked address or network. Using only the "
    "evidence blocks below, classify the activity, summarise it, and cite the "
    "events that support your view by event_id. Cite only event_id values that "
    "appear in the events block. similar_cases may list ids only if a past case "
    "in the past-cases block names one. Suggest follow-ups only from the "
    "allowed values; they are advice to a human and change nothing."
)
_CHUNK = 500
_EVENT_KEYS = ("event_id", "ts", "ip", "method", "path", "query", "status",
               "user_agent", "referer")


def new_targets(store) -> list[tuple[str, str]]:
    """Active blocklist rows with no case, as (target, trigger)."""
    have = {c["target"] for c in store.list_cases()}
    out = []
    for row in store.active_blocks():
        target = row["ip"]
        if target in have:
            continue
        if (row["reason"] or "").startswith("escalated from"):
            trigger = "escalation"
        elif is_network(target):
            trigger = "manual"
        else:
            trigger = "block"
        out.append((target, trigger))
    return out


def ips_in(store, table: str, network) -> list[str]:
    ips = []
    for r in store.conn.execute(f"SELECT DISTINCT ip FROM {table}"):
        try:
            if ipaddress.ip_address(r["ip"]) in network:
                ips.append(r["ip"])
        except ValueError:
            continue
    return ips


def _recent(store, table: str, ips: list[str], limit: int) -> list:
    rows: list = []
    for i in range(0, len(ips), _CHUNK):
        part = ips[i:i + _CHUNK]
        marks = ",".join("?" * len(part))
        rows.extend(store.conn.execute(
            f"SELECT * FROM {table} WHERE ip IN ({marks}) ORDER BY id DESC LIMIT ?",
            (*part, limit)))
    rows.sort(key=lambda r: r["id"], reverse=True)
    return rows[:limit]


def _fingerprint(row) -> str:
    try:
        ts = datetime.fromisoformat(row["ts"])
    except (TypeError, ValueError):
        ts = datetime.fromtimestamp(0)
    return fingerprint_text(LogEntry(
        ip=row["ip"], ts=ts, method=row["method"] or "", path=row["path"] or "",
        query=row["query"] or "", protocol="", status=row["status"] or 0, bytes=row["bytes"] or 0,
        referer=row["referer"] or "", user_agent=row["user_agent"] or "",
        raw=""))


def gather_evidence(store, target: str, limit: int = 50, geoip: GeoIP | None = None) -> dict:
    if is_network(target):
        network = ipaddress.ip_network(target, strict=False)
        event_ips = ips_in(store, "events", network)
        det_ips = ips_in(store, "detections", network)
        country = "N/A"
    else:
        event_ips = det_ips = [target]
        country = (geoip or GeoIP(store.config)).country(target) if hasattr(store, "config") \
            else GeoIP().country(target)
    events = _recent(store, "events", event_ips, limit)
    detections = _recent(store, "detections", det_ips, limit)
    texts = Counter(_fingerprint(e) for e in events)
    top = [t for t, _ in texts.most_common(3)]
    return {
        "events": events,
        "detections": detections,
        "fingerprints": top,
        "country": country,
    }


def _event_rows(events) -> list[dict]:
    return [{"event_id": e["id"], "ts": e["ts"], "ip": e["ip"], "method": e["method"],
             "path": e["path"], "query": e["query"], "status": e["status"],
             "user_agent": e["user_agent"], "referer": e["referer"]} for e in events]


def _detection_rows(detections) -> list[dict]:
    return [{"event_id": d["event_id"], "ts": d["ts"], "ip": d["ip"],
             "verdict": d["verdict"], "reason": d["reason"],
             "rf_score": d["rf_score"], "iso_score": d["iso_score"],
             "rate_score": d["rate_score"], "dbscan_score": d["dbscan_score"]}
            for d in detections]


def _memory_rows(memory: AgentMemory, namespace, query: str) -> list[dict]:
    return [{"text": str(h["value"].get("text", ""))}
            for h in memory.search(namespace, query, limit=5)]


def _case_id(store, target: str):
    row = store.conn.execute("SELECT id FROM cases WHERE target=?", (target,)).fetchone()
    return row["id"] if row else None


def _validate_target(target: str) -> None:
    """Raise ValueError unless target is an IP address or a CIDR network."""
    ipaddress.ip_network(target, strict=False)


def investigate(store, memory: AgentMemory, llm: StructuredLLM, target: str,
                trigger: str, geoip: GeoIP | None = None) -> CallOutcome:
    """One structured model call. On success the report is already filtered to
    the evidence the model was shown and to existing case ids."""
    _validate_target(target)
    ev = gather_evidence(store, target, geoip=geoip)
    query = target + (" " + ev["fingerprints"][0] if ev["fingerprints"] else "")
    past = _memory_rows(memory, NS_CASES, query)
    facts = _memory_rows(memory, NS_SITE_FACTS, query)
    user = "\n".join([
        f"Target: {target} (trigger: {trigger}, country: {ev['country']})",
        data_block("events", _event_rows(ev["events"])),
        data_block("detections", _detection_rows(ev["detections"])),
        data_block("past-cases", past),
        data_block("site-facts", facts),
    ])
    outcome = call_structured(llm, CaseReport, SYSTEM_PREAMBLE + _INSTRUCTIONS, user)
    if outcome.status != "ok":
        return outcome
    report = outcome.value
    shown = {e["id"] for e in ev["events"]} | {
        d["event_id"] for d in ev["detections"] if d["event_id"] is not None}
    existing = {c["id"] for c in store.list_cases()} - {_case_id(store, target)}
    filtered = report.model_copy(update={
        "evidence": [e for e in report.evidence if e.event_id in shown],
        "similar_cases": [c for c in report.similar_cases if c in existing],
    })
    return CallOutcome("ok", filtered, outcome.detail)


def run_investigations(store, memory: AgentMemory, llm: StructuredLLM, config) -> dict:
    counts: dict = {"opened": 0}
    geoip = GeoIP(config)
    for target, trigger in new_targets(store)[: config.agent_max_cases]:
        case_id = store.open_case(target, trigger)
        if case_id is None:
            continue
        counts["opened"] += 1
        try:
            outcome = investigate(store, memory, llm, target, trigger, geoip)
        except Exception as exc:  # noqa: BLE001 - one bad case must not stop the run
            outcome = CallOutcome("error", None, f"{type(exc).__name__}: {exc}"[:500])
        report_json = outcome.value.model_dump_json() if outcome.value else None
        store.set_case_report(case_id, report_json, outcome.status, outcome.detail)
        counts[outcome.status] = counts.get(outcome.status, 0) + 1
    return counts
