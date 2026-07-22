"""Orchestration shared by the CLI (batch) and the tailer (streaming).

Keeps the "what do we do with a scored request" logic in one place: persist the
event and detection, store a fingerprint in ChromaDB, and enforce a block when
the verdict is malicious.
"""

from __future__ import annotations

import re
from typing import Sequence

from .blocker import Blocker
from .detector import DetectionResult
from .parser import LogEntry
from .store import Store

_DIGITS = re.compile(r"\d+")


def fingerprint_text(entry: LogEntry) -> str:
    """A normalised, low-cardinality text fingerprint of a request.

    Numbers in the path are collapsed to ``N`` and only the UA family (first
    token) is kept, so structurally-similar attacks map to nearby vectors.
    """
    path_template = _DIGITS.sub("N", entry.path)
    ua_family = (entry.user_agent or "-").split("/")[0].split(" ")[0]
    q = "?" if entry.query else ""
    return f"{entry.method} {path_template}{q} status={entry.status} ua={ua_family}"


def handle_result(
    store: Store, blocker: Blocker, result: DetectionResult, persist_event: bool = True
) -> int | None:
    """Persist + enforce a single scored request. Returns the event id."""
    e = result.entry
    event_id = store.add_event(e) if persist_event else None

    store.add_detection(
        event_id=event_id, ip=e.ip, ts_iso=e.ts.isoformat(),
        rf_score=result.rf_score, iso_score=result.iso_score,
        rate_score=result.rate_score, verdict=result.verdict,
        reason=result.reason,
        action=("block" if result.verdict == 1 else "none"),
    )

    # Fingerprint only malicious requests — the collection exists to explain
    # detections and dedupe attack probes, so benign traffic would just add
    # cost (an embedding per request) without value.
    if result.verdict == 1:
        store.add_fingerprint(
            doc_id=f"evt-{event_id}" if event_id is not None else f"{e.ip}-{e.ts.timestamp()}",
            text=fingerprint_text(e),
            metadata={"ip": e.ip, "verdict": result.verdict, "reason": result.reason},
        )
        blocker.block(e.ip, reason=result.reason)
    return event_id


def handle_batch(store: Store, blocker: Blocker, results: Sequence[DetectionResult]) -> list[str]:
    """Persist + enforce a whole batch efficiently.

    One deferred SQLite transaction for all events/detections, fingerprints for
    malicious requests only, and a single blocklist write + reload for the set
    of unique offending IPs. Returns the list of IPs blocked.
    """
    ip_reasons: dict[str, str] = {}
    for r in results:
        e = r.entry
        event_id = store.add_event(e, commit=False)
        store.add_detection(
            event_id=event_id, ip=e.ip, ts_iso=e.ts.isoformat(),
            rf_score=r.rf_score, iso_score=r.iso_score, rate_score=r.rate_score,
            verdict=r.verdict, reason=r.reason,
            action=("block" if r.verdict == 1 else "none"), commit=False,
        )
        if r.verdict == 1:
            store.add_fingerprint(
                doc_id=f"evt-{event_id}",
                text=fingerprint_text(e),
                metadata={"ip": e.ip, "verdict": 1, "reason": r.reason},
            )
            # First reason wins for a given IP (keeps the earliest trigger).
            ip_reasons.setdefault(e.ip, r.reason)
    store.commit()
    return blocker.block_many(ip_reasons)
