"""Leftover selection and deterministic clustering. LLM-free.

"Leftovers" are requests that were not blocked but that an unsupervised
detector flagged, or that came from a confirmed attacker. Clustering decides
which groups are worth showing the model; one-off noise never reaches it.
"""

from __future__ import annotations

import hashlib
import math
import sqlite3
from dataclasses import dataclass
from datetime import datetime

from ..embedding import HashEmbedding
from ..parser import LogEntry
from ..pipeline import fingerprint_text

_LEFTOVERS_SQL = """
SELECT d.id AS id, d.event_id AS event_id, d.ip AS ip, d.ts AS ts,
       d.verdict AS verdict, d.reason AS reason, d.rf_score AS rf_score,
       d.iso_score AS iso_score, d.dbscan_score AS dbscan_score,
       d.behavior_score AS behavior_score,
       e.method AS method, e.path AS path, e.query AS query,
       e.status AS status, e.user_agent AS user_agent, e.referer AS referer
FROM detections d
JOIN events e ON d.event_id = e.id
WHERE d.verdict = 0
  AND d.id > :after
  AND (d.dbscan_score >= 1.0
       OR d.iso_score >= :iso_cut
       OR EXISTS (SELECT 1 FROM behavior_sessions b
                  WHERE b.ip = d.ip AND b.behavior_score >= 0.5
                    AND b.start_ts <= d.ts AND d.ts <= b.end_ts)
       OR EXISTS (SELECT 1 FROM cases c
                  WHERE c.target = d.ip AND c.verdict = 'tp'))
ORDER BY d.id
LIMIT :limit
"""


@dataclass
class Cluster:
    key: str
    rows: list
    ips: set[str]


def leftovers(store, config, after_detection_id: int,
              limit: int = 5000) -> list[sqlite3.Row]:
    return list(store.conn.execute(_LEFTOVERS_SQL, {
        "after": after_detection_id, "iso_cut": config.agent_iso_cut,
        "limit": limit,
    }))


def row_entry(row) -> LogEntry:
    return LogEntry(
        ip=row["ip"], ts=datetime.fromisoformat(row["ts"]), method=row["method"],
        path=row["path"], query=row["query"], protocol="HTTP/1.1",
        status=row["status"], bytes=0, referer=row["referer"],
        user_agent=row["user_agent"], raw="",
    )


def _normalise(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / norm for x in vec]


def cluster(rows, config, threshold: float = 0.85) -> list[Cluster]:
    """Greedy single pass in input order; a row joins the first cluster whose
    centroid cosine is at least ``threshold``."""
    texts = [fingerprint_text(row_entry(r)) for r in rows]
    vecs = HashEmbedding()(texts)
    # Per cluster: running vector sum, normalised centroid, member indexes.
    sums: list[list[float]] = []
    cents: list[list[float]] = []
    members: list[list[int]] = []
    for i, v in enumerate(vecs):
        for c, cent in enumerate(cents):
            if sum(a * b for a, b in zip(v, cent)) >= threshold:
                sums[c] = [a + b for a, b in zip(sums[c], v)]
                cents[c] = _normalise(sums[c])
                members[c].append(i)
                break
        else:
            sums.append(list(v))
            cents.append(_normalise(v))
            members.append([i])

    out = []
    for idxs in members:
        crows = [rows[i] for i in idxs]
        ips = {r["ip"] for r in crows}
        if len(crows) < config.agent_min_cluster or len(ips) < config.agent_min_cluster_ips:
            continue
        key = hashlib.sha1(
            "\n".join(sorted({texts[i] for i in idxs})).encode("utf-8")
        ).hexdigest()
        out.append(Cluster(key=key, rows=crows, ips=ips))
    out.sort(key=lambda c: (-len(c.rows), c.key))
    return out
