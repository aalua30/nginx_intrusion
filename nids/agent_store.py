"""SQLite persistence for the offline agents: cases, learned rules, proposals.

Mixed into :class:`nids.store.Store`. Every public method commits.
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from typing import Iterable, Optional

from .proposals_view import case_type
from .siem import EventLog

_AGENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT UNIQUE,
    trigger       TEXT,
    opened_at     TEXT,
    report_json   TEXT,
    agent_status  TEXT,
    agent_detail  TEXT,
    verdict       TEXT,
    verdict_note  TEXT,
    verdict_at    TEXT
);
CREATE TABLE IF NOT EXISTS learned_rules (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    field             TEXT,
    pattern           TEXT,
    description       TEXT,
    rationale         TEXT,
    example_event_ids TEXT,
    status            TEXT,
    check_report      TEXT,
    created_at        TEXT,
    decided_at        TEXT,
    note              TEXT,
    cluster_key       TEXT
);
CREATE TABLE IF NOT EXISTS proposals (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    kind           TEXT,
    payload_json   TEXT,
    source_case_id INTEGER,
    status         TEXT,
    created_at     TEXT,
    decided_at     TEXT,
    note           TEXT
);
CREATE TABLE IF NOT EXISTS label_exceptions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    field       TEXT,
    pattern     TEXT,
    proposal_id INTEGER,
    created_at  TEXT
);
CREATE TABLE IF NOT EXISTS agent_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""

_RULE_TRANSITIONS = {
    "proposed": {"shadow", "rejected"},
    "shadow": {"enforced", "retired"},
    "enforced": {"retired"},
}
_RULE_INSERT_STATUSES = {"proposed", "gate_failed"}
_PROPOSAL_KINDS = {"allowlist", "site_extensions", "label_exception", "retire_rule"}
_LOCK_KEY = "agent_lock"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _now_precise() -> str:
    # Microseconds: the (verdict_at, id) feedback cursor must not skip a case
    # verdicted later within the same second.
    # UTC: a local-time cursor would go backwards at a DST change and skip
    # cases verdicted in the repeated hour.
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class AgentStoreMixin:
    conn: sqlite3.Connection

    def _migrate_agent(self) -> None:
        self.conn.executescript(_AGENT_SCHEMA)
        have = {r["name"] for r in self.conn.execute("PRAGMA table_info(detections)")}
        if "shadow_rules" not in have:
            try:
                self.conn.execute(
                    "ALTER TABLE detections ADD COLUMN shadow_rules TEXT DEFAULT ''"
                )
            except sqlite3.OperationalError as exc:
                # Another process (watch and agent start together) added it
                # between our check and our ALTER: the column exists, go on.
                if "duplicate column name" not in str(exc).lower():
                    raise

    # ------------------------------------------------------------------- cases
    def open_case(self, target: str, trigger: str) -> Optional[int]:
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO cases (target, trigger, opened_at, agent_status)"
            " VALUES (?,?,?,'pending')",
            (target, trigger, _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid) if cur.rowcount else None

    def set_case_report(
        self, case_id: int, report_json: str | None, status: str, detail: str = ""
    ) -> None:
        self.conn.execute(
            "UPDATE cases SET report_json=?, agent_status=?, agent_detail=? WHERE id=?",
            (report_json, status, detail, case_id),
        )
        self.conn.commit()
        self._emit_case(case_id, report_json, status)

    def _emit_case(self, case_id: int, report_json: str | None, status: str) -> None:
        try:
            rep = json.loads(report_json) if report_json else {}
        except ValueError:
            rep = {}
        rep = rep if isinstance(rep, dict) else {}
        row = self.get_case(case_id)
        target = row["target"] if row is not None else ""
        EventLog.for_config(self.config).emit(
            "case", "agent", srcip=_single_ip(target), case_id=case_id,
            target=target, trigger=row["trigger"] if row is not None else "",
            agent_status=status,
            classification=case_type(rep.get("classification", "-")) if rep else "-",
            confidence=str(rep.get("confidence", "-")),
        )

    def set_verdict(self, case_id: int, verdict: str, note: str) -> None:
        if verdict not in ("tp", "fp"):
            raise ValueError(f"verdict must be 'tp' or 'fp', got {verdict!r}")
        self.conn.execute(
            "UPDATE cases SET verdict=?, verdict_note=?, verdict_at=? WHERE id=?",
            (verdict, note, _now_precise(), case_id),
        )
        self.conn.commit()

    def get_case(self, case_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM cases WHERE id=?", (case_id,)
        ).fetchone()

    def list_cases(self, open_only: bool = False) -> list[sqlite3.Row]:
        where = " WHERE verdict IS NULL" if open_only else ""
        return list(self.conn.execute(f"SELECT * FROM cases{where} ORDER BY id"))

    def cases_verdicted_after(self, cursor: str) -> list[sqlite3.Row]:
        if not cursor:
            return list(self.conn.execute(
                "SELECT * FROM cases WHERE verdict IS NOT NULL"
                " ORDER BY verdict_at, id"
            ))
        at, _, raw_id = cursor.rpartition("|")
        return list(self.conn.execute(
            "SELECT * FROM cases WHERE verdict IS NOT NULL"
            " AND (verdict_at > ? OR (verdict_at = ? AND id > ?))"
            " ORDER BY verdict_at, id",
            (at, at, int(raw_id)),
        ))

    # ----------------------------------------------------------- learned rules
    def add_learned_rule(
        self, field: str, pattern: str, description: str, rationale: str,
        example_event_ids: list[int], status: str, check_report: dict,
        cluster_key: str,
    ) -> int:
        if status not in _RULE_INSERT_STATUSES:
            raise ValueError(f"new rule status must be one of {sorted(_RULE_INSERT_STATUSES)}")
        cur = self.conn.execute(
            """INSERT INTO learned_rules
               (field, pattern, description, rationale, example_event_ids, status,
                check_report, created_at, cluster_key)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (field, pattern, description, rationale, json.dumps(example_event_ids),
             status, json.dumps(check_report), _now(), cluster_key),
        )
        self.conn.commit()
        rule_id = int(cur.lastrowid)
        if status == "proposed":  # gate_failed rules are never shown to anyone
            self._emit_rule(rule_id, field, None, status)
        return rule_id

    def _emit_rule(self, rule_id: int, field: str, old: str | None, new: str,
                   note: str = "") -> None:
        EventLog.for_config(self.config).emit(
            "rule", "agent" if new == "proposed" else "operator",
            rule_id=rule_id, field=field, old_status=old, new_status=new,
            note=(note or "")[:256],
        )

    def set_rule_status(self, rule_id: int, status: str, note: str = "") -> None:
        row = self.conn.execute(
            "SELECT status FROM learned_rules WHERE id=?", (rule_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f"no learned rule {rule_id}")
        if status not in _RULE_TRANSITIONS.get(row["status"], set()):
            raise ValueError(f"illegal rule transition {row['status']} -> {status}")
        try:
            # The guard is part of the write: a concurrent process that moved
            # the rule since the SELECT makes this a no-op, not a double edge.
            cur = self.conn.execute(
                "UPDATE learned_rules SET status=?, note=?, decided_at=?"
                " WHERE id=? AND status=?",
                (status, note, _now(), rule_id, row["status"]),
            )
            if cur.rowcount == 0:
                self.conn.rollback()
                raise ValueError(f"rule {rule_id} changed concurrently")
            self.conn.execute(
                """INSERT INTO agent_state (key, value) VALUES ('rules_version', '1')
                   ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1"""
            )
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise
        field = self.conn.execute(
            "SELECT field FROM learned_rules WHERE id=?", (rule_id,)).fetchone()["field"]
        self._emit_rule(rule_id, field, row["status"], status, note)

    def learned_rules(self, statuses: Iterable[str]) -> list[sqlite3.Row]:
        statuses = list(statuses)
        if not statuses:
            return []
        marks = ",".join("?" * len(statuses))
        return list(self.conn.execute(
            f"SELECT * FROM learned_rules WHERE status IN ({marks}) ORDER BY id",
            statuses,
        ))

    def rules_version(self) -> int:
        return int(self.get_state("rules_version", "0") or 0)

    def shadow_stats(self, rule_id: int) -> dict:
        # Exact id match inside a comma-separated list: wrap both sides in commas.
        match = "',' || REPLACE(d.shadow_rules, ' ', '') || ',' LIKE ?"
        needle = f"%,{int(rule_id)},%"
        row = self.conn.execute(
            f"SELECT COUNT(*) AS n, COUNT(DISTINCT d.ip) AS ips FROM detections d WHERE {match}",
            (needle,),
        ).fetchone()
        fp = self.conn.execute(
            f"""SELECT COUNT(DISTINCT d.ip) AS n FROM detections d
                JOIN cases c ON c.target = d.ip AND c.verdict = 'fp'
                WHERE {match}""",
            (needle,),
        ).fetchone()
        return {"matches": int(row["n"]), "distinct_ips": int(row["ips"]),
                "fp_ips": int(fp["n"])}

    # --------------------------------------------------------------- proposals
    def add_proposal(self, kind: str, payload: dict, source_case_id: int | None) -> int:
        if kind not in _PROPOSAL_KINDS:
            raise ValueError(f"unknown proposal kind {kind!r}")
        cur = self.conn.execute(
            """INSERT INTO proposals (kind, payload_json, source_case_id, status, created_at)
               VALUES (?,?,?,'pending',?)""",
            (kind, json.dumps(payload), source_case_id, _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def set_proposal_status(self, pid: int, status: str, note: str = "") -> None:
        if status not in ("accepted", "rejected"):
            raise ValueError(f"proposal status must be accepted or rejected, got {status!r}")
        cur = self.conn.execute(
            "UPDATE proposals SET status=?, note=?, decided_at=? WHERE id=? AND status='pending'",
            (status, note, _now(), pid),
        )
        self.conn.commit()
        if cur.rowcount == 0:
            raise ValueError(f"proposal {pid} is not pending")

    def list_proposals(self, pending_only: bool = False) -> list[sqlite3.Row]:
        where = " WHERE status='pending'" if pending_only else ""
        return list(self.conn.execute(f"SELECT * FROM proposals{where} ORDER BY id"))

    # -------------------------------------------------------- label exceptions
    def add_label_exception(self, field: str, pattern: str, proposal_id: int) -> int:
        cur = self.conn.execute(
            "INSERT INTO label_exceptions (field, pattern, proposal_id, created_at)"
            " VALUES (?,?,?,?)",
            (field, pattern, proposal_id, _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def label_exceptions(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM label_exceptions ORDER BY id"))

    # ------------------------------------------------------------ state + lock
    def get_state(self, key: str, default: str | None = None) -> str | None:
        row = self.conn.execute(
            "SELECT value FROM agent_state WHERE key=?", (key,)
        ).fetchone()
        return row["value"] if row else default

    def set_state(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO agent_state (key, value) VALUES (?,?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        self.conn.commit()

    def acquire_agent_lock(
        self, owner: str, stale_after: float = 3600, now: float | None = None
    ) -> bool:
        now = now if now is not None else time.time()
        # Single atomic statement: insert, or take over only a stale holder.
        cur = self.conn.execute(
            """INSERT INTO agent_state (key, value) VALUES (?, ?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value
               WHERE CAST(substr(value, 1, instr(value, '|') - 1) AS REAL) <= ?""",
            (_LOCK_KEY, f"{now!r}|{owner}", now - stale_after),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def release_agent_lock(self, owner: str) -> None:
        self.conn.execute(
            "DELETE FROM agent_state WHERE key=?"
            " AND substr(value, instr(value, '|') + 1) = ?",
            (_LOCK_KEY, owner),
        )
        self.conn.commit()


def _single_ip(target: str) -> str | None:
    """``target`` when it is one IP address (a case target may be a range)."""
    import ipaddress
    try:
        return str(ipaddress.ip_address((target or "").strip()))
    except ValueError:
        return None
