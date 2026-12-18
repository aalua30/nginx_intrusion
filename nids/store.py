"""Persistence layer: SQLite for structured state, ChromaDB for fingerprints.

SQLite holds the model registry, parsed events, detections, per-IP rate baseline
and the blocklist. ChromaDB stores a text "fingerprint" per request so a
detection can be explained by surfacing similar past malicious requests and so
near-duplicate probes can be recognised.

ChromaDB is optional and lazily initialised: if it is unavailable the rest of
the system keeps working (fingerprint calls become no-ops).
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from .agent_store import AgentStoreMixin
from .config import CONFIG, Config
from .parser import LogEntry

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    epoch       REAL NOT NULL,
    ip          TEXT NOT NULL,
    method      TEXT,
    path        TEXT,
    query       TEXT,
    status      INTEGER,
    bytes       INTEGER,
    referer     TEXT,
    user_agent  TEXT,
    raw         TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);

CREATE TABLE IF NOT EXISTS detections (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        INTEGER,
    ip              TEXT NOT NULL,
    ts              TEXT NOT NULL,
    rf_score        REAL,
    iso_score       REAL,
    rate_score      REAL,
    verdict         INTEGER NOT NULL,
    reason          TEXT,
    action          TEXT,
    behavior_score  REAL,
    behavior_reason TEXT,
    country         TEXT,
    dbscan_score    REAL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_detections_ip ON detections(ip);

CREATE TABLE IF NOT EXISTS behavior_sessions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ip             TEXT NOT NULL,
    start_ts       TEXT,
    end_ts         TEXT,
    n_requests     INTEGER,
    entry_page     TEXT,
    visited_login  INTEGER,
    country        TEXT,
    behavior_score REAL,
    reason         TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_score ON behavior_sessions(behavior_score);
-- Non-unique on purpose: upsert_session looks a session up by (ip, start_ts),
-- but a UNIQUE index could not be created on DBs holding duplicates from
-- earlier runs.
CREATE INDEX IF NOT EXISTS idx_sessions_ip_start ON behavior_sessions(ip, start_ts);

CREATE TABLE IF NOT EXISTS blocklist (
    ip          TEXT PRIMARY KEY,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    hits        INTEGER NOT NULL DEFAULT 1,
    reason      TEXT,
    active      INTEGER NOT NULL DEFAULT 1,
    expires_at  REAL
);

CREATE TABLE IF NOT EXISTS models (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    kind            TEXT NOT NULL,
    path            TEXT NOT NULL,
    trained_at      TEXT NOT NULL,
    metrics_json    TEXT,
    feature_names_json TEXT
);

CREATE TABLE IF NOT EXISTS rate_state (
    ip       TEXT PRIMARY KEY,
    count    INTEGER NOT NULL DEFAULT 0,
    mean     REAL NOT NULL DEFAULT 0,
    m2       REAL NOT NULL DEFAULT 0,
    last_ts  REAL
);
"""


class Store(AgentStoreMixin):
    def __init__(self, config: Config | None = None):
        self.config = config or CONFIG
        self.config.ensure_dirs()
        self.conn = sqlite3.connect(str(self.config.db_path))
        self.conn.row_factory = sqlite3.Row
        # WAL + NORMAL sync: durable enough for this workload and ~10x faster
        # than the default one-fsync-per-commit, which matters when a batch run
        # writes thousands of rows.
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(_SCHEMA)
        self._migrate()
        self.conn.commit()
        self._chroma = None
        self._collection = None

    def _migrate(self) -> None:
        """Add columns introduced after a DB was first created.

        ``CREATE TABLE IF NOT EXISTS`` never alters an existing table, so a DB
        from an earlier version is missing the behavioral columns. Add any that
        are absent; this is a no-op on a fresh DB (the schema already has them).
        """
        have = {r["name"] for r in self.conn.execute("PRAGMA table_info(detections)")}
        for col, decl in (
            ("behavior_score", "REAL"),
            ("behavior_reason", "TEXT"),
            ("country", "TEXT"),
            ("dbscan_score", "REAL DEFAULT 0"),
        ):
            if col not in have:
                self.conn.execute(f"ALTER TABLE detections ADD COLUMN {col} {decl}")

        # Watch liveness. One row, rewritten in place: "when did the tailer last
        # actually process a request". Lets `report` answer "is watch still
        # seeing traffic" without anyone tailing the watch process's own log.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS watch_activity (
                   id             INTEGER PRIMARY KEY CHECK (id = 1),
                   last_entry_ts  TEXT,
                   last_seen_at   TEXT NOT NULL
               )"""
        )

        # Enforcement health. A written blocklist is not an enforced one: the
        # deny rules only take effect once nginx reloads, and that reload can
        # fail (bad sudoers, failed `nginx -t`) leaving the system looking
        # healthy while nothing is actually blocked.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS reload_log (
                   id     INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts     TEXT NOT NULL,
                   ok     INTEGER NOT NULL,
                   detail TEXT
               )"""
        )

        self._migrate_agent()

    # ------------------------------------------------------------------ events
    def add_event(self, e: LogEntry, commit: bool = True) -> int:
        cur = self.conn.execute(
            """INSERT INTO events
               (ts, epoch, ip, method, path, query, status, bytes, referer, user_agent, raw)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                e.ts.isoformat(), e.ts.timestamp(), e.ip, e.method, e.path, e.query,
                e.status, e.bytes, e.referer, e.user_agent, e.raw,
            ),
        )
        if commit:
            self.conn.commit()
        return int(cur.lastrowid)

    def commit(self) -> None:
        self.conn.commit()

    # -------------------------------------------------------------- detections
    def add_detection(
        self, event_id: Optional[int], ip: str, ts_iso: str, rf_score: float,
        iso_score: float, rate_score: float, verdict: int, reason: str, action: str,
        behavior_score: float | None = None, behavior_reason: str | None = None,
        country: str | None = None, dbscan_score: float = 0.0, commit: bool = True,
        shadow_rules: str = "",
    ) -> int:
        cur = self.conn.execute(
            """INSERT INTO detections
               (event_id, ip, ts, rf_score, iso_score, rate_score, verdict, reason,
                action, behavior_score, behavior_reason, country, dbscan_score,
                shadow_rules)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (event_id, ip, ts_iso, rf_score, iso_score, rate_score, verdict, reason,
             action, behavior_score, behavior_reason, country, dbscan_score,
             shadow_rules),
        )
        if commit:
            self.conn.commit()
        return int(cur.lastrowid)

    def recent_detections(
        self, limit: int = 20, skip_allowlisted: bool = False
    ) -> list[sqlite3.Row]:
        where = " WHERE reason IS NOT 'allowlisted'" if skip_allowlisted else ""
        return list(self.conn.execute(
            f"SELECT * FROM detections{where} ORDER BY id DESC LIMIT ?", (limit,)
        ))

    def top_offenders(self, limit: int = 10) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            """SELECT ip, COUNT(*) AS detections, MAX(ts) AS last_seen
               FROM detections WHERE verdict=1 GROUP BY ip
               ORDER BY detections DESC LIMIT ?""",
            (limit,),
        ))

    def active_host_blocks_in(self, network) -> list[str]:
        """Active blocklist entries that are single hosts inside ``network``.

        Filtered in Python rather than SQL because the blocklist holds tens of
        rows, not millions, and correct subnet matching in SQLite would mean
        string arithmetic on dotted quads. Network entries are skipped: this
        answers "how many individual hosts here have we blocked", which is what
        subnet escalation counts.
        """
        import ipaddress

        out = []
        for row in self.active_blocks():
            value = row["ip"]
            if "/" in value:
                continue
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                continue
            if addr.version == network.version and addr in network:
                out.append(value)
        return out

    def supersede_blocks(self, ips: Iterable[str], by: str, commit: bool = True) -> None:
        """Deactivate host blocks now covered by the broader rule ``by``.

        Keeps the reason auditable -- the row still explains why it stopped
        being a rule of its own -- while keeping redundant deny lines out of
        the generated file.
        """
        for ip in ips:
            self.conn.execute(
                "UPDATE blocklist SET active=0, reason=? WHERE ip=?",
                (f"covered by {by}", ip),
            )
        if commit:
            self.conn.commit()

    # ---------------------------------------------------------- watch liveness
    def record_activity(self, last_entry_ts: str | None, commit: bool = True) -> None:
        """Stamp "the tailer processed a request just now" (single row)."""
        self.conn.execute(
            """INSERT INTO watch_activity (id, last_entry_ts, last_seen_at)
               VALUES (1, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                   last_entry_ts=excluded.last_entry_ts,
                   last_seen_at=excluded.last_seen_at""",
            (last_entry_ts, datetime.now(timezone.utc).isoformat()),
        )
        if commit:
            self.conn.commit()

    def last_activity(self) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM watch_activity WHERE id=1"
        ).fetchone()

    # -------------------------------------------------------- enforcement health
    def record_reload(self, ok: bool, detail: str = "", commit: bool = True) -> None:
        """Record the outcome of an nginx reload attempt.

        Called for *every* attempt, including the no-op taken when the nginx
        binary is absent -- "we could not enforce" is exactly the state that
        needs to be visible.
        """
        self.conn.execute(
            "INSERT INTO reload_log (ts, ok, detail) VALUES (?,?,?)",
            (datetime.now(timezone.utc).isoformat(), int(bool(ok)), (detail or "").strip()),
        )
        if commit:
            self.conn.commit()

    def last_reload(self) -> Optional[sqlite3.Row]:
        row = self.conn.execute(
            "SELECT * FROM reload_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row

    def failed_reloads_since_success(self) -> int:
        """How many reloads have failed since the last successful one.

        A nonzero count means the blocklist file and the running nginx have
        drifted apart: NIDS believes those IPs are blocked, nginx does not.
        """
        last_ok = self.conn.execute(
            "SELECT id FROM reload_log WHERE ok=1 ORDER BY id DESC LIMIT 1"
        ).fetchone()
        floor = last_ok["id"] if last_ok else 0
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM reload_log WHERE ok=0 AND id > ?", (floor,)
        ).fetchone()
        return int(row["n"])

    def detections_by_country(self) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            """SELECT COALESCE(country,'UNKNOWN') AS country,
                      COUNT(*) AS total,
                      SUM(verdict) AS blocked
               FROM detections GROUP BY country ORDER BY total DESC"""
        ))

    # ------------------------------------------------------- behavior_sessions
    def upsert_session(
        self, ip: str, start_ts: str, end_ts: str, n_requests: int,
        entry_page: str, visited_login: int, country: str,
        behavior_score: float, reason: str, commit: bool = True,
    ) -> None:
        """Insert a session row, or rewrite it if that session already exists.

        A session is identified by ``(ip, start_ts)``. The live tailer calls
        this repeatedly as an open session grows, so it must update in place
        rather than append. It also makes a repeated batch ``detect`` over the
        same log idempotent instead of duplicating every session row.

        Matching is done with a SELECT rather than ``ON CONFLICT`` so no UNIQUE
        index is required — an index could not be added to databases that
        already contain duplicate rows from earlier runs.
        """
        row = self.conn.execute(
            "SELECT id FROM behavior_sessions WHERE ip=? AND start_ts=?",
            (ip, start_ts),
        ).fetchone()
        if row is None:
            self.conn.execute(
                """INSERT INTO behavior_sessions
                   (ip, start_ts, end_ts, n_requests, entry_page, visited_login,
                    country, behavior_score, reason)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (ip, start_ts, end_ts, n_requests, entry_page, visited_login,
                 country, behavior_score, reason),
            )
        else:
            self.conn.execute(
                """UPDATE behavior_sessions
                   SET end_ts=?, n_requests=?, entry_page=?, visited_login=?,
                       country=?, behavior_score=?, reason=?
                   WHERE id=?""",
                (end_ts, n_requests, entry_page, visited_login, country,
                 behavior_score, reason, row["id"]),
            )
        if commit:
            self.conn.commit()

    def top_behavior_sessions(self, limit: int = 10) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            """SELECT * FROM behavior_sessions
               ORDER BY behavior_score DESC, id DESC LIMIT ?""",
            (limit,),
        ))

    # --------------------------------------------------------------- blocklist
    def upsert_block(
        self, ip: str, reason: str, expires_at: float | None, commit: bool = True
    ) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.conn.execute(
            """INSERT INTO blocklist (ip, first_seen, last_seen, hits, reason, active, expires_at)
               VALUES (?,?,?,1,?,1,?)
               ON CONFLICT(ip) DO UPDATE SET
                   last_seen=excluded.last_seen,
                   hits=blocklist.hits+1,
                   reason=excluded.reason,
                   active=1,
                   expires_at=excluded.expires_at""",
            (ip, now, now, reason, expires_at),
        )
        if commit:
            self.conn.commit()

    def touch_block(self, ip: str, expires_at: float | None, commit: bool = True) -> None:
        """Record a repeat hit on a rule that is already active.

        Unlike :meth:`upsert_block` this leaves the rule's reason alone and
        never reactivates anything -- it only bumps the audit counters and
        pushes the expiry forward, so an attacker still hammering a block stays
        blocked for as long as it keeps at it. The expiry never moves earlier:
        a permanent rule (NULL) stays permanent, and a shorter (or no) TTL
        leaves a later expiry alone.
        """
        self.conn.execute(
            """UPDATE blocklist SET hits=hits+1, last_seen=?,
                   expires_at=CASE WHEN expires_at IS NULL THEN NULL
                                   WHEN ? IS NULL THEN expires_at
                                   ELSE MAX(expires_at, ?) END
               WHERE ip=? AND active=1""",
            (time.strftime("%Y-%m-%dT%H:%M:%S"), expires_at, expires_at, ip),
        )
        if commit:
            self.conn.commit()

    def active_blocks(self) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            "SELECT * FROM blocklist WHERE active=1 ORDER BY last_seen DESC"
        ))

    def deactivate_block(self, ip: str) -> bool:
        cur = self.conn.execute(
            "UPDATE blocklist SET active=0 WHERE ip=? AND active=1", (ip,)
        )
        self.conn.commit()
        return cur.rowcount > 0

    def sweep_expired(self, now: float | None = None) -> list[str]:
        now = now if now is not None else time.time()
        rows = list(self.conn.execute(
            "SELECT ip FROM blocklist WHERE active=1 AND expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        ))
        expired = [r["ip"] for r in rows]
        if expired:
            self.conn.executemany(
                "UPDATE blocklist SET active=0 WHERE ip=?", [(ip,) for ip in expired]
            )
            self.conn.commit()
        return expired

    # ------------------------------------------------------------------ models
    def register_model(
        self, kind: str, path: str, metrics: dict[str, Any], feature_names: list[str]
    ) -> None:
        self.conn.execute(
            "INSERT INTO models (kind, path, trained_at, metrics_json, feature_names_json) VALUES (?,?,?,?,?)",
            (kind, path, time.strftime("%Y-%m-%dT%H:%M:%S"),
             json.dumps(metrics), json.dumps(feature_names)),
        )
        self.conn.commit()

    def latest_model(self, kind: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM models WHERE kind=? ORDER BY id DESC LIMIT 1", (kind,)
        ).fetchone()

    # -------------------------------------------------------------- rate_state
    def get_rate_state(self, ip: str) -> Optional[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM rate_state WHERE ip=?", (ip,)).fetchone()

    def save_rate_state(self, ip: str, count: int, mean: float, m2: float, last_ts: float) -> None:
        self.conn.execute(
            """INSERT INTO rate_state (ip, count, mean, m2, last_ts) VALUES (?,?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET count=excluded.count, mean=excluded.mean,
                   m2=excluded.m2, last_ts=excluded.last_ts""",
            (ip, count, mean, m2, last_ts),
        )
        self.conn.commit()

    # -------------------------------------------------------- chroma (optional)
    def _ensure_chroma(self):
        if self._collection is not None:
            return self._collection
        try:
            import chromadb

            from .embedding import HashEmbedding

            self._chroma = chromadb.PersistentClient(path=str(self.config.chroma_dir))
            self._collection = self._chroma.get_or_create_collection(
                "request_fingerprints", embedding_function=HashEmbedding()
            )
        except Exception:
            self._collection = None
        return self._collection

    def add_fingerprint(self, doc_id: str, text: str, metadata: dict[str, Any]) -> None:
        col = self._ensure_chroma()
        if col is None:
            return
        try:
            col.upsert(ids=[doc_id], documents=[text], metadatas=[metadata])
        except Exception:
            pass

    def add_fingerprints_batch(
        self, ids: list[str], texts: list[str], metadatas: list[dict[str, Any]]
    ) -> None:
        """Upsert many fingerprints in one call.

        A single ``upsert`` measured ~340ms on this machine (PersistentClient
        overhead per call); for hundreds of malicious rows in one ``detect``
        run, calling it once per row turns a 2s write into several minutes.
        """
        if not ids:
            return
        col = self._ensure_chroma()
        if col is None:
            return
        try:
            col.upsert(ids=ids, documents=texts, metadatas=metadatas)
        except Exception:
            pass

    def similar_fingerprints(self, text: str, n: int = 5) -> list[dict[str, Any]]:
        col = self._ensure_chroma()
        if col is None:
            return []
        try:
            res = col.query(query_texts=[text], n_results=n)
        except Exception:
            return []
        out = []
        docs = (res.get("documents") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]
        for doc, meta, dist in zip(docs, metas, dists):
            out.append({"document": doc, "metadata": meta, "distance": dist})
        return out

    def close(self) -> None:
        self.conn.close()
