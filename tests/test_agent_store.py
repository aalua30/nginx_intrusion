"""Agent tables in the store: cases, learned rules, proposals, state, lock."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from nids.config import Config
from nids.store import Store


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
    )


@pytest.fixture
def store(tmp_path):
    return Store(_cfg(tmp_path))


def _det(store, ip, shadow=""):
    return store.add_detection(
        None, ip, "2026-01-01T00:00:00", 0.9, 0.1, 0.0, 1, "r", "block",
        shadow_rules=shadow,
    )


def _rule(store, status="proposed"):
    return store.add_learned_rule("path", r"\.env$", "d", "why", [1, 2], status,
                                  {"ok": True}, "k")


def test_open_case_once_per_target(store):
    first = store.open_case("1.2.3.4", "block")
    assert isinstance(first, int)
    assert store.open_case("1.2.3.4", "again") is None
    assert len(store.list_cases()) == 1
    assert len(store.list_cases(open_only=True)) == 1
    store.set_case_report(first, '{"a":1}', "done", "ok")
    row = store.get_case(first)
    assert row["report_json"] == '{"a":1}' and row["agent_status"] == "done"


def test_verdict_rejects_unknown_value(store):
    cid = store.open_case("1.2.3.4", "block")
    with pytest.raises(ValueError):
        store.set_verdict(cid, "maybe", "n")
    assert store.get_case(cid)["verdict"] is None
    store.set_verdict(cid, "fp", "ours")
    assert store.get_case(cid)["verdict"] == "fp"
    assert store.list_cases(open_only=True) == []


def test_cases_verdicted_after_cursor(store):
    a = store.open_case("1.1.1.1", "t")
    b = store.open_case("2.2.2.2", "t")
    c = store.open_case("3.3.3.3", "t")
    store.set_verdict(b, "tp", "")
    store.set_verdict(a, "fp", "")
    rows = store.cases_verdicted_after("")
    assert {r["id"] for r in rows} == {a, b}
    assert c not in {r["id"] for r in rows}
    last = rows[-1]
    cursor = f"{last['verdict_at']}|{last['id']}"
    assert store.cases_verdicted_after(cursor) == []
    store.set_verdict(c, "tp", "")
    after = store.cases_verdicted_after(cursor)
    assert [r["id"] for r in after] == [c]


def test_rule_lifecycle_transitions(store):
    for path in (["shadow", "enforced", "retired"], ["shadow", "retired"], ["rejected"]):
        rid = _rule(store)
        for st in path:
            store.set_rule_status(rid, st, "n")
        assert store.learned_rules([path[-1]])[-1]["id"] == rid
    rid = _rule(store)
    with pytest.raises(ValueError):
        store.set_rule_status(rid, "enforced")
    store.set_rule_status(rid, "shadow")
    with pytest.raises(ValueError):
        store.set_rule_status(rid, "proposed")
    gf = _rule(store, "gate_failed")
    with pytest.raises(ValueError):
        store.set_rule_status(gf, "shadow")
    with pytest.raises(ValueError):
        _rule(store, "enforced")


def test_rule_status_bumps_version(store):
    assert store.rules_version() == 0
    rid = _rule(store)
    store.set_rule_status(rid, "shadow")
    assert store.rules_version() == 1
    store.set_rule_status(rid, "enforced")
    assert store.rules_version() == 2
    with pytest.raises(ValueError):
        store.set_rule_status(rid, "shadow")
    assert store.rules_version() == 2


def test_shadow_stats_counts_matches_and_fp_ips(store):
    _det(store, "1.1.1.1", "3")
    _det(store, "2.2.2.2", "3,7")
    _det(store, "3.3.3.3", "13,31")  # must not match rule 3
    _det(store, "4.4.4.4", "")
    cid = store.open_case("1.1.1.1", "t")
    store.set_verdict(cid, "fp", "")
    tp = store.open_case("2.2.2.2", "t")
    store.set_verdict(tp, "tp", "")
    assert store.shadow_stats(3) == {"matches": 2, "distinct_ips": 2, "fp_ips": 1}
    assert store.shadow_stats(7) == {"matches": 1, "distinct_ips": 1, "fp_ips": 0}


def test_proposal_kind_allowlisted(store):
    with pytest.raises(ValueError):
        store.add_proposal("exec", {}, None)
    pid = store.add_proposal("allowlist", {"ip": "1.2.3.4"}, None)
    assert len(store.list_proposals(pending_only=True)) == 1
    store.set_proposal_status(pid, "accepted", "ok")
    assert store.list_proposals(pending_only=True) == []
    with pytest.raises(ValueError):
        store.set_proposal_status(pid, "rejected")
    with pytest.raises(ValueError):
        store.set_proposal_status(store.add_proposal("retire_rule", {}, 1), "pending")


def test_label_exceptions_and_state(store):
    pid = store.add_proposal("label_exception", {}, None)
    store.add_label_exception("path", "^/x$", pid)
    assert [r["pattern"] for r in store.label_exceptions()] == ["^/x$"]
    assert store.get_state("k") is None and store.get_state("k", "d") == "d"
    store.set_state("k", "v")
    store.set_state("k", "w")
    assert store.get_state("k") == "w"


def test_lock_exclusive_and_stale(store):
    assert store.acquire_agent_lock("a", stale_after=100, now=1000.0)
    assert not store.acquire_agent_lock("b", stale_after=100, now=1050.0)
    assert store.acquire_agent_lock("b", stale_after=100, now=1200.0)
    store.release_agent_lock("a")  # not the owner: no effect
    assert not store.acquire_agent_lock("c", stale_after=100, now=1210.0)
    store.release_agent_lock("b")
    assert store.acquire_agent_lock("c", stale_after=100, now=1211.0)


def test_migrates_existing_db(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    conn = sqlite3.connect(str(cfg.db_path))
    conn.executescript(
        """CREATE TABLE detections (
               id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER,
               ip TEXT NOT NULL, ts TEXT NOT NULL, rf_score REAL, iso_score REAL,
               rate_score REAL, verdict INTEGER NOT NULL, reason TEXT, action TEXT);
           INSERT INTO detections (ip, ts, verdict, reason) VALUES ('9.9.9.9','t',1,'old');"""
    )
    conn.commit()
    conn.close()
    store = Store(cfg)
    cols = {r["name"] for r in store.conn.execute("PRAGMA table_info(detections)")}
    assert "shadow_rules" in cols
    row = store.conn.execute("SELECT ip, reason, shadow_rules FROM detections").fetchone()
    assert (row["ip"], row["reason"], row["shadow_rules"]) == ("9.9.9.9", "old", "")
    tables = {r["name"] for r in store.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"cases", "learned_rules", "proposals", "label_exceptions",
            "agent_state"} <= tables
    store.close()
    Store(cfg).close()  # re-open is idempotent


def test_stale_rule_transition_is_rejected(tmp_path):
    a = Store(_cfg(tmp_path))
    b = Store(_cfg(tmp_path))
    rid = _rule(a)

    class Spy:
        """Lets another connection move the rule right after a's status read."""
        def __init__(self, conn):
            self._c, self.done = conn, False
        def execute(self, sql, *args):
            r = self._c.execute(sql, *args)
            if not self.done and sql.lstrip().startswith("SELECT status"):
                self.done = True
                b.set_rule_status(rid, "rejected")
            return r
        def __getattr__(self, n):
            return getattr(self._c, n)

    a.conn = Spy(a.conn)
    with pytest.raises(ValueError):
        a.set_rule_status(rid, "shadow")
    assert a.rules_version() == 1  # only b's bump
    assert a.learned_rules(["rejected"])[0]["id"] == rid
    assert a.learned_rules(["shadow"]) == []


def test_verdict_cursor_same_second_any_id_order(store):
    lo = store.open_case("1.1.1.1", "t")
    hi = store.open_case("2.2.2.2", "t")
    store.set_verdict(hi, "tp", "")
    first = store.cases_verdicted_after("")[-1]
    cursor = f"{first['verdict_at']}|{first['id']}"
    store.set_verdict(lo, "fp", "")
    assert [r["id"] for r in store.cases_verdicted_after(cursor)] == [lo]


def test_lock_owner_match_is_exact(store):
    o1, o2 = "my_host|x:1", "myXhost|x:1"
    assert store.acquire_agent_lock(o1, stale_after=100, now=1000.0)
    store.release_agent_lock(o2)  # different owner: must not release
    assert not store.acquire_agent_lock(o2, stale_after=100, now=1010.0)
    assert store.acquire_agent_lock(o2, stale_after=100, now=1200.0)  # stale parse ok
    store.release_agent_lock("my%")
    assert not store.acquire_agent_lock(o1, stale_after=100, now=1210.0)
    store.release_agent_lock(o2)
    assert store.acquire_agent_lock(o1, stale_after=100, now=1211.0)


def test_migration_tolerates_concurrent_alter(tmp_path):
    """Two processes may both see the column missing; the loser's ALTER fails
    with "duplicate column name" and must be ignored."""
    s = Store(_cfg(tmp_path))  # column already added
    real = s.conn

    class StaleCheck:
        def __init__(self, conn):
            self._c = conn

        def execute(self, sql, *args):
            if sql.startswith("PRAGMA table_info(detections)"):
                return iter([])  # as if checked before the other process's ALTER
            return self._c.execute(sql, *args)

        def __getattr__(self, name):
            return getattr(self._c, name)

    try:
        s.conn = StaleCheck(real)
        s._migrate_agent()
    finally:
        s.conn = real
        s.close()


def test_migration_other_operational_errors_propagate(tmp_path):
    s = Store(_cfg(tmp_path))
    real = s.conn

    class Broken:
        def execute(self, sql, *args):
            if sql.startswith("PRAGMA table_info(detections)"):
                return iter([])
            if sql.startswith("ALTER"):
                raise sqlite3.OperationalError("database is locked")
            return real.execute(sql, *args)

        def __getattr__(self, name):
            return getattr(real, name)

    try:
        s.conn = Broken()
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            s._migrate_agent()
    finally:
        s.conn = real
        s.close()


def test_verdict_at_is_utc(tmp_path):
    from datetime import datetime, timedelta
    s = Store(_cfg(tmp_path))
    try:
        cid = s.open_case("10.0.0.1", "block")
        s.set_verdict(cid, "tp", "")
        at = datetime.fromisoformat(s.get_case(cid)["verdict_at"])
        assert at.utcoffset() == timedelta(0)
    finally:
        s.close()
