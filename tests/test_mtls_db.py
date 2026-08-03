"""Tests for mtls/db.py against a real local MariaDB.

This feature's entire point is being genuinely MySQL-backed, so mocking the
connection would miss real schema/type/constraint bugs (e.g. the
serial_number column-width bug this test suite caught during development).
Skips cleanly (not fails) when no local MariaDB is reachable, e.g. in a CI
environment without one provisioned.
"""

import uuid

import pymysql
import pytest

from mtls import db
from mtls.config import Config


def _mysql_available() -> bool:
    try:
        conn = pymysql.connect(host="127.0.0.1", port=3306, user="root", password="", connect_timeout=2)
        conn.close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _mysql_available(), reason="local MariaDB not reachable")


@pytest.fixture
def cfg():
    name = f"mtls_test_{uuid.uuid4().hex[:12]}"
    cfg = Config(db_name=name)
    db.init_schema(cfg)
    yield cfg
    conn = db.get_connection(cfg, database="")
    with conn.cursor() as cur:
        cur.execute(f"DROP DATABASE IF EXISTS `{name}`")
    conn.close()


def test_init_schema_is_idempotent(cfg):
    db.init_schema(cfg)  # second call must not raise


def test_insert_and_get_user_round_trip(cfg):
    conn = db.get_connection(cfg)
    try:
        user_id = db.insert_user(conn, "alice", "alice@example.com")
        row = db.get_user_by_username(conn, "alice")
        assert row["id"] == user_id
        assert row["email"] == "alice@example.com"
    finally:
        conn.close()


def test_certificate_insert_get_list_revoke_round_trip(cfg):
    conn = db.get_connection(cfg)
    try:
        user_id = db.insert_user(conn, "bob", None)
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        not_after = now + datetime.timedelta(days=365)
        # a 48-digit decimal serial, the realistic size x509.random_serial_number() produces
        serial = "419793002371856862749492274020497500460766868622"
        db.insert_certificate(conn, user_id, serial, "bob", "f" * 64, b"fake-der", now, not_after)

        row = db.get_certificate_by_serial(conn, serial)
        assert row is not None
        assert row["status"] == "valid"

        rows = db.list_certificates(conn)
        assert len(rows) == 1
        assert rows[0]["username"] == "bob"

        changed = db.revoke_certificate(conn, serial, "lost device")
        assert changed is True
        row = db.get_certificate_by_serial(conn, serial)
        assert row["status"] == "revoked"
        assert row["revocation_reason"] == "lost device"
        assert row["revoked_at"] is not None

        # revoking an already-revoked cert changes nothing (WHERE status='valid')
        assert db.revoke_certificate(conn, serial, "again") is False
    finally:
        conn.close()


def test_list_certificates_filters_by_status(cfg):
    conn = db.get_connection(cfg)
    try:
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        not_after = now + datetime.timedelta(days=365)
        user_id = db.insert_user(conn, "carol", None)
        db.insert_certificate(conn, user_id, "111", "carol", "a" * 64, b"x", now, not_after)
        db.insert_certificate(conn, user_id, "222", "carol", "b" * 64, b"y", now, not_after)
        db.revoke_certificate(conn, "222", "test")

        valid = db.list_certificates(conn, status="valid")
        revoked = db.list_certificates(conn, status="revoked")
        assert [r["serial_number"] for r in valid] == ["111"]
        assert [r["serial_number"] for r in revoked] == ["222"]
    finally:
        conn.close()
