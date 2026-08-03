"""Tests for mtls/certmanager.py — issuance/revoke/renew orchestration.

Requires a real local MariaDB (see test_mtls_db.py's rationale); skips
cleanly when unreachable.
"""

import hashlib
import uuid

import pymysql
import pytest
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12

from mtls import ca, certmanager, db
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
def cfg(tmp_path):
    name = f"mtls_test_{uuid.uuid4().hex[:12]}"
    cfg = Config(
        ca_dir=tmp_path / "ca", ca_key_path=tmp_path / "ca" / "root_ca.key.pem",
        ca_cert_path=tmp_path / "ca" / "root_ca.cert.pem",
        ocsp_key_path=tmp_path / "ca" / "ocsp.key.pem", ocsp_cert_path=tmp_path / "ca" / "ocsp.cert.pem",
        db_name=name,
    )
    root_key, root_cert = ca.generate_root_ca(cfg, "Test Root")
    ca.generate_ocsp_signer(cfg, root_key, root_cert)
    db.init_schema(cfg)
    yield cfg
    conn = db.get_connection(cfg, database="")
    with conn.cursor() as cur:
        cur.execute(f"DROP DATABASE IF EXISTS `{name}`")
    conn.close()


def test_issue_produces_a_decryptable_p12_chaining_to_the_root(cfg, tmp_path):
    _, root_cert = ca.load_root_ca(cfg)
    out = tmp_path / "alice.p12"

    result = certmanager.issue(cfg, "alice", out, email="alice@example.com", days=30)

    assert out.exists()
    key, cert, cas = pkcs12.load_key_and_certificates(out.read_bytes(), result.passphrase.encode())
    assert cert.issuer == root_cert.subject
    assert cas == [root_cert] or (cas and cas[0] == root_cert)

    row = certmanager.show(cfg, result.serial)
    assert row["status"] == "valid"
    assert row["sha256_fingerprint"] == hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()


def test_wrong_passphrase_fails_to_decrypt(cfg, tmp_path):
    out = tmp_path / "alice.p12"
    certmanager.issue(cfg, "alice", out, days=30)
    with pytest.raises(Exception):
        pkcs12.load_key_and_certificates(out.read_bytes(), b"definitely-wrong")


def test_revoke_flips_status_and_sets_revoked_at(cfg, tmp_path):
    result = certmanager.issue(cfg, "alice", tmp_path / "alice.p12", days=30)
    assert certmanager.revoke(cfg, result.serial, "lost device") is True
    row = certmanager.show(cfg, result.serial)
    assert row["status"] == "revoked"
    assert row["revoked_at"] is not None
    assert row["revocation_reason"] == "lost device"


def test_revoke_unknown_serial_returns_false(cfg):
    assert certmanager.revoke(cfg, "999999999999999999999999999999999999999", "n/a") is False


def test_renew_adds_a_new_row_without_touching_the_old_one(cfg, tmp_path):
    first = certmanager.issue(cfg, "alice", tmp_path / "alice1.p12", days=30)
    second = certmanager.renew(cfg, first.serial, tmp_path / "alice2.p12", days=10)

    assert second.serial != first.serial
    first_row = certmanager.show(cfg, first.serial)
    second_row = certmanager.show(cfg, second.serial)
    assert first_row["status"] == "valid"  # renew does not auto-revoke
    assert second_row["status"] == "valid"
    assert len(certmanager.list_certs(cfg)) == 2


def test_second_issue_for_same_username_reuses_the_user_row(cfg, tmp_path):
    certmanager.issue(cfg, "alice", tmp_path / "a1.p12", days=30)
    certmanager.issue(cfg, "alice", tmp_path / "a2.p12", days=30)

    conn = db.get_connection(cfg)
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) AS n FROM users WHERE username = %s", ("alice",))
        assert cur.fetchone()["n"] == 1
    finally:
        conn.close()
    assert len(certmanager.list_certs(cfg)) == 2
