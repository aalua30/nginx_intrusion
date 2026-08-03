"""MySQL access layer: schema + CRUD for users/certificates.

No private-key material is ever stored here. ``cert_der`` stores the
*public* certificate bytes only — required by ``ocsp_responder.py``'s use of
``cryptography``'s ``OCSPResponseBuilder`` (it needs the actual cert object,
not just a serial number), and safe to store since it's exactly what the
client already presents on every TLS handshake.
"""

from __future__ import annotations

import datetime

import pymysql
import pymysql.cursors

from .config import Config

_CREATE_USERS = """
CREATE TABLE IF NOT EXISTS users (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(64)  NOT NULL,
    email         VARCHAR(255) NULL,
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
"""

_CREATE_CERTIFICATES = """
CREATE TABLE IF NOT EXISTS certificates (
    id                 INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id            INT UNSIGNED NOT NULL,
    serial_number      VARCHAR(50)  NOT NULL,   -- x509.random_serial_number() can be up to 49 decimal digits
    subject_cn         VARCHAR(64)  NOT NULL,
    sha256_fingerprint CHAR(64)     NOT NULL,
    cert_der           MEDIUMBLOB   NOT NULL,
    issued_at          DATETIME     NOT NULL,
    not_after          DATETIME     NOT NULL,
    status             ENUM('valid','revoked') NOT NULL DEFAULT 'valid',
    revoked_at         DATETIME     NULL,
    revocation_reason  VARCHAR(255) NULL,
    CONSTRAINT fk_certificates_user FOREIGN KEY (user_id) REFERENCES users(id),
    UNIQUE KEY uq_certificates_serial (serial_number),
    KEY idx_certificates_user (user_id),
    KEY idx_certificates_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
"""


def get_connection(config: Config, database: str | None = None) -> pymysql.connections.Connection:
    """Short-lived connection factory (one per operation) — no pooling
    library, acceptable at this feature's expected QPS (see mtls/README.md).
    Pass ``database=""`` (empty string, not None) to connect without
    selecting a database, e.g. before it exists."""
    return pymysql.connect(
        host=config.db_host, port=config.db_port, user=config.db_user,
        password=config.db_password,
        database=config.db_name if database is None else (database or None),
        cursorclass=pymysql.cursors.DictCursor, autocommit=True,
    )


def init_schema(config: Config) -> None:
    """Idempotent: creates the database if missing, then the two tables.
    PyMySQL's execute() is single-statement (unlike sqlite3.executescript),
    so each DDL statement runs individually."""
    conn = get_connection(config, database="")
    try:
        with conn.cursor() as cur:
            cur.execute(f"CREATE DATABASE IF NOT EXISTS `{config.db_name}` DEFAULT CHARSET utf8mb4")
    finally:
        conn.close()

    conn = get_connection(config)
    try:
        with conn.cursor() as cur:
            cur.execute(_CREATE_USERS)
            cur.execute(_CREATE_CERTIFICATES)
    finally:
        conn.close()


def insert_user(conn, username: str, email: str | None) -> int:
    with conn.cursor() as cur:
        cur.execute("INSERT INTO users (username, email) VALUES (%s, %s)", (username, email))
        return cur.lastrowid


def get_user_by_username(conn, username: str) -> dict | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = %s", (username,))
        return cur.fetchone()


def insert_certificate(
    conn, user_id: int, serial_number: str, subject_cn: str, sha256_fingerprint: str,
    cert_der: bytes, issued_at: datetime.datetime, not_after: datetime.datetime,
) -> int:
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO certificates "
            "(user_id, serial_number, subject_cn, sha256_fingerprint, cert_der, issued_at, not_after) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (user_id, serial_number, subject_cn, sha256_fingerprint, cert_der, issued_at, not_after),
        )
        return cur.lastrowid


def get_certificate_by_serial(conn, serial_number: str) -> dict | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM certificates WHERE serial_number = %s", (serial_number,))
        return cur.fetchone()


def list_certificates(conn, status: str | None = None) -> list[dict]:
    with conn.cursor() as cur:
        if status:
            cur.execute(
                "SELECT c.*, u.username FROM certificates c JOIN users u ON u.id = c.user_id "
                "WHERE c.status = %s ORDER BY c.issued_at DESC",
                (status,),
            )
        else:
            cur.execute(
                "SELECT c.*, u.username FROM certificates c JOIN users u ON u.id = c.user_id "
                "ORDER BY c.issued_at DESC"
            )
        return list(cur.fetchall())


def revoke_certificate(
    conn, serial_number: str, reason: str, revoked_at: datetime.datetime | None = None,
) -> bool:
    """``revoked_at`` defaults to now (naive UTC, matching issued_at/not_after's
    convention — NOT MySQL's NOW(), which reflects the server's own timezone
    and would otherwise be inconsistent with the Python-generated timestamps
    elsewhere in this table)."""
    if revoked_at is None:
        revoked_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE certificates SET status='revoked', revoked_at=%s, revocation_reason=%s "
            "WHERE serial_number=%s AND status='valid'",
            (revoked_at, reason, serial_number),
        )
        return cur.rowcount == 1
