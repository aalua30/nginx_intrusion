"""Issue / revoke / renew / list / show — orchestrates ca.py + db.py + PKCS#12
packaging.

Issuance trade-off (documented here and in mtls/README.md): this tool
generates the client's keypair itself (not a CSR flow) because the
deliverable is a ready-to-import, password-protected PKCS#12 bundle — a CSR
flow can't hand back a bundle containing a key the server never had. This
means the server briefly holds the plaintext private key in-process between
key generation and packaging. No private key is ever written to MySQL or
left on disk after the .p12 is written to the caller's --out path.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from . import ca, db
from .config import Config


@dataclass
class IssueResult:
    serial: str
    passphrase: str
    out_path: Path
    username: str
    not_after: datetime.datetime


def issue(
    config: Config, username: str, out_path: Path,
    email: str | None = None, days: int | None = None,
) -> IssueResult:
    conn = db.get_connection(config)
    try:
        user_row = db.get_user_by_username(conn, username)
        user_id = user_row["id"] if user_row else db.insert_user(conn, username, email)

        root_key, root_cert = ca.load_root_ca(config)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        serial = x509.random_serial_number()

        cert = ca.issue_client_cert(
            root_key, root_cert, private_key.public_key(), username, email,
            days or config.client_cert_days, serial,
        )

        passphrase = secrets.token_urlsafe(24)
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=username.encode(), key=private_key, cert=cert, cas=[root_cert],
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode()),
        )
        out_path = Path(out_path)
        out_path.write_bytes(p12_bytes)
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass

        cert_der = cert.public_bytes(serialization.Encoding.DER)
        fingerprint = hashlib.sha256(cert_der).hexdigest()
        not_after = cert.not_valid_after_utc.replace(tzinfo=None)  # MySQL DATETIME is naive; we store UTC
        issued_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        db.insert_certificate(
            conn, user_id, str(serial), username, fingerprint, cert_der,
            issued_at=issued_at, not_after=not_after,
        )

        del private_key, p12_bytes  # best-effort; CPython gives no guaranteed secure-erase

        return IssueResult(
            serial=str(serial), passphrase=passphrase, out_path=out_path,
            username=username, not_after=not_after,
        )
    finally:
        conn.close()


def revoke(config: Config, serial: str, reason: str) -> bool:
    conn = db.get_connection(config)
    try:
        return db.revoke_certificate(conn, serial, reason)
    finally:
        conn.close()


def renew(
    config: Config, serial: str, out_path: Path, days: int | None = None,
) -> IssueResult:
    """Issues a NEW keypair + certificate (new serial) for the same user as
    ``serial``. Does NOT revoke the old serial — renewal doesn't imply the
    old cert is compromised; revoke it explicitly if that's the intent."""
    conn = db.get_connection(config)
    try:
        row = db.get_certificate_by_serial(conn, serial)
        if row is None:
            raise ValueError(f"no certificate with serial {serial}")
        username = row["subject_cn"]
    finally:
        conn.close()
    return issue(config, username, out_path, email=None, days=days)


def list_certs(config: Config, status: str | None = None) -> list[dict]:
    conn = db.get_connection(config)
    try:
        return db.list_certificates(conn, status)
    finally:
        conn.close()


def show(config: Config, serial: str) -> dict | None:
    conn = db.get_connection(config)
    try:
        return db.get_certificate_by_serial(conn, serial)
    finally:
        conn.close()
