"""A small, real OCSP responder that answers revocation status live from
MySQL — no CRL file, no nginx reload on revoke.

Stdlib ``http.server.ThreadingHTTPServer`` only (no new web framework
dependency). Each request opens/closes its own PyMySQL connection — no
pooling library, acceptable at this feature's expected QPS (gating a
specific app's login, not general traffic).

``MTLS_OCSP_CACHE_TTL`` defaults to 0 ("always query MySQL live") so
``revoke()`` takes effect immediately. A nonzero value is an explicit
opt-out that reopens a revocation-latency window — see mtls/README.md.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import logging
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_to_bytes

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

from . import ca, db
from .config import Config

log = logging.getLogger("mtls.ocsp_responder")

# serial -> (row_or_None, fetched_at) — only used when config.ocsp_cache_ttl > 0.
_cache: dict[str, tuple[dict | None, float]] = {}


def _dummy_cert_with_serial(serial: int, issuer_cert: x509.Certificate) -> x509.Certificate:
    """A throwaway, never-persisted cert whose only purpose is to carry the
    right CertID fields into OCSPResponseBuilder.add_response() for a serial
    we have no DB row for (OCSPCertStatus.UNKNOWN). Nothing about it is ever
    shown to a client or trusted for anything.

    Its issuer name MUST be the real issuer's subject: cryptography derives
    the CertID's issuerNameHash from ``cert.issuer`` (not from the separate
    ``issuer=`` argument, which only supplies the key hash), so a
    self-signed placeholder would produce a CertID the client can't match
    to its own query.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unknown")]))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


def _lookup(config: Config, serial: str) -> dict | None:
    if config.ocsp_cache_ttl > 0:
        cached = _cache.get(serial)
        if cached is not None and (time.time() - cached[1]) < config.ocsp_cache_ttl:
            return cached[0]
    conn = db.get_connection(config)
    try:
        row = db.get_certificate_by_serial(conn, serial)
    finally:
        conn.close()
    if config.ocsp_cache_ttl > 0:
        _cache[serial] = (row, time.time())
    return row


def build_ocsp_response(ocsp_req: ocsp.OCSPRequest, config: Config) -> bytes:
    _, root_cert = ca.load_root_ca(config)
    ocsp_key, ocsp_cert = ca.load_ocsp_signer(config)

    serial = ocsp_req.serial_number
    row = _lookup(config, str(serial))

    now = datetime.datetime.now(datetime.timezone.utc)
    next_update = now + datetime.timedelta(seconds=config.ocsp_response_validity_seconds)

    if row is None:
        cert = _dummy_cert_with_serial(serial, root_cert)
        cert_status = ocsp.OCSPCertStatus.UNKNOWN
        revocation_time = None
        revocation_reason = None
    else:
        cert = x509.load_der_x509_certificate(row["cert_der"])
        if row["status"] == "revoked":
            cert_status = ocsp.OCSPCertStatus.REVOKED
            revoked_at = row["revoked_at"]
            revocation_time = revoked_at.replace(tzinfo=datetime.timezone.utc)
            revocation_reason = x509.ReasonFlags.unspecified
        else:
            cert_status = ocsp.OCSPCertStatus.GOOD
            revocation_time = None
            revocation_reason = None

    # Echo the REQUEST's CertID hash algorithm rather than hardcoding one.
    # The CertID (issuerNameHash, issuerKeyHash, serial) is algorithm-specific,
    # so answering a SHA1 request with a SHA256 CertID yields a response the
    # client can't match to its own query -- nginx logs "certificate status
    # not found in the OCSP response". OpenSSL/nginx default to SHA1 here,
    # so this is the common case, not an edge case (caught in production).
    builder = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=cert, issuer=root_cert, algorithm=ocsp_req.hash_algorithm,
            cert_status=cert_status, this_update=now, next_update=next_update,
            revocation_time=revocation_time, revocation_reason=revocation_reason,
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, ocsp_cert)
        # We sign with a DELEGATED OCSP-signer cert, not the root CA key
        # directly (see mtls/ca.py). A relying party only trusts the root,
        # so it can't verify our signature unless the signer's own cert is
        # embedded in the response for it to chain-verify against the root
        # (OpenSSL: "OCSP_basic_verify ... signer certificate not found"
        # without this — caught in production).
        .certificates([ocsp_cert])
    )
    response = builder.sign(ocsp_key, hashes.SHA256())
    return response.public_bytes(Encoding.DER)


class OCSPHandler(BaseHTTPRequestHandler):
    """Handles both OCSP transport forms from RFC 6960 Appendix A:

    * GET  /ocsp/<base64url of the DER request>  — what nginx's OCSP client
      actually sends for ``ssl_ocsp``/``ssl_ocsp_responder`` (confirmed by a
      real deployment: POST-only handling produced a 501 "text/html" error,
      which nginx logged as "OCSP responder sent invalid Content-Type").
    * POST /ocsp  with the DER request as the raw body — also supported,
      since some OCSP clients prefer it (and it doesn't need URL-encoding).
    """

    def do_GET(self) -> None:  # noqa: N802 - stdlib-mandated name
        prefix = "/ocsp/"
        if not self.path.startswith(prefix):
            self.send_error(404)
            return
        encoded = self.path[len(prefix):]
        try:
            der_request = base64.b64decode(unquote_to_bytes(encoded))
        except (binascii.Error, ValueError):
            log.warning("malformed GET OCSP request path from %s", self.client_address)
            self._respond_malformed()
            return
        self._handle_request(der_request)

    def do_POST(self) -> None:  # noqa: N802 - stdlib-mandated name
        if self.path != "/ocsp":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        der_request = self.rfile.read(length)
        self._handle_request(der_request)

    def _handle_request(self, der_request: bytes) -> None:
        try:
            ocsp_req = ocsp.load_der_ocsp_request(der_request)
        except Exception:
            log.warning("malformed OCSP request from %s", self.client_address)
            self._respond_malformed()
            return

        try:
            body = build_ocsp_response(ocsp_req, self.server.mtls_config)  # type: ignore[attr-defined]
        except Exception:
            log.exception("failed to build OCSP response")
            self.send_error(500)
            return
        self._respond(body)

    def _respond_malformed(self) -> None:
        response = ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.MALFORMED_REQUEST
        )
        self._respond(response.public_bytes(Encoding.DER))

    def _respond(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/ocsp-response")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        log.info("%s - %s", self.client_address[0], format % args)


def serve(config: Config, bind: str | None = None, port: int | None = None) -> None:
    """Run the OCSP responder until Ctrl+C. Blocking call."""
    host = bind or config.ocsp_bind
    listen_port = port or config.ocsp_port
    server = ThreadingHTTPServer((host, listen_port), OCSPHandler)
    server.mtls_config = config  # type: ignore[attr-defined]
    log.info("OCSP responder listening on %s:%d", host, listen_port)
    try:
        server.serve_forever()
    finally:
        server.server_close()
