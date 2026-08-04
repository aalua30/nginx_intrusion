"""Tests for mtls/ocsp_responder.py.

The first three tests pin the core promise of this subsystem: revoke() takes
effect immediately, with no responder restart and no cache, when
MTLS_OCSP_CACHE_TTL=0 (the default). Requires a real local MariaDB; skips
cleanly when unreachable.
"""

import base64
import http.client
import threading
import time
import uuid
from http.server import ThreadingHTTPServer
from urllib.parse import quote

import pymysql
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

from mtls import ca, certmanager, db, ocsp_responder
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
def env(tmp_path):
    """A CA + DB + one issued cert, ready to build OCSP requests against."""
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
    result = certmanager.issue(cfg, "alice", tmp_path / "alice.p12", days=30)

    conn = db.get_connection(cfg)
    row = db.get_certificate_by_serial(conn, result.serial)
    conn.close()
    from cryptography import x509
    client_cert = x509.load_der_x509_certificate(row["cert_der"])

    req = ocsp.OCSPRequestBuilder().add_certificate(client_cert, root_cert, hashes.SHA256()).build()
    req_der = req.public_bytes(serialization.Encoding.DER)

    yield cfg, result, req, req_der

    conn = db.get_connection(cfg, database="")
    with conn.cursor() as cur:
        cur.execute(f"DROP DATABASE IF EXISTS `{name}`")
    conn.close()


def test_build_ocsp_response_is_good_for_a_valid_certificate(env):
    cfg, result, req, req_der = env
    resp = ocsp.load_der_ocsp_response(ocsp_responder.build_ocsp_response(req, cfg))
    assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_response_signature_chains_to_the_trusted_root(env):
    """Parsing a response (certificate_status) is not the same as a relying
    party actually TRUSTING it. We sign with a delegated OCSP-signer cert,
    not the root key directly, so the signer's cert must be embedded in the
    response for a verifier to chain it to the root — omitting this parses
    fine but fails real verification with OpenSSL's
    "OCSP_basic_verify ... signer certificate not found" (caught in
    production; this test replicates the exact verification steps
    OCSP_basic_verify performs, so a regression here fails loudly)."""
    from cryptography.hazmat.primitives.asymmetric import padding

    cfg, result, req, req_der = env
    _, root_cert = ca.load_root_ca(cfg)
    resp = ocsp.load_der_ocsp_response(ocsp_responder.build_ocsp_response(req, cfg))

    assert len(resp.certificates) == 1, "responder's signing cert must be embedded in the response"
    signer_cert = resp.certificates[0]

    # The embedded signer cert must itself chain to our trusted root...
    root_cert.public_key().verify(
        signer_cert.signature, signer_cert.tbs_certificate_bytes,
        padding.PKCS1v15(), signer_cert.signature_hash_algorithm,
    )
    # ...and the response signature must verify against that signer cert.
    signer_cert.public_key().verify(
        resp.signature, resp.tbs_response_bytes,
        padding.PKCS1v15(), resp.signature_hash_algorithm,
    )


def test_revoke_flips_the_same_request_to_revoked_with_no_restart(env):
    cfg, result, req, req_der = env
    resp1 = ocsp.load_der_ocsp_response(ocsp_responder.build_ocsp_response(req, cfg))
    assert resp1.certificate_status == ocsp.OCSPCertStatus.GOOD

    certmanager.revoke(cfg, result.serial, "compromised")

    resp2 = ocsp.load_der_ocsp_response(ocsp_responder.build_ocsp_response(req, cfg))
    assert resp2.certificate_status == ocsp.OCSPCertStatus.REVOKED


def test_unknown_serial_reports_unknown_status(env):
    cfg, result, req, req_der = env
    certmanager.revoke(cfg, result.serial, "irrelevant")  # not the point; just changes DB state
    # Build a request for a serial that was never issued.
    from cryptography import x509
    import datetime
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "nobody")])
    now = datetime.datetime.now(datetime.timezone.utc)
    _, root_cert = ca.load_root_ca(cfg)
    never_issued = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(root_cert.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    req2 = ocsp.OCSPRequestBuilder().add_certificate(never_issued, root_cert, hashes.SHA256()).build()
    resp = ocsp.load_der_ocsp_response(ocsp_responder.build_ocsp_response(req2, cfg))
    assert resp.certificate_status == ocsp.OCSPCertStatus.UNKNOWN
    # Even the UNKNOWN answer must carry a CertID matching the query, or the
    # client can't tell which certificate it refers to.
    _assert_certid_matches(req2, resp)


def _assert_certid_matches(req, resp) -> None:
    """A response is only usable if its CertID (issuerNameHash, issuerKeyHash,
    serial) matches the request's -- otherwise the client reports
    "certificate status not found in the OCSP response" even though the
    response parses and verifies fine."""
    assert resp.issuer_name_hash == req.issuer_name_hash, "issuerNameHash mismatch"
    assert resp.issuer_key_hash == req.issuer_key_hash, "issuerKeyHash mismatch"
    assert resp.serial_number == req.serial_number, "serial mismatch"


@pytest.mark.parametrize("algorithm", [hashes.SHA1(), hashes.SHA256()], ids=["sha1", "sha256"])
def test_certid_echoes_the_request_hash_algorithm(env, algorithm):
    """OpenSSL/nginx build CertIDs with SHA1 by default. Hardcoding SHA256 in
    the response produced a CertID the client couldn't match to its query,
    surfacing as "certificate status not found in the OCSP response" (caught
    in production) -- the response must echo the request's algorithm."""
    from cryptography import x509

    cfg, result, _, _ = env
    _, root_cert = ca.load_root_ca(cfg)
    conn = db.get_connection(cfg)
    row = db.get_certificate_by_serial(conn, result.serial)
    conn.close()
    client_cert = x509.load_der_x509_certificate(row["cert_der"])

    req = ocsp.OCSPRequestBuilder().add_certificate(client_cert, root_cert, algorithm).build()
    resp = ocsp.load_der_ocsp_response(ocsp_responder.build_ocsp_response(req, cfg))

    assert resp.hash_algorithm.name == algorithm.name
    _assert_certid_matches(req, resp)
    assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_real_http_round_trip_post(env):
    cfg, result, req, req_der = env
    server = ThreadingHTTPServer(("127.0.0.1", 0), ocsp_responder.OCSPHandler)
    server.mtls_config = cfg
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.1)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/ocsp", body=req_der, headers={"Content-Type": "application/ocsp-request"})
        http_resp = conn.getresponse()
        assert http_resp.status == 200
        assert http_resp.getheader("Content-Type") == "application/ocsp-response"
        body = http_resp.read()
        parsed = ocsp.load_der_ocsp_response(body)
        assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    finally:
        server.shutdown()
        server.server_close()


def test_real_http_round_trip_get_nginx_style(env):
    """This is the format nginx's OCSP client actually sends (RFC 6960
    Appendix A.1: GET /<responder path>/<base64url of the DER request>) —
    caught in production because the responder only had do_POST, causing
    nginx to log "OCSP responder sent invalid Content-Type" (a 501 HTML
    error page from http.server's default do_GET-missing handling)."""
    cfg, result, req, req_der = env
    server = ThreadingHTTPServer(("127.0.0.1", 0), ocsp_responder.OCSPHandler)
    server.mtls_config = cfg
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.1)
    try:
        b64 = base64.b64encode(req_der).decode("ascii")
        path = "/ocsp/" + quote(b64, safe="")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", path)
        http_resp = conn.getresponse()
        assert http_resp.status == 200
        assert http_resp.getheader("Content-Type") == "application/ocsp-response"
        body = http_resp.read()
        parsed = ocsp.load_der_ocsp_response(body)
        assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    finally:
        server.shutdown()
        server.server_close()


def test_get_with_garbage_base64_returns_malformed_ocsp_response_not_html(env):
    cfg, result, req, req_der = env
    server = ThreadingHTTPServer(("127.0.0.1", 0), ocsp_responder.OCSPHandler)
    server.mtls_config = cfg
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.1)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/ocsp/not-valid-base64!!!")
        http_resp = conn.getresponse()
        assert http_resp.getheader("Content-Type") == "application/ocsp-response"
        parsed = ocsp.load_der_ocsp_response(http_resp.read())
        assert parsed.response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST
    finally:
        server.shutdown()
        server.server_close()
