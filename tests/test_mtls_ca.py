"""Tests for the private CA + delegated OCSP-signer + client issuance."""

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mtls import ca
from mtls.config import Config


def _cfg(tmp_path: Path) -> Config:
    return Config(
        ca_dir=tmp_path / "ca", ca_key_path=tmp_path / "ca" / "root_ca.key.pem",
        ca_cert_path=tmp_path / "ca" / "root_ca.cert.pem",
        ocsp_key_path=tmp_path / "ca" / "ocsp.key.pem", ocsp_cert_path=tmp_path / "ca" / "ocsp.cert.pem",
    )


def _verify_signed_by(cert: x509.Certificate, issuer_cert: x509.Certificate) -> None:
    issuer_cert.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes,
        padding.PKCS1v15(), cert.signature_hash_algorithm,
    )


def test_generate_root_ca_writes_parseable_files(tmp_path):
    cfg = _cfg(tmp_path)
    key, cert = ca.generate_root_ca(cfg, "Test Root")
    assert cfg.ca_key_path.exists() and cfg.ca_cert_path.exists()
    loaded_key, loaded_cert = ca.load_root_ca(cfg)
    assert loaded_cert.subject == cert.subject


def test_generate_root_ca_refuses_to_overwrite_without_force(tmp_path):
    cfg = _cfg(tmp_path)
    ca.generate_root_ca(cfg, "Test Root")
    with pytest.raises(FileExistsError):
        ca.generate_root_ca(cfg, "Test Root")
    ca.generate_root_ca(cfg, "Test Root 2", force=True)  # does not raise


def test_load_root_ca_without_init_raises_helpful_error(tmp_path):
    cfg = _cfg(tmp_path)
    with pytest.raises(FileNotFoundError):
        ca.load_root_ca(cfg)


def test_ocsp_signer_has_ocsp_signing_eku_and_no_check_extension(tmp_path):
    cfg = _cfg(tmp_path)
    root_key, root_cert = ca.generate_root_ca(cfg, "Test Root")
    ocsp_key, ocsp_cert = ca.generate_ocsp_signer(cfg, root_key, root_cert)

    eku = ocsp_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.OCSP_SIGNING in eku
    ocsp_cert.extensions.get_extension_for_class(x509.OCSPNoCheck)  # raises if absent
    assert ocsp_cert.issuer == root_cert.subject
    _verify_signed_by(ocsp_cert, root_cert)


def test_issue_client_cert_chains_to_the_root(tmp_path):
    cfg = _cfg(tmp_path)
    root_key, root_cert = ca.generate_root_ca(cfg, "Test Root")
    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    cert = ca.issue_client_cert(
        root_key, root_cert, client_key.public_key(), "alice", "alice@example.com",
        365, x509.random_serial_number(),
    )
    assert cert.issuer == root_cert.subject
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "alice"
    _verify_signed_by(cert, root_cert)
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku
