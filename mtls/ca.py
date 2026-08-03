"""Private CA: root CA + delegated OCSP-signing certificate.

Two key material sets live under ``config.ca_dir``:

* ``root_ca.key.pem`` / ``root_ca.cert.pem`` — the self-signed root. Its
  public cert becomes nginx's ``ssl_client_certificate``.
* ``ocsp_signer.key.pem`` / ``ocsp_signer.cert.pem`` — a delegated cert
  signed BY the root, carrying the ``OCSPSigning`` EKU and ``OCSPNoCheck``
  extension, so the OCSP responder never signs with the root key directly.

Both key files get ``chmod 0600`` after writing. On Linux that's a real ACL;
on this dev box's Windows/NTFS it's a no-op — the meaningful control here is
"never commit ``data/mtls/``" (see ``.gitignore``).
"""

from __future__ import annotations

import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .config import Config


def _chmod_600(path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # best-effort; no-op on Windows NTFS


def _write_private_key(path, key) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    _chmod_600(path)


def _write_cert(path, cert: x509.Certificate) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def generate_root_ca(
    config: Config, common_name: str, key_size: int = 4096, force: bool = False
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Create the root CA key+cert. Refuses to overwrite an existing CA
    unless ``force=True`` — overwriting invalidates every certificate issued
    against the old root."""
    if not force and config.ca_key_path.exists() and config.ca_cert_path.exists():
        raise FileExistsError(
            f"CA already exists at {config.ca_key_path} — pass force=True to overwrite "
            "(this invalidates every previously issued client certificate)."
        )

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, config.org_name),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=config.ca_key_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                key_encipherment=False, content_commitment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    cert = builder.sign(key, hashes.SHA256())

    _write_private_key(config.ca_key_path, key)
    _write_cert(config.ca_cert_path, cert)
    return key, cert


def generate_ocsp_signer(
    config: Config,
    root_key: rsa.RSAPrivateKey,
    root_cert: x509.Certificate,
    key_size: int = 2048,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Create the delegated OCSP-signing key+cert, signed by the root CA."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, config.org_name),
        x509.NameAttribute(NameOID.COMMON_NAME, "mTLS OCSP Responder"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=config.ocsp_signer_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=False, crl_sign=False,
                key_encipherment=False, content_commitment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .add_extension(x509.OCSPNoCheck(), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False
        )
    )
    cert = builder.sign(root_key, hashes.SHA256())

    _write_private_key(config.ocsp_key_path, key)
    _write_cert(config.ocsp_cert_path, cert)
    return key, cert


def load_root_ca(config: Config) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    if not config.ca_key_path.exists() or not config.ca_cert_path.exists():
        raise FileNotFoundError(
            f"No CA found at {config.ca_dir} — run `python mtls_cli.py init-ca` first."
        )
    key = serialization.load_pem_private_key(config.ca_key_path.read_bytes(), password=None)
    cert = x509.load_pem_x509_certificate(config.ca_cert_path.read_bytes())
    return key, cert


def load_ocsp_signer(config: Config) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    if not config.ocsp_key_path.exists() or not config.ocsp_cert_path.exists():
        raise FileNotFoundError(
            f"No OCSP signer found at {config.ca_dir} — run `python mtls_cli.py init-ca` first."
        )
    key = serialization.load_pem_private_key(config.ocsp_key_path.read_bytes(), password=None)
    cert = x509.load_pem_x509_certificate(config.ocsp_cert_path.read_bytes())
    return key, cert


def issue_client_cert(
    root_key: rsa.RSAPrivateKey,
    root_cert: x509.Certificate,
    public_key,
    username: str,
    email: str | None,
    days: int,
    serial_number: int,
) -> x509.Certificate:
    """Build+sign an end-entity client certificate for TLS client auth.

    No AIA extension is set — the nginx snippet configures
    ``ssl_ocsp_responder`` explicitly, so validation doesn't depend on it.
    """
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, username)]
    if email:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))
    subject = x509.Name(attrs)
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(public_key)
        .serial_number(serial_number)
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_encipherment=True, key_cert_sign=False,
                crl_sign=False, content_commitment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False
        )
    )
    return builder.sign(root_key, hashes.SHA256())
