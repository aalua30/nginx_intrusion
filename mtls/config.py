"""Central configuration for the mTLS subsystem.

Mirrors ``nids/config.py``'s conventions (same ``.env`` file, same
``_env``/``_env_bool``/``_env_path``/``_env_int``/``_env_float`` helper
style, ``MTLS_<NAME>`` prefix) but is deliberately a separate module with no
import of ``nids`` — this subsystem is additive and must stay decoupled.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Project root = the directory that contains the ``mtls`` package.
ROOT = Path(__file__).resolve().parent.parent

# Values already set in the real environment win; .env only fills gaps. Same
# shared .env file nids/config.py loads — MTLS_* and NIDS_* coexist in it.
load_dotenv(ROOT / ".env")


def _env(name: str, default: str) -> str:
    return os.environ.get(f"MTLS_{name}", default)


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(f"MTLS_{name}")
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env_path(name: str, default: Path) -> Path:
    val = os.environ.get(f"MTLS_{name}")
    return Path(val) if val else default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(f"MTLS_{name}", default))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(f"MTLS_{name}", default))
    except (TypeError, ValueError):
        return default


def _bare_env_bool(name: str, default: bool) -> bool:
    """Read a bare (non-``MTLS_``-prefixed) env var. Used only for
    ``USE_SUDO``, which is intentionally the same operator-facing toggle the
    ``nids`` subsystem reads — one "does this box need sudo for nginx"
    switch, not a duplicate ``MTLS_USE_SUDO``."""
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    # --- CA material (gitignored — private key material lives under here) --
    ca_dir: Path = field(default_factory=lambda: _env_path("CA_DIR", ROOT / "data" / "mtls" / "ca"))
    ca_key_path: Path = field(
        default_factory=lambda: _env_path("CA_KEY_PATH", ROOT / "data" / "mtls" / "ca" / "root_ca.key.pem")
    )
    ca_cert_path: Path = field(
        default_factory=lambda: _env_path("CA_CERT_PATH", ROOT / "data" / "mtls" / "ca" / "root_ca.cert.pem")
    )
    ocsp_key_path: Path = field(
        default_factory=lambda: _env_path("OCSP_KEY_PATH", ROOT / "data" / "mtls" / "ca" / "ocsp_signer.key.pem")
    )
    ocsp_cert_path: Path = field(
        default_factory=lambda: _env_path("OCSP_CERT_PATH", ROOT / "data" / "mtls" / "ca" / "ocsp_signer.cert.pem")
    )
    ca_key_days: int = field(default_factory=lambda: _env_int("CA_DAYS", 3650))
    ocsp_signer_days: int = field(default_factory=lambda: _env_int("OCSP_SIGNER_DAYS", 90))

    # --- issued client cert defaults -----------------------------------------
    client_cert_days: int = field(default_factory=lambda: _env_int("CLIENT_CERT_DAYS", 365))
    org_name: str = field(default_factory=lambda: _env("ORG_NAME", "NGINX-IDS-mTLS"))

    # --- MySQL (XAMPP MariaDB defaults for this dev box; override for real ---
    # deployments). Confirm the real root password before relying on "".
    db_host: str = field(default_factory=lambda: _env("DB_HOST", "127.0.0.1"))
    db_port: int = field(default_factory=lambda: _env_int("DB_PORT", 3306))
    db_user: str = field(default_factory=lambda: _env("DB_USER", "root"))
    db_password: str = field(default_factory=lambda: _env("DB_PASSWORD", ""))
    db_name: str = field(default_factory=lambda: _env("DB_NAME", "mtls"))

    # --- OCSP responder -------------------------------------------------------
    ocsp_bind: str = field(default_factory=lambda: _env("OCSP_BIND", "0.0.0.0"))
    ocsp_port: int = field(default_factory=lambda: _env_int("OCSP_PORT", 8888))
    # 0 = always query MySQL live (immediate revocation). A nonzero value is an
    # explicit opt-out that reopens a revocation-latency window — see README.
    ocsp_cache_ttl: float = field(default_factory=lambda: _env_float("OCSP_CACHE_TTL", 0.0))
    ocsp_response_validity_seconds: int = field(
        default_factory=lambda: _env_int("OCSP_RESPONSE_VALIDITY", 300)
    )

    # --- nginx deployment (mirrors nids/blocker.py's reload flow shape) ------
    mtls_conf_path: Path = field(default_factory=lambda: _env_path("CONF_PATH", ROOT / "nginx" / "mtls.conf"))
    nginx_bin: str = field(default_factory=lambda: _env("NGINX_BIN", "nginx"))
    reload_cmd: str = field(default_factory=lambda: _env("RELOAD_CMD", "nginx -s reload"))
    validate_cmd: str = field(default_factory=lambda: _env("VALIDATE_CMD", "nginx -t"))
    ocsp_responder_url: str = field(
        default_factory=lambda: _env("OCSP_RESPONDER_URL", "http://127.0.0.1:8888/ocsp")
    )
    # Bare env var, shared with nids/config.py's USE_SUDO — see _bare_env_bool.
    use_sudo: bool = field(default_factory=lambda: _bare_env_bool("USE_SUDO", False))

    def ensure_dirs(self) -> None:
        self.ca_dir.mkdir(parents=True, exist_ok=True)
        self.mtls_conf_path.parent.mkdir(parents=True, exist_ok=True)


# Module-level singleton used throughout the package.
MTLS_CONFIG = Config()
