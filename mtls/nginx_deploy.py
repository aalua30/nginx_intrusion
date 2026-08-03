"""Generate the nginx mTLS enforcement snippet and reload nginx.

Deliberately duplicates (does not import) the atomic-write + validate-then-
reload + USE_SUDO control flow from nids/blocker.py:105-148 — this keeps
mtls/ fully decoupled from nids/, so an nginx-focused refactor of one
subsystem can't silently break the other. See mtls/README.md.

Requires nginx >= 1.19.5 for ssl_ocsp/ssl_ocsp_responder on client certs.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

from .config import Config

log = logging.getLogger("mtls.nginx_deploy")

_HEADER = (
    "# Managed by mtls_cli.py deploy-nginx — do NOT edit by hand.\n"
    "# Regenerated: {when}\n"
    "# Requires nginx >= 1.19.5 (ssl_ocsp/ssl_ocsp_responder on client certs).\n"
)

_BODY = """
ssl_client_certificate {ca_cert_path};
ssl_verify_client on;
ssl_ocsp on;
ssl_ocsp_responder {ocsp_responder_url};

# Expose the verified client identity to a backend app, e.g.:
#     proxy_set_header X-SSL-Client-Verify $ssl_client_verify;
#     proxy_set_header X-SSL-Client-DN     $ssl_client_s_dn;
"""


def render_snippet(config: Config) -> str:
    header = _HEADER.format(when=time.strftime("%Y-%m-%dT%H:%M:%S"))
    body = _BODY.format(ca_cert_path=config.ca_cert_path, ocsp_responder_url=config.ocsp_responder_url)
    return header + body


def write_file(config: Config) -> Path:
    """Atomically write nginx/mtls.conf (temp file + os.replace)."""
    path = config.mtls_conf_path
    path.parent.mkdir(parents=True, exist_ok=True)
    content = render_snippet(config)

    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)  # atomic on the same filesystem
    return path


def reload(config: Config) -> bool:
    """Validate config and reload nginx. Returns True only if reload ran.

    Identical control flow to nids/blocker.py's Blocker.reload: log-only
    no-op when the nginx binary is absent, sudo-prefix both commands when
    config.use_sudo, only reload if validation passes.
    """
    if shutil.which(config.nginx_bin) is None:
        log.info(
            "nginx not found; would run: %s (after %s)",
            config.reload_cmd, config.validate_cmd,
        )
        return False
    sudo = ["sudo"] if config.use_sudo else []
    try:
        validate = subprocess.run(
            sudo + config.validate_cmd.split(), capture_output=True, text=True
        )
        if validate.returncode != 0:
            log.error("nginx config test failed; not reloading: %s", validate.stderr)
            return False
        reloaded = subprocess.run(
            sudo + config.reload_cmd.split(), capture_output=True, text=True
        )
        if reloaded.returncode != 0:
            log.error("nginx reload failed: %s", reloaded.stderr)
            return False
        return True
    except OSError as exc:  # pragma: no cover - defensive
        log.error("nginx reload error: %s", exc)
        return False
