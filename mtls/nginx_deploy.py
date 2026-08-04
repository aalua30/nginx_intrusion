"""Generate the nginx mTLS enforcement snippet and reload nginx.

Deliberately duplicates (does not import) the atomic-write + validate-then-
reload + USE_SUDO control flow from nids/blocker.py:105-148 — this keeps
mtls/ fully decoupled from nids/, so an nginx-focused refactor of one
subsystem can't silently break the other. See mtls/README.md.

``ssl_verify_client`` is rendered as ``optional``, not ``on``: the TLS
handshake happens once per connection, before location routing, so it
can't require a different cert per location by itself. Rendering it
"optional" lets every location accept the connection either way, and the
snippet includes example per-location ``if ($ssl_client_verify != SUCCESS)``
blocks so the operator can pick which locations actually enforce a
certificate (and optionally which identity, via $ssl_client_s_dn).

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
ssl_client_certificate __CA_CERT_PATH__;
ssl_verify_client optional;
ssl_ocsp on;
ssl_ocsp_responder __OCSP_RESPONDER_URL__;

# ssl_verify_client is "optional": the TLS handshake happens once per
# connection, before nginx picks a location, so it can't require a
# different cert per location on its own. This lets EVERY location accept
# a connection with or without a client cert, then each location decides
# for itself whether to enforce one via $ssl_client_verify — copy/adapt the
# blocks below into the location blocks that need a certificate.
#
# Require any valid, unrevoked client certificate for this location:
#
#     location /secure/ {
#         if ($ssl_client_verify != SUCCESS) {
#             return 403;
#         }
#         ...
#     }
#
# Further restrict to a specific identity (e.g. a role encoded in the CN
# at issuance time — see `mtls_cli.py issue --username admin-alice`):
#
#     location /admin/ {
#         if ($ssl_client_verify != SUCCESS) {
#             return 403;
#         }
#         if ($ssl_client_s_dn !~ "CN=admin-") {
#             return 403;
#         }
#         ...
#     }
#
# Expose the verified client identity to a backend app, e.g.:
#     proxy_set_header X-SSL-Client-Verify $ssl_client_verify;
#     proxy_set_header X-SSL-Client-DN     $ssl_client_s_dn;
"""


def render_snippet(config: Config) -> str:
    """Builds the snippet via plain substitution, not str.format — the body
    contains literal nginx `{ }` blocks (example location directives) that
    str.format would misparse as placeholders."""
    header = _HEADER.format(when=time.strftime("%Y-%m-%dT%H:%M:%S"))
    body = (
        _BODY
        .replace("__CA_CERT_PATH__", str(config.ca_cert_path))
        .replace("__OCSP_RESPONDER_URL__", config.ocsp_responder_url)
    )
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
