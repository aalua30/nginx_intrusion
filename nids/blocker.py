"""nginx enforcement: maintain a ``deny`` blocklist and reload nginx.

Production-real and dev-safe with the same code:

* The blocklist file is written **atomically** (temp file + ``os.replace``) so a
  live nginx never reads a half-written include.
* Before reloading, ``nginx -t`` validates the configuration; only then is
  ``nginx -s reload`` (or the configured command) run. Both are prefixed with
  ``sudo`` when ``USE_SUDO=true`` (see ``nids/config.py``).
* If the nginx binary is absent (as on this dev PC) the reload is **logged**
  rather than executed, so nothing crashes locally while the exact same code
  enforces on a real host.

A real server activates enforcement with one line in its http/server block::

    include /path/to/nginx/blocklist.conf;
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

from .config import CONFIG, Config
from .store import Store

log = logging.getLogger("nids.blocker")

_HEADER = (
    "# Managed by NIDS — do NOT edit by hand.\n"
    "# Activate with:  include {path};  inside an http/server block.\n"
    "# Regenerated: {when}\n"
)


class Blocker:
    def __init__(self, store: Store, config: Config | None = None):
        self.store = store
        self.config = config or CONFIG
        self.config.blocklist_path.parent.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ public
    def block(self, ip: str, reason: str) -> bool:
        """Block ``ip`` (unless allowlisted). Returns True if state changed."""
        if ip in self.config.allowlist:
            log.info("skip block for allowlisted ip %s", ip)
            return False
        expires_at = (
            time.time() + self.config.block_ttl_seconds
            if self.config.block_ttl_seconds > 0
            else None
        )
        self.store.upsert_block(ip, reason, expires_at)
        self.write_file()
        self.reload()
        log.info("blocked %s (reason=%s)", ip, reason)
        return True

    def block_many(self, ip_reasons: dict[str, str]) -> list[str]:
        """Block several IPs with a single file write + reload (batch path).

        ``ip_reasons`` maps IP -> reason. Allowlisted IPs are skipped. Returns
        the IPs actually blocked.
        """
        blocked = []
        expires_at = (
            time.time() + self.config.block_ttl_seconds
            if self.config.block_ttl_seconds > 0
            else None
        )
        for ip, reason in ip_reasons.items():
            if ip in self.config.allowlist:
                continue
            self.store.upsert_block(ip, reason, expires_at, commit=False)
            blocked.append(ip)
        if blocked:
            self.store.commit()
            self.write_file()
            self.reload()
            log.info("blocked %d ip(s): %s", len(blocked), blocked)
        return blocked

    def unblock(self, ip: str) -> bool:
        """Remove ``ip`` from the blocklist. Returns True if it was active."""
        changed = self.store.deactivate_block(ip)
        if changed:
            self.write_file()
            self.reload()
            log.info("unblocked %s", ip)
        return changed

    def sweep(self) -> list[str]:
        """Deactivate expired blocks and rewrite the file. Returns expired IPs."""
        expired = self.store.sweep_expired()
        if expired:
            self.write_file()
            self.reload()
            log.info("swept expired blocks: %s", expired)
        return expired

    def write_file(self) -> Path:
        """Atomically write the current active blocklist as nginx deny rules."""
        path = self.config.blocklist_path
        lines = [_HEADER.format(path=path, when=time.strftime("%Y-%m-%dT%H:%M:%S"))]
        for row in self.store.active_blocks():
            reason = (row["reason"] or "").replace("\n", " ")
            lines.append(f"deny {row['ip']};  # {reason}")
        content = "\n".join(lines) + "\n"

        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, path)  # atomic on the same filesystem
        return path

    def reload(self) -> bool:
        """Validate config and reload nginx. Returns True only if reload ran.

        When the nginx binary is not found, the intended command is logged and
        the method returns False (safe no-op on this dev PC).

        **Every** outcome is recorded via ``store.record_reload`` so that a
        persistently failing reload is visible in ``report`` rather than only
        in a log line. Writing the blocklist file always succeeds; it is this
        step that decides whether those deny rules are actually in force, and a
        silent failure here means NIDS believes IPs are blocked while nginx
        keeps serving them.
        """
        if shutil.which(self.config.nginx_bin) is None:
            log.info(
                "nginx not found; would run: %s (after %s)",
                self.config.reload_cmd, self.config.validate_cmd,
            )
            self._record(False, f"nginx binary {self.config.nginx_bin!r} not found")
            return False
        sudo = ["sudo"] if self.config.use_sudo else []
        try:
            validate = subprocess.run(
                sudo + self.config.validate_cmd.split(), capture_output=True, text=True
            )
            if validate.returncode != 0:
                log.error("nginx config test failed; not reloading: %s", validate.stderr)
                self._record(False, f"config test failed: {validate.stderr}")
                return False
            reload = subprocess.run(
                sudo + self.config.reload_cmd.split(), capture_output=True, text=True
            )
            if reload.returncode != 0:
                log.error("nginx reload failed: %s", reload.stderr)
                self._record(False, f"reload failed: {reload.stderr}")
                return False
            self._record(True, "")
            return True
        except OSError as exc:  # pragma: no cover - defensive
            log.error("nginx reload error: %s", exc)
            self._record(False, f"reload error: {exc}")
            return False

    def _record(self, ok: bool, detail: str) -> None:
        """Persist a reload outcome, tolerating a store that cannot record it.

        Never let bookkeeping turn a reload result into an exception: the
        caller's blocking decision has already been made.
        """
        try:
            self.store.record_reload(ok=ok, detail=detail)
        except Exception as exc:  # pragma: no cover - defensive
            log.warning("could not record reload outcome: %s", exc)
