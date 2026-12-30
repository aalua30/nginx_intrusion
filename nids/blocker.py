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

import ipaddress
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

from .config import CONFIG, Config
from .netblock import (
    blocklist_key, containing_network, is_network, parse_network, why_unsafe,
)
from .siem import EventLog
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
        # Every state change below writes one SIEM event (no-op when off).
        self.events = EventLog.for_config(self.config)

    # ------------------------------------------------------------------ public
    def block(self, ip: str, reason: str, context: dict | None = None,
              origin: str = "detector") -> bool:
        """Block ``ip`` (unless allowlisted). Returns True if state changed.

        An IP already covered by an active rule -- its own, or a subnet's --
        is only *recorded* (hits, last_seen, expiry), not re-enforced. nginx
        logs every request it denies, so a blocked scanner keeps reappearing
        in the tailed log; re-running ``nginx -t`` + reload for each of those
        lines meant one production reload per probe for a rule already in
        force. The exception is when the last reload failed: then the rule is
        written but not enforced, and the repeat hit retries it, so fixing a
        broken sudoers/nginx setup is picked up without a restart.

        ``context`` holds the request fields for the SIEM event
        (``siem.request_fields``); a repeat hit is rolled up instead.
        """
        # is_allowlisted, not `in self.config.allowlist`: the allowlist accepts
        # CIDR entries, and literal membership would miss "10.10.3.25 is inside
        # the allowlisted 10.10.0.0/16".
        if self.config.is_allowlisted(ip):
            log.info("skip block for allowlisted ip %s", ip)
            return False

        rule = self._active_rule_covering(ip)
        if rule is not None:
            self.events.repeat(ip, rule, origin)
            self.store.touch_block(rule, self._expiry())
            if not self._last_reload_ok():
                self.write_file()
                self.reload()
            return False

        self.store.upsert_block(ip, reason, self._expiry())
        self._emit_block(ip, reason, origin, self.config.block_ttl_seconds, context)
        self._escalate(ip, reason)
        self.write_file()
        self.reload()
        log.info("blocked %s (reason=%s)", ip, reason)
        return True

    def block_network(self, cidr: str, reason: str, origin: str = "operator",
                      ttl_seconds: int | None = None) -> bool:
        """Block a whole range. Returns False (with a logged reason) if refused.

        Every guard in ``netblock.why_unsafe`` applies -- an operator typing a
        range by hand is exactly the path most likely to produce a
        catastrophically wide rule. So does the allowlist, for the same reason
        a SOAR playbook must never block the organisation.

        ``ttl_seconds`` overrides ``NIDS_BLOCK_TTL`` (0 = permanent).
        """
        refusal = self.explain_network_block(cidr)
        if refusal:
            log.error("refusing to block %s: %s", cidr, refusal)
            self.events.emit("block_refused", origin, srcip=_host_or_none(cidr),
                             target=str(cidr), reason=reason or "", refusal=refusal)
            return False

        network = parse_network(cidr)
        ttl = self.config.block_ttl_seconds if ttl_seconds is None else int(ttl_seconds)
        key = blocklist_key(network)
        self.store.upsert_block(key, reason, self._expiry(ttl))
        self._emit_block(key, reason, origin, ttl, None)
        # A /32 covers only itself, and it *is* the row just written -- do not
        # supersede it with itself.
        covered = [ip for ip in self.store.active_host_blocks_in(network) if ip != key]
        if covered:
            self.store.supersede_blocks(covered, by=key)
        self.write_file()
        self.reload()
        log.info("blocked %s (reason=%s)", key, reason)
        return True

    def normalize_network(self, cidr: str) -> str | None:
        """How ``cidr`` will actually be stored, or None if unparseable.

        Lets the CLI report the normalised form (``68.155.146.130/24`` ->
        ``68.155.146.0/24``) instead of echoing what was typed.
        """
        network = parse_network(cidr)
        return blocklist_key(network) if network is not None else None

    def explain_network_block(self, cidr: str) -> str | None:
        """Why ``cidr`` would be refused, or None if it is acceptable.

        Lets the CLI tell the operator which guard stopped them instead of
        failing silently.
        """
        network = parse_network(cidr)
        if network is None:
            return f"{cidr!r} is not a valid network or address"
        unsafe = why_unsafe(network, self.config)
        if unsafe:
            return unsafe
        if network.num_addresses == 1 and self.config.is_allowlisted(
                str(network.network_address)):
            return "address is on the allowlist"
        return None

    def _active_rule_covering(self, ip: str) -> str | None:
        """The active blocklist key that already denies ``ip``, if any.

        Prefers the host's own rule; otherwise any active range containing it.
        """
        try:
            addr = ipaddress.ip_address((ip or "").strip())
        except ValueError:
            return None
        covering = None
        for row in self.store.active_blocks():
            key = row["ip"]
            if key == ip:
                return key
            network = parse_network(key) if is_network(key) else None
            if covering is None and network is not None \
                    and network.version == addr.version and addr in network:
                covering = key
        return covering

    def _last_reload_ok(self) -> bool:
        """True when the most recent reload took, i.e. the file is in force."""
        try:
            last = self.store.last_reload()
        except Exception:  # pragma: no cover - defensive
            return False
        return last is not None and bool(last["ok"])

    def _expiry(self, ttl_seconds: int | None = None) -> float | None:
        ttl = self.config.block_ttl_seconds if ttl_seconds is None else ttl_seconds
        return time.time() + ttl if ttl > 0 else None

    def _emit_block(self, target: str, reason: str, origin: str, ttl: int,
                    context: dict | None) -> None:
        fields = dict(context or {})
        fields.setdefault("reason", reason or "")
        self.events.emit("block", origin, srcip=_host_or_none(target),
                         target=target, ttl_seconds=int(ttl), **fields)

    def _escalate(self, ip: str, reason: str) -> str | None:
        """Promote to a subnet block once enough hosts in one range are blocked.

        Blocking single addresses does not stop an attacker who rotates them.
        Returns the network that was created, or None when nothing changed --
        which is the common case and every guard's default.
        """
        if not self.config.cidr_escalation:
            return None
        network = containing_network(ip, self.config)
        if network is None or why_unsafe(network, self.config):
            return None

        members = self.store.active_host_blocks_in(network)
        if len(members) < self.config.cidr_min_ips:
            return None

        cidr = blocklist_key(network)
        self.store.upsert_block(cidr, f"escalated from {len(members)} ips: {reason}",
                                self._expiry())
        self.store.supersede_blocks(members, by=cidr)
        self.events.emit("cidr_escalation", "detector", target=cidr,
                         members=",".join(members), reason=reason or "")
        log.warning("escalated %d blocked ip(s) to a subnet block: %s", len(members), cidr)
        return cidr

    def block_many(self, ip_reasons: dict[str, str],
                   contexts: dict[str, dict] | None = None) -> list[str]:
        """Block several IPs with a single file write + reload (batch path).

        ``ip_reasons`` maps IP -> reason. Allowlisted IPs are skipped. Returns
        the IPs actually blocked.
        """
        blocked = []
        expires_at = self._expiry()
        for ip, reason in ip_reasons.items():
            if self.config.is_allowlisted(ip):
                continue
            covering = self._active_rule_covering(ip)
            if covering is not None:
                self.events.repeat(ip, covering)
            else:
                self._emit_block(ip, reason, "detector", self.config.block_ttl_seconds,
                                 (contexts or {}).get(ip))
            self.store.upsert_block(ip, reason, expires_at, commit=False)
            blocked.append(ip)
        if blocked:
            self.store.commit()
            # Escalate once all of the batch is recorded, so a distributed scan
            # is judged on the whole batch rather than on whichever IP happened
            # to be seen first.
            for ip in blocked:
                self._escalate(ip, ip_reasons[ip])
            self.write_file()
            self.reload()
            log.info("blocked %d ip(s): %s", len(blocked), blocked)
        return blocked

    def unblock(self, ip: str, origin: str = "operator") -> bool:
        """Remove ``ip`` from the blocklist. Returns True if it was active."""
        changed = self.store.deactivate_block(ip)
        if changed:
            self.events.emit("unblock", origin, srcip=_host_or_none(ip), target=ip)
            self.write_file()
            self.reload()
            log.info("unblocked %s", ip)
        return changed

    def sweep(self) -> list[str]:
        """Deactivate expired blocks and rewrite the file. Returns expired IPs."""
        expired = self.store.sweep_expired()
        for ip in expired:
            self.events.emit("unblock", "expiry", srcip=_host_or_none(ip), target=ip)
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


def _host_or_none(target: str) -> str | None:
    """``target`` when it names a single host (for the event's srcip)."""
    network = parse_network(str(target))
    if network is None or network.num_addresses != 1:
        return None
    return str(network.network_address)
