"""Events for a SIEM: one JSON object per line, read by the Wazuh agent.

Every action the WAF takes, and every health change, becomes one line in
``NIDS_SIEM_LOG``. The Wazuh agent on this host reads the file
(``log_format json``) and the rules in ``integrations/wazuh/nids_rules.xml``
turn the lines into alerts. Nothing listens on the network, and a Wazuh outage
loses nothing: the agent catches up from the file.

Line shape::

    {"timestamp": "2026-12-29T10:00:00-06:00", "srcip": "203.0.113.7",
     "nids": {"event_type": "block", "origin": "detector",
              "host": "waf01", "version": "0.1.0", ...}}

``srcip`` sits at the top level so Wazuh decodes it as the alert's source IP,
which Shuffle and the active response read back. Lists (``reason``,
``members``) are comma-separated strings, so a Wazuh ``<field>`` match works
on them as plain text.

Writing an event never raises into the caller: the blocking decision it
describes has already been made. Several processes write to the file
(``watch``, ``detect``, ``agent``, the CLI), so appends and rotation happen
under a lock file.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from . import __version__

log = logging.getLogger("nids.siem")

# Who caused the event. "soar" marks blocks Shuffle asked for, so the Wazuh
# rules can keep them away from Shuffle (no block loops).
ORIGINS = frozenset({"detector", "operator", "soar", "expiry", "agent", "health"})

_MAX_TEXT = 256
_HOST = socket.gethostname()


def _cut(text, limit: int = _MAX_TEXT) -> str:
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def request_fields(entry, result=None) -> dict:
    """The request fields that explain a block, cut to a safe size.

    Never the raw log line: the event says what triggered the action, not the
    traffic around it.
    """
    target = f"{entry.path}?{entry.query}" if entry.query else entry.path
    fields = {
        "method": _cut(entry.method, 16),
        "path": _cut(target),
        "status": int(entry.status),
        "user_agent": _cut(entry.user_agent),
    }
    if result is not None:
        fields.update({
            "reason": result.reason or "",
            "country": result.country,
            "scores": {
                "rf": round(float(result.rf_score), 3),
                "iso": round(float(result.iso_score), 3),
                "rate": round(float(result.rate_score), 3),
                "dbscan": round(float(result.dbscan_score), 3),
            },
        })
    return fields


@contextmanager
def _file_lock(path: Path):
    """An exclusive lock shared by every process writing the event file."""
    fh = open(path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh, fcntl.LOCK_UN)
    finally:
        fh.close()


class EventLog:
    """Append-only JSON-lines event file with rotation and repeat rollup."""

    _shared: dict = {}
    _shared_lock = threading.Lock()

    def __init__(self, path: Path | None, max_bytes: int, keep: int,
                 repeat_seconds: int, clock=time.time):
        self.path = Path(path) if path else None
        self.max_bytes = max(int(max_bytes), 1)
        self.keep = max(int(keep), 1)
        self.repeat_seconds = max(int(repeat_seconds), 0)
        self._clock = clock
        self._lock = threading.Lock()
        # ip -> [time of last emitted repeat, hits not yet reported]
        self._repeats: dict[str, list] = {}

    @property
    def enabled(self) -> bool:
        return self.path is not None

    @classmethod
    def for_config(cls, config) -> "EventLog":
        """One instance per event file per process, so the rollup is shared."""
        path = config.siem_log
        key = str(Path(path).resolve()) if path else None
        with cls._shared_lock:
            inst = cls._shared.get(key)
            if inst is None:
                inst = cls(path, int(config.siem_log_max_mb * 1024 * 1024),
                           config.siem_log_keep, config.siem_repeat_seconds)
                cls._shared[key] = inst
            return inst

    # ---------------------------------------------------------------- public
    def emit(self, event_type: str, origin: str, srcip: str | None = None,
             **fields) -> dict | None:
        """Write one event. Returns it, or None when off or the write failed."""
        if origin not in ORIGINS:
            raise ValueError(f"unknown event origin {origin!r}")
        if not self.enabled:
            return None
        event = {"timestamp": datetime.now().astimezone().isoformat(timespec="seconds")}
        if srcip:
            event["srcip"] = str(srcip)
        event["nids"] = {"event_type": event_type, "origin": origin,
                         "host": _HOST, "version": __version__, **fields}
        line = json.dumps(event, ensure_ascii=True, default=str) + "\n"
        try:
            self._append(line)
        except OSError as exc:
            log.warning("could not write SIEM event %s: %s", event_type, exc)
            return None
        return event

    def repeat(self, ip: str, rule: str, origin: str = "detector") -> dict | None:
        """Record a request from an already-blocked IP, rolled up per window.

        The first repeat is reported at once; later ones are counted and
        reported with the next event once the window has passed.
        """
        if not self.enabled:
            return None
        now = self._clock()
        with self._lock:
            state = self._repeats.get(ip)
            if state is None:
                state = self._repeats[ip] = [None, 0]
            state[1] += 1
            if state[0] is not None and now - state[0] < self.repeat_seconds:
                return None
            count, state[0], state[1] = state[1], now, 0
            self._prune(now)
        return self.emit("block_repeat", origin, srcip=ip, rule=rule, count=count,
                         window_seconds=self.repeat_seconds)

    # --------------------------------------------------------------- private
    def _prune(self, now: float) -> None:
        if len(self._repeats) < 10_000:
            return
        horizon = 2 * max(self.repeat_seconds, 1)
        for ip in [k for k, (t, n) in self._repeats.items()
                   if t is not None and now - t > horizon and n == 0]:
            del self._repeats[ip]

    def _append(self, line: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock = self.path.with_name(self.path.name + ".lock")
        with self._lock, _file_lock(lock):
            if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
                self._rotate()
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)

    def _rotate(self) -> None:
        """events -> events.1 -> ... -> events.<keep>; the oldest is dropped."""
        oldest = self.path.with_name(f"{self.path.name}.{self.keep}")
        if oldest.exists():
            oldest.unlink()
        for i in range(self.keep - 1, 0, -1):
            src = self.path.with_name(f"{self.path.name}.{i}")
            if src.exists():
                os.replace(src, self.path.with_name(f"{self.path.name}.{i + 1}"))
        os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))
