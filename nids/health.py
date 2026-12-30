"""`nids.py health`: the liveness checks of `report`, as data and a SIEM event.

`watch` cannot report its own death, so a timer runs ``nids.py health --emit``
every few minutes. Each run writes one ``health`` event (Wazuh alerts on
``overall: problem``) and touches ``<event file>.heartbeat``, whose age the
Wazuh agent checks with ``integrations/wazuh/nids-heartbeat-check``: if the
timer itself stops, that check goes stale.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .agents.checks import ReferenceUnavailable
from .config import Config
from .model_version import model_check
from .report import _newest_reference_ts, _seconds_since
from .siem import EventLog
from .store import Store
from .tailer import humanize

# Statuses that count as healthy. "never" = nothing to check yet (a fresh
# install, or no block applied); "unused" = the agent is off.
_OK = {"ok", "never", "unused", "disabled"}


def _watch(store: Store, config: Config) -> dict:
    activity = store.last_activity()
    if activity is None:
        return {"status": "never", "detail": "no request processed by watch yet"}
    quiet = _seconds_since(activity["last_seen_at"])
    last = activity["last_entry_ts"] or activity["last_seen_at"]
    if not config.stale_after_seconds or quiet is None:
        return {"status": "ok", "detail": f"last request {last}"}
    if quiet >= config.stale_after_seconds:
        return {"status": "stale",
                "detail": f"last request {last} ({humanize(quiet)} ago)"}
    return {"status": "ok", "detail": f"last request {last} ({humanize(quiet)} ago)"}


def _enforcement(store: Store) -> dict:
    last = store.last_reload()
    if last is None:
        return {"status": "never", "detail": "nginx never reloaded by NIDS"}
    if last["ok"]:
        return {"status": "ok", "detail": f"last successful reload {last['ts']}"}
    failures = store.failed_reloads_since_success()
    return {"status": "not_enforced",
            "detail": f"reload failed at {last['ts']} ({failures} since the last "
                      f"success): {(last['detail'] or '')[:200]}"}


def _reference_logs(config: Config) -> dict:
    if not config.agent_enabled:
        return {"status": "unused", "detail": "agent disabled"}
    try:
        newest = _newest_reference_ts(config.reference_logs)
    except ReferenceUnavailable as exc:
        return {"status": "unavailable", "detail": str(exc)[:200]}
    age = (datetime.now(timezone.utc) - newest).days
    if age > config.reference_max_age_days:
        return {"status": "stale", "detail": f"newest clean request {age} days old"}
    return {"status": "ok", "detail": f"newest clean request {age} days old"}


def health_checks(store: Store, config: Config) -> dict[str, dict]:
    return {
        "watch": _watch(store, config),
        "enforcement": _enforcement(store),
        "reference_logs": _reference_logs(config),
        "model": model_check(store),
    }


def run_health(store: Store, config: Config, emit: bool) -> int:
    """Print the checks; with ``emit``, also write the event and heartbeat.

    Returns 0 when every check is healthy, 1 otherwise.
    """
    checks = health_checks(store, config)
    problem = any(c["status"] not in _OK for c in checks.values())
    for name, c in checks.items():
        print(f"{name:<15} {c['status']:<13} {c['detail']}")
    if emit:
        events = EventLog.for_config(config)
        events.emit("health", "health", overall="problem" if problem else "ok",
                    checks=checks)
        if events.enabled:
            stamp = Path(str(events.path) + ".heartbeat")
            stamp.parent.mkdir(parents=True, exist_ok=True)
            stamp.write_text(datetime.now().astimezone().isoformat() + "\n",
                             encoding="utf-8")
    return 1 if problem else 0
