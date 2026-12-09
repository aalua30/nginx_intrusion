"""Evaluate operator-approved learned rules against log entries.

This module is used by the deterministic blocking path (``watch``/``detect``)
and must stay free of any LLM dependency. It only reads rule rows from the
store; it never raises into the detector.
"""

from __future__ import annotations

import logging
import re2
from dataclasses import dataclass

from .parser import LogEntry

log = logging.getLogger("nids.learned_rules")

FIELDS = ("path", "query", "path_and_query", "user_agent")
# Field text is truncated to this many characters before a rule's regex runs,
# which bounds the work a single search can do (RE2 is linear). 16 KiB is above
# nginx's default request-line/header limits (~8 KiB), so padding a request
# cannot push the attack out of the window. The proposal gate truncates the
# same way so it tests what production runs.
MAX_MATCH_CHARS = 16384


def compile_re2(pattern: str):
    """Compile ``pattern`` with RE2 (linear-time; no backreferences or
    lookarounds). Raises ``re2.error`` for anything RE2 does not support.

    Every learned rule runs through RE2, so no pattern can backtrack
    catastrophically in the blocking path or in the proposal gate.
    """
    opts = re2.Options()
    opts.log_errors = False  # no absl lines on stderr for invalid patterns
    return re2.compile(pattern, opts)
_LOADED_STATUSES = ("shadow", "enforced")


def field_text(entry: LogEntry, field: str) -> str:
    """Return the text of ``entry`` a rule on ``field`` is matched against."""
    if field == "path":
        return entry.path
    if field == "query":
        return entry.query
    if field == "path_and_query":
        return f"{entry.path}?{entry.query}" if entry.query else entry.path
    if field == "user_agent":
        return entry.user_agent
    raise ValueError(f"unknown rule field: {field!r}")


@dataclass(frozen=True)
class LearnedRule:
    id: int
    field: str
    regex: object  # compiled RE2 pattern
    status: str


class LearnedRuleSet:
    def __init__(self, rules: list[LearnedRule] | None = None, version: int = 0,
                 config=None) -> None:
        self._rules: list[LearnedRule] = list(rules or [])
        self.version = version
        self._config = config

    @classmethod
    def empty(cls) -> "LearnedRuleSet":
        return cls()

    @classmethod
    def from_store(cls, store, config) -> "LearnedRuleSet":
        rs = cls(config=config)
        # Sentinel version: a failed first load is retried by the next refresh.
        rs.version = -1
        rs._load(store)
        return rs

    @property
    def _enabled(self) -> bool:
        return self._config is not None and bool(self._config.learned_rules_enabled)

    def _load(self, store) -> bool:
        """Load shadow/enforced rules; on any store error keep the previous
        rules and version (so the next call retries) and return False."""
        if not self._enabled:
            self._rules = []
            return False
        try:
            # Read the version first: a promotion landing mid-load is then
            # picked up by the next refresh instead of being missed.
            version = store.rules_version()
            rows = store.learned_rules(_LOADED_STATUSES)
            rules: list[LearnedRule] = []
            for row in rows:
                try:
                    rid, fld, pattern, status = (
                        int(row["id"]), row["field"], row["pattern"], row["status"])
                    if fld not in FIELDS:
                        log.warning("learned rule %s skipped: unknown field %r", rid, fld)
                        continue
                    regex = compile_re2(pattern)
                except Exception as exc:
                    log.warning("learned rule skipped: pattern does not compile "
                                "or row is malformed (%r): %s",
                                row["pattern"] if "pattern" in row.keys() else None, exc)
                    continue
                rules.append(LearnedRule(rid, fld, regex, status))
        except Exception as exc:
            log.warning("learned rules not reloaded, keeping previous set: %s", exc)
            return False
        self._rules = rules
        self.version = version
        return True

    def refresh(self, store) -> bool:
        """Reload when the store's rules version changed; True if reloaded."""
        if not self._enabled:
            return False
        try:
            if store.rules_version() == self.version:
                return False
        except Exception as exc:
            log.warning("learned rules version check failed: %s", exc)
            return False
        return self._load(store)

    def match(self, entry: LogEntry) -> tuple[list[int], list[int]]:
        """Return sorted ``(enforced_ids, shadow_ids)`` matching ``entry``."""
        enforced: list[int] = []
        shadow: list[int] = []
        for rule in self._rules:
            try:
                if rule.regex.search(field_text(entry, rule.field)[:MAX_MATCH_CHARS]):
                    (enforced if rule.status == "enforced" else shadow).append(rule.id)
            except Exception as exc:  # never raise into the detector
                log.warning("learned rule %s failed to match: %s", rule.id, exc)
        return sorted(enforced), sorted(shadow)
