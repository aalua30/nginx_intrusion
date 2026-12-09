"""Deterministic gate for model-proposed rules. Fails closed; LLM-free."""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Sequence

from .. import signatures
from ..learned_rules import FIELDS, MAX_MATCH_CHARS, compile_re2, field_text
from ..parser import LogEntry, parse_line

MAX_PATTERN_LEN = 300
# A reference log where fewer non-empty lines parse is refused: a format
# change would otherwise shrink the "known clean" corpus silently.
MIN_PARSE_RATIO = 0.9
_SCAN_CHECK_EVERY = 1000
_PATH_FIELDS = ("path", "path_and_query")


class ReferenceUnavailable(Exception):
    """A reference log is missing, unreadable or empty."""


@dataclass
class CheckResult:
    passed: bool
    reasons: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


class ReferenceCorpus:
    def __init__(self, entries: list[LogEntry]) -> None:
        self._entries = entries

    @classmethod
    def load(cls, paths: Sequence[Path]) -> "ReferenceCorpus":
        if not paths:
            raise ReferenceUnavailable("no reference logs configured")
        entries: list[LogEntry] = []
        for n, p in enumerate(paths, 1):
            p = Path(p)
            if not p.is_file():
                raise ReferenceUnavailable(f"reference log missing: {p}")
            parsed: list[LogEntry] = []
            lines = 0
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if not line.strip():
                            continue
                        lines += 1
                        entry = parse_line(line)
                        if entry is not None:
                            parsed.append(entry)
            except OSError as exc:
                raise ReferenceUnavailable(f"reference log unreadable: {p}: {exc}") from exc
            if not parsed:
                raise ReferenceUnavailable(f"reference log has no parsable entries: {p}")
            if len(parsed) < MIN_PARSE_RATIO * lines:
                raise ReferenceUnavailable(
                    f"reference log #{n} mostly unparseable "
                    f"({100 * len(parsed) // lines}% parsed)")
            entries.extend(parsed)
        return cls(entries)

    def field_values(self, field_name: str) -> list[str]:
        return [field_text(e, field_name) for e in self._entries]

    def common_paths(self, n: int) -> list[str]:
        counts = Counter(e.path for e in self._entries if 200 <= e.status < 300)
        return [p for p, _ in counts.most_common(max(n, 0))]

    def is_empty(self) -> bool:
        return not self._entries

    def newest_ts(self) -> datetime:
        if not self._entries:
            raise ReferenceUnavailable("reference corpus is empty")
        return max(e.ts for e in self._entries)


def _compile(pattern: str):
    """Compile under RE2, which matches in linear time (no backtracking)."""
    try:
        return compile_re2(pattern), None
    except Exception as exc:
        return None, f"pattern not supported by RE2: {exc}"


def _basic_checks(fld: str, pattern: str, reasons: list[str]):
    """Check 1. Returns the compiled regex, or None if later checks must skip."""
    if fld not in FIELDS:
        reasons.append(f"unknown field: {fld!r}")
    if not isinstance(pattern, str):
        reasons.append("pattern is not a string")
        return None
    rx, err = _compile(pattern)
    if err:
        reasons.append(err)
    if len(pattern) > MAX_PATTERN_LEN:
        reasons.append(f"pattern longer than {MAX_PATTERN_LEN} characters")
    return rx


def _common_page_check(fld: str, rx, corpus: ReferenceCorpus, config,
                       reasons: list[str], stats: dict) -> None:
    if fld not in _PATH_FIELDS:
        stats["common_pages_skipped"] = True
        return
    hits = [p for p in corpus.common_paths(config.agent_common_pages) if rx.search(p)]
    stats["common_page_matches"] = len(hits)
    if hits:
        reasons.append(f"matches common site page(s): {', '.join(hits[:3])}")


def check_rule(field: str, pattern: str, cluster_texts: Sequence[str],
               corpus: ReferenceCorpus, existing: Sequence[tuple[str, str]],
               config) -> CheckResult:
    reasons: list[str] = []
    stats: dict = {"reference_matches": None, "coverage": None, "scan_seconds": 0.0}
    rx = _basic_checks(field, pattern, reasons)
    if rx is None or field not in FIELDS or len(pattern) > MAX_PATTERN_LEN:
        # Regex-dependent checks are impossible; fail here.
        return CheckResult(False, reasons, stats)

    if corpus.is_empty():
        reasons.append("reference corpus is empty")
        return CheckResult(False, reasons, stats)

    # 2. reference scan. RE2 guarantees linear time per search; the budget
    # is checked before the scan and every _SCAN_CHECK_EVERY values.
    budget = float(config.agent_check_budget)
    start = time.monotonic()
    matches = 0
    exceeded = budget <= 0
    if not exceeded:
        for i, text in enumerate(corpus.field_values(field)):
            if i % _SCAN_CHECK_EVERY == 0 and time.monotonic() - start >= budget:
                exceeded = True
                break
            if rx.search(text[:MAX_MATCH_CHARS]):
                matches += 1
    stats["scan_seconds"] = time.monotonic() - start
    stats["reference_matches"] = matches
    if exceeded:
        reasons.append("reference scan exceeded budget")
    elif matches:
        reasons.append(f"matches {matches} known-clean reference request(s)")

    # 3. coverage of the cluster
    cluster_texts = [t[:MAX_MATCH_CHARS] for t in cluster_texts]
    cand = {i for i, t in enumerate(cluster_texts) if rx.search(t)}
    coverage = len(cand) / len(cluster_texts) if cluster_texts else 0.0
    stats["coverage"] = coverage
    if coverage < config.agent_coverage:
        reasons.append(f"coverage {coverage:.2f} below {config.agent_coverage}")

    # 4. common site pages
    _common_page_check(field, rx, corpus, config, reasons, stats)

    # 5. duplicate of existing rules or built-in signatures
    covered = {i for i, t in enumerate(cluster_texts) if signatures.any_signature(t)}
    for _efield, epattern in existing:
        erx, err = _compile(epattern)
        if erx is None:
            continue
        covered |= {i for i, t in enumerate(cluster_texts) if erx.search(t)}
    if cand and cand <= covered:
        reasons.append("duplicate: already covered by existing rules or built-in signatures")

    return CheckResult(not reasons, reasons, stats)


def check_label_exception(field: str, pattern: str, corpus: ReferenceCorpus,
                          tp_event_texts: Sequence[str], config) -> CheckResult:
    reasons: list[str] = []
    stats: dict = {}
    rx = _basic_checks(field, pattern, reasons)
    if rx is None or field not in FIELDS or len(pattern) > MAX_PATTERN_LEN:
        return CheckResult(False, reasons, stats)
    if corpus.is_empty():
        reasons.append("reference corpus is empty")
        return CheckResult(False, reasons, stats)
    _common_page_check(field, rx, corpus, config, reasons, stats)
    tp = sum(1 for t in tp_event_texts if rx.search(t[:MAX_MATCH_CHARS]))
    stats["tp_matches"] = tp
    if tp:
        reasons.append(f"matches {tp} true-positive event(s)")
    return CheckResult(not reasons, reasons, stats)
