#!/usr/bin/env python
"""Hunt for IIS path-equivalence request shapes (CWE-41). Aggregates only.

    python scripts/hunt_path_equivalence.py LOG [LOG ...]

Written for CVE-2026-105519, whose exact trigger is unpublished, so it counts
the generic forms public hunting guidance lists: alternate data streams
(::$DATA), 8.3 short names (~1), back-slashes, doubled slashes, dot segments,
trailing dots or spaces, semicolons in the path, and encoded or double-encoded
%2e/%5c/%20. Counts are split by response status; a 200 on one of these forms
against a protected page is the lead worth following up.

It never prints a path, address, user agent, query or log line, so the output
is safe to paste. Exits 2 when a log is missing.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids.parser import _LINE_RE, parse_line  # noqa: E402

# Forms on the DECODED path (what the WAF's parser and learned rules see).
DECODED = {
    "ads_data": re.compile(r"::\$data", re.I),
    "short_name_8.3": re.compile(r"~\d"),
    "backslash": re.compile(r"\\"),
    "double_slash": re.compile(r"//"),
    "dot_segment": re.compile(r"/\.(/|$)"),
    "trailing_dot_sp": re.compile(r"[^/.][. ]+(/|$)"),
    "semicolon": re.compile(r";"),
}
# Forms on the RAW request-target path, before decoding.
RAW = {
    "raw_%5c": re.compile(r"%5c", re.I),
    "raw_%2e": re.compile(r"%2e", re.I),
    "raw_%20": re.compile(r"%20"),
    "raw_double_enc": re.compile(r"%25(2e|2f|5c)", re.I),
}
STATUS_CLASSES = ("200", "3xx", "401/403", "404", "other")


def status_class(status: int) -> str:
    if status == 200:
        return "200"
    if 300 <= status < 400:
        return "3xx"
    if status in (401, 403):
        return "401/403"
    if status == 404:
        return "404"
    return "other"


def raw_path(line: str) -> str:
    """The request-target path as logged (still percent-encoded)."""
    m = _LINE_RE.match(line.strip())
    if m is None:
        return ""
    parts = m.group("request").split(" ")
    return (parts[1] if len(parts) > 1 else "").partition("?")[0]


@dataclass
class HuntResult:
    lines: int = 0
    parsed: int = 0
    first: datetime | None = None
    last: datetime | None = None
    hits: dict[str, Counter] = field(
        default_factory=lambda: {k: Counter() for k in (*DECODED, *RAW, "ANY")})
    ips: dict[str, int] = field(default_factory=dict)


def hunt_file(path: Path) -> HuntResult:
    res = HuntResult()
    ip_sets: dict[str, set] = {k: set() for k in res.hits}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            res.lines += 1
            entry = parse_line(line)
            if entry is None:
                continue
            res.parsed += 1
            res.first = entry.ts if res.first is None else min(res.first, entry.ts)
            res.last = entry.ts if res.last is None else max(res.last, entry.ts)
            raw = raw_path(line)
            matched = [k for k, rx in DECODED.items() if rx.search(entry.path)]
            matched += [k for k, rx in RAW.items() if rx.search(raw)]
            if matched:
                matched.append("ANY")
            sc = status_class(entry.status)
            for k in matched:
                res.hits[k][sc] += 1
                ip_sets[k].add(entry.ip)
    res.ips = {k: len(v) for k, v in ip_sets.items()}
    return res


def _print(name: str, res: HuntResult) -> None:
    print(f"\n== {name}: {res.lines} lines, {res.parsed} parsed, {res.first} .. {res.last}")
    print(f"{'form':16} {'total':>6} {'200':>6} {'3xx':>5} {'401/3':>6} {'404':>6} "
          f"{'other':>6} {'ips':>5}")
    for k, c in res.hits.items():
        n = sum(c.values())
        if n:
            print(f"{k:16} {n:6} {c['200']:6} {c['3xx']:5} {c['401/403']:6} "
                  f"{c['404']:6} {c['other']:6} {res.ips[k]:5}")
    if not sum(res.hits["ANY"].values()):
        print("(no matches)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("logs", nargs="+", type=Path)
    args = ap.parse_args(argv)
    missing = [i for i, p in enumerate(args.logs, 1) if not p.is_file()]
    if missing:
        print(f"log #{', #'.join(map(str, missing))} missing or not a file", file=sys.stderr)
        return 2
    for p in args.logs:
        _print(p.name, hunt_file(p))
    return 0


if __name__ == "__main__":
    sys.exit(main())
