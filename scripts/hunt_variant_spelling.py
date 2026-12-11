#!/usr/bin/env python
"""Hunt for a 200 on a variant spelling of a refused page. Aggregates only.

    python scripts/hunt_variant_spelling.py LOG [LOG ...] [--baseline LOG ...]

The access-bypass lead from CVE-2026-105519 guidance: the same client is
redirected or refused (301/302/303/307/401/403) on a page, then gets a 200 on a
different spelling of the same page. Spellings are compared after
normalisation (case, back-slashes, doubled slashes, dot segments, trailing
dots/spaces, ;params, ::$DATA). Each pair is classified as case_only,
trailing_slash or other; "other" is the shape worth reading.

With --baseline (known-clean logs), it also reports how many flagged pages were
flagged the same way in the baseline, or were served 200 there at all, which
separates routine noise (links in another case, sign-in round trips) from new
behaviour.

It never prints a path, address, user agent, query or log line, so the output
is safe to paste. Exits 2 when a log is missing.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids.parser import _LINE_RE, parse_line  # noqa: E402

DENY_STATUSES = (301, 302, 303, 307, 401, 403)


def norm(path: str) -> str:
    p = path.lower().replace("\\", "/")
    p = re.sub(r";[^/]*", "", p)
    p = re.sub(r"::\$data", "", p)
    p = re.sub(r"/+", "/", p)
    p = re.sub(r"/\.(?=/|$)", "", p)
    p = re.sub(r"[. ]+(?=/|$)", "", p)
    return p


def _raw_path(line: str) -> str:
    m = _LINE_RE.match(line.strip())
    if m is None:
        return ""
    parts = m.group("request").split(" ")
    return (parts[1] if len(parts) > 1 else "").partition("?")[0]


def _kind(raw: str, denied: str) -> str:
    if raw.lower() == denied.lower():
        return "case_only"
    if raw.lower().rstrip("/") == denied.lower().rstrip("/"):
        return "trailing_slash"
    return "other"


@dataclass
class ScanResult:
    pairs: int = 0
    ips: set = field(default_factory=set)
    paths: set = field(default_factory=set)       # normalised flagged pages
    served_200: set = field(default_factory=set)  # normalised pages served 200
    kinds: dict = field(default_factory=dict)


def scan(path: Path) -> ScanResult:
    res = ScanResult()
    kinds: dict[str, int] = defaultdict(int)
    denied: dict[tuple, list] = defaultdict(list)  # (ip, norm) -> raw spellings
    seen: set = set()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            entry = parse_line(line)
            if entry is None:
                continue
            raw = _raw_path(line)
            key = (entry.ip, norm(entry.path))
            if entry.status in DENY_STATUSES:
                if raw not in denied[key]:
                    denied[key].append(raw)
            elif entry.status == 200:
                res.served_200.add(key[1])
                if key in denied and raw not in denied[key] and (key, raw) not in seen:
                    seen.add((key, raw))
                    res.pairs += 1
                    res.ips.add(entry.ip)
                    res.paths.add(key[1])
                    kinds[_kind(raw, denied[key][0])] += 1
    res.kinds = dict(kinds)
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("logs", nargs="+", type=Path)
    ap.add_argument("--baseline", nargs="+", type=Path, default=[],
                    help="known-clean logs to compare the flagged pages against")
    args = ap.parse_args(argv)
    every = [*args.logs, *args.baseline]
    missing = [i for i, p in enumerate(every, 1) if not p.is_file()]
    if missing:
        print(f"log #{', #'.join(map(str, missing))} missing or not a file", file=sys.stderr)
        return 2

    flagged: set = set()
    for p in args.logs:
        r = scan(p)
        flagged |= r.paths
        print(f"{p.name}: variant-200-after-deny pairs={r.pairs} ips={len(r.ips)} "
              f"distinct_paths={len(r.paths)} kinds={r.kinds}")

    if args.baseline:
        base_flagged: set = set()
        base_200: set = set()
        for p in args.baseline:
            r = scan(p)
            base_flagged |= r.paths
            base_200 |= r.served_200
        print(f"\ndistinct flagged paths: {len(flagged)}")
        print(f"  also flagged in baseline: {len(flagged & base_flagged)}")
        print(f"  served 200 in baseline: {len(flagged & base_200)}")
        print(f"  never served 200 in baseline: {len(flagged - base_200)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
