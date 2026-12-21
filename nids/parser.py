"""Parse nginx/Apache *combined* log format into structured records.

The combined format (nginx default ``combined``, identical to Apache's) is::

    $remote_addr - $remote_user [$time_local] "$request" $status
    $body_bytes_sent "$http_referer" "$http_user_agent"

The parser is deliberately tolerant: any line that does not match is skipped
(``parse_line`` returns ``None``) rather than raising, so a single corrupt line
never stops a batch run or the live tailer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator
from urllib.parse import unquote

# One regex, named groups. ``request`` is parsed further below because it may be
# malformed (e.g. a raw exploit string) without a valid method/protocol.
_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'\S+\s+'                       # remote_user (ident) — ignored
    r'(?P<user>\S+)\s+'             # auth user — ignored beyond capture
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<bytes>-|\d+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
    r'(?:\s+"[^"]*")*'              # extra fields, e.g. "$http_x_forwarded_for"
    r'\s*$'
)

# nginx/Apache time_local, e.g. 06/Oct/2024:17:59:34 -0600
_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass
class LogEntry:
    """A single parsed access-log request."""

    ip: str
    ts: datetime
    method: str
    path: str
    query: str
    protocol: str
    status: int
    bytes: int
    referer: str
    user_agent: str
    raw: str


def _parse_request(request: str) -> tuple[str, str, str, str]:
    """Split ``"METHOD /path?query PROTO"`` into its parts, tolerant of junk.

    Returns ``(method, path, query, protocol)``. The query string is URL-decoded
    so that downstream signature matching sees plain text (e.g. ``' OR '1'='1``
    instead of ``%27%20OR...``).
    """
    parts = request.split(" ")
    method = parts[0] if parts and parts[0] else "-"
    target = parts[1] if len(parts) > 1 else ""
    protocol = parts[2] if len(parts) > 2 else ""

    if "?" in target:
        path, _, query = target.partition("?")
    else:
        path, query = target, ""

    try:
        query = unquote(query)
        path = unquote(path)
    except Exception:  # pragma: no cover - unquote is very forgiving
        pass
    return method, path, query, protocol


def raw_request_target(line: str) -> str | None:
    """The request target exactly as logged (not URL-decoded), or ``None``."""
    m = _LINE_RE.match(line.strip()) if line else None
    if not m:
        return None
    parts = m.group("request").split(" ")
    return parts[1] if len(parts) > 1 else None


def parse_line(line: str) -> LogEntry | None:
    """Parse one log line, or return ``None`` if it does not match."""
    if not line or not line.strip():
        return None
    m = _LINE_RE.match(line.strip())
    if not m:
        return None

    try:
        ts = datetime.strptime(m.group("time"), _TIME_FMT)
    except ValueError:
        return None

    method, path, query, protocol = _parse_request(m.group("request"))
    raw_bytes = m.group("bytes")

    return LogEntry(
        ip=m.group("ip"),
        ts=ts,
        method=method,
        path=path,
        query=query,
        protocol=protocol,
        status=int(m.group("status")),
        bytes=0 if raw_bytes == "-" else int(raw_bytes),
        referer=m.group("referer") or "-",
        user_agent=m.group("agent") or "-",
        raw=line.rstrip("\n"),
    )


def parse_lines(lines: Iterable[str]) -> Iterator[LogEntry]:
    """Parse an iterable of lines, skipping any that do not match."""
    for line in lines:
        entry = parse_line(line)
        if entry is not None:
            yield entry


def parse_file(path: str) -> Iterator[LogEntry]:
    """Parse every line of a log file (skips unparseable lines)."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        yield from parse_lines(fh)
