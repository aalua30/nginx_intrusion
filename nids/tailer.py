"""Follow a log file (``tail -f``) and score new requests in near-real-time.

Keeps a short in-memory buffer of recent entries so the per-IP rolling-window
features can be computed for each new line, then delegates scoring to the
:class:`~nids.detector.Detector` and enforcement to :mod:`nids.pipeline`.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from typing import Iterator

from .blocker import Blocker
from .config import CONFIG, Config
from .detector import Detector
from .parser import parse_line
from .pipeline import handle_result
from .store import Store

log = logging.getLogger("nids.tailer")


def follow(path: str, from_start: bool = False, poll: float = 0.5) -> Iterator[str]:
    """Yield lines appended to ``path``, tolerant of rotation/truncation."""
    while True:
        try:
            fh = open(path, "r", encoding="utf-8", errors="replace")
            break
        except OSError:
            time.sleep(poll)
    with fh:
        if not from_start:
            fh.seek(0, 2)  # end of file
        inode_size = _size(path)
        while True:
            line = fh.readline()
            if line:
                yield line
                continue
            # No new data: check for truncation/rotation, then wait.
            time.sleep(poll)
            new_size = _size(path)
            if new_size < inode_size:  # file was truncated/rotated
                fh.seek(0)
            inode_size = new_size


def _size(path: str) -> int:
    try:
        import os

        return os.path.getsize(path)
    except OSError:
        return 0


def watch(
    path: str,
    detector: Detector,
    store: Store,
    blocker: Blocker,
    config: Config | None = None,
    from_start: bool = False,
    max_lines: int | None = None,
) -> int:
    """Tail ``path`` and act on each new request. Returns number of blocks made.

    ``max_lines`` bounds the loop (used by tests); ``None`` runs forever.
    """
    config = config or CONFIG
    window_seconds = config.rate_window_seconds
    # Cap the buffer so a flood can't make per-line feature building unbounded.
    # It is also trimmed by time below; the cap only bites under extreme rates.
    buffer: deque = deque(maxlen=max(2000, config.rate_min_count * 50))
    processed = 0
    blocks = 0

    log.info("watching %s (window=%ss)", path, window_seconds)
    for raw in follow(path, from_start=from_start):
        entry = parse_line(raw)
        if entry is None:
            continue

        # Trim buffer to the rolling window relative to this entry's timestamp.
        cutoff = entry.ts.timestamp() - window_seconds
        while buffer and buffer[0].ts.timestamp() < cutoff:
            buffer.popleft()

        result = detector.evaluate_stream(entry, list(buffer))
        handle_result(store, blocker, result)
        if result.verdict == 1:
            blocks += 1
            log.warning("BLOCK %s reason=%s", entry.ip, result.reason)

        buffer.append(entry)
        processed += 1
        if max_lines is not None and processed >= max_lines:
            break

    return blocks
