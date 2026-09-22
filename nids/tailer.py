"""Follow a log file (``tail -f``) and score new requests in near-real-time.

Keeps a short in-memory buffer of recent entries so the per-IP rolling-window
features can be computed for each new line, then delegates scoring to the
:class:`~nids.detector.Detector` and enforcement to :mod:`nids.pipeline`.
"""

from __future__ import annotations

import logging
import os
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


def _path_identity(path: str) -> tuple[int, int] | None:
    """``(st_dev, st_ino)`` for ``path``, or None when it does not exist.

    This is what distinguishes "the file I have open" from "the file this name
    refers to now" -- the two diverge the moment logrotate renames one away.
    """
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _handle_identity(fh) -> tuple[int, int]:
    """Identity of the file actually held open.

    Taken from the descriptor rather than the path so it cannot be invalidated
    by a rotation racing between our ``open`` and our ``stat``.
    """
    st = os.fstat(fh.fileno())
    return (st.st_dev, st.st_ino)


def _handle_size(fh) -> int:
    return os.fstat(fh.fileno()).st_size


def _open_when_available(path: str, poll: float):
    """Open ``path``, waiting for it to exist.

    logrotate renames the old file and the writer then recreates it, so the
    name is briefly absent; that gap must not kill the follower.
    """
    while True:
        try:
            return open(path, "r", encoding="utf-8", errors="replace")
        except OSError:
            time.sleep(poll)


def follow(path: str, from_start: bool = False, poll: float = 0.5) -> Iterator[str]:
    """Yield lines appended to ``path``, across rotation and truncation.

    Handles both logrotate strategies, which fail in different ways:

    * **rename + create** (nginx's default on Debian/Ubuntu) — POSIX keeps our
      descriptor valid on the *renamed* inode, so the handle silently goes on
      reading a file the writer has abandoned. Comparing the path's identity
      against the descriptor's is the only way to notice; file size cannot see
      it, and reacting to size alone actively makes it worse, because the new
      file starts smaller and looks like a truncation of the old one.
    * **copytruncate** — same inode, length reset to 0. Detected by the file
      shrinking below what we have already consumed.
    """
    fh = _open_when_available(path, poll)
    try:
        if not from_start:
            fh.seek(0, 2)  # end of file
        identity = _handle_identity(fh)
        size = _handle_size(fh)

        while True:
            line = fh.readline()
            if line:
                yield line
                continue

            # No new data. Wait, then work out whether the file moved under us.
            time.sleep(poll)
            current = _path_identity(path)

            if current is None:
                continue  # renamed away; the replacement is not in place yet

            if current != identity:
                log.info("log rotated; reopening %s", path)
                # Drain whatever landed on the old inode after our last read --
                # a request can arrive between that read and the rename, and
                # those bytes exist nowhere else.
                for leftover in iter(fh.readline, ""):
                    yield leftover
                fh.close()
                # Read the replacement from its start, not its end: lines may
                # already have been written before we noticed the rotation.
                fh = _open_when_available(path, poll)
                identity = _handle_identity(fh)
                size = _handle_size(fh)
                continue

            # Same file. Measure it through our own descriptor so a truncation
            # is compared against what we actually consumed.
            new_size = _handle_size(fh)
            if new_size < size:
                fh.seek(0)
            size = new_size
    finally:
        fh.close()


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
