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
from typing import Callable, Iterator

from .blocker import Blocker
from .config import CONFIG, Config
from .detector import Detector
from .parser import LogEntry, parse_line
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


def humanize(seconds: float) -> str:
    """Compact duration for operator-facing messages: 45s, 31m, 14h, 3d."""
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


class ActivityMonitor:
    """Notices when ``watch`` stops seeing requests.

    A blind tailer and a quiet one are indistinguishable from outside: the
    process is up, the log is silent, nothing complains. That is how the
    logrotate bug (see :func:`follow`) stayed hidden for a day, and how a
    failing nginx reload stayed hidden for two weeks. This turns "silently
    broken" into "visibly quiet" two ways -- a warning in the watch log, and a
    heartbeat row ``report`` can show on demand.

    ``clock`` is injectable so the elapsed-time behaviour is testable without
    sleeping through it.
    """

    def __init__(self, store: Store, config: Config | None = None, clock=time.time):
        self.store = store
        self.config = config or CONFIG
        self._clock = clock
        # Measured from startup, not from the first request: a tailer that
        # never sees a single line is the worst case and must still warn.
        self._last_line_at = clock()
        self._warned = False
        self._last_persist = 0.0

    def record(self, entry: LogEntry) -> None:
        """Note that a request was processed."""
        now = self._clock()
        if self._warned:
            log.warning(
                "traffic resumed after %s of silence", humanize(now - self._last_line_at)
            )
            self._warned = False
        self._last_line_at = now

        # Throttled: a busy log must not mean a database write per request.
        if now - self._last_persist >= self.config.heartbeat_seconds:
            try:
                self.store.record_activity(entry.ts.isoformat())
            except Exception as exc:  # pragma: no cover - never break the tailer
                log.warning("could not record watch activity: %s", exc)
            self._last_persist = now

    def check(self) -> bool:
        """Called on each idle poll. Returns True when it warned just now."""
        threshold = self.config.stale_after_seconds
        if not threshold or self._warned:
            return False
        quiet_for = self._clock() - self._last_line_at
        if quiet_for < threshold:
            return False
        log.warning(
            "no requests seen for %s - is nginx still writing to this log?",
            humanize(quiet_for),
        )
        self._warned = True
        return True


class BlockSweeper:
    """Lifts expired blocks (``NIDS_BLOCK_TTL``) from a running process.

    ``Blocker.sweep`` is what removes a block whose expiry has passed, but a
    sweep only happens when something calls it -- and for a long time nothing
    did, so every TTL silently behaved as "permanent". ``watch`` calls this on
    every request *and* on every idle poll: a busy log may never go idle, and a
    quiet one may never yield a line, and expiry has to happen in both.

    Throttled to one sweep per :attr:`INTERVAL_SECONDS` so a busy log does not
    mean a blocklist query per request; a block therefore outlives its TTL by
    at most that long. Runs regardless of the current TTL setting, so rows
    written while a TTL was configured still expire after it is turned off.
    """

    INTERVAL_SECONDS = 60

    def __init__(self, blocker: Blocker, clock=time.time):
        self.blocker = blocker
        self._clock = clock
        self._last_sweep: float | None = None

    def maybe_sweep(self) -> list[str]:
        """Sweep if the interval has elapsed. Returns the IPs it unblocked."""
        now = self._clock()
        if self._last_sweep is not None and now - self._last_sweep < self.INTERVAL_SECONDS:
            return []
        self._last_sweep = now
        try:
            return self.blocker.sweep()
        except Exception as exc:  # pragma: no cover - never break the tailer
            log.warning("could not sweep expired blocks: %s", exc)
            return []


class RuleRefresher:
    """Picks up learned-rule promotions in a running ``watch``.

    A rule an operator promotes while ``watch`` is busy must take effect within
    :attr:`INTERVAL_SECONDS`, not only when the log goes quiet, so ``watch``
    calls this per line and on idle. The check is a cheap version read.
    """

    INTERVAL_SECONDS = 30

    def __init__(self, detector: Detector, clock=time.time):
        self.detector = detector
        self._clock = clock
        self._last: float | None = None

    def maybe_refresh(self) -> bool:
        """Refresh if the interval has elapsed. True when rules were reloaded."""
        now = self._clock()
        if self._last is not None and now - self._last < self.INTERVAL_SECONDS:
            return False
        self._last = now
        try:
            return bool(self.detector.refresh_learned())
        except Exception as exc:  # pragma: no cover - never break the tailer
            log.warning("could not refresh learned rules: %s", exc)
            return False


def follow(
    path: str,
    from_start: bool = False,
    poll: float = 0.5,
    on_idle: Callable[[], None] | None = None,
) -> Iterator[str]:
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

            # No new data. Hand control back to the caller before sleeping --
            # silence is precisely when the liveness check needs to run, and
            # yielding only real lines would never give it a chance.
            if on_idle is not None:
                on_idle()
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
    refresher_clock: Callable[[], float] = time.time,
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

    monitor = ActivityMonitor(store, config)
    sweeper = BlockSweeper(blocker)
    sweeper.maybe_sweep()  # lift anything that expired while we were down
    refresher = RuleRefresher(detector, refresher_clock)

    def on_idle() -> None:
        monitor.check()
        sweeper.maybe_sweep()
        refresher.maybe_refresh()

    log.info(
        "watching %s (window=%ss, stale warning after %s)",
        path, window_seconds,
        humanize(config.stale_after_seconds) if config.stale_after_seconds else "never",
    )
    for raw in follow(path, from_start=from_start, on_idle=on_idle):
        sweeper.maybe_sweep()
        refresher.maybe_refresh()
        entry = parse_line(raw)
        if entry is None:
            continue
        monitor.record(entry)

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
