"""`watch` must keep reading across a logrotate.

Production incident (6 Sep 2026): an IP scanned for PHP endpoints, `nids.py
watch` never blocked it, and `nids.py detect --log access.log-20260906` over
the rotated file found it immediately.

Cause: :func:`follow` opened the path once and detected rotation *only* by
comparing ``os.path.getsize(path)`` against a remembered size. Debian/Ubuntu's
nginx logrotate uses the rename strategy (``create``, not ``copytruncate``), and
POSIX keeps an open fd valid on the renamed inode, so after a rotation:

* the handle keeps reading the OLD file, which nginx no longer writes to;
* ``getsize(path)`` measures the NEW file, which starts at 0, so
  ``new_size < inode_size`` fires and ``seek(0)`` replays the entire previous
  day of traffic;
* every request written after the rotation goes unseen, permanently.

Both halves are pinned here: new lines must be picked up, old ones must not be
replayed.

The rename tests need POSIX semantics -- Windows refuses to rename a file that
is open, so they skip there and only prove the fix on a Linux host.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

from nids.tailer import follow

posix_only = pytest.mark.skipif(
    sys.platform == "win32",
    reason="renaming an open file requires POSIX semantics; Windows locks it",
)

_POLL = 0.01  # keep the follower responsive so tests stay fast
_ROTATED = "access.log-20260906"


class _Follower:
    """Runs :func:`follow` on a background thread, collecting what it yields."""

    def __init__(self, path: Path, **kwargs):
        self.lines: list[str] = []
        self._thread = threading.Thread(
            target=self._run, args=(str(path),), kwargs=kwargs, daemon=True
        )
        self._thread.start()

    def _run(self, path: str, **kwargs) -> None:
        try:
            for line in follow(path, poll=_POLL, **kwargs):
                self.lines.append(line)
        except Exception:  # pragma: no cover - surfaces as a wait timeout
            pass

    def wait_for(self, predicate, timeout: float = 5.0) -> bool:
        """Poll until ``predicate`` holds. Condition-based, not a fixed sleep."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.01)
        return bool(predicate())

    def saw(self, needle: str) -> bool:
        return any(needle in line for line in self.lines)

    def wait_for_line(self, needle: str, timeout: float = 5.0) -> bool:
        return self.wait_for(lambda: self.saw(needle), timeout)


def _append(path: Path, text: str) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())


def _rotate_by_rename(log: Path, tmp_path: Path) -> None:
    """Exactly what logrotate's `create` strategy does, which is the default
    for nginx on Debian/Ubuntu: rename the file, then put a fresh one in place."""
    os.rename(log, tmp_path / _ROTATED)
    log.write_text("", encoding="utf-8")


def _sync(follower: _Follower, path: Path) -> None:
    """Block until the follower is demonstrably live on ``path``.

    ``follow`` seeks to end of file on open, so anything appended before it
    gets there is legitimately skipped -- that is tail semantics, not a bug.
    Re-appending a heartbeat until one comes back removes that race rather than
    papering over it with a sleep.
    """
    def beat() -> bool:
        _append(path, "__sync__\n")
        return follower.saw("__sync__")

    assert follower.wait_for(beat), "follower never became live on the file"
    follower.lines.clear()


@pytest.fixture
def log(tmp_path) -> Path:
    path = tmp_path / "access.log"
    path.write_text("startup line\n", encoding="utf-8")
    return path


def test_appended_lines_are_yielded(log):
    """Baseline: without this the rotation tests would prove nothing."""
    follower = _Follower(log)
    _sync(follower, log)
    _append(log, "first\n")
    assert follower.wait_for_line("first")


@posix_only
def test_lines_written_after_a_rename_rotation_are_seen(log, tmp_path):
    """THE regression. Before the fix the follower is still reading the renamed
    inode and never sees the new file at all."""
    follower = _Follower(log)
    _sync(follower, log)

    _rotate_by_rename(log, tmp_path)
    _append(log, 'GET /xx.php HTTP/1.1" 404\n')

    assert follower.wait_for_line("/xx.php"), (
        "follower did not pick up the new file after rotation -- it is still "
        "reading the renamed inode"
    )


@posix_only
def test_the_previous_log_is_not_replayed_after_rotation(log, tmp_path):
    """The other half of the bug: `new_size < inode_size` made follow() seek(0)
    on the OLD handle, re-yielding a whole day of already-processed traffic."""
    for i in range(50):
        _append(log, f"old line {i}\n")

    follower = _Follower(log)
    _sync(follower, log)

    _rotate_by_rename(log, tmp_path)
    _append(log, "after rotation\n")
    assert follower.wait_for_line("after rotation")

    replayed = [line for line in follower.lines if line.startswith("old line ")]
    assert replayed == [], f"replayed {len(replayed)} already-processed lines"


@posix_only
def test_lines_written_just_before_rotation_are_not_lost(log, tmp_path):
    """A request can land between the follower's last read and the rename.
    Those bytes only exist on the old inode, so drain it before switching."""
    follower = _Follower(log)
    _sync(follower, log)

    _append(log, "last gasp before rotation\n")   # not yet read by the follower
    _rotate_by_rename(log, tmp_path)
    _append(log, "after rotation\n")

    assert follower.wait_for_line("after rotation")
    assert follower.wait_for_line("last gasp before rotation")


@posix_only
def test_survives_the_gap_before_the_replacement_exists(log, tmp_path):
    """logrotate renames, then nginx recreates. In between the path is absent --
    that must not kill the follower."""
    follower = _Follower(log)
    _sync(follower, log)

    os.rename(log, tmp_path / _ROTATED)
    time.sleep(_POLL * 5)          # path genuinely missing for several polls
    log.write_text("", encoding="utf-8")
    _append(log, "after the gap\n")

    assert follower.wait_for_line("after the gap")


def test_truncation_in_place_is_followed(log):
    """logrotate's `copytruncate` strategy: same inode, size drops to 0.
    This path already worked; it must keep working."""
    follower = _Follower(log)
    _sync(follower, log)

    os.truncate(log, 0)
    _append(log, "after truncate\n")

    assert follower.wait_for_line("after truncate")


def test_a_missing_file_is_waited_for_rather_than_crashing(tmp_path):
    absent = tmp_path / "not-yet.log"
    follower = _Follower(absent)
    time.sleep(_POLL * 5)
    absent.write_text("", encoding="utf-8")
    _sync(follower, absent)
    _append(absent, "appeared\n")
    assert follower.wait_for_line("appeared")
