"""The systemd units shipped in integrations/systemd."""

from __future__ import annotations

import configparser
from pathlib import Path

import pytest

UNITS = Path(__file__).resolve().parent.parent / "integrations" / "systemd"


def _unit(name: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str  # systemd keys are case-sensitive
    cp.read_string((UNITS / name).read_text(encoding="utf-8"))
    return cp


@pytest.fixture
def watch():
    return _unit("nids-watch.service")


def test_watch_runs_the_tailer_as_the_service_user(watch):
    svc = watch["Service"]
    assert svc["ExecStart"].split()[-2:] == ["nids.py", "watch"]
    assert svc["ExecStart"].split()[0].endswith("/.venv/bin/python")
    assert svc["User"] and svc["User"] != "root"
    assert svc.get("Type", "simple") == "simple"


def test_watch_restarts_and_starts_at_boot(watch):
    assert watch["Service"]["Restart"] == "on-failure"
    assert int(watch["Service"]["RestartSec"]) >= 5
    assert watch["Install"]["WantedBy"] == "multi-user.target"


def test_watch_stops_cleanly(watch):
    # cmd_watch exits cleanly on KeyboardInterrupt; systemd's default
    # SIGTERM would kill it mid-write.
    assert watch["Service"]["KillSignal"] == "SIGINT"
    src = (UNITS.parent.parent / "nids.py").read_text(encoding="utf-8")
    assert "except KeyboardInterrupt:" in src


def test_watch_keeps_sudo_working(watch):
    # nginx -t and reload go through sudo (NIDS_USE_SUDO); NoNewPrivileges
    # would make every reload fail.
    assert watch["Service"].get("NoNewPrivileges", "no").lower() in ("no", "false")


def test_watch_logs_to_the_journal_unbuffered(watch):
    assert "PYTHONUNBUFFERED=1" in watch["Service"]["Environment"]


@pytest.mark.parametrize("name", ["nids-health.service", "nids-health.timer",
                                  "nids-watch.service"])
def test_units_parse(name):
    assert _unit(name).sections()
