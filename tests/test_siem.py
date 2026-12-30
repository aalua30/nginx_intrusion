"""The JSON event file the Wazuh agent reads (nids/siem.py)."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from nids.siem import EventLog, ORIGINS, request_fields
from tests.test_observe_only import _entry


def _log(tmp_path, **kw):
    kw.setdefault("max_bytes", 1_000_000)
    kw.setdefault("keep", 3)
    kw.setdefault("repeat_seconds", 300)
    return EventLog(tmp_path / "nids-events.json", **kw)


def _lines(path):
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines()]


def test_one_json_object_per_line_with_common_fields(tmp_path):
    log = _log(tmp_path)
    log.emit("block", "detector", srcip="203.0.113.7", reason="signature,rf")
    log.emit("unblock", "operator", srcip="203.0.113.7")
    a, b = _lines(log.path)
    assert a["srcip"] == "203.0.113.7"
    assert a["nids"]["event_type"] == "block"
    assert a["nids"]["origin"] == "detector"
    assert a["nids"]["reason"] == "signature,rf"
    assert a["nids"]["host"] and a["nids"]["version"]
    assert datetime.fromisoformat(a["timestamp"]).tzinfo is not None
    assert b["nids"]["event_type"] == "unblock"


def test_disabled_log_writes_nothing(tmp_path):
    log = EventLog(None, max_bytes=1, keep=1, repeat_seconds=1)
    assert not log.enabled
    assert log.emit("block", "detector", srcip="203.0.113.7") is None
    assert list(tmp_path.iterdir()) == []


def test_unknown_origin_is_refused(tmp_path):
    with pytest.raises(ValueError):
        _log(tmp_path).emit("block", "someone", srcip="203.0.113.7")
    assert "soar" in ORIGINS and "detector" in ORIGINS


def test_long_and_hostile_strings_are_cut_and_escaped(tmp_path):
    e = _entry("203.0.113.7", "/a" * 400 + "\n\x1b[31m", 0)
    e = e.__class__(**{**e.__dict__, "user_agent": "Mozilla\r\n" + "x" * 900})
    log = _log(tmp_path)
    log.emit("block", "detector", srcip=e.ip, **request_fields(e))
    raw = log.path.read_text(encoding="utf-8")
    assert raw.count("\n") == 1                     # still one line
    assert "\x1b" not in raw and "\r" not in raw    # escaped by JSON
    ev = _lines(log.path)[0]["nids"]
    assert len(ev["path"]) <= 256 and len(ev["user_agent"]) <= 256
    assert ev["method"] == "GET" and ev["status"] == 200


def test_rotation_keeps_the_configured_number_of_files(tmp_path):
    log = _log(tmp_path, max_bytes=300, keep=2)
    for i in range(40):
        log.emit("block", "detector", srcip=f"203.0.113.{i}")
    names = sorted(p.name for p in tmp_path.iterdir() if not p.name.endswith(".lock"))
    assert names == ["nids-events.json", "nids-events.json.1", "nids-events.json.2"]
    assert log.path.stat().st_size <= 300 + 400   # one line past the limit at most
    # Nothing is lost inside the kept files: every line still parses.
    for p in tmp_path.glob("nids-events.json*"):
        if not p.name.endswith(".lock"):
            _lines(p)


def test_repeats_are_rolled_up_per_ip_and_window(tmp_path):
    clock = [1000.0]
    log = _log(tmp_path, repeat_seconds=300, clock=lambda: clock[0])
    for _ in range(50):
        log.repeat("203.0.113.7", "203.0.113.7")
    log.repeat("203.0.113.8", "203.0.113.0/24")
    clock[0] += 301
    log.repeat("203.0.113.7", "203.0.113.7")
    events = [e["nids"] for e in _lines(log.path)]
    assert [e["event_type"] for e in events] == ["block_repeat"] * 3
    assert events[0]["count"] == 1                  # first hit reported at once
    assert events[1]["rule"] == "203.0.113.0/24"
    assert events[2]["count"] == 50                 # the other 49 + this one


def test_a_write_failure_never_raises(tmp_path):
    log = _log(tmp_path)
    log.path.mkdir()                                # path is now a directory
    assert log.emit("block", "detector", srcip="203.0.113.7") is None


def test_for_config_shares_one_instance_per_path(tmp_path):
    from nids.config import Config
    cfg = Config(data_dir=tmp_path, siem_log=tmp_path / "e.json")
    assert EventLog.for_config(cfg) is EventLog.for_config(cfg)
    off = Config(data_dir=tmp_path, siem_log=None)
    assert not EventLog.for_config(off).enabled


def test_default_event_file_follows_data_dir(tmp_path, monkeypatch):
    from nids.config import Config
    monkeypatch.delenv("NIDS_SIEM_LOG", raising=False)
    assert Config(data_dir=tmp_path).siem_log == tmp_path / "nids-events.json"
    monkeypatch.setenv("NIDS_SIEM_LOG", "")
    assert Config(data_dir=tmp_path).siem_log is None
    monkeypatch.setenv("NIDS_SIEM_LOG", str(tmp_path / "x.json"))
    assert Config(data_dir=tmp_path).siem_log == tmp_path / "x.json"
