"""Report readability: case types, case lists, recent detections, time zones."""

from __future__ import annotations

import json
from datetime import timedelta, timezone

import pytest

from nids.config import Config
from nids.report import build_report
from nids.store import Store

CST = timezone(timedelta(hours=-6))


@pytest.fixture
def setup(tmp_path):
    cfg = Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", nginx_bin="no-such-nginx-binary",
    )
    store = Store(cfg)
    yield store, cfg
    store.close()


def _section(text: str, name: str) -> str:
    return text.split(f"[{name}]")[1].split("\n[")[0]


def _case(store, target, classification=None, status="ok"):
    cid = store.open_case(target, "block")
    rep = None
    if classification is not None:
        rep = json.dumps({"classification": classification, "confidence": "high"})
    store.set_case_report(cid, rep, status)
    return cid


def test_case_types_spelled_differently_print_the_same(setup):
    store, cfg = setup
    _case(store, "10.0.0.1", "Vulnerability Scanning")
    _case(store, "10.0.0.2", "vulnerability_scanning")
    _case(store, "10.0.0.3", "vulnerability-scanning")
    cases = _section(build_report(store, cfg), "cases")
    assert cases.count("vulnerability_scanning") == 3
    assert "Vulnerability Scanning" not in cases


def test_case_without_a_report_is_listed_only_under_failures(setup):
    store, cfg = setup
    _case(store, "10.0.0.1", "scan")
    _case(store, "10.0.0.7", status="timeout")
    cases = _section(build_report(store, cfg), "cases")
    assert cases.count("10.0.0.7") == 1
    assert "10.0.0.7 status=timeout" in cases
    assert "confidence=-" not in cases
    # Still counted as awaiting a verdict: a timed-out case has none either.
    assert "2 awaiting a verdict (1 without an agent report)" in cases


def test_recent_detections_skip_allowlisted_traffic(setup):
    store, cfg = setup
    store.add_detection(None, "10.9.9.9", "t", 0.5, 0.5, 0, 1, "signature,rf", "block")
    for _ in range(20):
        store.add_detection(None, "10.1.1.1", "t", 0, 0.3, 0, 0, "allowlisted", "none")
    recent = _section(build_report(store, cfg), "recent detections")
    assert "10.9.9.9" in recent
    assert "allowlisted" not in recent


def test_aware_timestamps_are_shown_in_one_zone(setup):
    store, cfg = setup
    store.add_detection(None, "10.9.9.9", "2026-12-18T13:00:00-06:00", 1, 1, 0, 1,
                        "rf", "block")
    store.set_state("last_run", "2026-12-18T19:30:00.951577+00:00")
    store.conn.execute("INSERT INTO reload_log (ts, ok, detail) VALUES (?,?,?)",
                       ("2026-12-16T23:10:00.887314+00:00", 1, ""))
    store.conn.commit()
    text = build_report(store, cfg, tz=CST)
    assert "last=2026-12-18T13:00:00-06:00" in text
    assert "last run 2026-12-18T13:30:00-06:00:" in text
    assert "last successful reload 2026-12-16T17:10:00-06:00" in text
    assert "+00:00" not in text


def test_unreadable_timestamps_are_printed_unchanged(setup):
    store, cfg = setup
    store.set_state("last_run", "not-a-time")
    assert "last run not-a-time:" in build_report(store, cfg, tz=CST)


def test_long_rule_descriptions_are_cut_with_an_ellipsis(setup):
    store, cfg = setup
    store.add_learned_rule("path", "x", "word " * 40, "r", [], "proposed", {}, "k")
    line = [ln for ln in build_report(store, cfg).splitlines() if "PENDING" in ln][0]
    desc = line.split(" - ", 1)[1]
    assert desc.endswith("…") and len(desc) <= 121


def test_proposer_asks_for_short_descriptions_without_event_ids():
    from nids.agents.proposer import _INSTRUCTIONS
    assert "description" in _INSTRUCTIONS
    assert "event ids" in _INSTRUCTIONS
