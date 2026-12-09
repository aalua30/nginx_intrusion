"""Report sections for learned rules and reference-log health."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from nids.config import Config
from nids.report import build_report
from nids.store import Store


def _cfg(tmp_path: Path, **kw) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", nginx_bin="no-such-nginx-binary", **kw,
    )


def _line(when: datetime) -> str:
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (f'10.0.0.5 - - [{stamp}] "GET /index.php HTTP/1.1" 200 5 "-" "Mozilla/5.0"\n')


def _ref(tmp_path, name, age_days):
    p = tmp_path / name
    when = datetime.now(timezone.utc) - timedelta(days=age_days)
    p.write_text(_line(when - timedelta(hours=1)) + _line(when) + "\n", encoding="utf-8")
    return p


def _rule(store, status="proposed", desc="d"):
    rid = store.add_learned_rule("query", "x", desc, "r", [], "proposed", {}, "k")
    if status != "proposed":
        store.set_rule_status(rid, "shadow")
    if status == "enforced":
        store.set_rule_status(rid, "enforced")
    return rid


def test_report_learned_rules_section(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    _rule(store, desc="pending-one")
    sh = _rule(store, "shadow", desc="shadow-one")
    enf1 = _rule(store, "enforced", desc="enf-one")
    enf12 = enf1 + 11
    store.add_detection(None, "1.1.1.1", "t", 0, 0, 0, 0, "", "none", shadow_rules=str(sh))
    store.add_detection(None, "2.2.2.2", "t", 0, 0, 0, 1, f"rf,learned:{enf1}", "block")
    store.add_detection(None, "3.3.3.3", "t", 0, 0, 0, 1, f"learned:{enf12}", "block")
    text = build_report(store, cfg)
    assert "[learned rules]" in text
    assert "pending-one" in text
    assert "shadow-one" in text and "matches=1" in text and "ips=1" in text
    assert "enf-one" in text and "hits=1" in text  # learned:1 must not count learned:12


def test_report_learned_rules_disabled(tmp_path):
    cfg = _cfg(tmp_path, learned_rules_enabled=False)
    assert "(learned rules disabled — not evaluated by watch/detect)" in build_report(
        Store(cfg), cfg)


def test_report_reference_ok(tmp_path):
    ref = _ref(tmp_path, "a.log", 2)
    cfg = _cfg(tmp_path, reference_logs=(ref,), reference_max_age_days=30)
    text = build_report(Store(cfg), cfg)
    assert "[reference logs]" in text and "STALE" not in text and "UNAVAILABLE" not in text


def test_report_reference_stale(tmp_path):
    ref = _ref(tmp_path, "a.log", 45)
    cfg = _cfg(tmp_path, reference_logs=(ref,), reference_max_age_days=30)
    text = build_report(Store(cfg), cfg)
    assert "STALE - newest clean reference request is 45 days old" in text


def test_report_reference_missing(tmp_path):
    gone = tmp_path / "gone.log"
    cfg = _cfg(tmp_path, reference_logs=(gone,))
    text = build_report(Store(cfg), cfg)
    assert "UNAVAILABLE" in text and "gone.log" in text


def test_report_reference_unparseable_last_line(tmp_path):
    bad = tmp_path / "bad.log"
    bad.write_text("garbage\n", encoding="utf-8")
    cfg = _cfg(tmp_path, reference_logs=(bad,))
    text = build_report(Store(cfg), cfg)
    assert "UNAVAILABLE" in text and "bad.log" in text


def test_report_proposals_section(tmp_path):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    try:
        store.add_proposal("allowlist", {"env_line": "NIDS_ALLOWLIST=127.0.0.1,10.0.0.5"}, None)
        done = store.add_proposal("retire_rule", {"rule_id": 4}, None)
        store.set_proposal_status(done, "rejected")
        text = build_report(store, cfg)
    finally:
        store.close()
    section = text.split("[proposals]")[1].split("[reference logs]")[0]
    assert "1 pending" in section
    assert "allowlist: NIDS_ALLOWLIST=127.0.0.1,10.0.0.5" in section
    assert "retire_rule" not in section


def test_report_escapes_model_strings(tmp_path):
    import json
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    try:
        store.add_learned_rule("query", "x\x1b[31m", "d\x1b[2J", "r", [], "proposed", {}, "k")
        cid = store.open_case("10.0.0.9", "block")
        store.set_case_report(cid, json.dumps({"classification": "scan\x1b[31m",
                                               "confidence": "high\x07"}), "ok")
        store.add_proposal("allowlist", {"env_line": "NIDS_ALLOWLIST=1.2.3.4\x1b[0m"}, cid)
        store.set_state("last_error_propose", "Err: \x1b[31mred")
        text = build_report(store, cfg)
        assert "\x1b" not in text and "\x07" not in text
        bs = chr(92)
        assert f"x{bs}x1b[31m" in text and f"scan{bs}x1b[31m" in text
    finally:
        store.close()


def test_report_lists_pending_rules_when_disabled(tmp_path):
    cfg = _cfg(tmp_path, learned_rules_enabled=False)
    store = Store(cfg)
    try:
        _rule(store, desc="pending-one")
        text = build_report(store, cfg)
        section = text.split("[learned rules]")[1].split("\n[")[0]
        assert "(learned rules disabled — not evaluated by watch/detect)" in section
        assert "PENDING" in section and "pending-one" in section
    finally:
        store.close()
