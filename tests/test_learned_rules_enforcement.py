"""Enforced learned rules block like a signature; shadow rules never decide."""

from __future__ import annotations

import subprocess
from dataclasses import replace

import pytest

from nids.blocker import Blocker
from nids.detector import Detector
from nids.labeler import high_confidence_probe
from nids.features import build_features
from nids.learned_rules import LearnedRuleSet
from nids.models import RateDetector, load_models, train_models
from nids.pipeline import handle_result
from nids.store import Store
from nids.tailer import RuleRefresher, watch

from tests.test_observe_only import _cfg, _entry, _traffic

NOVEL = "/wp-xyz/novel-probe-77.cgi"
RULE_PATTERN = r"novel-probe-\d+\.cgi$"


@pytest.fixture(scope="module")
def trained_models(tmp_path_factory):
    """Train once per module; the bundle is read-only afterwards."""
    base = tmp_path_factory.mktemp("trained")
    cfg = _cfg(base)
    store = Store(cfg)
    train_models(_traffic(), cfg, store)
    return load_models(store, cfg)


@pytest.fixture
def env(tmp_path, monkeypatch, trained_models):
    monkeypatch.setattr(
        "nids.blocker.subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    # Fingerprinting embeds each blocked request (~0.3s each); not under test.
    monkeypatch.setattr(store, "add_fingerprint", lambda *a, **k: None)
    return cfg, store, trained_models  # own DB per test


def _make_rule(store, status="enforced", field="path", pattern=RULE_PATTERN):
    rid = store.add_learned_rule(
        field, pattern, "novel probe", "test", [], "proposed", {}, "k")
    if status in ("shadow", "enforced"):
        store.set_rule_status(rid, "shadow")
    if status == "enforced":
        store.set_rule_status(rid, "enforced")
    return rid


def _detector(env, cfg=None):
    c, store, models = env
    cfg = cfg or c
    return Detector(models, store, cfg, RateDetector(cfg),
                    learned=LearnedRuleSet.from_store(store, cfg))


def test_shadow_rule_changes_no_verdict(env):
    cfg, store, models = env
    entries = _traffic() + [_entry("10.9.9.9", NOVEL, 600000),
                            _entry("10.9.9.8", "/App/Home.aspx", 600010)]
    plain = Detector(models, store, cfg, RateDetector(cfg))
    rid = _make_rule(store, "shadow")
    shadowed = _detector(env)

    a = plain.evaluate(entries)
    b = shadowed.evaluate(entries)
    assert [r.verdict for r in a] == [r.verdict for r in b]
    assert [r.reason for r in a] == [r.reason for r in b]
    assert not any("learned" in r.reason for r in b)
    for r in b:
        assert (r.shadow_rules != "") == (r.entry.path == NOVEL)
    assert {r.shadow_rules for r in b if r.entry.path == NOVEL} == {str(rid)}
    assert all(r.shadow_rules == "" for r in a)

    # Streaming path (what watch uses) agrees too.
    probe = _entry("10.9.9.9", NOVEL, 700000)
    sp = Detector(models, store, cfg, RateDetector(cfg)).evaluate_stream(probe, [])
    ss = _detector(env).evaluate_stream(probe, [])
    assert (sp.verdict, sp.reason) == (ss.verdict, ss.reason)
    assert ss.shadow_rules == str(rid) and sp.shadow_rules == ""


def test_enforced_rule_blocks_first_request(env):
    cfg, store, models = env
    probe = _entry("10.9.9.9", NOVEL, 600000)
    X = build_features([probe])
    assert not bool(high_confidence_probe(X)[0]), "novel class must not be a built-in signature"

    baseline = Detector(models, store, cfg, RateDetector(cfg)).evaluate_stream(probe, [])
    assert baseline.verdict == 0

    rid = _make_rule(store, "enforced")
    det = _detector(env)
    r = det.evaluate_stream(probe, [])
    assert r.verdict == 1
    assert f"learned:{rid}" in r.reason
    assert r.shadow_rules == ""
    # Batch path agrees.
    assert f"learned:{rid}" in det.evaluate([probe])[0].reason


def test_allowlist_beats_learned_rule(env):
    cfg, store, models = env
    _make_rule(store, "enforced")
    det = _detector(env)
    r = det.evaluate_stream(_entry("127.0.0.1", NOVEL, 600000), [])
    assert (r.verdict, r.reason) == (0, "allowlisted")


def test_kill_switch_ignores_enforced_rule(env):
    cfg, store, models = env
    _make_rule(store, "enforced")
    off = replace(cfg, learned_rules_enabled=False)
    det = _detector(env, off)
    r = det.evaluate_stream(_entry("10.9.9.9", NOVEL, 600000), [])
    assert r.verdict == 0
    assert "learned" not in r.reason and r.shadow_rules == ""


def test_learned_hit_is_an_independent_signal_for_corroboration(env):
    cfg, store, models = env
    det = _detector(env)
    verdict, reason = det._decide("10.9.9.9", 0.0, True, 0.0, dbscan_noise=True,
                                  learned_hits=[7])
    assert verdict == 1
    assert reason == "learned:7,dbscan,iso"
    # Without the learned hit, iso/dbscan alone still never block.
    assert det._decide("10.9.9.9", 0.0, True, 0.0, dbscan_noise=True)[0] == 0


def test_shadow_rules_persisted(env):
    cfg, store, models = env
    rid = _make_rule(store, "shadow")
    det = _detector(env)
    blocker = Blocker(store, cfg)
    r = det.evaluate_stream(_entry("10.9.9.9", NOVEL, 600000), [])
    handle_result(store, blocker, r)
    row = store.conn.execute("SELECT shadow_rules, verdict FROM detections").fetchone()
    assert row["shadow_rules"] == str(rid)
    assert row["verdict"] == 0


class _PromotingDetector:
    """Delegates to a real Detector; promotes a rule at the Nth call."""

    def __init__(self, inner, store, rid, at):
        self._inner, self._store, self._rid, self._at = inner, store, rid, at
        self.calls = 0

    def evaluate_stream(self, entry, recent):
        self.calls += 1
        if self.calls == self._at and self._rid is not None:
            self._store.set_rule_status(self._rid, "enforced")
        return self._inner.evaluate_stream(entry, recent)

    def refresh_learned(self):
        return self._inner.refresh_learned()


def _write_log(path, n):
    lines = []
    for i in range(n):
        lines.append(
            f'10.7.{i // 250}.{i % 250 + 1} - - [13/Jul/2026:16:{i // 60:02d}:{i % 60:02d} +0000] '
            f'"GET /wp-xyz/novel-probe-{i}.cgi HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n')
    path.write_text("".join(lines), encoding="utf-8")


def _run_watch(env, tmp_path, promote):
    cfg, store, models = env
    store.conn.execute("DELETE FROM learned_rules")
    store.conn.execute("DELETE FROM detections")
    store.conn.commit()
    rid = _make_rule(store, "shadow") if promote else None
    inner = Detector(models, store, cfg, RateDetector(cfg),
                     learned=LearnedRuleSet.from_store(store, cfg))
    det = _PromotingDetector(inner, store, rid, at=50)
    log = tmp_path / "access.log"
    _write_log(log, 200)

    clock = {"t": 0.0}

    def tick():
        clock["t"] += 31.0
        return clock["t"]

    blocker = Blocker(store, cfg)
    blocks = watch(str(log), det, store, blocker, cfg, from_start=True,
                   max_lines=70, refresher_clock=tick)
    return blocks, store, rid


def test_watch_picks_up_promotion_without_idle(env, tmp_path):
    # Only the first 70 of the 200 lines are consumed (promotion at 50, assert <60).
    # Baseline: nothing in the built-in path blocks this traffic.
    base_blocks, _, _ = _run_watch(env, tmp_path, promote=False)
    assert base_blocks == 0

    blocks, store, rid = _run_watch(env, tmp_path, promote=True)
    assert blocks > 0
    rows = store.conn.execute(
        "SELECT reason, id FROM detections WHERE verdict=1 ORDER BY id").fetchall()
    assert rows and f"learned:{rid}" in rows[0]["reason"]
    # detections are written one per line in order: line N has id N.
    first_block_line = store.conn.execute(
        "SELECT COUNT(*) FROM detections WHERE id <= ?", (rows[0]["id"],)).fetchone()[0]
    assert 50 < first_block_line < 60


def test_rule_refresher_throttles_and_swallows_errors():
    class D:
        n = 0

        def refresh_learned(self):
            self.n += 1
            if self.n == 3:
                raise RuntimeError("boom")
            return True

    t = {"v": 0.0}
    d = D()
    r = RuleRefresher(d, lambda: t["v"])
    assert r.maybe_refresh() is True          # first call always checks
    t["v"] = 10
    assert r.maybe_refresh() is False         # throttled
    assert d.n == 1
    t["v"] = 31
    assert r.maybe_refresh() is True
    t["v"] = 62
    assert r.maybe_refresh() is False         # exception swallowed
