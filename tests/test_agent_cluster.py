"""Leftover selection and deterministic clustering (LLM-free)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from nids.agents.cluster import Cluster, cluster, leftovers
from nids.config import Config
from nids.parser import LogEntry
from nids.store import Store

T0 = datetime(2026, 12, 5, 10, 0, 0)


def _cfg(tmp_path: Path) -> Config:
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb",
    )


@pytest.fixture
def cfg(tmp_path):
    return _cfg(tmp_path)


@pytest.fixture
def store(cfg):
    return Store(cfg)


def _add(store, ip="10.0.0.1", path="/x", verdict=0, iso=0.0, dbscan=0.0,
         ts=T0, ua="curl/8.0", with_event=True):
    eid = None
    if with_event:
        eid = store.add_event(LogEntry(
            ip=ip, ts=ts, method="GET", path=path, query="", protocol="HTTP/1.1",
            status=404, bytes=0, referer="-", user_agent=ua, raw=""))
    return store.add_detection(eid, ip, ts.isoformat(), 0.0, iso, 0.0, verdict,
                               "r", "none", dbscan_score=dbscan)


def test_leftover_signals_each_selected(store, cfg):
    d_db = _add(store, ip="1.1.1.1", dbscan=1.0)
    d_iso = _add(store, ip="1.1.1.2", iso=cfg.agent_iso_cut)
    d_beh = _add(store, ip="1.1.1.3")
    store.upsert_session("1.1.1.3", T0.isoformat(), T0.isoformat(), 3, "/", 0,
                         "", 0.5, "x")
    d_tp = _add(store, ip="1.1.1.4")
    store.open_case("1.1.1.4", "t")
    store.set_verdict(store.list_cases()[0]["id"], "tp", "n")
    _add(store, ip="1.1.1.5", iso=0.1, dbscan=0.5)  # no signal
    rows = leftovers(store, cfg, 0)
    assert [r["id"] for r in rows] == [d_db, d_iso, d_beh, d_tp]
    r = rows[0]
    for col in ("id", "event_id", "ip", "ts", "verdict", "reason", "rf_score",
                "iso_score", "dbscan_score", "behavior_score", "method", "path",
                "query", "status", "user_agent", "referer"):
        assert col in r.keys()
    assert r["path"] == "/x" and r["user_agent"] == "curl/8.0"


def test_blocked_rows_excluded(store, cfg):
    _add(store, dbscan=2.0, verdict=1)
    assert leftovers(store, cfg, 0) == []


def test_tp_case_misses_included(store, cfg):
    d = _add(store, ip="9.9.9.9")
    assert leftovers(store, cfg, 0) == []
    store.open_case("9.9.9.9", "t")
    store.set_verdict(store.list_cases()[0]["id"], "fp", "n")
    assert leftovers(store, cfg, 0) == []
    store.set_verdict(store.list_cases()[0]["id"], "tp", "n")
    assert [r["id"] for r in leftovers(store, cfg, 0)] == [d]


def test_watermark_limit_and_null_event(store, cfg):
    a = _add(store, dbscan=1.0)
    b = _add(store, dbscan=1.0)
    _add(store, dbscan=1.0, with_event=False)
    c = _add(store, dbscan=1.0)
    assert [r["id"] for r in leftovers(store, cfg, a)] == [b, c]
    assert [r["id"] for r in leftovers(store, cfg, 0, limit=1)] == [a]


def test_session_window_bounds(store, cfg):
    inside = _add(store, ip="2.2.2.2", ts=datetime(2026, 12, 5, 10, 5, 0))
    _add(store, ip="2.2.2.2", ts=datetime(2026, 12, 5, 11, 0, 0))
    _add(store, ip="2.2.2.2", ts=datetime(2026, 12, 5, 9, 0, 0))
    store.upsert_session("2.2.2.2", "2026-12-05T10:00:00", "2026-12-05T10:10:00",
                         3, "/", 0, "", 0.9, "x")
    store.upsert_session("2.2.2.2", "2026-12-05T09:00:00", "2026-12-05T09:30:00",
                         3, "/", 0, "", 0.2, "low score")
    assert [r["id"] for r in leftovers(store, cfg, 0)] == [inside]


def _rows(store, cfg, specs):
    for ip, path in specs:
        _add(store, ip=ip, path=path, dbscan=1.0)
    return leftovers(store, cfg, 0)


def test_singleton_noise_dropped(store, cfg):
    rows = _rows(store, cfg, [("1.0.0.%d" % i, "/zz/probe%d.cgi" % i)
                              for i in range(5)]
                 + [("2.0.0.1", "/totally/different/thing")])
    out = cluster(rows, cfg)
    assert len(out) == 1
    assert all(r["path"] != "/totally/different/thing" for r in out[0].rows)


def test_single_ip_cluster_dropped(store, cfg):
    rows = _rows(store, cfg, [("1.0.0.1", "/zz/probe%d.cgi" % i) for i in range(8)])
    assert cluster(rows, cfg) == []


def test_similar_probes_grouped(store, cfg):
    rows = _rows(store, cfg, [("1.0.0.%d" % (i % 3), "/zz/probe%d.cgi" % i)
                              for i in range(6)])
    out = cluster(rows, cfg)
    assert len(out) == 1
    c = out[0]
    assert isinstance(c, Cluster)
    assert len(c.rows) == 6 and c.ips == {"1.0.0.0", "1.0.0.1", "1.0.0.2"}


def test_cluster_key_stable(store, cfg, tmp_path):
    specs = [("1.0.0.%d" % (i % 3), "/zz/probe%d.cgi" % i) for i in range(6)]
    k1 = cluster(_rows(store, cfg, specs), cfg)[0].key
    s2 = Store(_cfg(tmp_path / "other"))
    rows2 = _rows(s2, _cfg(tmp_path / "other"), list(reversed(specs)))
    k2 = cluster(rows2, cfg)[0].key
    assert k1 == k2 and len(k1) == 40


def test_sorted_by_size_desc(store, cfg):
    specs = [("1.0.0.%d" % (i % 2), "/aa/probe%d.cgi" % i) for i in range(5)]
    specs += [("3.0.0.%d" % (i % 2), "/wp-admin/setup-config%d.php" % i)
              for i in range(7)]
    out = cluster(_rows(store, cfg, specs), cfg)
    assert [len(c.rows) for c in out] == [7, 5]
