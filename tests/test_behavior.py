"""Tests for the behavioral sequence model (Markov surprise + IsolationForest)."""

from datetime import datetime, timedelta, timezone

from nids.behavior import PageMarkov, train_behavior
from nids.config import Config
from nids.geoip import GeoIP
from nids.parser import LogEntry

_T0 = datetime(2026, 7, 13, 16, 0, 0, tzinfo=timezone.utc)


def _entry(ip, path, offset_s, status=200):
    return LogEntry(
        ip=ip, ts=_T0 + timedelta(seconds=offset_s), method="GET", path=path,
        query="", protocol="HTTP/1.1", status=status, bytes=100,
        referer="-", user_agent="Mozilla/5.0", raw="",
    )


# --------------------------------------------------------------- PageMarkov
def test_markov_surprise_higher_for_unseen_sequence():
    m = PageMarkov()
    # Train on a repeated normal navigation: login -> home -> report.
    normal = [["/acceso", "/home", "/report"] for _ in range(20)]
    m.fit(normal)

    seen = m.session_surprise(["/acceso", "/home", "/report"])
    unseen = m.session_surprise(["/report", "/acceso", "/xyz"])
    assert unseen > seen


def test_markov_reports_unseen_transition_fraction():
    m = PageMarkov()
    m.fit([["/a", "/b", "/c"] for _ in range(10)])
    assert m.frac_unseen_transitions(["/a", "/b"]) == 0.0
    assert m.frac_unseen_transitions(["/x", "/y"]) == 1.0


# -------------------------------------------------------------- BehaviorModel
def _normal_and_flood():
    entries = []
    # 15 normal users: login -> a couple of pages, spread over time.
    for i in range(15):
        ip = f"10.0.0.{i}"
        base = i * 4000  # far apart -> separate sessions
        entries += [
            _entry(ip, "/Req2026/Acceso.aspx", base),
            _entry(ip, "/Req2026/Home.aspx", base + 20),
            _entry(ip, "/Req2026/Poliza.aspx", base + 40),
        ]
    # One bot hammering a single page, no login, fast.
    flood_ip = "45.33.32.156"
    for j in range(40):
        entries.append(_entry(flood_ip, "/Req2026/Poliza.aspx", 200000 + j, status=404))
    return entries, flood_ip


def test_flood_session_scores_more_anomalous_than_normal():
    cfg = Config(geoip_db_path="none.mmdb", session_gap_seconds=1800)
    entries, flood_ip = _normal_and_flood()
    model, metrics = train_behavior(entries, cfg)

    geo = GeoIP(cfg)
    # Score a normal session vs the flood session.
    from nids.sessions import sessionize, session_features
    sessions = sessionize(entries, cfg.session_gap_seconds)
    normal_sess = next(s for s in sessions if s[0].ip == "10.0.0.0")
    flood_sess = next(s for s in sessions if s[0].ip == flood_ip)

    normal_score, _ = model.score_session(
        session_features(normal_sess, geo, cfg.home_country)
    )
    flood_score, flood_reason = model.score_session(
        session_features(flood_sess, geo, cfg.home_country)
    )
    assert flood_score > normal_score
    assert flood_reason  # a non-empty explanation
    assert metrics["n_sessions"] == len(sessions)
