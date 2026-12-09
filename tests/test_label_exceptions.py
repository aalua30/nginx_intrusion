"""Label exceptions at train time, and auto_label's benign_mask."""
from __future__ import annotations

from datetime import datetime, timedelta

import numpy as np
import pytest

from nids.config import Config
from nids.features import build_features
from nids.labeler import auto_label
from nids.models import train_models
from nids.parser import LogEntry
from nids.store import Store

T0 = datetime(2026, 12, 5, 10, 0, 0)


def _e(i, ip, path, status, ua):
    return LogEntry(ip=ip, ts=T0 + timedelta(seconds=i * 30), method="GET", path=path,
                    query="", protocol="HTTP/1.1", status=status, bytes=100,
                    referer="-", user_agent=ua, raw="")


def _traffic():
    pages = ["/", "/about", "/contact", "/news", "/index.html"]
    out = [_e(i, f"10.1.{i % 30}.{i % 7 + 1}", pages[i % 5], 200, "Mozilla/5.0")
           for i in range(240)]
    out += [_e(300 + i, "192.0.2.50", "/monitor/ping", 404, "") for i in range(12)]
    return out


@pytest.fixture
def cfg(tmp_path):
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db", model_dir=tmp_path / "models",
        chroma_dir=tmp_path / "chroma", blocklist_path=tmp_path / "nginx" / "b.conf",
        geoip_db_path=tmp_path / "none.mmdb", site_extensions=("html",))


@pytest.fixture
def store(cfg):
    s = Store(cfg)
    yield s
    s.close()


def _poller_scores(models, entries, cfg):
    X = build_features(entries, site_extensions=models.site_extensions)
    idx = [i for i, e in enumerate(entries) if e.ip == "192.0.2.50"]
    return models.rf_scores(X.iloc[idx])


def test_label_exception_relabels_at_train(cfg, store):
    entries = _traffic()
    models, metrics = train_models(entries, cfg, store)
    assert "label_exceptions" not in metrics or metrics["label_exceptions"]["rules"] == 0
    assert (_poller_scores(models, entries, cfg) >= 0.5).all()

    store.add_label_exception("path", r"^/monitor/ping$", 1)
    store.add_label_exception("path", "(unclosed", 2)  # broken: skipped, not fatal
    models, metrics = train_models(entries, cfg, store)
    assert metrics["label_exceptions"] == {"rules": 2, "rows_relabelled": 12}
    assert (_poller_scores(models, entries, cfg) < 0.5).all()


def test_auto_label_unchanged_without_mask(cfg):
    X = build_features(_traffic(), site_extensions=("html",))
    base = auto_label(X)
    assert base.sum() >= 12
    assert (auto_label(X, benign_mask=None) == base).all()
    mask = np.zeros(len(X), dtype=bool)
    assert (auto_label(X, benign_mask=mask) == base).all()
    mask[-12:] = True
    masked = auto_label(X, benign_mask=mask)
    assert masked[-12:].sum() == 0 and (masked[:-12] == base[:-12]).all()
