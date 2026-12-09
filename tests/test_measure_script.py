"""scripts/measure_agent_thresholds.py prints aggregates only."""

from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from nids.config import Config
from nids.models import train_models
from nids.parser import LogEntry
from nids.store import Store

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "measure_agent_thresholds.py"
_T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
SECRETS = ("/secret-page-alpha", "/hidden/beta.aspx", "198.51.100.77", "203.0.113.99",
           "SuperSecretAgent/9.9")


def _load():
    spec = importlib.util.spec_from_file_location("measure_agent_thresholds", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _entries():
    out = []
    for i in range(60):
        ip = "198.51.100.77" if i % 2 else "203.0.113.99"
        path = ["/secret-page-alpha", "/hidden/beta.aspx", "/App/Home.aspx"][i % 3]
        out.append(LogEntry(ip=ip, ts=_T0 + timedelta(seconds=i * 20), method="GET",
                            path=path, query="", protocol="HTTP/1.1", status=200,
                            bytes=100, referer="-", user_agent="SuperSecretAgent/9.9",
                            raw=""))
    return out


def _log(entries, path: Path) -> Path:
    path.write_text("".join(
        f'{e.ip} - - [{e.ts.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {e.path} HTTP/1.1" '
        f'200 100 "-" "{e.user_agent}"\n' for e in entries))
    return path


def _cfg(tmp_path):
    return Config(data_dir=tmp_path, db_path=tmp_path / "nids.db",
                  model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
                  blocklist_path=tmp_path / "nginx" / "b.conf",
                  geoip_db_path=tmp_path / "none.mmdb")


def test_prints_aggregates_only(tmp_path, capsys):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    entries = _entries()
    train_models(entries, cfg, store)
    store.conn.close()
    log = _log(entries, tmp_path / "ref.log")

    rc = _load().main(["--logs", str(log), "--model-db", str(cfg.db_path)])
    out = capsys.readouterr().out

    assert rc == 0
    for heading in ("iso_score percentiles", "NIDS_AGENT_ISO_CUT", "NIDS_AGENT_MIN_CLUSTER",
                    "2xx paths", "p50", "p99"):
        assert heading in out
    for secret in SECRETS + (str(tmp_path),):
        assert secret not in out


def test_no_model_exits_2(tmp_path, capsys):
    cfg = _cfg(tmp_path)
    Store(cfg).conn.close()
    log = _log(_entries(), tmp_path / "ref.log")
    rc = _load().main(["--logs", str(log), "--model-db", str(cfg.db_path)])
    assert rc == 2
    assert "no trained model" in capsys.readouterr().err.lower()


def test_unreadable_log_exits_2_without_path(tmp_path, capsys, monkeypatch):
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    train_models(_entries(), cfg, store)
    store.conn.close()
    log = _log(_entries(), tmp_path / "ref-secret-name.log")
    mod = _load()

    def boom(path):
        raise PermissionError(13, "denied", path)

    monkeypatch.setattr(mod, "parse_file", boom)
    rc = mod.main(["--logs", str(log), "--model-db", str(cfg.db_path)])
    err = capsys.readouterr().err
    assert rc == 2 and "unreadable" in err and "ref-secret-name" not in err
