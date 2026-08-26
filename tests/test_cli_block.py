"""The `block --cidr` CLI verb."""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path

import pytest


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """Import nids.py against an isolated data directory."""
    for var, value in {
        "NIDS_DATA_DIR": tmp_path,
        "NIDS_DB_PATH": tmp_path / "nids.db",
        "NIDS_MODEL_DIR": tmp_path / "models",
        "NIDS_CHROMA_DIR": tmp_path / "chroma",
        "NIDS_BLOCKLIST_PATH": tmp_path / "nginx" / "blocklist.conf",
        "NIDS_GEOIP_DB": tmp_path / "none.mmdb",
        "NIDS_NGINX_BIN": "no-such-nginx-binary",
    }.items():
        monkeypatch.setenv(var, str(value))

    import nids.config as config_module

    # Reload so the module-level CONFIG singleton picks up the env above, then
    # load nids.py fresh so it binds to that new CONFIG.
    importlib.reload(config_module)
    spec = importlib.util.spec_from_file_location(
        "nids_cli", Path(__file__).resolve().parent.parent / "nids.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["nids_cli"] = module
    spec.loader.exec_module(module)
    yield module, tmp_path / "nginx" / "blocklist.conf"
    importlib.reload(config_module)


def test_block_cidr_writes_a_deny_rule(cli):
    module, blocklist = cli
    assert module.main(["block", "--cidr", "68.155.0.0/16", "--reason", "php scan"]) == 0
    assert "deny 68.155.0.0/16;" in blocklist.read_text(encoding="utf-8")


def test_block_cidr_records_the_reason(cli):
    module, blocklist = cli
    module.main(["block", "--cidr", "68.155.0.0/16", "--reason", "php scan 2026-08-16"])
    assert "php scan 2026-08-16" in blocklist.read_text(encoding="utf-8")


def test_block_cidr_refuses_an_unsafe_range_with_a_nonzero_exit(cli, capsys):
    module, blocklist = cli
    assert module.main(["block", "--cidr", "0.0.0.0/0", "--reason", "oops"]) == 1
    err = capsys.readouterr().err
    assert "floor" in err.lower() or "refus" in err.lower()
    assert not blocklist.exists()


def test_block_cidr_refuses_an_internal_range(cli):
    module, _ = cli
    assert module.main(["block", "--cidr", "10.10.0.0/16", "--reason", "oops"]) == 1


def test_a_blocked_range_can_be_unblocked_by_the_same_string(cli, capsys):
    module, blocklist = cli
    module.main(["block", "--cidr", "68.155.0.0/16", "--reason", "php scan"])
    assert module.main(["unblock", "--ip", "68.155.0.0/16"]) == 0
    assert "deny 68.155.0.0/16;" not in blocklist.read_text(encoding="utf-8")
