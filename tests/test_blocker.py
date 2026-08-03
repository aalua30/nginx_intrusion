"""Tests for the nginx blocker."""

import subprocess
import sys
import time
from pathlib import Path

from nids.blocker import Blocker
from nids.config import Config
from nids.store import Store


def _setup(tmp_path: Path) -> tuple[Blocker, Store, Config]:
    cfg = Config(
        data_dir=tmp_path,
        db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models",
        chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        nginx_bin="definitely-not-a-real-binary-xyz",  # forces log-only reload
        allowlist=("127.0.0.1",),
        block_ttl_seconds=0,
    )
    store = Store(cfg)
    return Blocker(store, cfg), store, cfg


def test_block_writes_valid_deny_line(tmp_path):
    blocker, store, cfg = _setup(tmp_path)
    changed = blocker.block("203.0.113.7", reason="rf")
    assert changed is True
    content = cfg.blocklist_path.read_text()
    assert "deny 203.0.113.7;" in content
    assert [b["ip"] for b in store.active_blocks()] == ["203.0.113.7"]


def test_allowlisted_ip_never_blocked(tmp_path):
    blocker, store, cfg = _setup(tmp_path)
    changed = blocker.block("127.0.0.1", reason="rf")
    assert changed is False
    assert store.active_blocks() == []


def test_reload_without_nginx_is_safe(tmp_path):
    blocker, store, cfg = _setup(tmp_path)
    # Missing binary must not raise; returns False (logged, not executed).
    ran = blocker.reload()
    assert ran is False


def test_unblock_rewrites_file(tmp_path):
    blocker, store, cfg = _setup(tmp_path)
    blocker.block("203.0.113.7", reason="rf")
    blocker.block("198.51.100.9", reason="iso")
    assert blocker.unblock("203.0.113.7") is True
    content = cfg.blocklist_path.read_text()
    assert "203.0.113.7" not in content
    assert "deny 198.51.100.9;" in content


def test_reload_prefixes_commands_with_sudo_when_enabled(tmp_path, monkeypatch):
    cfg = Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db", model_dir=tmp_path / "models",
        chroma_dir=tmp_path / "chroma", blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        nginx_bin=sys.executable,  # a real binary so reload() doesn't short-circuit
        use_sudo=True,
    )
    store = Store(cfg)
    blocker = Blocker(store, cfg)

    seen_cmds = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("nids.blocker.subprocess.run", fake_run)
    assert blocker.reload() is True
    assert seen_cmds[0][0] == "sudo" and seen_cmds[0][1:] == cfg.validate_cmd.split()
    assert seen_cmds[1][0] == "sudo" and seen_cmds[1][1:] == cfg.reload_cmd.split()


def test_reload_omits_sudo_when_disabled(tmp_path, monkeypatch):
    cfg = Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db", model_dir=tmp_path / "models",
        chroma_dir=tmp_path / "chroma", blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        nginx_bin=sys.executable, use_sudo=False,
    )
    store = Store(cfg)
    blocker = Blocker(store, cfg)

    seen_cmds = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("nids.blocker.subprocess.run", fake_run)
    assert blocker.reload() is True
    assert seen_cmds[0][0] != "sudo"
    assert seen_cmds[1][0] != "sudo"


def test_expired_blocks_are_swept(tmp_path):
    blocker, store, cfg = _setup(tmp_path)
    store.upsert_block("203.0.113.7", reason="rate", expires_at=time.time() - 1)
    blocker.write_file()
    swept = blocker.sweep()
    assert swept == ["203.0.113.7"]
    assert "203.0.113.7" not in cfg.blocklist_path.read_text()
