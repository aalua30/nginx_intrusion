"""Tests for the mTLS nginx snippet writer + reload flow.

Mirrors tests/test_blocker.py's patterns exactly, since mtls/nginx_deploy.py
deliberately duplicates that control flow (atomic write, validate-then-
reload, USE_SUDO prefix) rather than importing it.
"""

import subprocess
import sys
from pathlib import Path

from mtls import nginx_deploy
from mtls.config import Config


def _cfg(tmp_path: Path, **overrides) -> Config:
    base = dict(
        ca_dir=tmp_path / "ca", ca_key_path=tmp_path / "ca" / "root_ca.key.pem",
        ca_cert_path=tmp_path / "ca" / "root_ca.cert.pem",
        ocsp_key_path=tmp_path / "ca" / "ocsp.key.pem", ocsp_cert_path=tmp_path / "ca" / "ocsp.cert.pem",
        mtls_conf_path=tmp_path / "nginx" / "mtls.conf",
        nginx_bin="definitely-not-a-real-binary-xyz",
    )
    base.update(overrides)
    return Config(**base)


def test_write_file_is_atomic_and_contains_expected_directives(tmp_path):
    cfg = _cfg(tmp_path)
    path = nginx_deploy.write_file(cfg)
    content = path.read_text()
    assert "ssl_client_certificate" in content
    assert str(cfg.ca_cert_path) in content
    assert "ssl_verify_client optional;" in content
    assert "ssl_ocsp on;" in content
    assert cfg.ocsp_responder_url in content
    assert not path.with_suffix(path.suffix + ".tmp").exists()


def test_write_file_includes_example_per_location_enforcement_blocks(tmp_path):
    cfg = _cfg(tmp_path)
    path = nginx_deploy.write_file(cfg)
    content = path.read_text()
    assert "$ssl_client_verify" in content
    assert "$ssl_client_s_dn" in content
    assert "location " in content


def test_reload_without_nginx_is_safe(tmp_path):
    cfg = _cfg(tmp_path)
    nginx_deploy.write_file(cfg)
    assert nginx_deploy.reload(cfg) is False


def test_reload_prefixes_commands_with_sudo_when_enabled(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, nginx_bin=sys.executable, use_sudo=True)

    seen_cmds = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("mtls.nginx_deploy.subprocess.run", fake_run)
    assert nginx_deploy.reload(cfg) is True
    assert seen_cmds[0][0] == "sudo" and seen_cmds[0][1:] == cfg.validate_cmd.split()
    assert seen_cmds[1][0] == "sudo" and seen_cmds[1][1:] == cfg.reload_cmd.split()


def test_reload_omits_sudo_when_disabled(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, nginx_bin=sys.executable, use_sudo=False)

    seen_cmds = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("mtls.nginx_deploy.subprocess.run", fake_run)
    assert nginx_deploy.reload(cfg) is True
    assert seen_cmds[0][0] != "sudo"
    assert seen_cmds[1][0] != "sudo"
