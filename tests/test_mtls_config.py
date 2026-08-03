"""Tests for mtls/config.py's env-var conventions."""

import os

from mtls.config import Config


def test_defaults_are_sane():
    cfg = Config()
    assert cfg.db_port == 3306
    assert cfg.ocsp_port == 8888
    assert cfg.ocsp_cache_ttl == 0.0
    assert cfg.use_sudo is False


def test_use_sudo_reads_the_bare_shared_env_var(monkeypatch):
    monkeypatch.setenv("USE_SUDO", "true")
    assert Config().use_sudo is True
    monkeypatch.setenv("USE_SUDO", "false")
    assert Config().use_sudo is False


def test_mtls_prefixed_env_vars_override_defaults(monkeypatch):
    monkeypatch.setenv("MTLS_DB_HOST", "10.0.0.5")
    monkeypatch.setenv("MTLS_OCSP_PORT", "9999")
    cfg = Config()
    assert cfg.db_host == "10.0.0.5"
    assert cfg.ocsp_port == 9999
