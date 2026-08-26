"""Tests for allowlist matching (exact IPs and CIDR network segments) and for
the recon/DBSCAN tunables."""

import importlib

from nids.config import Config


def test_exact_ip_allowlisted():
    cfg = Config(allowlist=("127.0.0.1", "::1"))
    assert cfg.is_allowlisted("127.0.0.1")
    assert cfg.is_allowlisted("::1")
    assert not cfg.is_allowlisted("8.8.8.8")


def test_cidr_segment_allowlisted():
    cfg = Config(allowlist=("127.0.0.1", "10.10.0.0/16", "192.168.4.0/24"))
    assert cfg.is_allowlisted("10.10.3.25")
    assert cfg.is_allowlisted("10.10.255.1")
    assert cfg.is_allowlisted("192.168.4.250")
    assert not cfg.is_allowlisted("192.168.5.1")
    assert not cfg.is_allowlisted("10.11.0.1")


def test_ipv6_cidr():
    cfg = Config(allowlist=("fd00::/8",))
    assert cfg.is_allowlisted("fd12::1")
    assert not cfg.is_allowlisted("2001:db8::1")


def test_bad_entry_does_not_break_matching():
    cfg = Config(allowlist=("not-an-ip", "10.10.0.0/16"))
    assert cfg.is_allowlisted("10.10.1.1")
    assert not cfg.is_allowlisted("8.8.8.8")


# --- recon window / foreign-extension / DBSCAN tunables --------------------


def test_recon_window_defaults_to_one_hour():
    """The 10s rate window cannot express "119 distinct 404 paths from one IP";
    the recon window is the long horizon where scanning is unmistakable."""
    cfg = Config()
    assert cfg.recon_window_seconds == 3600
    assert cfg.recon_min_paths == 30


def test_site_extensions_default_to_empty_meaning_learn_at_train_time():
    """Empty is the signal to learn the set from the site's own 2xx traffic.
    A hardcoded default would mass-false-positive on a genuine PHP site."""
    assert Config().site_extensions == ()


def test_site_extensions_parsed_from_env(monkeypatch):
    monkeypatch.setenv("NIDS_SITE_EXTENSIONS", "aspx, AXD ,png,")
    import nids.config as config_module

    importlib.reload(config_module)
    try:
        assert config_module.Config().site_extensions == ("aspx", "axd", "png")
    finally:
        monkeypatch.delenv("NIDS_SITE_EXTENSIONS", raising=False)
        importlib.reload(config_module)


def test_cidr_escalation_defaults():
    cfg = Config()
    assert cfg.cidr_escalation is True
    assert cfg.block_cidr_prefix == 24
    assert cfg.block_cidr_prefix6 == 64
    assert cfg.cidr_min_ips == 2


def test_cidr_min_prefix_floor_guards_against_a_typo():
    """A shorter prefix than this is refused outright, so a mistyped config can
    never produce `deny 0.0.0.0/0`."""
    assert Config().cidr_min_prefix == 16


def test_dbscan_defaults_auto_tune_eps():
    """eps=0 means "derive it from the data" via the k-distance heuristic."""
    cfg = Config()
    assert cfg.dbscan_eps == 0.0
    assert cfg.dbscan_min_samples == 5
    assert cfg.dbscan_eps_percentile == 95.0
