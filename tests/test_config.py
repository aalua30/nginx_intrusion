"""Tests for allowlist matching (exact IPs and CIDR network segments)."""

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
