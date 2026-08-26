"""Subnet computation and the guards that keep CIDR blocking from self-harm.

Blocking a range is how an IDS takes its own site offline. Every guard here
exists because the failure it prevents is worse than the scan it would stop:
one bad /16 over an internal range denies every user in the building.
"""

from __future__ import annotations

import ipaddress

import pytest

from nids.config import Config
from nids.netblock import containing_network, parse_network, why_unsafe


def _cfg(**kw) -> Config:
    kw.setdefault("allowlist", ("127.0.0.1", "::1"))
    return Config(**kw)


# --- containing_network ----------------------------------------------------


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("68.155.146.130", "68.155.146.0/24"),
        ("68.155.156.252", "68.155.156.0/24"),
        ("8.8.8.8", "8.8.8.0/24"),
    ],
)
def test_ipv4_containing_network(ip, expected):
    assert str(containing_network(ip, _cfg())) == expected


def test_prefix_is_configurable():
    """The 16 Aug scanners sat in different /24s; only a /16 covers both."""
    cfg = _cfg(block_cidr_prefix=16)
    assert str(containing_network("68.155.146.130", cfg)) == "68.155.0.0/16"
    assert str(containing_network("68.155.156.252", cfg)) == "68.155.0.0/16"


def test_ipv6_uses_its_own_prefix():
    net = containing_network("2001:db8::1", _cfg())
    assert str(net) == "2001:db8::/64"


def test_a_malformed_address_yields_no_network():
    assert containing_network("not-an-ip", _cfg()) is None


# --- why_unsafe: the guards ------------------------------------------------


def test_a_normal_public_subnet_is_safe():
    assert why_unsafe(ipaddress.ip_network("68.155.146.0/24"), _cfg()) is None


def test_private_ranges_are_never_blocked():
    """A /16 over 10.10.0.0 would deny this site's entire internal user base."""
    reason = why_unsafe(ipaddress.ip_network("10.10.0.0/16"), _cfg())
    assert reason is not None
    assert "private" in reason.lower()


@pytest.mark.parametrize(
    "cidr",
    ["192.168.0.0/16", "172.16.0.0/16", "127.0.0.0/24", "169.254.0.0/16", "fd00::/64"],
)
def test_every_non_routable_range_is_refused(cidr):
    assert why_unsafe(ipaddress.ip_network(cidr), _cfg()) is not None


def test_a_subnet_containing_an_allowlisted_ip_is_refused():
    # A genuinely public range: 203.0.113.0/24 is RFC 5737 documentation space,
    # which ipaddress already reports as private, so it would pass this test
    # via the wrong guard.
    cfg = _cfg(allowlist=("127.0.0.1", "68.155.146.5"))
    reason = why_unsafe(ipaddress.ip_network("68.155.146.0/24"), cfg)
    assert reason is not None
    assert "allowlist" in reason.lower()


def test_a_subnet_overlapping_an_allowlisted_cidr_is_refused():
    """The allowlist entry may be narrower than the block being considered."""
    cfg = _cfg(allowlist=("68.155.146.0/25",))
    assert why_unsafe(ipaddress.ip_network("68.155.146.0/24"), cfg) is not None


def test_a_prefix_wider_than_the_floor_is_refused():
    reason = why_unsafe(ipaddress.ip_network("68.0.0.0/8"), _cfg())
    assert reason is not None
    assert "/8" in reason or "prefix" in reason.lower()


def test_the_default_route_is_refused():
    """The catastrophic case: deny 0.0.0.0/0 takes the entire site offline."""
    assert why_unsafe(ipaddress.ip_network("0.0.0.0/0"), _cfg()) is not None


def test_the_floor_is_configurable_but_still_enforced():
    cfg = _cfg(cidr_min_prefix=8)
    assert why_unsafe(ipaddress.ip_network("68.0.0.0/8"), cfg) is None
    assert why_unsafe(ipaddress.ip_network("0.0.0.0/0"), cfg) is not None


# --- parse_network ---------------------------------------------------------


def test_parse_accepts_a_cidr_string():
    assert str(parse_network("68.155.0.0/16")) == "68.155.0.0/16"


def test_parse_normalises_a_non_canonical_network():
    """68.155.146.130/24 names the same network as 68.155.146.0/24."""
    assert str(parse_network("68.155.146.130/24")) == "68.155.146.0/24"


def test_parse_accepts_a_bare_address_as_a_host_route():
    assert str(parse_network("68.155.146.130")) == "68.155.146.130/32"


def test_parse_rejects_garbage():
    assert parse_network("not-a-network") is None
    assert parse_network("") is None
