"""Subnet arithmetic and the safety guards for CIDR blocking.

Blocking a single IP does not stop an attacker who rotates addresses: the
16 Aug 2026 PHP scan arrived from two hosts inside ``68.155.0.0/16``, eleven
hours apart, and blocking the first did nothing about the second.

Escalating to a subnet is powerful in exactly the way that makes it dangerous.
One mistaken rule takes the site offline for everyone in the range -- and the
widest ranges are the easiest to produce by accident (``0.0.0.0/0`` is one
mistyped prefix away). So every path that can emit a ``deny <network>;`` runs
through :func:`why_unsafe` first, and it refuses by default rather than
trusting the caller.

Pure functions only: no I/O, no database, no config mutation, so the guards can
be exercised exhaustively in tests.
"""

from __future__ import annotations

import ipaddress
from typing import Optional, Union

from .config import CONFIG, Config

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def parse_network(value: str) -> Optional[Network]:
    """Parse a CIDR string (or a bare address) into a network.

    A bare address becomes a host route (``/32`` or ``/128``). Host bits are
    tolerated and normalised, so ``68.155.146.130/24`` yields
    ``68.155.146.0/24`` rather than raising. Returns None on anything
    unparseable -- callers report that as a user error, never a crash.
    """
    text = (value or "").strip()
    if not text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def containing_network(ip: str, config: Config | None = None) -> Optional[Network]:
    """The subnet ``ip`` belongs to at the configured escalation prefix.

    Returns None for an unparseable address rather than raising, so a garbled
    log line can never break the blocking path.
    """
    config = config or CONFIG
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    prefix = (
        config.block_cidr_prefix if addr.version == 4 else config.block_cidr_prefix6
    )
    try:
        return ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    except ValueError:
        return None


def why_unsafe(network: Network, config: Config | None = None) -> Optional[str]:
    """Return why ``network`` must not be blocked, or None when it is safe.

    Returning a *reason* rather than a bool keeps the refusal explainable: the
    CLI prints it, so an operator whose block was rejected learns which guard
    stopped it instead of watching the command silently do nothing.

    Four guards, each protecting against a failure worse than the attack:

    1. **Prefix floor** -- anything wider than ``cidr_min_prefix`` is refused,
       which is what stands between a mistyped argument and ``deny 0.0.0.0/0``.
    2. **Non-routable ranges** -- private, loopback, link-local, multicast and
       reserved space. A /16 over ``10.10.0.0`` denies this site's entire
       internal user base, and 98% of its traffic is RFC1918.
    3. **Allowlist containment** -- never block a range holding an IP the
       operator explicitly trusts.
    4. **Allowlist overlap** -- the allowlist entry may be *narrower* than the
       proposed block, so containment alone is not enough.
    """
    config = config or CONFIG

    if network.prefixlen < config.cidr_min_prefix:
        return (
            f"/{network.prefixlen} is wider than the configured floor of "
            f"/{config.cidr_min_prefix} (NIDS_CIDR_MIN_PREFIX)"
        )

    # Check the network's own address rather than every host in it: a /16 holds
    # 65,536 addresses and these properties are constant across a block.
    addr = network.network_address
    for label, flagged in (
        ("private", addr.is_private),
        ("loopback", addr.is_loopback),
        ("link-local", addr.is_link_local),
        ("multicast", addr.is_multicast),
        ("reserved", addr.is_reserved),
        ("unspecified", addr.is_unspecified),
    ):
        if flagged:
            return f"{network} is a {label} range and must never be blocked"

    for entry in config.allowlist:
        allowed = parse_network(entry)
        if allowed is None or allowed.version != network.version:
            continue
        if network.overlaps(allowed):
            return f"{network} overlaps the allowlisted entry {entry}"

    return None


def is_network(value: str) -> bool:
    """True when a blocklist key names a range rather than a single host."""
    return "/" in (value or "")


def blocklist_key(network: Network) -> str:
    """How a network is stored in the blocklist (and written as a deny rule).

    A full-length prefix is stored as the bare address: ``9.9.9.9`` rather than
    ``9.9.9.9/32``. Both are equivalent to nginx, but the blocklist is keyed on
    this string, so keeping two spellings would let a single host occupy two
    rows -- one from an automatic block, one from a manual ``--cidr 9.9.9.9`` --
    and emit two deny rules for the same address.
    """
    host_prefix = network.max_prefixlen
    if network.prefixlen == host_prefix:
        return str(network.network_address)
    return str(network)
