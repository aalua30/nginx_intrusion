"""Escalating from per-IP blocks to a subnet block.

Blocking single addresses does not stop an attacker who rotates them. The
16 Aug 2026 PHP scan came from 68.155.146.130 and 68.155.156.252 -- same /16,
different /24s, eleven hours apart -- so blocking the first did nothing about
the second.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from nids.blocker import Blocker
from nids.config import Config
from nids.store import Store


def _cfg(tmp_path: Path, **kw) -> Config:
    kw.setdefault("allowlist", ("127.0.0.1", "::1"))
    kw.setdefault("nginx_bin", "no-such-nginx-binary")
    return Config(
        data_dir=tmp_path, db_path=tmp_path / "nids.db",
        model_dir=tmp_path / "models", chroma_dir=tmp_path / "chroma",
        blocklist_path=tmp_path / "nginx" / "blocklist.conf",
        geoip_db_path=tmp_path / "none.mmdb", **kw,
    )


def _blocker(tmp_path, **kw):
    cfg = _cfg(tmp_path, **kw)
    return Blocker(Store(cfg), cfg), cfg


def _denied(cfg) -> set[str]:
    """The set of targets actually written as nginx deny rules."""
    text = cfg.blocklist_path.read_text(encoding="utf-8")
    return {
        line.split()[1].rstrip(";")
        for line in text.splitlines()
        if line.startswith("deny ")
    }


# --- automatic escalation --------------------------------------------------


def test_one_blocked_ip_does_not_escalate(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block("68.155.146.130", reason="signature")
    assert _denied(cfg) == {"68.155.146.130"}


def test_two_blocked_ips_in_one_subnet_escalate(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.146.200", reason="signature")
    assert "68.155.146.0/24" in _denied(cfg)


def test_escalation_supersedes_the_member_ip_rules(tmp_path):
    """The subnet rule already covers them; leaving both is noise in the file."""
    blocker, cfg = _blocker(tmp_path)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.146.200", reason="signature")
    assert _denied(cfg) == {"68.155.146.0/24"}


def test_the_superseded_rows_record_why_they_went_away(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.146.200", reason="signature")
    rows = {r["ip"]: r for r in blocker.store.conn.execute("SELECT * FROM blocklist")}
    assert rows["68.155.146.130"]["active"] == 0
    assert "68.155.146.0/24" in rows["68.155.146.130"]["reason"]


def test_ips_in_different_subnets_do_not_escalate(tmp_path):
    """The real incident at the default /24: the two scanners are in different
    /24s, so neither neighbourhood reaches the threshold."""
    blocker, cfg = _blocker(tmp_path)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.156.252", reason="signature")
    assert _denied(cfg) == {"68.155.146.130", "68.155.156.252"}


def test_a_wider_prefix_catches_the_real_incident(tmp_path):
    """With /16 escalation the same two IPs do collapse into one rule."""
    blocker, cfg = _blocker(tmp_path, block_cidr_prefix=16)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.156.252", reason="signature")
    assert _denied(cfg) == {"68.155.0.0/16"}


def test_threshold_is_configurable(tmp_path):
    blocker, cfg = _blocker(tmp_path, cidr_min_ips=3)
    blocker.block("68.155.146.1", reason="signature")
    blocker.block("68.155.146.2", reason="signature")
    assert "68.155.146.0/24" not in _denied(cfg)
    blocker.block("68.155.146.3", reason="signature")
    assert _denied(cfg) == {"68.155.146.0/24"}


def test_escalation_can_be_disabled(tmp_path):
    blocker, cfg = _blocker(tmp_path, cidr_escalation=False)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.146.200", reason="signature")
    assert _denied(cfg) == {"68.155.146.130", "68.155.146.200"}


def test_batch_blocking_also_escalates(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block_many({"68.155.146.130": "signature", "68.155.146.200": "rf"})
    assert _denied(cfg) == {"68.155.146.0/24"}


# --- guards ----------------------------------------------------------------


def test_internal_ranges_never_escalate(tmp_path):
    """98% of this site's traffic is RFC1918; a /24 over it would deny real users."""
    blocker, cfg = _blocker(tmp_path, allowlist=("127.0.0.1",))
    blocker.block("10.10.3.25", reason="rf")
    blocker.block("10.10.3.99", reason="rf")
    assert _denied(cfg) == {"10.10.3.25", "10.10.3.99"}


def test_a_subnet_holding_an_allowlisted_ip_never_escalates(tmp_path):
    blocker, cfg = _blocker(tmp_path, allowlist=("127.0.0.1", "68.155.146.7"))
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.146.200", reason="signature")
    assert "68.155.146.0/24" not in _denied(cfg)


def test_allowlisted_ip_is_never_blocked_even_by_cidr_membership(tmp_path):
    """block() must honour CIDR allowlist entries, not just literal matches."""
    blocker, cfg = _blocker(tmp_path, allowlist=("10.10.0.0/16",))
    assert blocker.block("10.10.3.25", reason="rf") is False
    assert not cfg.blocklist_path.exists() or _denied(cfg) == set()


# --- manual blocks ---------------------------------------------------------


def test_manual_network_block(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    assert blocker.block_network("68.155.0.0/16", reason="php scan") is True
    assert _denied(cfg) == {"68.155.0.0/16"}


def test_manual_block_normalises_host_bits(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block_network("68.155.146.130/24", reason="php scan")
    assert _denied(cfg) == {"68.155.146.0/24"}


def test_manual_block_supersedes_covered_ip_rules(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block_network("68.155.0.0/16", reason="php scan")
    assert _denied(cfg) == {"68.155.0.0/16"}


def test_a_bare_address_blocks_that_host_without_a_prefix(tmp_path):
    """A single-host block must be stored the same way whichever path created it.

    `deny 9.9.9.9/32;` and `deny 9.9.9.9;` are equivalent to nginx, but they are
    different primary keys in the blocklist table -- so storing the /32 form
    would let one host occupy two rows and emit two rules.
    """
    blocker, cfg = _blocker(tmp_path)
    blocker.block_network("9.9.9.9", reason="manual")
    assert _denied(cfg) == {"9.9.9.9"}


def test_a_host_blocked_twice_by_either_path_stays_one_rule(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block("9.9.9.9", reason="signature")
    blocker.block_network("9.9.9.9", reason="manual")
    assert _denied(cfg) == {"9.9.9.9"}
    rows = list(blocker.store.conn.execute(
        "SELECT ip FROM blocklist WHERE active=1"
    ))
    assert len(rows) == 1


def test_an_explicit_full_length_prefix_is_also_stored_bare(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block_network("9.9.9.9/32", reason="manual")
    assert _denied(cfg) == {"9.9.9.9"}


@pytest.mark.parametrize(
    "cidr", ["0.0.0.0/0", "68.0.0.0/8", "10.10.0.0/16", "127.0.0.0/24", "garbage"]
)
def test_manual_block_refuses_unsafe_ranges(tmp_path, cidr):
    blocker, cfg = _blocker(tmp_path)
    assert blocker.block_network(cidr, reason="oops") is False
    assert not cfg.blocklist_path.exists() or _denied(cfg) == set()


def test_refusal_explains_itself(tmp_path):
    blocker, _ = _blocker(tmp_path)
    assert "floor" in (blocker.explain_network_block("0.0.0.0/0") or "").lower()


# --- unblocking ------------------------------------------------------------


def test_a_network_block_can_be_removed(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block_network("68.155.0.0/16", reason="php scan")
    assert blocker.unblock("68.155.0.0/16") is True
    assert _denied(cfg) == set()


def test_unblocking_an_escalated_subnet_uses_its_cidr(tmp_path):
    blocker, cfg = _blocker(tmp_path)
    blocker.block("68.155.146.130", reason="signature")
    blocker.block("68.155.146.200", reason="signature")
    assert blocker.unblock("68.155.146.0/24") is True
    assert _denied(cfg) == set()
