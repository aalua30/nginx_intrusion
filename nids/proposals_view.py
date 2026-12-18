"""Helpers to read and summarise proposal rows and rebuild their env lines
(shared by the feedback agent, the CLI and report; no agent imports)."""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import unicodedata

log = logging.getLogger(__name__)


def case_type(value) -> str:
    """One spelling per case type: 'Vulnerability Scanning' == 'vulnerability_scanning'."""
    text = str(value).strip().lower()
    return re.sub(r"[\s-]+", "_", text) or "-"


def proposal_payload(row) -> dict:
    try:
        payload = json.loads(row["payload_json"])
    except (TypeError, ValueError):
        payload = {}
    return payload if isinstance(payload, dict) else {}


def proposal_summary(row) -> str:
    p = proposal_payload(row)
    if "env_line" in p:
        return str(p["env_line"])
    if row["kind"] == "label_exception":
        return f"{p.get('field', '?')}: {p.get('pattern', '?')}"
    if row["kind"] == "retire_rule":
        return f"retire rule {p.get('rule_id', '?')}"
    return json.dumps(p)


# ----------------------------------------------------- env lines for accept
# The env line is rebuilt from the CURRENT configuration when a proposal is
# accepted, so accepting two pending proposals in turn keeps both additions.
def _nets(entries) -> list:
    out = []
    for e in entries:
        try:
            out.append(ipaddress.ip_network(str(e).strip(), strict=False))
        except ValueError:
            continue
    return out


def allowlist_env_line(current, added) -> tuple[str, list[str]]:
    """(``NIDS_ALLOWLIST=...`` line, entries it adds). Entries already covered
    by the current allowlist (or by an earlier added entry) are left out."""
    seen = _nets(current)
    adds: list[str] = []
    for entry in added:
        entry = str(entry).strip()
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if any(e.version == net.version and net.subnet_of(e) for e in seen):
            continue
        adds.append(entry)
        seen.append(net)
    return "NIDS_ALLOWLIST=" + ",".join([*current, *adds]), adds


def site_extensions_env_line(base, added) -> tuple[str, list[str]]:
    """(``NIDS_SITE_EXTENSIONS=...`` line, extensions it adds) over ``base``."""
    merged: list[str] = []
    for x in [*base, *added]:
        if x not in merged:
            merged.append(x)
    adds = merged[len(dict.fromkeys(base)):]
    return "NIDS_SITE_EXTENSIONS=" + ",".join(merged), adds


def current_site_extensions(store, config) -> list[str]:
    """The site extensions in force: configured, else the trained bundle's."""
    if config.site_extensions:
        return list(config.site_extensions)
    try:
        from nids.models import load_models

        models = load_models(store, config)
    except Exception as exc:  # noqa: BLE001 - no bundle is fine, just no learned set
        log.warning("could not load model bundle for site extensions: %s", exc)
        return []
    return list(getattr(models, "site_extensions", ()) or ())


# ------------------------------------------------------- terminal output
def safe_text(value) -> str:
    """``str(value)`` with control and format characters escaped, so a
    model-authored string cannot drive the operator's terminal (ANSI escape
    sequences, bidi overrides, carriage returns)."""
    out = []
    for ch in str(value):
        o = ord(ch)
        if o < 0x20 or o == 0x7F or unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            out.append(r"\x%02x" % o if o <= 0xFF else
                       r"\u%04x" % o if o <= 0xFFFF else r"\U%08x" % o)
        else:
            out.append(ch)
    return "".join(out)


_UNSAFE_CATEGORIES = ("Cc", "Cf", "Co", "Cs", "Zl", "Zp")
