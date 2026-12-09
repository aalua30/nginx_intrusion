"""Operator commands for the learned-rule lifecycle."""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path

import pytest

from nids.store import Store


@pytest.fixture
def cli(tmp_path, monkeypatch):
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

    importlib.reload(config_module)
    spec = importlib.util.spec_from_file_location(
        "nids_cli", Path(__file__).resolve().parent.parent / "nids.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["nids_cli"] = module
    spec.loader.exec_module(module)
    yield module, config_module.CONFIG
    importlib.reload(config_module)


def _rule(store, pattern=r"union\s+select"):
    return store.add_learned_rule(
        "query", pattern, "sqli probe", "because", [1, 2], "proposed",
        {"gates": {"reference": "pass"}}, "k")


def test_rule_cli_full_lifecycle(cli, capsys):
    module, config = cli
    store = Store(config)
    rid = _rule(store)

    assert module.main(["rule", "list"]) == 0
    assert "sqli probe" in capsys.readouterr().out

    assert module.main(["rule", "show", str(rid)]) == 0
    shown = capsys.readouterr().out
    assert "union" in shown and "reference" in shown  # decoded check_report

    assert module.main(["rule", "approve", str(rid), "--note", "ok"]) == 0
    assert store.learned_rules(["shadow"])[0]["id"] == rid
    assert module.main(["rule", "list", "--status", "shadow"]) == 0
    assert "sqli probe" in capsys.readouterr().out

    assert module.main(["rule", "promote", str(rid), "--yes"]) == 0
    assert store.learned_rules(["enforced"])[0]["id"] == rid

    assert module.main(["rule", "retire", str(rid)]) == 0
    assert store.learned_rules(["retired"])[0]["id"] == rid


def test_reject_calls_memory_hook(cli, monkeypatch):
    module, config = cli
    store = Store(config)
    rid = _rule(store)
    import nids.cli_agent as ca
    seen = []
    monkeypatch.setattr(ca, "_remember_rejection", lambda row, store: seen.append(row["id"]))
    assert module.main(["rule", "reject", str(rid)]) == 0
    assert seen == [rid]
    assert store.learned_rules(["rejected"])


def test_promote_from_proposed_refused(cli, capsys):
    module, config = cli
    store = Store(config)
    rid = _rule(store)
    assert module.main(["rule", "promote", str(rid), "--yes"]) == 1
    err = capsys.readouterr()
    assert "proposed" in err.err + err.out
    assert store.learned_rules(["proposed"])


def test_approve_from_wrong_state_names_state(cli, capsys):
    module, config = cli
    store = Store(config)
    rid = _rule(store)
    store.set_rule_status(rid, "rejected")
    assert module.main(["rule", "approve", str(rid)]) == 1
    out = capsys.readouterr()
    assert "rejected" in out.err + out.out


def test_show_unknown_id(cli, capsys):
    module, _ = cli
    assert module.main(["rule", "show", "99"]) == 1
    assert "99" in capsys.readouterr().err


def test_promote_prints_fp_warning(cli, capsys):
    module, config = cli
    store = Store(config)
    rid = _rule(store)
    store.set_rule_status(rid, "shadow")
    case = store.open_case("203.0.113.9", "t")
    store.set_verdict(case, "fp", "legit")
    store.add_detection(None, "203.0.113.9", "2026-12-01T00:00:00", 0, 0, 0, 0, "",
                        "none", shadow_rules=str(rid))
    assert module.main(["rule", "promote", str(rid), "--yes"]) == 0
    out = capsys.readouterr().out
    assert "WARNING: matched 1 IP(s) with a false-positive verdict" in out


def test_promote_asks_and_declines(cli, monkeypatch, capsys):
    module, config = cli
    store = Store(config)
    rid = _rule(store)
    store.set_rule_status(rid, "shadow")
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert module.main(["rule", "promote", str(rid)]) == 1
    assert store.learned_rules(["shadow"])


ESC = "\x1b[31m"


def test_model_strings_escaped_on_terminal(cli, capsys):
    """Model-authored text must not reach the terminal as control sequences."""
    module, config = cli
    store = Store(config)
    try:
        rid = store.add_learned_rule("path", "evil" + ESC, "desc" + ESC + "‮", "why" + ESC,
                                     [1], "proposed", {"reasons": ["r" + ESC]}, "k")
        cid = store.open_case("10.0.0.1", "block")
        store.set_case_report(cid, "not json" + ESC, "error", "boom" + ESC)
        pid = store.add_proposal("allowlist", {"env_line": "NIDS_ALLOWLIST=1.2.3.4" + ESC}, cid)
        for argv in (["rule", "list"], ["rule", "show", str(rid)], ["case", "show", str(cid)],
                     ["case", "list"], ["proposal", "list"], ["proposal", "show", str(pid)]):
            assert module.main(argv) == 0, argv
            out = capsys.readouterr().out
            assert "\x1b" not in out and "‮" not in out, argv
        assert module.main(["rule", "list"]) == 0
        assert "evil" + chr(92) + "x1b[31m" in capsys.readouterr().out
    finally:
        store.close()


def test_promote_escapes_model_strings(cli, capsys):
    module, config = cli
    store = Store(config)
    try:
        rid = store.add_learned_rule("path", "evil" + ESC, "d", "r", [1], "proposed", {}, "k")
        store.set_rule_status(rid, "shadow")
        assert module.main(["rule", "promote", str(rid), "--yes"]) == 0
        out = capsys.readouterr()
        assert "\x1b" not in out.out + out.err
        assert "evil" + chr(92) + "x1b[31m" in out.out
    finally:
        store.close()
