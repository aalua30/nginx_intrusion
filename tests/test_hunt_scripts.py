"""scripts/hunt_*.py count suspicious request shapes and print aggregates only."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
SECRETS = ("198.51.100.77", "203.0.113.99", "secret-admin", "SecretPage", "SuperSecretAgent")


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod  # dataclasses look their module up here
    spec.loader.exec_module(mod)
    return mod


def _line(path, status=200, ip="198.51.100.77", minute=0):
    return (f'{ip} - - [08/Dec/2026:10:{minute:02d}:00 -0600] "GET {path} HTTP/1.1" '
            f'{status} 100 "-" "SuperSecretAgent/9.9"\n')


def _write(tmp_path, name, lines):
    p = tmp_path / name
    p.write_text("".join(lines), encoding="utf-8")
    return p


def _assert_no_secrets(text):
    for s in SECRETS:
        assert s not in text


# ------------------------------------------------------ hunt_path_equivalence
def test_path_equivalence_counts_forms_by_status(tmp_path, capsys):
    mod = _load("hunt_path_equivalence")
    log = _write(tmp_path, "a.log", [
        _line("/secret-admin/SecretPage.aspx::$DATA", 200),
        _line("/SECRET~1/SecretPage.aspx", 404, ip="203.0.113.99"),
        _line("//secret-admin/SecretPage.aspx", 302),
        _line("/secret-admin/%252e/SecretPage.aspx", 404),
        _line("/secret-admin/SecretPage.aspx", 200),  # clean: not counted
    ])
    result = mod.hunt_file(log)
    assert result.parsed == 5
    assert result.hits["ads_data"]["200"] == 1
    assert result.hits["short_name_8.3"]["404"] == 1
    assert result.hits["double_slash"]["3xx"] == 1
    assert result.hits["raw_double_enc"]["404"] == 1
    assert sum(result.hits["ANY"].values()) == 4
    assert result.ips["ANY"] == 2

    assert mod.main([str(log)]) == 0
    out = capsys.readouterr().out
    assert "ads_data" in out and "a.log" in out
    _assert_no_secrets(out)


def test_path_equivalence_clean_log_reports_no_matches(tmp_path, capsys):
    mod = _load("hunt_path_equivalence")
    log = _write(tmp_path, "clean.log", [_line("/secret-admin/SecretPage.aspx")] * 3)
    assert mod.main([str(log)]) == 0
    assert "(no matches)" in capsys.readouterr().out


def test_path_equivalence_missing_log_exits_2(tmp_path, capsys):
    mod = _load("hunt_path_equivalence")
    assert mod.main([str(tmp_path / "secret-admin.log")]) == 2
    _assert_no_secrets(capsys.readouterr().err)


# ------------------------------------------------------ hunt_variant_spelling
def test_variant_spelling_counts_case_only_200_after_redirect(tmp_path, capsys):
    mod = _load("hunt_variant_spelling")
    log = _write(tmp_path, "b.log", [
        _line("/secret-admin/SecretPage.aspx", 302, minute=0),
        _line("/SECRET-ADMIN/SecretPage.aspx", 200, minute=1),   # variant -> counted
        _line("/secret-admin/SecretPage.aspx", 200, minute=2),   # same spelling -> not
        _line("/secret-admin/SecretPage.aspx", 200, ip="203.0.113.99", minute=3),  # other IP
    ])
    result = mod.scan(log)
    assert result.pairs == 1
    assert result.kinds == {"case_only": 1}
    assert len(result.ips) == 1 and len(result.paths) == 1

    assert mod.main([str(log)]) == 0
    out = capsys.readouterr().out
    assert "pairs=1" in out
    _assert_no_secrets(out)


def test_variant_spelling_other_differences_are_classified(tmp_path):
    mod = _load("hunt_variant_spelling")
    log = _write(tmp_path, "c.log", [
        _line("/secret-admin/SecretPage.aspx", 403, minute=0),
        _line("/secret-admin//SecretPage.aspx;x", 200, minute=1),
    ])
    assert mod.scan(log).kinds == {"other": 1}


def test_variant_spelling_baseline_comparison(tmp_path, capsys):
    mod = _load("hunt_variant_spelling")
    recent = _write(tmp_path, "recent.log", [
        _line("/secret-admin/SecretPage.aspx", 302, minute=0),
        _line("/Secret-Admin/SecretPage.aspx", 200, minute=1),
        _line("/secret-admin/Other.aspx", 302, minute=2),
        _line("/SECRET-ADMIN/Other.aspx", 200, minute=3),
    ])
    baseline = _write(tmp_path, "clean.log", [
        _line("/secret-admin/SecretPage.aspx", 200),  # served normally before
    ])
    assert mod.main([str(recent), "--baseline", str(baseline)]) == 0
    out = capsys.readouterr().out
    assert "distinct flagged paths: 2" in out
    assert "also flagged in baseline: 0" in out
    assert "served 200 in baseline: 1" in out
    assert "never served 200 in baseline: 1" in out
    _assert_no_secrets(out)


def test_variant_spelling_missing_log_exits_2(tmp_path):
    mod = _load("hunt_variant_spelling")
    assert mod.main([str(tmp_path / "nope.log")]) == 2


@pytest.mark.parametrize("name", ["hunt_path_equivalence", "hunt_variant_spelling"])
def test_scripts_document_counts_only(name):
    doc = _load(name).__doc__
    assert "never prints" in doc.lower()
