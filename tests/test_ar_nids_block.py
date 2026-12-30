"""The Wazuh active-response script integrations/wazuh/active-response/nids-block.

Run as Wazuh runs it: a separate process, the request on stdin. ``nids.py`` is
replaced by a stub that records its arguments and exits with a chosen code.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "integrations" / "wazuh" / "active-response" / "nids-block"

STUB = """import json, os, sys
with open(os.environ["STUB_OUT"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
sys.exit(int(os.environ.get("STUB_EXIT", "0")))
"""


@pytest.fixture
def ar(tmp_path):
    stub = tmp_path / "stub_nids.py"
    stub.write_text(STUB, encoding="utf-8")
    conf = tmp_path / "nids-block.conf"
    conf.write_text(
        "# test settings\n"
        f"python = {sys.executable}\n"
        f"nids_py = {stub}\n"
        f"log_file = {tmp_path / 'active-responses.log'}\n"
        "run_as =\n", encoding="utf-8")

    def run(command, extra_args=(), alert=None, reply="continue", stub_exit=0):
        msg = {"version": 1, "origin": {"name": "", "module": "wazuh-execd"},
               "command": command,
               "parameters": {"extra_args": list(extra_args), "alert": alert or {},
                              "program": "active-response/bin/nids-block"}}
        stdin = json.dumps(msg) + "\n"
        if reply is not None:
            stdin += json.dumps({"version": 1, "origin": {"name": "", "module": ""},
                                 "command": reply, "parameters": {}}) + "\n"
        env = {"NIDS_BLOCK_CONF": str(conf), "STUB_OUT": str(tmp_path / "calls.jsonl"),
               "STUB_EXIT": str(stub_exit), "SYSTEMROOT": "C:\\Windows", "PATH": ""}
        proc = subprocess.run([sys.executable, "-I", str(SCRIPT)], input=stdin,
                              capture_output=True, text=True, env=env, timeout=30)
        calls_file = tmp_path / "calls.jsonl"
        calls = ([json.loads(ln) for ln in calls_file.read_text().splitlines()]
                 if calls_file.exists() else [])
        log = (tmp_path / "active-responses.log")
        return proc, calls, log.read_text(encoding="utf-8") if log.exists() else ""
    return run


def test_add_blocks_the_ip_from_extra_args(ar):
    proc, calls, log = ar("add", ["68.155.146.130", "ttl=3600"],
                          alert={"rule": {"id": "5712"}})
    assert proc.returncode == 0, proc.stderr
    out = [json.loads(ln) for ln in proc.stdout.splitlines()]
    assert out[0]["command"] == "check_keys"
    assert out[0]["parameters"]["keys"] == ["68.155.146.130"]
    [argv] = calls
    assert argv[:5] == ["block", "--cidr", "68.155.146.130", "--origin", "soar"]
    assert argv[argv.index("--ttl") + 1] == "3600"
    assert "wazuh rule 5712" in argv[argv.index("--reason") + 1]
    assert "add 68.155.146.130" in log and "ok" in log


def test_add_falls_back_to_the_alert_srcip(ar):
    proc, calls, _ = ar("add", [], alert={"rule": {"id": "100"},
                                          "data": {"srcip": "68.155.146.131"}})
    assert proc.returncode == 0
    assert calls[0][2] == "68.155.146.131"
    assert "--ttl" not in calls[0]            # nids.py applies NIDS_SOAR_BLOCK_TTL


def test_delete_unblocks_without_a_handshake(ar):
    proc, calls, _ = ar("delete", ["68.155.146.130"], reply=None)
    assert proc.returncode == 0
    assert proc.stdout == ""
    assert calls == [["unblock", "--ip", "68.155.146.130", "--origin", "soar"]]


def test_abort_reply_does_nothing(ar):
    proc, calls, log = ar("add", ["68.155.146.130"], reply="abort")
    assert proc.returncode == 0
    assert calls == [] and "aborted" in log


@pytest.mark.parametrize("bad", ["not-an-ip", "68.155.146.130; rm -rf /",
                                 "--cidr=0.0.0.0/0", "1.2.3.4/33", ""])
def test_bad_targets_are_refused_before_running_anything(ar, bad):
    proc, calls, log = ar("add", [bad] if bad else [], reply=None)
    assert proc.returncode == 2
    assert calls == []
    assert "refused" in log


def test_nids_refusal_is_reported_as_failure(ar):
    proc, calls, log = ar("add", ["68.155.146.130"], stub_exit=1)
    assert proc.returncode == 1
    assert len(calls) == 1 and "failed" in log


def test_unknown_command_and_bad_json_fail_cleanly(ar, tmp_path):
    proc, calls, _ = ar("restart", ["68.155.146.130"], reply=None)
    assert proc.returncode == 2 and calls == []
    proc = subprocess.run([sys.executable, "-I", str(SCRIPT)], input="{nope\n",
                          capture_output=True, text=True,
                          env={"NIDS_BLOCK_CONF": str(tmp_path / "nids-block.conf"),
                               "SYSTEMROOT": "C:\\Windows", "PATH": ""}, timeout=30)
    assert proc.returncode == 2


def test_bad_ttl_and_hostile_reason_text(ar):
    proc, calls, _ = ar("add", ["68.155.146.130", "ttl=soon"], reply=None)
    assert proc.returncode == 2 and calls == []
    proc, calls, _ = ar("add", ["68.155.146.130", "reason=x\n$(id)`id`;|&"],
                        alert={"rule": {"id": "1"}})
    reason = calls[0][calls[0].index("--reason") + 1]
    assert all(c not in reason for c in "\n$`;|&")
