"""Wazuh rules/config and the Shuffle workflow, checked against real events.

No Wazuh or Shuffle runs here. The events are produced by the real code paths
(Blocker, store, health) and walked through a small model of Wazuh's rule
tree: a rule's children are the rules naming it in <if_sid>; the event
descends while a child matches. The model also asserts that at most one child
matches at each step, so the result never depends on Wazuh's rule order.
"""

from __future__ import annotations

import json
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from nids.blocker import Blocker
from nids.config import Config
from nids.detector import DetectionResult
from nids.health import run_health
from nids.pipeline import handle_result
from nids.siem import EventLog
from nids.store import Store
from tests.test_observe_only import _entry

ROOT = Path(__file__).resolve().parent.parent
WAZUH = ROOT / "integrations" / "wazuh"
WORKFLOW = ROOT / "integrations" / "shuffle" / "nids-workflow.json"


def _xml(path: Path) -> ET.Element:
    """Wazuh config files are fragments with several top-level elements."""
    text = path.read_text(encoding="utf-8")
    return ET.fromstring(f"<root>{text}</root>")


RULES = [r for g in _xml(WAZUH / "nids_rules.xml") for r in g.iter("rule")]
BY_ID = {r.get("id"): r for r in RULES}
SHUFFLE_LEVEL = int(_xml(WAZUH / "manager-shuffle.xml").find("integration/level").text)


def _flatten(obj, prefix=""):
    out = {}
    for k, v in obj.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(_flatten(v, key + "."))
        else:
            out[key] = "" if v is None else str(v).lower() if isinstance(v, bool) else str(v)
    return out


def _matches(rule: ET.Element, fields: dict) -> bool:
    for f in rule.findall("field"):
        value = fields.get(f.get("name"))
        if value is None or not re.search(f.text, value):
            return False
    return True


def classify(event: dict) -> ET.Element:
    """The rule Wazuh would alert with for one NIDS JSON event."""
    fields = _flatten(event)
    node = BY_ID["100500"]
    assert _matches(node, fields), event
    while True:
        kids = [r for r in RULES
                if (r.findtext("if_sid") or "").strip() == node.get("id")
                and r.find("match") is None]
        hits = [r for r in kids if _matches(r, fields)]
        assert len(hits) <= 1, (event, [h.get("id") for h in hits])
        if not hits:
            return node
        node = hits[0]


# ------------------------------------------------------------- real events
@pytest.fixture(scope="module")
def events(tmp_path_factory):
    import nids.blocker
    tmp = tmp_path_factory.mktemp("events")
    real_run = nids.blocker.subprocess.run
    nids.blocker.subprocess.run = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")
    EventLog._shared.clear()
    cfg = Config(data_dir=tmp, db_path=tmp / "nids.db", model_dir=tmp / "m",
                 chroma_dir=tmp / "c", blocklist_path=tmp / "nginx" / "bl.conf",
                 geoip_db_path=tmp / "none.mmdb", nginx_bin="no-such-nginx",
                 allowlist=("127.0.0.1",), reference_logs=())
    store = Store(cfg)
    store.add_fingerprint = lambda *a, **k: None
    b = Blocker(store, cfg)
    try:
        def det(ip, reason):
            e = _entry(ip, "/a/..%20/v.aspx", 0, status=404)
            return DetectionResult(entry=e, rf_score=0.9, iso_score=0.5, rate_score=0,
                                   verdict=1, reason=reason, country="MX")
        handle_result(store, b, det("68.155.10.1", "cve:nemesiis_multidot"))
        handle_result(store, b, det("68.155.10.1", "cve:nemesiis_multidot"))  # repeat
        handle_result(store, b, det("68.155.10.2", "signature,rf"))            # + escalation
        b.block_network("69.1.2.3", "wazuh rule 5712", origin="soar", ttl_seconds=60)
        b.block_network("70.1.2.3", "manual", origin="operator")
        b.block_network("10.0.0.0/8", "wazuh rule 1", origin="soar")           # refused
        b.unblock("69.1.2.3", origin="soar")
        cid = store.open_case("68.155.10.1", "block")
        store.set_case_report(cid, json.dumps({"classification": "Scan",
                                               "confidence": "high"}), "ok")
        rid = store.add_learned_rule("path", "x", "d", "r", [], "proposed", {}, "k")
        store.set_rule_status(rid, "shadow")
        store.set_rule_status(rid, "enforced")
        store.record_reload(True, "")                 # the earlier no-nginx failures
        run_health(store, cfg, emit=True)                                       # ok
        store.record_reload(False, "config test failed")
        run_health(store, cfg, emit=True)                                       # problem
        lines = cfg.siem_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(ln) for ln in lines]
    finally:
        nids.blocker.subprocess.run = real_run
        store.close()
        EventLog._shared.clear()


def _of(events, event_type, **want):
    out = [e for e in events if e["nids"]["event_type"] == event_type
           and all(e["nids"].get(k) == v for k, v in want.items())]
    assert out, (event_type, want)
    return out


def test_rules_file_is_valid_with_unique_ids_in_range():
    ids = [int(r.get("id")) for r in RULES]
    assert len(ids) == len(set(ids))
    assert all(100500 <= i <= 100599 for i in ids)
    assert all(0 <= int(r.get("level")) <= 16 for r in RULES)
    for r in RULES:
        parent = (r.findtext("if_sid") or "").strip()
        assert parent in BY_ID or parent == "530" or r.get("id") == "100500", r.get("id")


def test_every_event_type_reaches_its_own_rule(events):
    types = {e["nids"]["event_type"] for e in events}
    assert types == {"block", "block_repeat", "cidr_escalation", "block_refused",
                     "unblock", "case", "rule", "health"}
    for e in events:
        assert classify(e).get("id") != "100500", e["nids"]["event_type"]


@pytest.mark.parametrize("event_type,want,rule_id", [
    ("block", {"reason": "cve:nemesiis_multidot"}, "100512"),
    ("block", {"reason": "signature,rf"}, "100511"),
    ("block", {"origin": "soar"}, "100513"),
    ("block", {"origin": "operator"}, "100514"),
    ("block_repeat", {}, "100515"),
    ("cidr_escalation", {}, "100516"),
    ("block_refused", {}, "100517"),
    ("unblock", {}, "100518"),
    ("case", {}, "100520"),
    ("rule", {"new_status": "shadow"}, "100525"),
    ("rule", {"new_status": "enforced"}, "100526"),
    ("health", {"overall": "ok"}, "100530"),
    ("health", {"overall": "problem"}, "100531"),
])
def test_events_land_on_the_intended_rule(events, event_type, want, rule_id):
    for e in _of(events, event_type, **want):
        assert classify(e).get("id") == rule_id


def test_shuffle_only_gets_what_it_should_act_on(events):
    for e in events:
        level = int(classify(e).get("level"))
        n = e["nids"]
        if n["origin"] == "soar":                # no block loops
            assert level < SHUFFLE_LEVEL, n
        if n["event_type"] in ("block", "cidr_escalation") and n["origin"] == "detector":
            assert level >= SHUFFLE_LEVEL, n
        if n["event_type"] == "health":
            assert (level >= SHUFFLE_LEVEL) == (n["overall"] == "problem")


def test_descriptions_only_name_fields_the_event_has(events):
    for e in events:
        rule = classify(e)
        fields = _flatten(e)
        for name in re.findall(r"\$\(([^)]+)\)", rule.findtext("description")):
            assert name in fields, (rule.get("id"), name)


def test_shuffle_alerts_carry_the_groups_the_workflow_branches_on():
    groups = {}
    for g in _xml(WAZUH / "nids_rules.xml"):
        for r in g.iter("rule"):
            groups[r.get("id")] = g.get("name") + (r.findtext("group") or "")
    for rid in ("100511", "100512", "100516"):
        assert "nids" in groups[rid] and "attack" in groups[rid]
    for rid in ("100531", "100541"):
        assert "nids" in groups[rid] and "health" in groups[rid]
    for rid in ("100513", "100517"):
        assert "attack" not in groups[rid]


# ------------------------------------------------------------- heartbeat
def _heartbeat_rule(line: str) -> str | None:
    node = None
    for rid in ("100540", "100541"):
        r = BY_ID[rid]
        pattern = r.findtext("match")
        alternatives = pattern.split("|")
        ok = any(line.startswith(a[1:]) if a.startswith("^") else a in line
                 for a in alternatives)
        if ok and (node is None or r.findtext("if_sid") == node):
            node = rid
    return node


def test_heartbeat_output_maps_to_rules():
    prefix = "ossec: output: 'nids-heartbeat': "
    assert _heartbeat_rule(prefix + "nids-heartbeat status=ok age=60") == "100540"
    assert _heartbeat_rule(prefix + "nids-heartbeat status=stale age=1204") == "100541"
    assert _heartbeat_rule(prefix + "nids-heartbeat status=missing") == "100541"
    assert int(BY_ID["100541"].get("level")) >= SHUFFLE_LEVEL


def test_agent_localfile_reads_the_event_file_and_runs_the_check():
    files = _xml(WAZUH / "agent-localfile.xml").findall("localfile")
    json_lf = [f for f in files if f.findtext("log_format") == "json"]
    cmd_lf = [f for f in files if f.findtext("log_format") == "command"]
    assert len(json_lf) == 1 and json_lf[0].findtext("location").endswith("nids-events.json")
    [c] = cmd_lf
    assert c.findtext("alias") == "nids-heartbeat"
    assert "nids-heartbeat-check" in c.findtext("command")
    frequency = int(c.findtext("frequency"))
    max_age = int(c.findtext("command").split()[-1])
    # Stale only after several missed 5-minute timer runs, never between two.
    assert max_age >= 3 * 300 and frequency <= 300


def test_manager_snippets_parse():
    ar = _xml(WAZUH / "manager-active-response.xml")
    assert ar.findtext("command/executable") == "nids-block"
    assert ar.find("active-response") is None    # never triggered automatically
    integ = _xml(WAZUH / "manager-shuffle.xml").find("integration")
    assert integ.findtext("name") == "shuffle"
    assert integ.findtext("alert_format") == "json"


# ------------------------------------------------------------- Shuffle
CHECKS = {"=", "equals", "!=", "does not equal", ">", "larger than", "<", "less than",
          ">=", "<=", "startswith", "endswith", "contains", "contains_any_of", "re",
          "matches regex", "is empty", "is_empty"}


@pytest.fixture(scope="module")
def workflow():
    return json.loads(WORKFLOW.read_text(encoding="utf-8"))


def _label_ref(label: str) -> str:
    return label.lower().replace(" ", "_")


def test_workflow_structure(workflow, ):
    ids = {a["id"] for a in workflow["actions"]} | {t["id"] for t in workflow["triggers"]}
    assert workflow["start"] in {a["id"] for a in workflow["actions"]}
    for b in workflow["branches"]:
        assert b["source_id"] in ids and b["destination_id"] in ids
        for c in b["conditions"]:
            assert c["condition"]["value"] in CHECKS


def test_workflow_references_resolve(workflow):
    variables = {v["name"] for v in workflow["workflow_variables"]}
    labels = {_label_ref(a["label"]) for a in workflow["actions"]}
    texts = [p["value"] for a in workflow["actions"] for p in a["parameters"]]
    texts += [c[k]["value"] for b in workflow["branches"] for c in b["conditions"]
              for k in ("source", "destination")]
    for text in texts:
        for ref in re.findall(r"\$([a-z_]+)", text):
            assert ref == "exec" or ref in variables or ref in labels, ref


def test_workflow_waf_block_call_matches_the_active_response(workflow):
    [put] = [a for a in workflow["actions"] if a["name"] == "PUT"]
    params = {p["name"]: p["value"] for p in put["parameters"]}
    assert "/active-response?agents_list=$nginx_agent_id" in params["url"]
    body = json.loads(params["body"])
    assert body["command"] == "!nids-block"
    assert body["arguments"][0] == "$exec.data.srcip"
    assert body["arguments"][1].startswith("ttl=")
    assert "Bearer $get_wazuh_token" in params["headers"]


def test_workflow_paths_split_on_the_nids_group(workflow):
    by_id = {a["id"]: a["label"] for a in workflow["actions"]}
    start = workflow["start"]
    out = {by_id[b["destination_id"]]: b["conditions"] for b in workflow["branches"]
           if b["source_id"] == start}
    assert set(out) == {"Seen recently", "Get Wazuh token", "Open ticket WAF health"}

    def nids_cond(conds):
        [c] = [c for c in conds if c["source"]["value"] == "$exec.rule.groups"
               and c["destination"]["value"] == "nids"]
        return bool(c["condition"].get("configuration"))
    # WAF alerts never go to the WAF-block path: Shuffle cannot loop on itself.
    assert nids_cond(out["Seen recently"]) is False
    assert nids_cond(out["Get Wazuh token"]) is True
