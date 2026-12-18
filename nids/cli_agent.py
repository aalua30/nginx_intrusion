"""Operator subcommands for the agent features (learned-rule lifecycle)."""

from __future__ import annotations

import json
import logging
import sys

from nids import config as _config
from nids.learned_rules import FIELDS
from nids.proposals_view import (
    allowlist_env_line, case_type, current_site_extensions, proposal_payload, proposal_summary,
    safe_text as _safe, site_extensions_env_line)
from nids.store import Store

log = logging.getLogger(__name__)

_ALL_STATUSES = ("proposed", "gate_failed", "shadow", "enforced", "retired", "rejected")


def _open_memory():
    from nids.agents.memory import AgentMemory

    return AgentMemory(_config.CONFIG.agent_memory_db)


def _remember_rejection(rule_row, store: Store) -> None:
    """Record a rejected rule in agent memory. The reject already succeeded, so
    a memory failure is logged and never changes the exit code."""
    try:
        fresh = _find_rule(store, rule_row["id"])
        memory = _open_memory()
        try:
            memory.put_rejected_rule(fresh)
        finally:
            memory.close()
    except Exception as exc:  # noqa: BLE001
        log.warning("could not record rejected rule %s in memory: %s", rule_row["id"], exc)


def _safe_lines(value) -> str:
    """safe_text per line, keeping the newlines of pretty-printed JSON."""
    return "\n".join(_safe(line) for line in str(value).split("\n"))


def _find_rule(store: Store, rule_id: int):
    for row in store.learned_rules(_ALL_STATUSES):
        if row["id"] == rule_id:
            return row
    return None


def _load(rule_id: int, store: Store, expect: str, verb: str):
    """Return the rule row, or None after printing why it cannot be ``verb``'d."""
    row = _find_rule(store, rule_id)
    if row is None:
        print(f"No learned rule with id {rule_id}.", file=sys.stderr)
        return None
    if row["status"] != expect:
        print(f"Cannot {verb} rule {rule_id}: it is {row['status']}, "
              f"not {expect}.", file=sys.stderr)
        return None
    return row


def _transition(args, expect: str, new: str, verb: str) -> int:
    store = Store(_config.CONFIG)
    row = _load(args.id, store, expect, verb)
    if row is None:
        return 1
    try:
        store.set_rule_status(args.id, new, args.note)
    except ValueError as exc:
        print(f"Cannot {verb} rule {args.id}: {_safe(exc)}", file=sys.stderr)
        return 1
    print(f"Rule {args.id}: {expect} -> {new}")
    return 0


def cmd_rule_list(args) -> int:
    store = Store(_config.CONFIG)
    statuses = [args.status] if args.status else _ALL_STATUSES
    rows = store.learned_rules(statuses)
    if not rows:
        print("(no learned rules)")
    for r in rows:
        print(f"{r['id']:<4} {r['status']:<11} {_safe(r['field']):<12} "
              f"{_safe(r['pattern'])}  - {_safe(r['description'])}")
    return 0


def cmd_rule_show(args) -> int:
    store = Store(_config.CONFIG)
    row = _find_rule(store, args.id)
    if row is None:
        print(f"No learned rule with id {args.id}.", file=sys.stderr)
        return 1
    for key in row.keys():
        value = row[key]
        if key in ("check_report", "example_event_ids") and value:
            try:
                value = json.dumps(json.loads(value), indent=2)
            except ValueError:
                pass
        print(f"{key}: {_safe_lines(value)}")
    return 0


def cmd_rule_add(args) -> int:
    """Add an operator-written rule through the same deterministic gate the
    proposer uses. It lands as ``proposed`` (or ``gate_failed``) and still
    needs ``rule approve`` to reach shadow; nothing is enforced from here."""
    from nids.agents.checks import ReferenceCorpus, ReferenceUnavailable, check_rule

    config = _config.CONFIG
    try:
        corpus = ReferenceCorpus.load(config.reference_logs)
    except ReferenceUnavailable as exc:
        print(f"Cannot add rule: reference corpus unavailable: {_safe(exc)}", file=sys.stderr)
        return 1
    store = Store(config)
    existing = [(r["field"], r["pattern"])
                for r in store.learned_rules(("proposed", "shadow", "enforced"))]
    result = check_rule(args.field, args.pattern, args.example, corpus, existing, config)
    status = "proposed" if result.passed else "gate_failed"
    rid = store.add_learned_rule(
        args.field, args.pattern, args.description, args.rationale, [], status,
        {"reasons": result.reasons, "stats": result.stats}, "operator")
    if not result.passed:
        print(f"Rule {rid} failed the gate (stored as gate_failed):", file=sys.stderr)
        for reason in result.reasons:
            print(f"  - {_safe(reason)}", file=sys.stderr)
        return 1
    stats = result.stats
    print(f"Rule {rid} passed the gate: reference_matches={stats['reference_matches']} "
          f"coverage={stats['coverage']:.2f}. Stored as proposed.")
    print(f"Next: nids.py rule approve {rid}  (puts it in shadow mode)")
    return 0


def cmd_rule_approve(args) -> int:
    return _transition(args, "proposed", "shadow", "approve")


def cmd_rule_retire(args) -> int:
    store = Store(_config.CONFIG)
    row = _find_rule(store, args.id)
    if row is None:
        print(f"No learned rule with id {args.id}.", file=sys.stderr)
        return 1
    if row["status"] not in ("shadow", "enforced"):
        print(f"Cannot retire rule {args.id}: it is {row['status']}.", file=sys.stderr)
        return 1
    try:
        store.set_rule_status(args.id, "retired", args.note)
    except ValueError as exc:
        print(f"Cannot retire rule {args.id}: {_safe(exc)}", file=sys.stderr)
        return 1
    print(f"Rule {args.id}: {row['status']} -> retired")
    return 0


def cmd_rule_reject(args) -> int:
    store = Store(_config.CONFIG)
    row = _load(args.id, store, "proposed", "reject")
    if row is None:
        return 1
    try:
        store.set_rule_status(args.id, "rejected", args.note)
    except ValueError as exc:
        print(f"Cannot reject rule {args.id}: {_safe(exc)}", file=sys.stderr)
        return 1
    _remember_rejection(row, store)
    print(f"Rule {args.id}: proposed -> rejected")
    return 0


def cmd_rule_promote(args) -> int:
    store = Store(_config.CONFIG)
    row = _load(args.id, store, "shadow", "promote")
    if row is None:
        return 1
    stats = store.shadow_stats(args.id)
    print(f"Rule {args.id} ({_safe(row['field'])}: {_safe(row['pattern'])}) in shadow: "
          f"matches={stats['matches']} distinct_ips={stats['distinct_ips']} "
          f"fp_ips={stats['fp_ips']}")
    if stats["fp_ips"] > 0:
        print(f"WARNING: matched {stats['fp_ips']} IP(s) with a false-positive verdict")
    if not args.yes:
        try:
            answer = input("Promote? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("Not promoted.")
            return 1
    try:
        store.set_rule_status(args.id, "enforced", args.note)
    except ValueError as exc:
        print(f"Cannot promote rule {args.id}: {_safe(exc)}", file=sys.stderr)
        return 1
    print(f"Rule {args.id}: shadow -> enforced")
    return 0


def _case_report(row) -> dict | None:
    try:
        return json.loads(row["report_json"]) if row["report_json"] else None
    except ValueError:
        return None


def cmd_case_list(args) -> int:
    store = Store(_config.CONFIG)
    rows = store.list_cases(open_only=args.open)
    if not rows:
        print("(no cases)")
    for r in rows:
        rep = _case_report(r) or {}
        print(f"{r['id']:<4} {_safe(r['target']):<20} {_safe(r['trigger']):<10} "
              f"{_safe(r['agent_status'] or '-'):<14} "
              f"{_safe(case_type(rep.get('classification', '-'))):<24} "
              f"{_safe(r['verdict'] or 'open')}")
    return 0


def cmd_case_show(args) -> int:
    store = Store(_config.CONFIG)
    row = store.get_case(args.id)
    if row is None:
        print(f"No case with id {args.id}.", file=sys.stderr)
        return 1
    for key in row.keys():
        value = row[key]
        if key == "report_json" and value:
            try:
                value = json.dumps(json.loads(value), indent=2)
            except ValueError:
                pass
        print(f"{key}: {_safe_lines(value)}")
    return 0


def cmd_case_verdict(args) -> int:
    store = Store(_config.CONFIG)
    if store.get_case(args.id) is None:
        print(f"No case with id {args.id}.", file=sys.stderr)
        return 1
    store.set_verdict(args.id, args.verdict, args.note)
    print(f"Case {args.id}: verdict {args.verdict}")
    return 0


def _load_proposal(store: Store, pid: int, verb: str | None = None):
    """Return the proposal row, or None after printing why it cannot be used."""
    row = next((r for r in store.list_proposals() if r["id"] == pid), None)
    if row is None:
        print(f"No proposal with id {pid}.", file=sys.stderr)
        return None
    if verb and row["status"] != "pending":
        print(f"Cannot {verb} proposal {pid}: it is {row['status']}.", file=sys.stderr)
        return None
    return row


def cmd_proposal_list(args) -> int:
    store = Store(_config.CONFIG)
    rows = store.list_proposals(pending_only=args.pending)
    if not rows:
        print("(no proposals)")
    for r in rows:
        print(f"{r['id']:<4} {r['status']:<9} {r['kind']:<16} "
              f"{_safe(proposal_summary(r))}")
    return 0


def cmd_proposal_show(args) -> int:
    store = Store(_config.CONFIG)
    row = _load_proposal(store, args.id)
    if row is None:
        return 1
    print(f"kind: {_safe(row['kind'])}")
    print(f"status: {_safe(row['status'])}")
    print(f"source case: {row['source_case_id']}")
    print("payload: " + _safe_lines(json.dumps(proposal_payload(row), indent=2)))
    return 0


def _current_env_line(store: Store, kind: str, p: dict) -> tuple[str, list[str] | None]:
    """The env line rebuilt from the configuration in force now, plus what it
    adds. The line stored at proposal time may be stale (another proposal
    accepted since), so it is used only for a payload without ``added``."""
    added = p.get("added")
    if not isinstance(added, list) or not all(isinstance(a, str) for a in added):
        return str(p["env_line"]), None
    config = _config.CONFIG
    if kind == "allowlist":
        return allowlist_env_line(config.allowlist, added)
    if kind == "site_extensions":
        return site_extensions_env_line(current_site_extensions(store, config), added)
    raise ValueError(f"unknown proposal kind {kind!r}")


def cmd_proposal_accept(args) -> int:
    store = Store(_config.CONFIG)
    row = _load_proposal(store, args.id, "accept")
    if row is None:
        return 1
    p = proposal_payload(row)
    kind = row["kind"]
    try:
        # State change first, then the message; .env is never opened here.
        if kind == "label_exception":
            field, pattern = p["field"], p["pattern"]
            if not isinstance(field, str) or not isinstance(pattern, str):
                raise ValueError("malformed payload")
            exc_id = store.add_label_exception(field, pattern, args.id)
            try:
                store.set_proposal_status(args.id, "accepted", args.note)
            except Exception:
                store.conn.execute("DELETE FROM label_exceptions WHERE id=?", (exc_id,))
                store.conn.commit()
                raise
            print("Applied at next train.")
        elif kind == "retire_rule":
            store.set_rule_status(int(p["rule_id"]), "retired", f"proposal {args.id}")
            store.set_proposal_status(args.id, "accepted", args.note)
            print(f"Rule {_safe(p['rule_id'])}: retired")
        else:
            line, adds = _current_env_line(store, kind, p)
            store.set_proposal_status(args.id, "accepted", args.note)
            if adds is not None and not adds:
                print("Nothing to add: the current configuration already covers it.")
                print("Current line: " + _safe(line))
            else:
                print("Add this line to .env, then restart watch:")
                print(_safe(line))
                if adds:
                    print("adds: " + _safe(",".join(adds)))
    except (ValueError, KeyError) as exc:
        print(f"Cannot accept proposal {args.id}: {_safe(exc)}", file=sys.stderr)
        return 1
    return 0


def cmd_proposal_reject(args) -> int:
    store = Store(_config.CONFIG)
    if _load_proposal(store, args.id, "reject") is None:
        return 1
    try:
        store.set_proposal_status(args.id, "rejected", args.note)
    except ValueError as exc:
        print(f"Cannot reject proposal {args.id}: {_safe(exc)}", file=sys.stderr)
        return 1
    print(f"Proposal {args.id}: rejected")
    return 0


def cmd_agent(args) -> int:
    from nids.agents.runner import run_agent

    return run_agent(Store(_config.CONFIG), _config.CONFIG, only=args.only)


def register(sub) -> None:
    p = sub.add_parser("agent", help="run one agent pass (investigate, propose, feedback)")
    p.add_argument("--only", choices=("investigate", "propose", "feedback"),
                   help="run a single stage")
    p.set_defaults(func=cmd_agent)

    case = sub.add_parser("case", help="review incident-investigator cases")
    csub = case.add_subparsers(dest="case_command", required=True)

    p = csub.add_parser("list", help="list cases")
    p.add_argument("--open", action="store_true", help="only cases awaiting a verdict")
    p.set_defaults(func=cmd_case_list)

    p = csub.add_parser("show", help="show one case in full")
    p.add_argument("id", type=int)
    p.set_defaults(func=cmd_case_show)

    p = csub.add_parser("verdict", help="record the operator verdict")
    p.add_argument("id", type=int)
    p.add_argument("verdict", choices=("tp", "fp"))
    p.add_argument("--note", default="", help="why, recorded with the verdict")
    p.set_defaults(func=cmd_case_verdict)

    rule = sub.add_parser("rule", help="manage learned detection rules")
    rsub = rule.add_subparsers(dest="rule_command", required=True)

    p = rsub.add_parser("list", help="list learned rules")
    p.add_argument("--status", choices=_ALL_STATUSES)
    p.set_defaults(func=cmd_rule_list)

    p = rsub.add_parser("show", help="show one rule in full")
    p.add_argument("id", type=int)
    p.set_defaults(func=cmd_rule_show)

    p = rsub.add_parser("add", help="add an operator-written rule (gated; lands as proposed)")
    p.add_argument("--field", required=True, choices=FIELDS)
    p.add_argument("--pattern", required=True, help="RE2 regular expression")
    p.add_argument("--description", required=True)
    p.add_argument("--rationale", default="operator-written rule")
    p.add_argument("--example", action="append", required=True,
                   help="a request text the rule must match (repeatable)")
    p.set_defaults(func=cmd_rule_add)

    for name, fn, helptext in (
        ("approve", cmd_rule_approve, "proposed -> shadow"),
        ("promote", cmd_rule_promote, "shadow -> enforced"),
        ("retire", cmd_rule_retire, "shadow/enforced -> retired"),
        ("reject", cmd_rule_reject, "proposed -> rejected"),
    ):
        p = rsub.add_parser(name, help=helptext)
        p.add_argument("id", type=int)
        p.add_argument("--note", default="", help="why, recorded with the decision")
        if name == "promote":
            p.add_argument("--yes", action="store_true", help="skip the confirmation")
        p.set_defaults(func=fn)

    prop = sub.add_parser("proposal", help="review feedback proposals")
    psub = prop.add_subparsers(dest="proposal_command", required=True)

    p = psub.add_parser("list", help="list proposals")
    p.add_argument("--pending", action="store_true", help="only undecided proposals")
    p.set_defaults(func=cmd_proposal_list)

    p = psub.add_parser("show", help="show one proposal in full")
    p.add_argument("id", type=int)
    p.set_defaults(func=cmd_proposal_show)

    for name, fn, helptext in (
        ("accept", cmd_proposal_accept, "apply a proposal (never edits .env)"),
        ("reject", cmd_proposal_reject, "decline a proposal"),
    ):
        p = psub.add_parser(name, help=helptext)
        p.add_argument("id", type=int)
        p.add_argument("--note", default="", help="why, recorded with the decision")
        p.set_defaults(func=fn)
