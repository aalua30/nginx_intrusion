#!/usr/bin/env python
"""NIDS command-line entrypoint.

    python nids.py train   [--log PATH]     # learn from historical logs
    python nids.py detect  [--log PATH]     # batch-score a log + apply blocks
    python nids.py watch   [--log PATH]     # live tail + real-time blocking
    python nids.py report                   # operator summary
    python nids.py unblock --ip IP          # manual removal
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from nids import cli_agent
from nids.behavior import load_behavior, train_behavior
from nids.blocker import Blocker
from nids.config import CONFIG
from nids.detector import Detector
from nids.geoip import GeoIP
from nids.learned_rules import LearnedRuleSet
from nids.model_version import ModelLoadError, mismatch_message
from nids.models import RateDetector, load_models, missing_features, train_models
from nids.parser import parse_file
from nids.pipeline import handle_batch
from nids.report import build_report
from nids.store import Store
from nids.tailer import watch as watch_log


def _log_setup(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.INFO if verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def cmd_train(args) -> int:
    store = Store(CONFIG)
    log_path = args.log or str(CONFIG.default_log)
    entries = list(parse_file(log_path))
    if not entries:
        print(f"No parseable log lines in {log_path}", file=sys.stderr)
        return 1
    _, metrics = train_models(entries, CONFIG, store)
    _, behavior_metrics = train_behavior(entries, CONFIG, store)
    metrics["behavior"] = behavior_metrics
    print(f"Trained on {len(entries)} requests from {log_path}")
    print(json.dumps(metrics, indent=2))
    return 0


def _build_detector(store: Store) -> Detector | None:
    try:
        models = load_models(store, CONFIG)
        behavior = load_behavior(store, CONFIG)  # optional; observe-only
    except ModelLoadError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None
    if models is None:
        print("No trained model found — run `python nids.py train` first.", file=sys.stderr)
        return None
    stale = missing_features(models)
    if stale:
        print(
            f"WARNING: the trained model predates {len(stale)} feature(s) "
            f"({', '.join(stale)}). It will run, but ignores them entirely — "
            "re-run `python nids.py train` to detect with the full signal set.",
            file=sys.stderr,
        )
    for name, loaded in (("model", models), ("behavior model", behavior)):
        msg = mismatch_message(name, getattr(loaded, "trained_sklearn_version", None))
        if msg:
            print(f"WARNING: {msg}", file=sys.stderr)
    return Detector(models, store, CONFIG, RateDetector(CONFIG),
                    behavior=behavior, geoip=GeoIP(CONFIG),
                    learned=LearnedRuleSet.from_store(store, CONFIG))


def cmd_detect(args) -> int:
    store = Store(CONFIG)
    detector = _build_detector(store)
    if detector is None:
        return 1
    blocker = Blocker(store, CONFIG)
    # A deployment that runs `detect` from cron has no `watch` to expire
    # blocks, so every run lifts whatever NIDS_BLOCK_TTL has expired.
    for ip in blocker.sweep():
        print(f"  expired {ip}")
    log_path = args.log or str(CONFIG.default_log)
    entries = list(parse_file(log_path))
    if not entries:
        print(f"No parseable log lines in {log_path}", file=sys.stderr)
        return 1

    results = detector.evaluate(entries)
    blocked = set(handle_batch(store, blocker, results))

    malicious = sum(1 for r in results if r.verdict == 1)
    print(f"Scored {len(results)} requests: {malicious} malicious, "
          f"{len(blocked)} unique IP(s) blocked.")
    for ip in sorted(blocked):
        print(f"  blocked {ip}")
    print(f"Blocklist: {CONFIG.blocklist_path}")
    return 0


def cmd_watch(args) -> int:
    _log_setup(True)
    store = Store(CONFIG)
    detector = _build_detector(store)
    if detector is None:
        return 1
    blocker = Blocker(store, CONFIG)
    log_path = args.log or str(CONFIG.default_log)
    print(f"Watching {log_path} (Ctrl+C to stop)...")
    try:
        watch_log(log_path, detector, store, blocker, CONFIG,
                  from_start=args.from_start, max_lines=args.max_lines)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


def cmd_report(args) -> int:
    store = Store(CONFIG)
    print(build_report(store, CONFIG))
    return 0


def cmd_health(args) -> int:
    from nids.health import run_health
    return run_health(Store(CONFIG), CONFIG, emit=args.emit)


def cmd_block(args) -> int:
    """Block a whole range by hand.

    Automatic escalation only fires once enough hosts in *one* subnet have been
    blocked; this is for a range you already know is hostile. Every safety
    guard still applies, and a refusal explains which one stopped it.
    """
    store = Store(CONFIG)
    blocker = Blocker(store, CONFIG)
    target = blocker.normalize_network(args.cidr) or args.cidr
    ttl = args.ttl
    if ttl is None and args.origin == "soar":
        ttl = CONFIG.soar_block_ttl_seconds
    # block_network re-checks every guard and records a refusal as a SIEM
    # event, so a refused SOAR request is visible in Wazuh too.
    if blocker.block_network(args.cidr, reason=args.reason, origin=args.origin,
                             ttl_seconds=ttl):
        print(f"Blocked {target}")
        print(f"Blocklist: {CONFIG.blocklist_path}")
        return 0
    refusal = blocker.explain_network_block(args.cidr)
    if refusal:
        print(f"Refusing to block {args.cidr}: {refusal}", file=sys.stderr)
    else:
        print(f"Could not block {args.cidr}.", file=sys.stderr)
    return 1


def cmd_unblock(args) -> int:
    store = Store(CONFIG)
    blocker = Blocker(store, CONFIG)
    if blocker.unblock(args.ip, origin=args.origin):
        print(f"Unblocked {args.ip}")
        return 0
    print(f"{args.ip} was not actively blocked.")
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="nginx Intrusion Detection System")
    parser.add_argument("-v", "--verbose", action="store_true", help="info-level logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_train = sub.add_parser("train", help="train models from a log file")
    p_train.add_argument("--log", help="log file (default: configured access.log)")
    p_train.set_defaults(func=cmd_train)

    p_detect = sub.add_parser("detect", help="batch-score a log and apply blocks")
    p_detect.add_argument("--log", help="log file (default: configured access.log)")
    p_detect.set_defaults(func=cmd_detect)

    p_watch = sub.add_parser("watch", help="live-tail a log and block in real time")
    p_watch.add_argument("--log", help="log file (default: configured access.log)")
    p_watch.add_argument("--from-start", action="store_true", help="read from start, not tail")
    p_watch.add_argument("--max-lines", type=int, default=None, help="stop after N new lines")
    p_watch.set_defaults(func=cmd_watch)

    p_report = sub.add_parser("report", help="print an operator summary")
    p_report.set_defaults(func=cmd_report)

    p_health = sub.add_parser(
        "health", help="check watch, enforcement and reference logs (exit 1 on a problem)")
    p_health.add_argument("--emit", action="store_true",
                          help="also write a SIEM health event and the heartbeat stamp")
    p_health.set_defaults(func=cmd_health)

    p_block = sub.add_parser("block", help="block an IP range (CIDR) by hand")
    p_block.add_argument(
        "--cidr", required=True,
        help="network to block, e.g. 68.155.0.0/16 (a bare IP blocks that host)",
    )
    p_block.add_argument("--reason", default="manual", help="why, recorded in the rule")
    p_block.add_argument(
        "--origin", choices=("operator", "soar"), default="operator",
        help="who asked: an operator, or Shuffle via Wazuh active response",
    )
    p_block.add_argument(
        "--ttl", type=int, default=None,
        help="seconds until the block expires, 0 = permanent "
             "(default: NIDS_BLOCK_TTL, or NIDS_SOAR_BLOCK_TTL for --origin soar)",
    )
    p_block.set_defaults(func=cmd_block)

    p_unblock = sub.add_parser("unblock", help="remove an IP or CIDR from the blocklist")
    p_unblock.add_argument(
        "--ip", required=True, help="IP address or CIDR range to unblock"
    )
    p_unblock.add_argument("--origin", choices=("operator", "soar"), default="operator")
    p_unblock.set_defaults(func=cmd_unblock)

    cli_agent.register(sub)

    args = parser.parse_args(argv)
    _log_setup(getattr(args, "verbose", False))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
