#!/usr/bin/env python
"""Measure the agent thresholds against known-clean traffic. Aggregates only.

    python scripts/measure_agent_thresholds.py [--logs LOG ...] [--model-db PATH]

Scores the reference logs with the current trained model and prints counts,
percentiles and shares. It never prints a path, address, user agent, query or
log line, so the output is safe to paste. Exits 2 when no trained model is found.
"""

from __future__ import annotations

import argparse
import dataclasses
import sys
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids.agents.cluster import cluster  # noqa: E402
from nids.config import CONFIG  # noqa: E402
from nids.features import build_features  # noqa: E402
from nids.models import load_models  # noqa: E402
from nids.parser import parse_file  # noqa: E402
from nids.store import Store  # noqa: E402

ISO_CUTS = (0.6, 0.65, 0.7, 0.75, 0.8)
MIN_CLUSTERS = (3, 5, 10)
TOPS = (25, 50, 100)
_CLUSTER_ROW_CAP = 5000  # the proposer reads at most this many leftovers per run


def _load_entries(paths) -> list:
    entries = []
    for i, p in enumerate(paths, 1):
        if not Path(p).is_file():
            raise FileNotFoundError(f"reference log #{i} is missing or not a file")
        try:
            entries.extend(parse_file(str(p)))
        except OSError:  # the message would name the path
            raise OSError(f"reference log #{i} unreadable") from None
    return entries


def _cluster_row(entry) -> dict:
    return {"ip": entry.ip, "ts": entry.ts.isoformat(), "method": entry.method,
            "path": entry.path, "query": entry.query, "status": entry.status,
            "referer": entry.referer, "user_agent": entry.user_agent}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--logs", nargs="+", default=None,
                    help="known-clean logs (default: NIDS_REFERENCE_LOG)")
    ap.add_argument("--model-db", default=None,
                    help="nids.db holding the trained model (default: NIDS_DB_PATH)")
    args = ap.parse_args(argv)

    config = CONFIG
    if args.model_db:
        config = dataclasses.replace(CONFIG, db_path=Path(args.model_db))
    if not Path(config.db_path).is_file():
        print("no trained model found: the model database does not exist; "
              "run `python nids.py train` first", file=sys.stderr)
        return 2
    store = Store(config)
    try:
        models = load_models(store, config)
    finally:
        store.conn.close()
    if models is None:
        print("no trained model found; run `python nids.py train` first", file=sys.stderr)
        return 2

    try:
        entries = _load_entries(args.logs or config.reference_logs)
    except OSError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if not entries:
        print("the reference logs have no parsable requests", file=sys.stderr)
        return 2

    X = build_features(entries, site_extensions=models.site_extensions)
    iso = np.asarray(models.iso_scores(X))
    n = len(entries)

    print(f"requests scored: {n}")
    print("\n[iso_score percentiles]")
    for q in (50, 90, 95, 99):
        print(f"  p{q}: {np.percentile(iso, q):.3f}")

    print("\n[leftovers per NIDS_AGENT_ISO_CUT]  (rows at or above the cut)")
    for cut in ISO_CUTS:
        k = int((iso >= cut).sum())
        print(f"  {cut:.2f}: {k} ({k / n:.2%})")

    cut = config.agent_iso_cut
    flagged = [e for e, s in zip(entries, iso) if s >= cut][:_CLUSTER_ROW_CAP]
    rows = [_cluster_row(e) for e in flagged]
    print(f"\n[clusters per NIDS_AGENT_MIN_CLUSTER]  (rows at or above iso cut {cut}; "
          f"min IPs {config.agent_min_cluster_ips})")
    for m in MIN_CLUSTERS:
        found = cluster(rows, dataclasses.replace(config, agent_min_cluster=m)) if rows else []
        print(f"  {m}: {len(found)} cluster(s)")

    counts = Counter(e.path for e in entries if 200 <= e.status < 300)
    total = sum(counts.values())
    print("\n[2xx paths]")
    print(f"  distinct: {len(counts)}  requests: {total}")
    ranked = [c for _, c in counts.most_common()]
    for t in TOPS:
        share = sum(ranked[:t]) / total if total else 0.0
        print(f"  top {t}: {share:.1%} of 2xx requests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
