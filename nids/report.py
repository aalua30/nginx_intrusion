"""Operator-facing text report: offenders, detections, metrics, blocklist."""

from __future__ import annotations

import json

from .config import CONFIG, Config
from .store import Store


def build_report(store: Store, config: Config | None = None) -> str:
    config = config or CONFIG
    out: list[str] = []
    out.append("=" * 64)
    out.append("NIDS REPORT")
    out.append("=" * 64)

    # --- Model registry / metrics ---
    row = store.latest_model("bundle")
    if row is None:
        out.append("\n[model] none trained yet - run `python nids.py train`.")
    else:
        metrics = json.loads(row["metrics_json"] or "{}")
        rf = metrics.get("rf", {})
        out.append(f"\n[model] trained {row['trained_at']}  "
                   f"samples={metrics.get('n_samples')} attacks={metrics.get('n_attacks')}")
        if "precision" in rf:
            out.append(f"        RF  precision={rf['precision']} recall={rf['recall']} "
                       f"f1={rf['f1']} (test n={rf.get('test_size')})")
        else:
            out.append(f"        RF  {rf.get('note', 'n/a')}")

    # --- Top offenders ---
    out.append("\n[top offenders]")
    offenders = store.top_offenders(10)
    if not offenders:
        out.append("  (none)")
    for o in offenders:
        out.append(f"  {o['ip']:<20} detections={o['detections']:<4} last={o['last_seen']}")

    # --- Active blocklist ---
    out.append("\n[active blocklist]")
    blocks = store.active_blocks()
    if not blocks:
        out.append("  (empty)")
    for b in blocks:
        exp = "permanent" if b["expires_at"] is None else f"expires@{int(b['expires_at'])}"
        out.append(f"  deny {b['ip']:<18} hits={b['hits']:<3} reason={b['reason']} ({exp})")

    # --- Recent detections ---
    out.append("\n[recent detections]")
    recent = store.recent_detections(15)
    if not recent:
        out.append("  (none)")
    for d in recent:
        flag = "BLOCK" if d["verdict"] == 1 else "ok   "
        out.append(f"  {flag} {d['ip']:<18} rf={d['rf_score']:.2f} iso={d['iso_score']:.2f} "
                   f"rate={d['rate_score']:.2f} reason={d['reason']}")

    # --- Behavioral anomalies (observe-only) ---
    out.append("\n[behavioral anomalies]  (observe-only, never blocks)")
    sessions = store.top_behavior_sessions(10)
    if not sessions:
        out.append("  (none - train to build behavioral profiles)")
    for s in sessions:
        login = "login" if s["visited_login"] else "NO-login"
        out.append(
            f"  score={s['behavior_score']:.2f} {s['ip']:<18} "
            f"reqs={s['n_requests']:<4} {login:<8} country={s['country'] or 'UNKNOWN':<8} "
            f"entry={s['entry_page']} reason={s['reason'] or '-'}"
        )

    # --- Detections by country ---
    out.append("\n[detections by country]")
    countries = store.detections_by_country()
    if not countries:
        out.append("  (none)")
    for c in countries:
        out.append(f"  {c['country']:<10} total={c['total']:<6} blocked={c['blocked'] or 0}")

    out.append("")
    return "\n".join(out)
