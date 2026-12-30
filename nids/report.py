"""Operator-facing text report: offenders, detections, metrics, blocklist."""

from __future__ import annotations

import json
from pathlib import Path
from datetime import datetime, timezone

from .agents.checks import ReferenceUnavailable
from .config import CONFIG, Config
from .model_version import MODEL_KINDS, mismatch_message, model_version_checks
from .parser import parse_line
from .proposals_view import case_type, proposal_summary, safe_text as _safe
from .store import Store
from .tailer import humanize


def _seconds_since(iso_ts: str | None) -> float | None:
    """Seconds elapsed since an ISO timestamp, or None if it cannot be read.

    Tolerates a naive timestamp by assuming UTC, so a row written by an older
    version cannot break the report.
    """
    if not iso_ts:
        return None
    try:
        when = datetime.fromisoformat(iso_ts)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - when).total_seconds()


def _last_nonempty_line(path: Path) -> str | None:
    """Final non-empty line of a file, found by reading backwards from the end."""
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        pos = fh.tell()
        buf = b""
        while pos > 0:
            step = min(8192, pos)
            pos -= step
            fh.seek(pos)
            buf = fh.read(step) + buf
            lines = [ln for ln in buf.splitlines() if ln.strip()]
            # Two lines (or the whole file) means the last one is complete.
            if len(lines) >= 2 or pos == 0:
                return lines[-1].decode("utf-8", errors="replace") if lines else None
    return None


def _newest_reference_ts(paths) -> datetime:
    """Newest request time across the reference logs, from each file's last line."""
    if not paths:
        raise ReferenceUnavailable("no reference logs configured")
    newest = None
    for p in paths:
        p = Path(p)
        if not p.is_file():
            raise ReferenceUnavailable(f"reference log missing: {p}")
        try:
            line = _last_nonempty_line(p)
        except OSError as exc:
            raise ReferenceUnavailable(f"reference log unreadable: {p}: {exc}") from exc
        entry = parse_line(line) if line else None
        if entry is None:
            raise ReferenceUnavailable(f"reference log has no parsable last line: {p}")
        ts = entry.ts if entry.ts.tzinfo else entry.ts.replace(tzinfo=timezone.utc)
        newest = ts if newest is None or ts > newest else newest
    return newest


def _enforced_hits(store: Store, rule_id: int) -> int:
    """Detections whose reason carries ``learned:<id>`` as an exact token."""
    token = f"learned:{rule_id}"
    rows = store.conn.execute(
        "SELECT reason FROM detections WHERE reason LIKE ?", (f"%{token}%",)
    )
    return sum(
        1 for r in rows if token in [t.strip() for t in (r["reason"] or "").split(",")]
    )


_DESC_MAX = 120


def _display_ts(value, tz) -> str:
    """An ISO timestamp shown in the report's zone; anything else unchanged.

    Rows come from several writers: log times carry the site's offset, agent
    and reload stamps are UTC. Converting the aware ones gives one zone. A
    naive stamp (written in local time by older code) is left as it is.
    """
    if not value:
        return "" if value is None else str(value)
    try:
        when = datetime.fromisoformat(str(value))
    except ValueError:
        return str(value)
    if when.tzinfo is None:
        return str(value)
    return when.astimezone(tz).isoformat(timespec="seconds")


def _short(text, limit: int = _DESC_MAX) -> str:
    text = str(text)
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def compact_summary(summ: dict) -> str:
    """One-line form of a run summary (corpus_error is reported separately)."""
    parts = []
    for k, v in summ.items():
        if isinstance(v, dict):
            v = ",".join(f"{a}={b}" for a, b in v.items() if a != "corpus_error")
        parts.append(f"{k}={v}")
    return "; ".join(parts)


def build_report(store: Store, config: Config | None = None, tz=None) -> str:
    """The report text. ``tz`` is the zone timestamps are shown in (default:
    this machine's local zone)."""
    config = config or CONFIG
    tz = tz or datetime.now().astimezone().tzinfo

    def ts(value) -> str:
        return _display_ts(value, tz)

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
        out.append(f"\n[model] trained {ts(row['trained_at'])}  "
                   f"samples={metrics.get('n_samples')} attacks={metrics.get('n_attacks')}")
        if "precision" in rf:
            out.append(f"        RF  precision={rf['precision']} recall={rf['recall']} "
                       f"f1={rf['f1']} (test n={rf.get('test_size')})")
        else:
            out.append(f"        RF  {rf.get('note', 'n/a')}")
    for kind, trained in model_version_checks(store).items():
        msg = mismatch_message(MODEL_KINDS[kind], trained)
        if msg:
            out.append(f"  VERSION MISMATCH - {msg}")

    # --- Top offenders ---
    out.append("\n[top offenders]")
    offenders = store.top_offenders(10)
    if not offenders:
        out.append("  (none)")
    for o in offenders:
        out.append(f"  {o['ip']:<20} detections={o['detections']:<4} last={ts(o['last_seen'])}")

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
    recent = store.recent_detections(15, skip_allowlisted=True)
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

    # --- Watch liveness ---
    #
    # A tailer that has gone blind looks exactly like a quiet one from outside.
    # Surfacing the last request it processed makes the difference checkable
    # here, rather than only in the watch process's own log.
    out.append("\n[watch]")
    activity = store.last_activity()
    if activity is None:
        out.append("  no request processed by `watch` yet "
                   "(never started, or started and never saw traffic)")
    else:
        quiet_for = _seconds_since(activity["last_seen_at"])
        last = ts(activity["last_entry_ts"] or activity["last_seen_at"])
        if quiet_for is None:
            out.append(f"  last request seen {last}")
        elif config.stale_after_seconds and quiet_for >= config.stale_after_seconds:
            out.append(f"  STALE - last request seen {last} ({humanize(quiet_for)} ago)")
            out.append("    `watch` is running but seeing no traffic, or is not running.")
        else:
            out.append(f"  OK - last request seen {last} ({humanize(quiet_for)} ago)")

    # --- Enforcement health ---
    #
    # Writing blocklist.conf always succeeds; the deny rules only take effect
    # once nginx reloads. When that reload keeps failing, NIDS believes IPs are
    # blocked while nginx happily keeps serving them -- a state that went
    # unnoticed for two weeks in production. Surface it here.
    out.append("\n[enforcement]")
    last = store.last_reload()
    if last is None:
        out.append("  nginx has never been reloaded by NIDS "
                   "(no blocks applied yet, or reload was never attempted)")
    elif last["ok"]:
        out.append(f"  OK - last successful reload {ts(last['ts'])}")
    else:
        failures = store.failed_reloads_since_success()
        out.append(f"  NOT ENFORCED - last reload FAILED at {ts(last['ts'])} "
                   f"({failures} failed since the last success)")
        out.append(f"    {last['detail']}")
        out.append("    Blocklist rules are written but nginx has not applied them.")

    # --- Investigator cases ---
    out.append("\n[cases]")
    cases = store.list_cases()
    awaiting = [c for c in cases if c["verdict"] is None]
    failed = [c for c in cases if c["agent_status"] != "ok"]
    # A case the agent never reported on is listed once, under the failures,
    # not again here with an empty type and confidence.
    reported = [c for c in awaiting if c["agent_status"] == "ok"]
    unreported = len(awaiting) - len(reported)
    note = f" ({unreported} without an agent report)" if unreported else ""
    out.append(f"  {len(awaiting)} awaiting a verdict{note}")
    for c in reported[:10]:
        try:
            rep = json.loads(c["report_json"]) if c["report_json"] else {}
        except ValueError:
            rep = {}
        flag = (" likely_false_positive"
                if "likely_false_positive" in rep.get("suggested_followups", []) else "")
        out.append(f"  #{c['id']} {_safe(c['target'])} {_safe(case_type(rep.get('classification', '-')))} "
                   f"confidence={_safe(rep.get('confidence', '-'))}{flag}")
    if failed:
        out.append("  agent did not produce a report:")
        for c in failed[:10]:
            out.append(f"  #{c['id']} {_safe(c['target'])} status={_safe(c['agent_status'])}")

    # --- Agent run ---
    out.append("\n[agents]")
    last_run = store.get_state("last_run")
    if not last_run:
        out.append("  never run")
    else:
        try:
            summ = json.loads(store.get_state("last_run_summary", "{}") or "{}")
        except ValueError:
            summ = {}
        compact = compact_summary(summ)
        out.append(f"  last run {_safe(ts(last_run))}: {_safe(compact)}")
        for k, v in summ.items():
            if isinstance(v, dict):
                if v.get("corpus_error"):
                    out.append(f"  {_safe(k)}: corpus_error: {_safe(v['corpus_error'])}")
                if v.get("deferred"):
                    out.append(f"  {_safe(k)}: deferred {_safe(v['deferred'])}")
    for stage in ("investigate", "propose", "feedback"):
        err = store.get_state(f"last_error_{stage}")
        if err:
            out.append(f"  last_error_{stage}: {_safe(err)}")

    # --- Learned rules ---
    out.append("\n[learned rules]")

    def _rule_text(r) -> str:
        return f"#{r['id']} {_safe(r['field'])}: {_safe(r['pattern'])} - {_safe(_short(r['description']))}"

    proposed = store.learned_rules(["proposed"])
    if not config.learned_rules_enabled:
        # Proposals still wait for a human decision; list them, but say they
        # would not run.
        out.append("  (learned rules disabled — not evaluated by watch/detect)")
        for r in proposed:
            out.append(f"  PENDING  {_rule_text(r)}")
    else:
        shadow = store.learned_rules(["shadow"])
        enforced = store.learned_rules(["enforced"])
        if not (proposed or shadow or enforced):
            out.append("  (none)")
        for r in proposed:
            out.append(f"  PENDING  {_rule_text(r)}")
        for r in shadow:
            st = store.shadow_stats(r["id"])
            out.append(f"  SHADOW   {_rule_text(r)} "
                       f"matches={st['matches']} ips={st['distinct_ips']}")
        for r in enforced:
            out.append(f"  ENFORCED {_rule_text(r)} "
                       f"hits={_enforced_hits(store, r['id'])}")

    # --- Proposals ---
    out.append("\n[proposals]")
    pending = store.list_proposals(pending_only=True)
    out.append(f"  {len(pending)} pending")
    for r in pending[:10]:
        summary = proposal_summary(r)
        out.append(f"  #{r['id']} {_safe(r['kind'])}: {_safe(summary)}")

    # --- Reference logs ---
    out.append("\n[reference logs]")
    try:
        newest = _newest_reference_ts(config.reference_logs)
    except ReferenceUnavailable as exc:
        out.append(f"  UNAVAILABLE - {exc}")
    else:
        age_days = (datetime.now(timezone.utc) - newest).days
        if age_days > config.reference_max_age_days:
            out.append(f"  STALE - newest clean reference request is {age_days} days old")
        else:
            out.append(f"  OK - newest clean reference request {ts(newest.isoformat())} "
                       f"({age_days} days old)")

    out.append("")
    return "\n".join(out)
