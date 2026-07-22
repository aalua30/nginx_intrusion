# nginx Intrusion Detection System (NIDS)

Learns from nginx/Apache **combined-format** access logs and automatically blocks
attackers by writing nginx `deny` rules. Three detectors run together:

1. **Random Forest** — supervised classifier trained on auto-labeled requests.
2. **Isolation Forest** — unsupervised outlier detection for novel patterns.
3. **Per-IP time-series rate detector** — flags scanning / volumetric bursts.

A source IP is blocked when **any** detector fires. Enforcement is production-real
(atomic blocklist write → `nginx -t` → `nginx -s reload`) and degrades to a
logged no-op when nginx isn't installed, so the same code runs on this dev PC and
on a live server.

## Install

```sh
pip install -r requirements.txt
```

Requires Python 3.10+. `scikit-learn`, `pandas`, `numpy`, `chromadb`, and
`joblib` are used.

## Usage

```sh
python nids.py train                 # learn from the configured access.log
python nids.py detect                # batch-score the log + apply blocks
python nids.py detect --log PATH     # ...score a specific log file
python nids.py watch  --log PATH     # live tail + real-time blocking
python nids.py report                # operator summary (offenders, metrics, blocklist)
python nids.py unblock --ip 1.2.3.4  # manual removal
```

The default log is `C:\xampp\apache\logs\access.log` (override with
`NIDS_DEFAULT_LOG` or `--log`).

## How it works

```
access.log ─▶ parser ─▶ features ─┬─(train)─▶ label ─▶ fit RF + IsolationForest ─▶ data/models/*.joblib
                                  └─(detect)▶ score ─▶ decision ─▶ blocker ─▶ nginx/blocklist.conf + reload
                                                         │
                                                         └─▶ SQLite (events, detections, blocklist)
                                                             ChromaDB (attack fingerprints)
```

- **`nids/parser.py`** — tolerant combined-log parser.
- **`nids/features.py`** — per-request + per-IP rolling-window features.
- **`nids/signatures.py`** — SQLi / XSS / traversal / RCE / scanner signatures.
- **`nids/labeler.py`** — rule-based auto-labeling (no external dataset needed).
- **`nids/models.py`** — RF, Isolation Forest, and the rate detector.
- **`nids/detector.py`** — combines scores into an explainable verdict.
- **`nids/blocker.py`** — nginx blocklist + reload hook.
- **`nids/store.py`** — SQLite + ChromaDB persistence.
- **`nids/tailer.py`** — live log follower.
- **`nids/report.py`** — operator report.

Runtime state lives under `data/` (SQLite DB, joblib models, Chroma store) and
`nginx/blocklist.conf` — all git-ignored and regenerated.

## Deploying to a real nginx host

See [`nginx/README.md`](nginx/README.md). In short: add
`include /path/nginx/blocklist.conf;` to your `http`/`server` block, ensure the
NIDS user may run `nginx -s reload`, and run `python nids.py watch` as a service.

## Tests

```sh
python -m pytest -q
```

## Tuning

All thresholds are environment-overridable (`NIDS_RF_THRESHOLD`,
`NIDS_ISO_CONTAMINATION`, `NIDS_RATE_WINDOW`, `NIDS_RATE_Z`,
`NIDS_RATE_MIN_COUNT`, ...). See `nids/config.py`.
