# nginx Intrusion Detection System (NIDS)

Learns from nginx/Apache **combined-format** access logs and automatically blocks
attackers by writing nginx `deny` rules. Three detectors run together:

1. **Random Forest** — supervised classifier trained on auto-labeled requests.
2. **Isolation Forest** — unsupervised outlier detection for novel patterns.
3. **Per-IP time-series rate detector** — flags scanning / volumetric bursts.

A source IP is blocked when **any** of those three detectors fires.

A fourth, **behavioral sequence detector**, profiles how each IP *navigates* —
the pages it visits and the order (does it log in before hitting protected
pages? does it hammer one endpoint? is the navigation improbable?) — using a
per-IP session reconstruction (no cookies in the log, so sessions are split on
an idle gap), a first-order page-transition (Markov) model, and an Isolation
Forest over session-level features. Each IP's **origin country** (from a local
MaxMind database) is added as a feature and shown in reports. This detector is
**observe-only**: its score is persisted and surfaced in `report`, but it does
**not** block on its own. Enforcement is production-real
(atomic blocklist write → `nginx -t` → `nginx -s reload`) and degrades to a
logged no-op when nginx isn't installed, so the same code runs on this dev PC and
on a live server.

## Install

```sh
pip install -r requirements.txt
```

Requires Python 3.10+. `scikit-learn`, `pandas`, `numpy`, `chromadb`,
`joblib`, and `geoip2` are used.

### GeoIP country database (optional)

The behavioral detector enriches detections with the origin country. Download a
free **GeoLite2-Country** or **GeoLite2-City** database (`.mmdb`) from MaxMind
(requires a free account) and place it at `data/GeoLite2-City.mmdb` (the
default `NIDS_GEOIP_DB` path — City works too, since City data is a superset of
Country data), or point `NIDS_GEOIP_DB` at an existing `.mmdb`. If the file or
the `geoip2` library is missing, country resolves to `UNKNOWN` and everything
else runs normally. Private/internal (RFC1918) IPs always resolve to `PRIVATE`
without a lookup.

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
- **`nids/sessions.py`** — per-IP sessionization + behavioral session features.
- **`nids/behavior.py`** — page-transition (Markov) + session-outlier model (observe-only).
- **`nids/geoip.py`** — fail-safe MaxMind country lookup.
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
If NIDS runs as a non-root user, set `USE_SUDO=true` (in `.env` or the real
environment) so `nginx -t`/the reload command run via `sudo` — see
[`nginx/README.md`](nginx/README.md#running-as-a-non-root-user-sudo) for the
matching sudoers setup.

## mTLS client-certificate 2FA

A separate, additive subsystem (`mtls/`, `mtls_cli.py`) that has nginx accept
a client certificate — issued by a private CA it runs, tracked in MySQL,
revoked live via an OCSP responder (no nginx reload needed) — as a second
factor ahead of the application. Enforcement is **per-location**, not
blanket: the generated snippet sets `ssl_verify_client optional` and each
`location` block opts in individually (optionally restricted to a specific
certificate identity too). See [`mtls/README.md`](mtls/README.md).

## Tests

```sh
python -m pytest -q
```

## Tuning

All thresholds are environment-overridable (`NIDS_RF_THRESHOLD`,
`NIDS_ISO_CONTAMINATION`, `NIDS_RATE_WINDOW`, `NIDS_RATE_Z`,
`NIDS_RATE_MIN_COUNT`, ...). Behavioral/GeoIP tunables: `NIDS_GEOIP_DB`
(country DB path), `NIDS_SESSION_GAP` (idle seconds that split a session,
default 1800), `NIDS_HOME_COUNTRY` (default `MX`; public IPs from other
countries count as "foreign"), `NIDS_BEHAVIOR_CONTAMINATION`. See
`nids/config.py`.

Any of these can also be set in a `.env` file at the project root (loaded
automatically via `python-dotenv`; real environment variables still win).
One notable non-`NIDS_`-prefixed variable: `USE_SUDO` (default `false`) —
prefixes `nginx -t`/the reload command with `sudo`, for running NIDS as a
non-root user. See [`nginx/README.md`](nginx/README.md#running-as-a-non-root-user-sudo).
