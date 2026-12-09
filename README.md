# nginx Intrusion Detection System (NIDS)

Learns from nginx/Apache **combined-format** access logs and automatically blocks
attackers by writing nginx `deny` rules. Four detectors run together:

1. **Random Forest** — supervised classifier trained on auto-labeled requests.
2. **Isolation Forest** — unsupervised outlier detection for novel patterns.
3. **Per-IP time-series rate detector** — flags scanning / volumetric bursts.
4. **DBSCAN** — density clustering over both per-request features and per-IP
   session shape; a point with no dense neighbourhood is an outlier.

A source IP is blocked when the **Random Forest or the rate detector** fires.
The two unsupervised detectors (Isolation Forest, DBSCAN) **corroborate only** —
they are recorded in the verdict's reason and reported, but never block alone.
The Isolation Forest's `contamination` is a *quota*: it labels a fixed ~5% of
traffic anomalous however clean that traffic is, so letting it decide produced
a steady stream of false positives. DBSCAN has no such quota but is held to the
same rule so a density artefact can never take an IP offline by itself.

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

## Agents (optional, offline)

Three LLM agents, run on demand by `python nids.py agent` against a
**self-hosted Ollama** (nothing leaves the organization; tracing env, endpoint and model are
guarded, `:cloud` models are refused), review what the detector did: one writes
a `CaseReport` for each new block, one proposes a regex rule for clusters of
suspicious requests that were *not* blocked, and one turns your false-positive
verdicts into site facts and proposals. They never run inside `watch` or
`detect`, never edit `.env`, the blocklist or nginx, and a proposed rule must
pass deterministic checks against known-clean logs and then your
`rule approve` -> shadow -> `rule promote` before it can block anything
(`NIDS_LEARNED_RULES=off` disables learned rules). Learned rules use RE2
(`google-re2`, now a requirement). Setup, review workflow, systemd/cron units
and the threshold-measurement and model-comparison scripts:
[`nginx/README.md`](nginx/README.md#agents).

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
python nids.py block --cidr 68.155.0.0/16 --reason "php scan"   # block a range
python nids.py unblock --ip 1.2.3.4  # manual removal (also takes a CIDR)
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

It reads its `MTLS_*` settings from the **same** `.env` as NIDS, so there is
one configuration file for both subsystems;
[`.env.example`](.env.example) lists them alongside the `NIDS_*` ones. The
only real credential among them is `MTLS_DB_PASSWORD` for the MySQL store —
put it in `.env` (gitignored), never in the committed example, or supply it
from the environment instead via the responder's systemd
[`EnvironmentFile=`](mtls/README.md#running-the-ocsp-responder-as-a-systemd-service).

`USE_SUDO` is deliberately shared rather than duplicated per subsystem: it is
one operator-facing "does this box need sudo for nginx" toggle, and both
`nids/blocker.py` and `mtls/nginx_deploy.py` honour it.

## Tests

```sh
python -m pytest -q          # 628 tests (604 pass, 24 skip)
```

The 19 mTLS tests that need MySQL **skip** rather than fail when no local
MariaDB is reachable, so a clean checkout runs green without one — but a green
run on such a machine has not exercised revocation. See
[`mtls/README.md`](mtls/README.md#tests) for what those cover and why they are
not mocked.

Two subsets are documented next to the thing they protect, and can be run on
their own:

* **[Enforcement](nginx/README.md#tests)** — 90 tests over the blocklist,
  subnet guards, reload path and block expiry. None need nginx or root.
* **[Agents](nginx/README.md#agent-tests)** — the agent layer, learned rules
  and the two end-to-end scenarios, all against a fake model; no network.
  `tests/test_agent_live.py` is an optional real-server smoke test, skipped
  unless `NIDS_TEST_OLLAMA=1`.
* **[mTLS](mtls/README.md#tests)** — 32 tests over the CA, certificate
  lifecycle and OCSP responder; 19 need MariaDB.

Most other files map to a module. These are the ones worth knowing about:

| Suite | What it pins |
|---|---|
| `test_php_scan_regression.py` | The production incident, replayed from 30 verbatim log lines in `samples/php_scan_20260816.log`. Includes the hardest case: a model trained on clean traffic only — no PHP anywhere — must still block the scan on its **first** request. |
| `test_signature_block.py` | Which signatures may block without the classifier having been trained on them, and — equally important — which may not. `is_scanner_ua` fires on 44 clean requests (internal tooling) and `sensitive_path` matches the site's own `Config.aspx`, so both are excluded by measurement, not opinion. |
| `test_decide_policy.py` | The verdict policy: signature/RF/rate block; the Isolation Forest and DBSCAN corroborate only, never alone. |
| `test_netblock.py`, `test_cidr_blocking.py` | Subnet escalation and its four guards. One bad range rule denies the whole site, so every refusal path is exercised — private space, allowlist overlap, the prefix floor, `0.0.0.0/0`. ([detail](nginx/README.md#tests)) |
| `test_dbscan.py` | Inductive scoring from persisted core samples, k-distance `eps` tuning, and going **inert** on degenerate data rather than flagging everything. |
| `test_labeler.py`, `test_site_extensions.py` | The labelling rules and the self-correcting ones — a foreign extension returning 200 means the learned set is wrong, not that a request is an attack. |
| `test_enforcement_health.py` | A failed nginx reload is recorded and surfaced. This is the gap that let a scan run unnoticed for two weeks: the blocklist was written, nginx never applied it. ([detail](nginx/README.md#tests)) |
| `test_mtls_ocsp_responder.py` | Revoking a certificate flips a running responder's answer GOOD → REVOKED with no restart and no cache — the property the mTLS design rests on. ([detail](mtls/README.md#tests)) |
| `test_observe_only.py` | The behavioral model changes **no** verdict — two detectors over identical input must agree request-for-request. |

Several exist because a bug got past review and into production; the docstrings
name the incident, so please don't quietly relax an assertion to make a change
pass.

## Tuning

All thresholds are environment-overridable (`NIDS_RF_THRESHOLD`,
`NIDS_ISO_CONTAMINATION`, `NIDS_RATE_WINDOW`, `NIDS_RATE_Z`,
`NIDS_RATE_MIN_COUNT`, ...). Behavioral/GeoIP tunables: `NIDS_GEOIP_DB`
(country DB path), `NIDS_SESSION_GAP` (idle seconds that split a session,
default 1800), `NIDS_HOME_COUNTRY` (default `MX`; public IPs from other
countries count as "foreign"), `NIDS_BEHAVIOR_CONTAMINATION`. See
`nids/config.py`.

### Subnet (CIDR) blocking

Blocking single addresses does not stop an attacker who rotates them: the
16 Aug 2026 PHP scan came from two hosts in `68.155.0.0/16`, eleven hours
apart, and blocking the first did nothing about the second.

Once `NIDS_CIDR_MIN_IPS` (default 2) distinct hosts inside one subnet have been
blocked, NIDS escalates to a single `deny <network>;` rule and supersedes the
individual host rules (their rows stay, marked `covered by <cidr>`).
`NIDS_BLOCK_CIDR_PREFIX` (default 24, and `NIDS_BLOCK_CIDR_PREFIX6` default 64)
sets how wide that subnet is; set `NIDS_CIDR_ESCALATION=false` to disable it.

Note the default /24 is deliberately conservative — 256 addresses rather than
65,536. The two IPs in the incident above sit in *different* /24s, so at the
default they would not have escalated together; use `NIDS_BLOCK_CIDR_PREFIX=16`
if you want a whole ISP allocation covered on the evidence of two hosts.

#### Blocking a range by hand

Automatic escalation only fires once enough hosts in *one* subnet have been
blocked. To block a range you already know is hostile — including the case
above, whose two IPs never share a /24 — do it explicitly:

```sh
python nids.py block --cidr 68.155.0.0/16 --reason "php scan 2026-08-16"
```
```
deny 68.155.0.0/16;  # php scan 2026-08-16
```

The reason is recorded in the rule, so a blocklist stays auditable months
later. Host bits are normalised (`68.155.146.130/24` becomes
`68.155.146.0/24`), a bare address blocks that single host, and any existing
host rules the range covers are superseded rather than left as duplicates.
`python nids.py unblock --ip 68.155.0.0/16` removes it again — `unblock` takes
either form.

On a server where NIDS runs as a non-root user, run this **as that user**
(`sudo -u oper python nids.py block ...`): it rewrites the blocklist and
reloads nginx through the same path as an automatic block, so it needs no
extra sudoers entries but will leave root-owned files if run as root. See
[`nginx/README.md`](nginx/README.md#manual-blocks-under-the-same-grant).

**Four guards apply to both the automatic and manual paths**, because one bad
rule denies the whole range: a prefix floor (`NIDS_CIDR_MIN_PREFIX`, default 16)
so a typo cannot produce `deny 0.0.0.0/0`; a refusal to block private,
loopback, link-local, multicast or reserved space (98% of this site's traffic
is RFC1918 — a /16 over it would deny every internal user); and two allowlist
checks, covering both a trusted IP inside the range and a trusted CIDR that
overlaps it. A refused block names the guard that stopped it and exits
non-zero, rather than silently doing nothing:

```sh
$ python nids.py block --cidr 10.10.0.0/16 --reason oops
Refusing to block 10.10.0.0/16: 10.10.0.0/16 is a private range and must never be blocked
```

### Scan detection

`NIDS_SITE_EXTENSIONS` — the file extensions this site legitimately serves,
comma-separated (e.g. `aspx,axd,gif,jpg,png,pdf`). Anything else is treated as
a technology-fingerprinting probe: a `.php` request against an ASP.NET-only
site is an attack by construction. **Leave it empty (the default) to learn the
set automatically** from the site's own successful (2xx) traffic at train time;
the learned set is stored in the model bundle and printed by `train`. Only 2xx
counts, deliberately — a redirect is not proof the site serves that file type.
Set it explicitly to override the learned set, e.g. to hard-pin it so a
poisoned training log cannot teach NIDS that `.php` is normal.
`NIDS_SITE_EXT_MIN_COUNT` (default 5) is how many successful requests an
extension needs before it counts as part of the site.

`NIDS_RECON_WINDOW` (default 3600s) and `NIDS_RECON_MIN_PATHS` (default 30)
govern long-horizon scan detection: an IP requesting this many *distinct
failing* paths within the window is walking a path list. This is a much longer
horizon than `NIDS_RATE_WINDOW` (10s), which by design cannot see a scan spread
over minutes. It is counted in distinct failing paths rather than a 4xx
*fraction* because redirect-then-404 pairs dilute that fraction to near the
threshold.

`NIDS_DBSCAN_EPS` (default 0 = auto-tune from the data via the k-distance
heuristic), `NIDS_DBSCAN_MIN_SAMPLES` (5), `NIDS_DBSCAN_EPS_PERCENTILE` (95).
DBSCAN is a **corroborating** signal only — like the Isolation Forest it can
add to a verdict another detector reached, but never block on its own.

Any of these can also be set in a `.env` file at the project root (loaded
automatically via `python-dotenv`; real environment variables still win).
Copy [`.env.example`](.env.example) to `.env` as a starting point — it lists
every variable with its default, all commented out, so an uncommented line is
always a deliberate override. `.env` itself is gitignored; keep real
credentials (e.g. `MTLS_DB_PASSWORD`) there.
One notable non-`NIDS_`-prefixed variable: `USE_SUDO` (default `false`) —
prefixes `nginx -t`/the reload command with `sudo`, for running NIDS as a
non-root user. See [`nginx/README.md`](nginx/README.md#running-as-a-non-root-user-sudo).
