# nginx enforcement

`blocklist.conf` is generated and maintained by the NIDS (`nids/blocker.py`). It
contains one `deny <target>;` line per active block, in nginx
`http`/`server`-context syntax, where the target is either a single address
(`deny 68.155.146.130;`) or a whole range (`deny 68.155.0.0/16;`). Do **not**
edit it by hand — it is rewritten atomically on every block, unblock, and
expiry sweep.

## Activate on a real nginx server

Add a single `include` inside an `http` or `server` block, then reload:

```nginx
http {
    # ...
    include /path/to/nginx_intrusion/nginx/blocklist.conf;
}
```

```sh
nginx -t && nginx -s reload
```

The NIDS does this automatically after each change: it runs `nginx -t` to
validate the config and only then `nginx -s reload`. If the `nginx` binary is not
on PATH (as on a dev box without nginx installed), it logs the intended command
instead of failing.

## Running as a non-root user (sudo)

`watch`/`detect` normally need root to run `nginx -t` and reload nginx. Rather
than hand-editing `NIDS_VALIDATE_CMD`/`NIDS_RELOAD_CMD` to embed `sudo`
yourself, set `USE_SUDO=true` (in `.env` or the real environment) and leave
those two commands as their plain defaults — NIDS prefixes both with `sudo`
at call time (see `nids/blocker.py`).

1. Find the exact binary paths (they vary by distro — don't guess):
   ```sh
   which nginx
   which systemctl
   ```
2. Create a dedicated sudoers drop-in (always via `visudo`, which syntax-checks
   before saving — never edit `/etc/sudoers` directly):
   ```sh
   sudo visudo -f /etc/sudoers.d/nids-oper
   ```
   Add exactly the two commands NIDS needs, using the real user that runs NIDS
   (e.g. `oper`) and the paths from step 1 — no wildcards, no other commands:
   ```
   oper ALL=(root) NOPASSWD: /usr/sbin/nginx -t
   oper ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx
   ```
   (Swap the second line for `/usr/sbin/nginx -s reload` if you reload nginx
   directly instead of via systemd — just make sure it matches `NIDS_RELOAD_CMD`.)
3. Fix permissions (`visudo` normally does this, but confirm):
   ```sh
   sudo chmod 0440 /etc/sudoers.d/nids-oper
   sudo chown root:root /etc/sudoers.d/nids-oper
   ```
4. Test as the NIDS user, not as yourself — `-n` fails instead of prompting if
   a password would still be required:
   ```sh
   sudo -u oper sudo -n /usr/sbin/nginx -t
   sudo -u oper sudo -n /usr/bin/systemctl reload nginx
   ```
5. Set `USE_SUDO=true` and leave `NIDS_VALIDATE_CMD`/`NIDS_RELOAD_CMD` at their
   plain defaults (`nginx -t` / `nginx -s reload`, or override the reload
   command to `systemctl reload nginx` if that's what you scoped in step 2).

This keeps the passwordless grant as narrow as possible: only these two exact
command lines run without a password, with absolute paths so a `PATH` trick
can't substitute a different binary.

### Manual blocks under the same grant

`python nids.py block --cidr <range>` and `python nids.py unblock --ip <target>`
rewrite `blocklist.conf` and reload nginx through exactly the same code path as
an automatic block (`Blocker.write_file` + `Blocker.reload`). **No extra sudoers
entries are needed** — the two commands scoped above already cover them.

Run them **as the NIDS user**, not as root or as yourself:

```sh
sudo -u oper python nids.py block --cidr 68.155.0.0/16 --reason "php scan 2026-08-16"
```

Running as a different user is the trap here. Both commands write
`data/nids.db` and `blocklist.conf`, and anything they create is owned by the
user that ran them. A single `sudo python nids.py block ...` can therefore leave
root-owned files that the `oper` service can no longer write — after which
blocking fails with a permission error that says nothing about sudo. If that
happens, `sudo chown -R oper: data/ nginx/blocklist.conf` puts it back.

Confirm the rule actually reached nginx afterwards:

```sh
sudo -u oper python nids.py report   # see the [enforcement] section
grep deny /path/to/nginx_intrusion/nginx/blocklist.conf
```

A rule in the file is **not** a rule in force. If `[enforcement]` reports
`NOT ENFORCED`, the deny lines were written but nginx never applied them —
which is usually this sudoers configuration being wrong, and is worth fixing
before trusting any block.

## Running `watch` as a service

Run `watch` under systemd, not in a tmux or screen session. With
`integrations/systemd/nids-watch.service` it restarts on failure, starts at
boot, and logs to the journal. A service for a fixed user is also not tied to
a login session. In tmux, systemd-logind (`RemoveIPC=yes`, the default)
deletes the user's `/dev/shm` files when their last SSH session ends, under
the still-running process. That is how the `multiprocessing/synchronize.py`
`FileNotFoundError` tracebacks appeared on the console in December 2026.

```sh
# stop the tmux copy first: attach, then Ctrl-C
sudo cp integrations/systemd/nids-watch.service /etc/systemd/system/
sudo sed -i 's|/path/to/nginx_intrusion|'"$PWD"'|g' /etc/systemd/system/nids-watch.service
sudoedit /etc/systemd/system/nids-watch.service   # User= the NIDS service user
sudo systemctl daemon-reload
sudo systemctl enable --now nids-watch
systemctl status nids-watch
journalctl -u nids-watch -f
```

- The unit stops `watch` with SIGINT, the same as Ctrl-C, so it exits
  cleanly.
- It deliberately does not set `NoNewPrivileges`: that would break the
  sudo grant for `nginx -t` and reload above.
- Edit `.env`, then `sudo systemctl restart nids-watch` to apply. Retraining
  also needs a restart, because `watch` loads the models at start.

If you must keep a tmux session for now, `sudo loginctl enable-linger oper`
stops logind from removing that user's `/dev/shm` files at logout.

### Use one interpreter, and train with it

A model only loads under the scikit-learn version that saved it.
`requirements.txt` pins scikit-learn to an exact version for that reason.
scikit-learn 1.10 changed the pickled tree format, so a model saved by 1.9
does not load at all under 1.10. Use the same interpreter (the venv's
`.venv/bin/python`) for `train`, `watch`, `report` and `health`, in the
systemd units, and in `python=` of `/var/ossec/etc/nids-block.conf`.

After any scikit-learn upgrade, retrain and restart:

```sh
.venv/bin/python nids.py train --log <clean log>
sudo systemctl restart nids-watch
```

Until then `watch` refuses to start with one `ERROR: cannot load the model
file ...` line naming both versions, or warns if the old model still loads.
`report` prints `VERSION MISMATCH` under `[model]`, and `health` reports
`model: version_mismatch`, which raises Wazuh rule 100531.

## Is `watch` still seeing traffic?

A tailer that has gone blind and one watching a quiet site look identical from
outside: the process is up, the log is silent, nothing complains. A logrotate
bug hid that way for a day before a PHP scan went unblocked.

`watch` now warns when it has processed no request for `NIDS_STALE_AFTER`
seconds (default 1800), and records a heartbeat that `report` reads back:

```
$ python nids.py report
[watch]
  STALE - last request seen 2026-09-06T03:14:02-06:00 (14h ago)
    `watch` is running but seeing no traffic, or is not running.
```

In the watch log itself:

```
WARNING nids.tailer: no requests seen for 31m - is nginx still writing to this log?
WARNING nids.tailer: traffic resumed after 34m of silence
```

It warns once per quiet period and re-arms when traffic returns, so a long
outage cannot flood the log. Set `NIDS_STALE_AFTER=0` to disable it — sensible
only for a site that genuinely goes silent overnight. For reference, the
largest real gap between requests on this deployment's busiest day was one
minute.

## Configuration

Override via environment variables, or in a `.env` file at the project root
(loaded automatically via `python-dotenv`; real environment variables still
win). Copy [`../.env.example`](../.env.example) to `.env` as a starting point —
it lists every variable below with its default, commented out, so an
uncommented line is always a deliberate override. `.env` is gitignored.

On a host where NIDS runs as a non-root service user, that file has to be
readable by **that** user, not just by you:

```sh
sudo chown oper:oper /path/to/nginx_intrusion/.env
sudo chmod 0600 /path/to/nginx_intrusion/.env
```

The two failure modes differ, and only one is loud. A `.env` that exists but
that user cannot read raises `PermissionError` on startup — `python-dotenv`
checks `os.path.isfile()` and then opens without catching, so the service
simply refuses to start. A `.env` that is *missing* is silent: every setting
falls back to its default, `USE_SUDO` included, and the first you hear of it is
a reload that never applied. If blocks stop taking effect, check the
`[enforcement]` section of `python nids.py report`.

Full reference (see `nids/config.py`):

| Variable            | Default          | Meaning                                   |
|---------------------|------------------|-------------------------------------------|
| `NIDS_BLOCKLIST_PATH` | `nginx/blocklist.conf` | Where the deny list is written      |
| `NIDS_NGINX_BIN`    | `nginx`          | nginx binary used for the PATH check      |
| `NIDS_RELOAD_CMD`   | `nginx -s reload`| Reload command (e.g. `systemctl reload nginx`) |
| `NIDS_VALIDATE_CMD` | `nginx -t`       | Config-validation command run before reload |
| `USE_SUDO`          | `false`          | Prefix the validate/reload command with `sudo` (see `.env`) |
| `NIDS_ALLOWLIST`    | `127.0.0.1,::1`  | Comma-separated IPs and/or CIDR networks (e.g. `10.10.0.0/16`) that are never blocked |
| `NIDS_BLOCK_TTL`    | `0`              | Block lifetime in seconds (0 = permanent). Expired blocks are lifted by `watch` within a minute, and at the start of every `detect` run; a repeat offence pushes the expiry forward |
| `NIDS_CIDR_ESCALATION` | `true`        | Escalate to a subnet block once enough hosts in one range are blocked |
| `NIDS_CIDR_MIN_IPS` | `2`              | Distinct blocked hosts in a subnet before escalating |
| `NIDS_BLOCK_CIDR_PREFIX` | `24`        | Subnet size to escalate to (`16` covers a whole ISP allocation) |
| `NIDS_BLOCK_CIDR_PREFIX6` | `64`       | Same, for IPv6 |
| `NIDS_CIDR_MIN_PREFIX` | `16`          | Hard floor on block width — anything wider is refused outright |
| `NIDS_STALE_AFTER`  | `1800`           | Warn when `watch` has seen no request for this many seconds (0 disables) |
| `NIDS_HEARTBEAT`    | `60`             | Minimum seconds between watch-liveness writes |
| `NIDS_RECON_WINDOW` | `3600`           | Long-horizon scan window in seconds — the span over which distinct failing paths from one IP are counted |
| `NIDS_RECON_MIN_PATHS` | `30`          | Distinct *failing* paths from one IP within that window before it counts as a path-walking scan |
| `NIDS_GEOIP_DB`     | `data/GeoLite2-City.mmdb` | MaxMind DB for IP geolocation — Country or City edition (missing → country `UNKNOWN`) |
| `NIDS_SESSION_GAP`  | `1800`           | Idle seconds that split a per-IP behavioral session |
| `NIDS_HOME_COUNTRY` | `MX`             | Public IPs from other countries count as "foreign" |
| `NIDS_BEHAVIOR_CONTAMINATION` | `0.05` | Isolation-Forest contamination for the behavioral model |

The behavioral sequence detector + country enrichment are **observe-only**: they
are recorded and shown in `python nids.py report`, but never add a `deny` rule.

The recon window is deliberately far longer than `NIDS_RATE_WINDOW` (10s), which
by design cannot see a scan spread over minutes. It counts distinct *failing*
paths rather than a 4xx *fraction*, because a site that answers each probe with
a redirect before the 404 dilutes that fraction to near the threshold — on real
traffic it sat at 0.494 against a 0.5 cut-off.

The remaining detection tunables — `NIDS_SITE_EXTENSIONS` (which file types this
site legitimately serves; learned from its own 2xx traffic when unset) and the
`NIDS_DBSCAN_*` knobs — are documented in the root
[`../README.md`](../README.md#scan-detection).

## Agents

Optional, **offline** LLM agents help review what the detector did. They never
run inside `watch` or `detect` (those stay deterministic and model-free), they
never touch `.env`, the blocklist or nginx, and every change they cause is a
human command. The model is a self-hosted [Ollama](https://ollama.com); no log
data leaves the organization.

| Agent (`agent --only ...`) | What it does |
|---|---|
| `investigate` | One structured `CaseReport` per newly blocked address or range. Read it with `case show`. |
| `propose` | Clusters unblocked anomalies and proposes one regex rule per cluster. Deterministic checks decide whether a human ever sees it. |
| `feedback` | Turns an operator verdict into site facts (memory) and proposals (allowlist, site extensions, label exceptions). |

### Settings

All off by default; see [`../.env.example`](../.env.example) for the full list.

| Variable | Default | Meaning |
|---|---|---|
| `NIDS_AGENT_ENABLED` | `false` | Master switch for `python nids.py agent` |
| `NIDS_AGENT_OLLAMA_URL` | `http://127.0.0.1:11434` | The only host model traffic goes to |
| `NIDS_AGENT_MODEL` | *(empty)* | Must be set; empty is refused |
| `NIDS_AGENT_MAX_CASES` / `_MAX_CLUSTERS` | `20` / `5` | Model calls per run, per stage |
| `NIDS_AGENT_CALL_TIMEOUT` | `180` | Seconds per call |
| `NIDS_AGENT_TEMPERATURE` | `0.1` | |
| `NIDS_AGENT_NUM_CTX` | `16384` | Context window per call; Ollama's own 4096 is too small for a real case |
| `NIDS_AGENT_THINK` | `false` | Model "thinking"; ~11x slower on a CPU-only server |
| `NIDS_AGENT_ISO_CUT`, `_MIN_CLUSTER`, `_MIN_CLUSTER_IPS` | `0.7`, `5`, `2` | What counts as a leftover and a worthwhile cluster. **Provisional**, see [Measuring the thresholds](#measuring-the-thresholds) |
| `NIDS_AGENT_COVERAGE`, `_CHECK_BUDGET`, `_COMMON_PAGES` | `0.8`, `30`, `50` | Rule gates: minimum cluster coverage, reference-scan time budget (s), how many top 2xx pages a rule may never match |
| `NIDS_AGENT_MEMORY_DB` | `data/agent_memory.db` | Agent memory (separate from `nids.db`) |
| `NIDS_REFERENCE_LOG` | `logs/access.log-20261205` … `-20261211` (7 days) | Known-clean logs a proposed rule must not match |
| `NIDS_REFERENCE_MAX_AGE_DAYS` | `30` | `report` warns when the newest clean request is older |
| `NIDS_LEARNED_RULES` | `on` | Kill switch, see below |

### Three guards before any request

All three run before a chat client exists, on every `agent` run (`nids/agents/llm.py`):

1. **Tracing guard.** LangChain's LangSmith integration would POST every
   prompt (log excerpts included) to `api.smith.langchain.com` or another
   tracing server. `agent` refuses to start if any of `LANGSMITH_TRACING`,
   `LANGSMITH_TRACING_V2`, `LANGCHAIN_TRACING`, `LANGCHAIN_TRACING_V2`,
   `LANGSMITH_OTEL_ENABLED` or `LANGSMITH_OTEL_ONLY` is set to anything other
   than an explicit false (`""`, `0`, `false`, `no`, `off`), or if any of
   `LANGSMITH_ENDPOINT`, `LANGCHAIN_ENDPOINT`, `LANGSMITH_RUNS_ENDPOINTS` or
   `LANGSMITH_TRACING_MODE` is set at all. (langsmith reads `TRACING_V2`, then
   `TRACING`, under both the `LANGSMITH_` and `LANGCHAIN_` prefixes.) As a
   cross-check it then asks langsmith itself (`tracing_is_enabled()`, cache
   cleared first) and refuses if that says yes. `.env` counts: it is loaded
   into the environment. The message names the variable.
2. **Endpoint guard.** `NIDS_AGENT_OLLAMA_URL` must resolve, for every address, to
   loopback or private space (127/8, ::1, 10/8, 172.16/12, 192.168/16, fc00::/7).
   The list is explicit, not "not public", so tunnel and translation ranges
   (Teredo, 6to4, NAT64) are refused. Use an IP literal for
   `NIDS_AGENT_OLLAMA_URL` (e.g. `http://192.168.13.151:11434`), not a host
   name: the guard resolves the name once and the HTTP client resolves it
   again, so a name whose DNS answer changes in between (DNS rebinding) could
   point the second lookup at a public host. A literal has nothing to rebind.
3. **Model guard.** The configured model must appear in the server's
   `/api/tags`, must have no `remote_host`/`remote_model`, no `:cloud`/`-cloud`
   tag, and must advertise the `tools` capability. `:cloud` models are refused
   even when the URL is private, because Ollama forwards them to ollama.com:
   the log excerpts in the prompt would leave the building through your own
   server.

Model traffic ignores proxy environment variables and does not follow
redirects (the `/api/tags` lookup refuses them outright). A refusal makes
`agent` exit 2 and call nothing.

The transport is plain HTTP to a LAN address. That is acceptable only on a
network you control; put the model host on the same segment or behind a
private tunnel, never across the internet.

### Learned rules use RE2

Learned rules run on [RE2](https://github.com/google/re2) (the `google-re2`
package, in `requirements.txt`), so a model-written pattern cannot cause
catastrophic backtracking. `google-re2` is now needed to even import the
detector. RE2 differs from Python `re`:

* `\d`, `\w` and `\b` are ASCII-only;
* `$` does not match before a trailing newline, and `\Z` is unsupported;
* backreferences and lookarounds are unsupported (a rule using them fails the checks).

A rule sees only the first **16 KiB** (16384 characters) of its field. That is
above nginx's default request-line and header limits (~8 KiB, from
`large_client_header_buffers`), so an attacker cannot pad a request to push
the attack out of the window. The proposal checks truncate the same way, so
they test exactly what `watch` runs. If you raise nginx's buffers above 16 KiB,
know that anything past the window is not matched.

### Running it

```sh
python nids.py agent               # all stages
python nids.py agent --only propose
```

One run at a time (a lock in the database; a second run exits 0 and says so).
A lock left by a crashed run is taken over once it is older than
`max(3600, 2 x (MAX_CASES + MAX_CLUSTERS) x CALL_TIMEOUT + 1800)` seconds
(each call may be retried once). A stage that fails is recorded and shown in
`report`, and does not stop the others. Exit codes: 0 ok, 1 a stage failed,
2 refused by a guard.

Retry limits, so one bad item cannot stall a stage forever:

* **propose**: a cluster the model answers `no_rule` for is remembered
  (`propose_no_rule:<cluster key>` in `agent_state`) and not asked again;
  a cluster whose call fails three times is stored as `gate_failed`. Either
  way the watermark moves past it.
* **feedback**: a verdicted case whose processing raises is retried on the
  next run; on the third failure (`feedback_attempts:<case id>`) it is logged,
  counted `poisoned` in the run summary and skipped, so later verdicts are
  still processed. A failing fact extractor is not a failure: the case gets no
  site facts (`extract_error`), its proposals are still made, and a retry does
  not store the same fact twice.

systemd (`/etc/systemd/system/nids-agent.service` and `.timer`). It is
`Type=oneshot` and deliberately has **no** `Restart=on-failure`: a failed
run (a down model server, say) should wait for the next tick, not hammer it.

```ini
# nids-agent.service
[Unit]
Description=NIDS agents (one pass)
After=network-online.target

[Service]
Type=oneshot
User=oper
WorkingDirectory=/path/to/nginx_intrusion
ExecStart=/path/to/nginx_intrusion/.venv/bin/python nids.py agent
```

```ini
# nids-agent.timer
[Unit]
Description=Run the NIDS agents every 15 minutes

[Timer]
OnCalendar=*:0/15
Persistent=false

[Install]
WantedBy=timers.target
```

`sudo systemctl enable --now nids-agent.timer`. Or from cron, every 15 minutes:

```cron
*/15 * * * * cd /path/to/nginx_intrusion && .venv/bin/python nids.py agent >> data/agent.log 2>&1
```

### Review workflow

Nothing a model says is acted on until you say so.

```sh
python nids.py report                          # [agents] section: cases, proposals, errors
python nids.py case list --open
python nids.py case show 7                     # the model's CaseReport
python nids.py case verdict 7 tp               # or: fp --note "198.51.100.4 is our uptime poller"
python nids.py rule list --status proposed
python nids.py rule show 3                     # pattern + check report
python nids.py rule approve 3                  # proposed -> shadow
#   ... let `watch`/`detect` run; shadow rules record matches, change no verdict
python nids.py rule promote 3                  # shadow -> enforced (shows match stats; --yes to skip the prompt)
python nids.py rule retire 3                   # or: rule reject 3 (proposed only)
python nids.py proposal list --pending
python nids.py proposal accept 5               # label exception: applied at next train
```

A rule only reaches `proposed` after the deterministic gates pass: valid RE2,
no match in the reference logs, covers the cluster, matches no common site
page, and is not already covered by a built-in signature or another rule.
Otherwise it is stored as `gate_failed` and never shown for approval.

You can write a rule yourself, for example for a new CVE, with `rule add`. It
goes through the same gates, with your `--example` texts standing in for the
cluster, and lands as `proposed`, so it still needs `rule approve`:

```sh
python nids.py rule add --field path --pattern '(?i)::\$data' \
  --description 'IIS alternate data stream' --example '/admin/report.aspx::$DATA'
```

From Git Bash on Windows, prefix the command with `MSYS_NO_PATHCONV=1`.
Otherwise arguments that start with `/` are rewritten to Windows paths and the
coverage gate fails.

An
enforced rule blocks like a built-in signature (reason `learned:<id>`); the
allowlist is still checked first. `proposal accept` for an allowlist or site
extension **prints the `.env` line to add and never edits `.env`**; restart
`watch` after you add it. The line is rebuilt from the configuration in force
when you accept (so accepting two pending allowlist proposals in turn keeps
both), followed by `adds: ...` naming what is new. An `fp` verdict on a block
caused by a learned rule also proposes retiring that rule, with or without a
note.

The feedback agent sees at most the 20 newest events of the case target, and
checks a proposed label exception against at most the 2000 newest events of
each true-positive target.

`watch` re-reads the rule set within 30 seconds of a promotion; no restart.

### Reference logs and the 30-day warning

Proposed rules are checked against the logs in `NIDS_REFERENCE_LOG`. Setting
that variable is your **attestation** that those logs contain no attack
traffic: a rule that matches nothing in them is assumed safe. Only point it at
logs you have reviewed. If any listed file is missing, unreadable or empty, or
fewer than 90% of its non-empty lines parse (a format change), the
check fails closed: nothing is proposed, the watermark does not advance, and
`agent` prints a warning. `report` shows the reference logs as `OK`,
`STALE` (newest clean request older than `NIDS_REFERENCE_MAX_AGE_DAYS`, 30 by
default) or `UNAVAILABLE`. Refresh them (and re-attest) when you see `STALE`.

### Kill switch

`NIDS_LEARNED_RULES=off` (also `0`, `false`, `no`) makes `watch` and `detect`
ignore every learned rule, enforced or shadow, on the next start. Built-in
detection is unchanged. Rules stay in the database; set it back to `on` to resume.
`report` still lists rules awaiting a decision, under "learned rules disabled
— not evaluated by watch/detect".

### Measuring the thresholds

The numeric defaults above are provisional. `scripts/measure_agent_thresholds.py`
scores the reference logs with the current model and prints **aggregates only**
(counts, percentiles, shares; never a path, address, user agent or log line, so
the output is safe to paste):

```sh
python scripts/measure_agent_thresholds.py                    # NIDS_REFERENCE_LOG, current model
python scripts/measure_agent_thresholds.py --logs a.log b.log --model-db data/nids.db
```

It prints the `iso_score` percentiles (p50/p90/p95/p99), the leftover count for
each candidate `NIDS_AGENT_ISO_CUT` (0.6 to 0.8), the cluster count for each
`NIDS_AGENT_MIN_CLUSTER` (3, 5, 10), and how concentrated the distinct 2xx
paths are (share covered by the top 25/50/100). Pick a cut that leaves few
clean-traffic leftovers, set it in `.env`, and record the numbers next to the
default in `nids/config.py`. It needs a trained model (exit 2 otherwise).

### Choosing a model

`scripts/compare_agent_models.py` makes N (default 20) synthetic `CaseReport`
calls per model, through the same guards, and prints the schema-valid rate and
the median and p95 latency:

```sh
python scripts/compare_agent_models.py                         # qwen3.8:latest qwen3.5:27b gemma4:26b-a4b qwen3-coder:30b
python scripts/compare_agent_models.py --runs 10 gemma4:26b-a4b
```

Prefer the best valid-rate; break ties on latency.

Recorded 2026-12-10 against the site's Ollama server, which runs on CPU only
(`size_vram: 0` in `/api/ps`):

| Model | Calls | Valid | Median | p95 |
|---|---|---|---|---|
| `gemma4:26b-a4b` | 20 | 100% | 87.5 s | 98.8 s |

The dense 27B models (`qwen3.5:27b`, and `qwen3.8:latest`, which is 27.3B) took
several minutes per call on that server and were stopped unmeasured.
`gemma4:26b-a4b` is the chosen `NIDS_AGENT_MODEL`.

Those numbers were taken with the model's "thinking" on and Ollama's default
4096-token context, which a live run on 2026-12-17 showed to be wrong for real
cases. A ~3.9k-token investigation prompt left no room to answer
(`done_reason: length`, empty output, case stored as `invalid_output`). The
same prompt with `num_ctx` 16384 took 323 s with thinking on and 29 s with it
off, with an equally good report. The defaults are now
`NIDS_AGENT_NUM_CTX=16384` and `NIDS_AGENT_THINK=false`.

Without thinking, expect ~30–60 s per call. The first call after a settings
change is slower while Ollama reloads the model. A full run at the default caps
(20 cases + 5 clusters) can still pass the 15-minute timer above. If `report`
shows runs overlapping, lower the caps (for example `NIDS_AGENT_MAX_CASES=6`,
`NIDS_AGENT_MAX_CLUSTERS=3`) or run the timer hourly.

A one-case
smoke test of whatever `NIDS_AGENT_MODEL` names is
`NIDS_TEST_OLLAMA=1 python -m pytest tests/test_agent_live.py` (synthetic data
only; skipped otherwise).

### Hunting for a new CVE

Two scripts check the logs for the request shapes of a path-equivalence
access bypass (written for CVE-2026-105519 in IIS, whose exact trigger is
unpublished). Both print counts only, never a path, address or log line, so
the output is safe to paste:

```sh
python scripts/hunt_path_equivalence.py logs/access.log-20261211
python scripts/hunt_variant_spelling.py logs/access.log-2026121* \
    --baseline logs/access.log-20261205 logs/access.log-20261206 logs/access.log-20261207
```

`hunt_path_equivalence.py` counts `::$DATA`, 8.3 short names, back-slashes,
`//`, dot segments, trailing dots or spaces, `;` and encoded or double-encoded
`%2e`/`%5c`/`%20` per response status. `hunt_variant_spelling.py` counts a
client that is redirected or refused on a page and then gets a 200 on another
spelling of it. `case_only` pairs on pages the baseline also served are
routine; `other` pairs, or pages never served in the baseline, are worth
reading by hand.

The same forms are available as a learned rule, to run in shadow mode:

```sh
python nids.py rule add --field path \
  --pattern '(?i)(::\$data|~[0-9]|\\|//|/\.(/|$)|[^/.][. ]+(/|$)|;|%(2e|2f|5c))' \
  --description 'IIS path-equivalence forms (CVE-2026-105519)' \
  --example '/admin/report.aspx::$DATA' --example '/ADMIN~1/report.aspx' \
  --example '/admin\report.aspx' --example '//admin/report.aspx' \
  --example '/admin/./report.aspx' --example '/admin./report.aspx' \
  --example '/admin /report.aspx' --example '/admin;/report.aspx' \
  --example '/admin/%2e/report.aspx'
python nids.py rule approve <id>    # shadow: records matches, blocks nothing
```

On the site's logs from 5–11 Dec 2026 it matched no request at all.

### NemesIIS and iis2bleed (December 2026)

Two IIS CVEs from December 2026 are handled by built-in rules, in two layers.
Neither layer is a fix. Install the 8 Dec .NET Framework and Windows updates
and the 10 Dec IIS update.

* **NemesIIS, CVE-2026-142748**: one GET request runs code in classic
  ASP.NET. The request shape is in the URL path: encoded line separators,
  `/.../` or `/..%20/` segments, `/(X(A))/` cookieless tokens, a `/..` just
  before the `?`, or a path into WinSxS.
* **iis2bleed, CVE-2026-145705**: an http.sys over-read that only works over
  HTTP/2 or HTTP/3 straight to IIS. nginx talks HTTP/1.1 to IIS, so the
  over-read cannot pass through nginx. Make sure IIS's own port 443 (TCP and
  UDP) is not reachable except through nginx. What can pass through nginx is
  the 8.3 short-name request (`WEB~1.CON`) that pulls `web.config` into the
  cache; that is matched.

**Layer 1, nginx (`nginx/iis_cves.conf`).** Answers 403 before IIS sees the
request. NIDS blocks only after a request is in the log, which is too late for
a one-request exploit. Include it in every `server` block that proxies to IIS,
next to `blocklist.conf`:

```nginx
server {
    # ...
    include /path/to/nginx_intrusion/nginx/blocklist.conf;
    include /path/to/nginx_intrusion/nginx/iis_cves.conf;
}
```

```sh
nginx -t && nginx -s reload
```

**Layer 2, NIDS (`nids/iis_cves.py`).** The same shapes, checked on the raw
request line. A hit blocks the client IP on its own, like `signature`, and the
reason says which shape it was: `cve:nemesiis_multidot`,
`cve:iis_short_name` and so on. The model's features are unchanged, so no
retrain is needed. nginx logs the requests it denied, so an IP that hits
layer 1 is still blocked by layer 2.

Every rule matched 0 of 78,707 requests in the site's logs from 17 Aug to
17 Dec 2026. Tested against nginx 1.31.3: all 12 attack shapes in the tests
got 403, all 15 normal requests got 200. If the site ever turns on cookieless
sessions, remove the cookieless rule from both files.

## Wazuh and Shuffle

Every block, unblock, refusal, subnet escalation, case, learned-rule change
and health problem is also written to a JSON event file for the Wazuh agent
(`NIDS_SIEM_LOG`, default `data/nids-events.json`). Shuffle can block through
the WAF with a Wazuh active response, which runs
`nids.py block --origin soar`: every guard on this page still applies, and
such blocks expire after `NIDS_SOAR_BLOCK_TTL` (24 h). Install steps, rules
and the Shuffle workflow: [`../integrations/README.md`](../integrations/README.md).

## Tests

Everything on this page is covered by 90 tests that need neither nginx nor
root:

```sh
python -m pytest tests/test_blocker.py tests/test_netblock.py \
    tests/test_cidr_blocking.py tests/test_cli_block.py \
    tests/test_enforcement_health.py tests/test_report_enforcement.py \
    tests/test_reblock_storm.py tests/test_block_expiry.py -q
```

| Suite | What it pins |
|---|---|
| `test_blocker.py` | Atomic writes (no leftover `.tmp`), valid `deny` syntax, and the `USE_SUDO` prefix — asserting the exact command list passed to `subprocess.run`, so a sudo regression shows up here rather than on a live host. |
| `test_netblock.py` | The four guards, exhaustively: private/loopback/link-local space, allowlist containment *and* overlap, the prefix floor, `0.0.0.0/0`. |
| `test_cidr_blocking.py` | Subnet escalation, superseding member rules, and the guards refusing to escalate an internal range. |
| `test_cli_block.py` | `block --cidr` writes the rule and exits non-zero on a refusal. |
| `test_enforcement_health.py` | Every reload outcome is recorded — including the no-op taken when nginx is absent, since "could not enforce" is exactly the state that needs to be visible. |
| `test_report_enforcement.py` | A failing reload shows up as `NOT ENFORCED` in `report`. |
| `test_reblock_storm.py` | A blocked scanner reloads nginx **once**, not once per probe — nginx logs the requests it denies, so they keep reaching `watch`. Repeat hits are still counted, and still retry a reload that failed. |
| `test_block_expiry.py` | `NIDS_BLOCK_TTL` actually expires blocks, from both `watch` and a cron-driven `detect`. Until this existed nothing called the sweep, so every TTL behaved as permanent. |

The reload path is exercised by substituting `subprocess.run`, so these run
identically on a dev box with no nginx installed. See the root
[`../README.md`](../README.md#tests) for the full suite.

### Agent tests

No model server, no network and no production logs: the model is
`tests/agent_fakes.py` and every log is synthetic in `tmp_path`.

```sh
python -m pytest tests/test_agent_*.py tests/test_learned_rules*.py \
    tests/test_cli_rules.py tests/test_label_exceptions.py \
    tests/test_report_agents.py tests/test_measure_script.py \
    tests/test_compare_models_script.py tests/test_hunt_scripts.py \
    tests/test_iis_cves.py -q
```

| Suite | What it pins |
|---|---|
| `test_agent_config.py` | Agent and reference settings, defaults, the kill-switch spellings. |
| `test_agent_store.py` | The agent tables: cases, learned rules and their status transitions, proposals, label exceptions, the run lock. |
| `test_learned_rules.py` | RE2 rule loading, matching and the version-based refresh. |
| `test_learned_rules_enforcement.py` | Shadow rules change no verdict; an enforced rule blocks the first request as `learned:<id>`; the allowlist and the kill switch beat it; `watch` picks up a promotion without going idle. |
| `test_cli_rules.py` | `rule` / `case` / `proposal` commands, including that `proposal accept` never writes `.env` and that `rule add` runs the gates and lands as `proposed` (or `gate_failed`), never shadow. |
| `test_agent_checks.py` | The rule gates, failing closed: bad RE2, a reference match, low coverage, a common site page, a missing reference log. |
| `test_agent_hostile.py` | Attacker-controlled text is escaped inside data blocks and cannot close one. |
| `test_agent_llm.py` | All three guards: tracing env refused, private endpoint allowlist, `:cloud` / `remote_host` / missing `tools` refusal, redirects and proxies off, retry and timeout handling. |
| `test_agent_memory.py` | Memory namespaces are written only from the sources the design allows. |
| `test_agent_cluster.py` | Leftover selection and deterministic clustering. |
| `test_agent_investigator.py`, `test_agent_proposer.py`, `test_agent_feedback.py` | The three stages against a fake model, including invalid output, timeouts and retries. |
| `test_agent_runner.py` | One `agent` pass: guards, lock, isolated stages, summary and exit codes. |
| `test_report_agents.py` | The `[agents]` and `[reference logs]` sections of `report`. |
| `test_label_exceptions.py` | An accepted label exception relabels rows at the next `train`. |
| `test_agent_e2e.py` | Two full scenarios through the CLI with a fake model: a novel probe class becomes an enforced `learned:<id>` rule only via approve, shadow and promote; a blocked poller becomes benign after verdict, accept and retrain. |
| `test_measure_script.py` | `scripts/measure_agent_thresholds.py` prints aggregates only (no path, IP or user agent) and exits 2 without a model. |
| `test_compare_models_script.py` | The pure helpers of `scripts/compare_agent_models.py`. |
| `test_iis_cves.py` | The NemesIIS and short-name shapes are recognised in log lines and in entries without one, normal requests are not, a hit blocks on its own in batch and stream with a `cve:` reason, the allowlist still wins, and the regexes in `nginx/iis_cves.conf` deny the same URIs and pass the same normal ones. |
| `test_systemd_units.py` | `nids-watch.service` runs `nids.py watch` as the service user, restarts on failure, starts at boot, stops with SIGINT, logs unbuffered, and leaves sudo working (no `NoNewPrivileges`); every shipped unit parses. |
| `test_hunt_scripts.py` | `scripts/hunt_path_equivalence.py` and `scripts/hunt_variant_spelling.py` count the right forms and pairs, print no path, IP or user agent, and exit 2 on a missing log. |
| `test_agent_live.py` | Optional smoke test against a real server; skipped unless `NIDS_TEST_OLLAMA=1`. |

## Out of scope (here)

Client-certificate authentication (mTLS) is a separate, additive subsystem —
not part of NIDS/`blocklist.conf` at all. It generates its own `nginx/mtls.conf`
snippet (`ssl_client_certificate`/`ssl_verify_client`/OCSP), which `include`s
alongside `blocklist.conf` in the same `server` block without conflict. See
[`../mtls/README.md`](../mtls/README.md).

The two answer different questions — a `deny` rule blocks an *address or
range* whatever certificate it holds, while revoking a certificate cuts off an
*identity* wherever it connects from — so neither substitutes for the other.
[Revoking a certificate vs blocking an address](../mtls/README.md#revoking-a-certificate-vs-blocking-an-address)
covers which to reach for, and why an IP block is still worth applying to a
location mTLS already protects.

**Blocking does not drop traffic before the TLS handshake.** `deny` is an
HTTP-level directive (`ngx_http_access_module`), and nginx must complete the
handshake before it can read a request and evaluate one — so a blocked client
still negotiates TLS and only then receives a 403. Refusing connections earlier
is a firewall's job (`iptables`/`nftables`) and is out of scope here.
