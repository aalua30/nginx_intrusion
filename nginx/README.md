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
| `NIDS_BLOCK_TTL`    | `0`              | Block lifetime in seconds (0 = permanent) |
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

## Tests

Everything on this page is covered by 75 tests that need neither nginx nor
root:

```sh
python -m pytest tests/test_blocker.py tests/test_netblock.py \
    tests/test_cidr_blocking.py tests/test_cli_block.py \
    tests/test_enforcement_health.py tests/test_report_enforcement.py -q
```

| Suite | What it pins |
|---|---|
| `test_blocker.py` | Atomic writes (no leftover `.tmp`), valid `deny` syntax, and the `USE_SUDO` prefix — asserting the exact command list passed to `subprocess.run`, so a sudo regression shows up here rather than on a live host. |
| `test_netblock.py` | The four guards, exhaustively: private/loopback/link-local space, allowlist containment *and* overlap, the prefix floor, `0.0.0.0/0`. |
| `test_cidr_blocking.py` | Subnet escalation, superseding member rules, and the guards refusing to escalate an internal range. |
| `test_cli_block.py` | `block --cidr` writes the rule and exits non-zero on a refusal. |
| `test_enforcement_health.py` | Every reload outcome is recorded — including the no-op taken when nginx is absent, since "could not enforce" is exactly the state that needs to be visible. |
| `test_report_enforcement.py` | A failing reload shows up as `NOT ENFORCED` in `report`. |

The reload path is exercised by substituting `subprocess.run`, so these run
identically on a dev box with no nginx installed. See the root
[`../README.md`](../README.md#tests) for the full suite.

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
