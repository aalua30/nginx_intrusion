# nginx enforcement

`blocklist.conf` is generated and maintained by the NIDS (`nids/blocker.py`). It
contains one `deny <ip>;` line per active block, in nginx `http`/`server`-context
syntax. Do **not** edit it by hand — it is rewritten atomically on every block,
unblock, and expiry sweep.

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

## Configuration

Override via environment variables (see `nids/config.py`):

| Variable            | Default          | Meaning                                   |
|---------------------|------------------|-------------------------------------------|
| `NIDS_BLOCKLIST_PATH` | `nginx/blocklist.conf` | Where the deny list is written      |
| `NIDS_NGINX_BIN`    | `nginx`          | nginx binary used for the PATH check      |
| `NIDS_RELOAD_CMD`   | `nginx -s reload`| Reload command (e.g. `systemctl reload nginx`) |
| `NIDS_VALIDATE_CMD` | `nginx -t`       | Config-validation command run before reload |
| `USE_SUDO`          | `false`          | Prefix the validate/reload command with `sudo` (see `.env`) |
| `NIDS_ALLOWLIST`    | `127.0.0.1,::1`  | Comma-separated IPs and/or CIDR networks (e.g. `10.10.0.0/16`) that are never blocked |
| `NIDS_BLOCK_TTL`    | `0`              | Block lifetime in seconds (0 = permanent) |
| `NIDS_GEOIP_DB`     | `data/GeoLite2-City.mmdb` | MaxMind DB for IP geolocation — Country or City edition (missing → country `UNKNOWN`) |
| `NIDS_SESSION_GAP`  | `1800`           | Idle seconds that split a per-IP behavioral session |
| `NIDS_HOME_COUNTRY` | `MX`             | Public IPs from other countries count as "foreign" |
| `NIDS_BEHAVIOR_CONTAMINATION` | `0.05` | Isolation-Forest contamination for the behavioral model |

The behavioral sequence detector + country enrichment are **observe-only**: they
are recorded and shown in `python nids.py report`, but never add a `deny` rule.
