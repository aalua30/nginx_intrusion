# mTLS client-certificate "2FA" for nginx

nginx accepts a client certificate — issued by a private CA this subsystem
runs — on the TLS handshake, and each `location` block decides for itself
whether to require one (and optionally which identity) via
`$ssl_client_verify`/`$ssl_client_s_dn`. Revocation is enforced live via an
OCSP responder reading MySQL directly, so revoking a certificate takes
effect immediately with **no nginx reload**.

This is additive to the NIDS package: it does not import from `nids/` and
does not affect its behavior. It reuses `nids/config.py`'s env-var
conventions and `nids/blocker.py`'s atomic-write / validate-then-reload /
`USE_SUDO` pattern (duplicated, not imported, to stay decoupled).

## Locked design choices

- **Client scope: Windows only** — Chrome/Edge via the Windows certificate
  store (`certutil`). Firefox's separate NSS db, Linux, and macOS are not
  covered by `mtls/client/install-client-cert.ps1`.
- **Revocation: OCSP**, not a CRL. `mtls_cli.py serve-ocsp` must be running
  (as a real service, not a one-shot) for nginx to validate client certs.
- **Issuance model**: this tool generates the client's keypair itself (not a
  CSR flow), because the deliverable is a ready-to-import password-protected
  `.p12`. The server therefore briefly holds the plaintext private key
  in-process during `issue`/`renew`, before it's packaged and written to
  your `--out` path. No private key is ever written to MySQL or left on
  disk after that. A CSR-based flow (client keeps sole key custody from the
  start) is a possible future enhancement, not implemented here.
- **Delivery**: `issue`/`renew` print the `.p12` path and a one-time
  passphrase to your terminal. Relaying both to the end user (ideally over
  two different channels) is the admin's job, through whatever secure
  channel your org already uses. **No download portal or web UI is built.**

## Setup

```sh
pip install -r requirements.txt        # adds cryptography, pymysql
```

1. **Confirm your MySQL/MariaDB credentials.** Defaults assume the local
   XAMPP MariaDB (`127.0.0.1:3306`, user `root`, blank password) — confirm
   the real root password before relying on that default; override with
   `MTLS_DB_HOST`/`MTLS_DB_PORT`/`MTLS_DB_USER`/`MTLS_DB_PASSWORD`/
   `MTLS_DB_NAME`.
2. `python mtls_cli.py init-ca` — creates the root CA + delegated
   OCSP-signing cert under `data/mtls/ca/` (gitignored). Refuses to
   overwrite an existing CA unless you pass `--force` (which invalidates
   every previously issued client certificate).
3. `python mtls_cli.py init-db` — creates the `mtls` database + schema
   (idempotent).
4. `python mtls_cli.py issue --username alice --out .\alice.p12` — issues a
   certificate, writes the `.p12`, and prints the one-time passphrase.
5. Get `alice.p12` + the passphrase to Alice through your org's existing
   secure channel, then have her run (on her Windows machine):
   ```powershell
   .\install-client-cert.ps1 -PfxPath .\alice.p12
   ```
6. `python mtls_cli.py deploy-nginx` — writes `nginx/mtls.conf` and reloads
   nginx (or logs the intended reload if nginx isn't installed here).
7. Run the OCSP responder as a persistent service:
   `python mtls_cli.py serve-ocsp` (see the systemd unit template below for
   a real Linux host).
8. Add one more `include` line inside your `server { listen 443 ssl; ... }`
   block:
   ```nginx
   server {
       listen 443 ssl;
       include /path/to/nginx_intrusion/nginx/mtls.conf;
       include /path/to/nginx_intrusion/nginx/blocklist.conf;  # NIDS, unrelated but coexists fine
       ...
   }
   ```

Requires **nginx >= 1.19.5** for `ssl_ocsp`/`ssl_ocsp_responder` on client
certificates.

## Per-location enforcement

The TLS handshake happens once per connection, before nginx picks a
`location` — so `ssl_client_certificate`/`ssl_verify_client` can't require a
*different* CA/cert per location within one `server` block. The generated
`nginx/mtls.conf` therefore sets `ssl_verify_client optional;` (the
handshake succeeds with or without a client cert) and includes commented
example blocks for enforcing per-location:

```nginx
location /secure/ {
    if ($ssl_client_verify != SUCCESS) {
        return 403;
    }
    ...
}
```

To also restrict a location to a specific identity, encode a role/marker in
the CN at issuance time (e.g. `mtls_cli.py issue --username admin-alice`)
and match on `$ssl_client_s_dn`:

```nginx
location /admin/ {
    if ($ssl_client_verify != SUCCESS) {
        return 403;
    }
    if ($ssl_client_s_dn !~ "CN=admin-") {
        return 403;
    }
    ...
}
```

Uncomment/adapt these directly into the `location` blocks of the `server`
that includes `nginx/mtls.conf`; the snippet itself only sets up the shared
handshake-level pieces (CA trust + OCSP), not the per-location decisions.
See also the top-level [`../README.md`](../README.md#mtls-client-certificate-2fa)
summary of this subsystem.

## Managing certificates

```sh
python mtls_cli.py list [--status valid|revoked]
python mtls_cli.py show --serial SERIAL
python mtls_cli.py revoke --serial SERIAL --reason "lost device"
python mtls_cli.py renew --serial SERIAL --out .\alice-new.p12
```

`revoke` takes effect immediately — the next OCSP query for that serial
answers `REVOKED` with no responder restart and no nginx reload. `renew`
issues a **new** keypair + certificate (new serial) for the same user; it
does **not** revoke the old serial — revoke it explicitly if that's what you
want (renewal doesn't imply compromise).

## Configuration

All values are environment-overridable (see `mtls/config.py`), loaded from
the same `.env` file NIDS uses. Copy
[`../.env.example`](../.env.example) to `.env` at the project root — it lists
every `MTLS_*` variable below alongside the `NIDS_*` ones, commented out with
its default, so an uncommented line is always a deliberate override.

**Put the database password in `.env`, never in `.env.example`.** `.env` is
gitignored; the example file is committed. `MTLS_DB_PASSWORD` is the one value
here that is a real credential:

```sh
# in .env, not .env.example
MTLS_DB_PASSWORD=your-real-password
```

Real environment variables still take precedence over both, so a secrets
manager or systemd `EnvironmentFile=` can supply it instead — see the
responder's unit file below, which is the natural place to do that on a
production host.

| Variable | Default | Meaning |
|---|---|---|
| `MTLS_CA_DIR` | `data/mtls/ca` | Where CA/OCSP-signer key material lives |
| `MTLS_CA_DAYS` | `3650` | Root CA validity (days) |
| `MTLS_OCSP_SIGNER_DAYS` | `90` | Delegated OCSP-signer cert validity (days) |
| `MTLS_CLIENT_CERT_DAYS` | `365` | Default validity for issued client certs |
| `MTLS_ORG_NAME` | `NGINX-IDS-mTLS` | Organization name in issued certs |
| `MTLS_DB_HOST` / `MTLS_DB_PORT` / `MTLS_DB_USER` / `MTLS_DB_PASSWORD` / `MTLS_DB_NAME` | `127.0.0.1` / `3306` / `root` / `` / `mtls` | MySQL connection |
| `MTLS_OCSP_BIND` / `MTLS_OCSP_PORT` | `0.0.0.0` / `8888` | OCSP responder listen address |
| `MTLS_OCSP_CACHE_TTL` | `0` | Seconds to cache a lookup before re-querying MySQL. **Keep at 0** for immediate revocation — a nonzero value is an explicit opt-out that reopens a revocation-latency window, not a recommended tuning. |
| `MTLS_OCSP_RESPONSE_VALIDITY` | `300` | How long (seconds) each signed OCSP response claims to be valid for |
| `MTLS_CONF_PATH` | `nginx/mtls.conf` | Generated nginx snippet path |
| `MTLS_OCSP_RESPONDER_URL` | `http://127.0.0.1:8888/ocsp` | URL nginx's `ssl_ocsp_responder` queries |
| `MTLS_NGINX_BIN` / `MTLS_RELOAD_CMD` / `MTLS_VALIDATE_CMD` | `nginx` / `nginx -s reload` / `nginx -t` | Same shape as NIDS's equivalents |
| `USE_SUDO` | `false` | **Bare**, shared with NIDS's `USE_SUDO` — one operator-facing "does this box need sudo for nginx" toggle, not duplicated per subsystem. |

In production, bind the OCSP responder to an internal-only interface via
`MTLS_OCSP_BIND` — the endpoint needs no auth of its own (normal for OCSP),
but shouldn't be needlessly internet-facing.

## Running the OCSP responder as a systemd service

```ini
[Unit]
Description=mTLS OCSP responder
After=network.target mysql.service

[Service]
ExecStart=/usr/bin/python3 /path/to/nginx_intrusion/mtls_cli.py serve-ocsp --port 8888
Restart=on-failure
User=mtls-oper
WorkingDirectory=/path/to/nginx_intrusion
# Keeps the DB password out of the repo checkout entirely. Real environment
# variables win over .env, so this overrides whatever is in the project file.
EnvironmentFile=-/etc/mtls-ocsp.env

[Install]
WantedBy=multi-user.target
```

Create that file readable only by the service user:

```sh
printf 'MTLS_DB_PASSWORD=your-real-password\n' | sudo tee /etc/mtls-ocsp.env >/dev/null
sudo chown mtls-oper:mtls-oper /etc/mtls-ocsp.env
sudo chmod 0600 /etc/mtls-ocsp.env
```

The leading `-` on `EnvironmentFile=` makes a missing file non-fatal, so the
unit still starts on a host where the password lives elsewhere. Note systemd
parses this file itself — plain `KEY=value` lines and `#` comments only, with
no shell quoting or expansion.

If nginx itself needs `sudo` to validate/reload (non-root operator, e.g. the
`oper` user from the NIDS runbook), see
[`../nginx/README.md`](../nginx/README.md#running-as-a-non-root-user-sudo)
for the sudoers setup — `USE_SUDO=true` is shared between NIDS and this
subsystem.

## Client-side install caveats (read before relying on this)

`mtls/client/install-client-cert.ps1` imports with `NoExport` and deletes the
local `.p12` afterward, but:

- `NoExport` only blocks *future* re-export from the Windows store. It does
  nothing about the plaintext key that already existed in the `.p12` file
  and in memory during import.
- Deleting the `.p12` is best-effort, not a secure erase — on SSDs and many
  journaling filesystems the underlying bytes can remain recoverable.

These are accepted residual risks of the "server generates the key" model
described above, not oversights.

## Revoking a certificate vs blocking an address

This subsystem and the NIDS blocklist solve different problems, and reaching
for the wrong one is a common mistake:

* **A credential is compromised** — a laptop is stolen, someone leaves the
  organisation. Revoke the certificate: `python mtls_cli.py revoke --serial
  <serial> --reason "..."`. That cuts off one *identity*, immediately and with
  no nginx reload, wherever they connect from.
* **A host or network is hostile** — a scanner walking your endpoints, a range
  with no legitimate users. Block the address: `python nids.py block --cidr
  68.155.0.0/16 --reason "php scan"`. That cuts off a *network*, whatever
  certificates it may hold. NIDS also does this automatically; see the root
  [`../README.md`](../README.md#subnet-cidr-blocking).

Blocking an address is still worth doing where mTLS already protects a
location, because **mTLS only protects the locations you opted in**. Per-location
enforcement means every `location` without an `$ssl_client_verify` check is
open, so a scanner walking your endpoints is limited by the certificate only
where you remembered to require one. A `deny` rule applies to the whole
`server`, including everything you have not gated.

What it does *not* do is save the TLS handshake. `deny` is an HTTP-level
directive, and nginx has to finish the handshake before it can read a request
at all — so a blocked client still completes TLS and only then receives its
403, exactly as an uncertified one does. Dropping hostile traffic before the
handshake needs a firewall (`iptables`/`nftables`), which is outside what this
project manages.

The two compose without conflict: `blocklist.conf` and `mtls.conf` are separate
`include`s in the same `server` block (see
[`../nginx/README.md`](../nginx/README.md)), and a blocked address is refused
regardless of whether it presents a valid client certificate.

## Tests

```sh
python -m pytest tests/test_mtls_*.py -q          # 32 tests
```

**19 of the 32 need a reachable local MariaDB and skip without one** — all of
`test_mtls_db.py` (4), `test_mtls_certmanager.py` (6) and
`test_mtls_ocsp_responder.py` (9). Run with `-rs` to see them listed as
`local MariaDB not reachable`. They skip rather than fail so a checkout stays
green on a machine with no database, but **a green run on such a machine has
not tested revocation at all** — check the skip count before trusting it.

They are not mocked on purpose. The point of this subsystem is that it is
genuinely MySQL-backed, so a fake connection would hide exactly the schema,
type and constraint bugs worth catching. One did: `serial_number` was
`VARCHAR(40)` while `x509.random_serial_number()` produces up to 49 digits, and
MariaDB in non-strict mode truncated silently — `revoke` then reported success
against a row that could never be found again.

| Suite | What it pins |
|---|---|
| `test_mtls_ca.py` | The OCSP-signer cert carries the `OCSP_SIGNING` EKU and `OCSPNoCheck`; issued client certs chain to the root. |
| `test_mtls_db.py` | Schema is idempotent; insert/get/list/revoke round-trip against real MariaDB. |
| `test_mtls_certmanager.py` | The `.p12` decrypts with the returned passphrase and chains to the root; `renew` adds a row without touching the first. |
| `test_mtls_ocsp_responder.py` | **The property this whole design rests on:** revoking a certificate flips a running responder's answer GOOD → REVOKED with no restart and no cache. Also covers the GET transport nginx actually uses, the embedded signer certificate, and echoing the request's CertID hash algorithm — three separate production bugs, each with a regression test that would have caught it. |
| `test_mtls_nginx_deploy.py` | Atomic snippet write and the `USE_SUDO`-prefixed validate/reload command lists. |

See the root [`../README.md`](../README.md#tests) for the full suite.

## Out of scope

CSR-based issuance; a secure-download portal for delivering `.p12`s;
Firefox/Linux/macOS client install support; OCSP-responder clustering/HA.
