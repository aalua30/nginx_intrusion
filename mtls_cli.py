#!/usr/bin/env python
"""mTLS client-certificate "2FA" CLI entrypoint.

    python mtls_cli.py init-ca      [--force] [--common-name NAME]
    python mtls_cli.py init-db
    python mtls_cli.py issue        --username USER [--email EMAIL] [--days N] --out PATH.p12
    python mtls_cli.py revoke       --serial SERIAL --reason REASON
    python mtls_cli.py renew        --serial SERIAL [--days N] --out PATH.p12
    python mtls_cli.py list         [--status valid|revoked]
    python mtls_cli.py show         --serial SERIAL
    python mtls_cli.py deploy-nginx
    python mtls_cli.py serve-ocsp   [--port N] [--bind ADDR]
"""

from __future__ import annotations

import argparse
import logging
import sys

from mtls import ca, certmanager, db, nginx_deploy, ocsp_responder
from mtls.config import MTLS_CONFIG


def _log_setup(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.INFO if verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def cmd_init_ca(args) -> int:
    MTLS_CONFIG.ensure_dirs()
    try:
        root_key, root_cert = ca.generate_root_ca(
            MTLS_CONFIG, args.common_name, force=args.force
        )
        ca.generate_ocsp_signer(MTLS_CONFIG, root_key, root_cert)
    except FileExistsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Root CA:    {MTLS_CONFIG.ca_cert_path}")
    print(f"OCSP signer: {MTLS_CONFIG.ocsp_cert_path}")
    return 0


def cmd_init_db(args) -> int:
    db.init_schema(MTLS_CONFIG)
    print(f"Schema ready on {MTLS_CONFIG.db_host}:{MTLS_CONFIG.db_port}/{MTLS_CONFIG.db_name}")
    return 0


def cmd_issue(args) -> int:
    try:
        result = certmanager.issue(
            MTLS_CONFIG, args.username, args.out, email=args.email, days=args.days
        )
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Issued certificate for {result.username}")
    print(f"  serial:     {result.serial}")
    print(f"  not_after:  {result.not_after}")
    print(f"  .p12 path:  {result.out_path}")
    print(f"  passphrase: {result.passphrase}  (one-time - will not be shown again)")
    return 0


def cmd_revoke(args) -> int:
    changed = certmanager.revoke(MTLS_CONFIG, args.serial, args.reason)
    if changed:
        print(f"Revoked {args.serial}")
        return 0
    print(f"{args.serial} was not an active certificate.", file=sys.stderr)
    return 1


def cmd_renew(args) -> int:
    try:
        result = certmanager.renew(MTLS_CONFIG, args.serial, args.out, days=args.days)
    except (ValueError, FileNotFoundError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Renewed as new certificate for {result.username}")
    print(f"  serial:     {result.serial}")
    print(f"  not_after:  {result.not_after}")
    print(f"  .p12 path:  {result.out_path}")
    print(f"  passphrase: {result.passphrase}  (one-time - will not be shown again)")
    print(f"  note: previous serial {args.serial} was NOT revoked; revoke it explicitly if intended.")
    return 0


def cmd_list(args) -> int:
    rows = certmanager.list_certs(MTLS_CONFIG, status=args.status)
    if not rows:
        print("No certificates.")
        return 0
    for row in rows:
        print(f"{row['serial_number']:>24}  {row['username']:<20} {row['status']:<8} "
              f"not_after={row['not_after']}")
    return 0


def cmd_show(args) -> int:
    row = certmanager.show(MTLS_CONFIG, args.serial)
    if row is None:
        print(f"No certificate with serial {args.serial}", file=sys.stderr)
        return 1
    for key, value in row.items():
        if key == "cert_der":
            continue  # binary, not useful on a terminal
        print(f"{key}: {value}")
    return 0


def cmd_deploy_nginx(args) -> int:
    path = nginx_deploy.write_file(MTLS_CONFIG)
    reloaded = nginx_deploy.reload(MTLS_CONFIG)
    print(f"Wrote {path}")
    print("Reloaded nginx." if reloaded else "nginx not reloaded (see log - likely not installed here).")
    return 0


def cmd_serve_ocsp(args) -> int:
    _log_setup(True)
    print(f"Serving OCSP on {args.bind or MTLS_CONFIG.ocsp_bind}:{args.port or MTLS_CONFIG.ocsp_port} "
          "(Ctrl+C to stop)...")
    try:
        ocsp_responder.serve(MTLS_CONFIG, bind=args.bind, port=args.port)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="mTLS client-certificate 2FA for nginx")
    parser.add_argument("-v", "--verbose", action="store_true", help="info-level logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init_ca = sub.add_parser("init-ca", help="create the root CA + OCSP-signer certificate")
    p_init_ca.add_argument("--force", action="store_true", help="overwrite an existing CA")
    p_init_ca.add_argument("--common-name", default="mTLS Root CA")
    p_init_ca.set_defaults(func=cmd_init_ca)

    p_init_db = sub.add_parser("init-db", help="create the MySQL schema")
    p_init_db.set_defaults(func=cmd_init_db)

    p_issue = sub.add_parser("issue", help="issue a client certificate")
    p_issue.add_argument("--username", required=True)
    p_issue.add_argument("--email")
    p_issue.add_argument("--days", type=int)
    p_issue.add_argument("--out", required=True, help="output .p12 path")
    p_issue.set_defaults(func=cmd_issue)

    p_revoke = sub.add_parser("revoke", help="revoke a certificate by serial")
    p_revoke.add_argument("--serial", required=True)
    p_revoke.add_argument("--reason", required=True)
    p_revoke.set_defaults(func=cmd_revoke)

    p_renew = sub.add_parser("renew", help="issue a fresh certificate for an existing serial's user")
    p_renew.add_argument("--serial", required=True)
    p_renew.add_argument("--days", type=int)
    p_renew.add_argument("--out", required=True, help="output .p12 path")
    p_renew.set_defaults(func=cmd_renew)

    p_list = sub.add_parser("list", help="list certificates")
    p_list.add_argument("--status", choices=["valid", "revoked"])
    p_list.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="show one certificate's record")
    p_show.add_argument("--serial", required=True)
    p_show.set_defaults(func=cmd_show)

    p_deploy = sub.add_parser("deploy-nginx", help="write nginx/mtls.conf and reload nginx")
    p_deploy.set_defaults(func=cmd_deploy_nginx)

    p_serve = sub.add_parser("serve-ocsp", help="run the OCSP responder")
    p_serve.add_argument("--port", type=int)
    p_serve.add_argument("--bind")
    p_serve.set_defaults(func=cmd_serve_ocsp)

    args = parser.parse_args(argv)
    _log_setup(getattr(args, "verbose", False))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
