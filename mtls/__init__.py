"""mTLS client-certificate "2FA" subsystem for nginx.

Issues per-user client certificates signed by a private CA, tracks them in
MySQL, serves live revocation status over OCSP, and generates the nginx
config snippet that enforces ``ssl_verify_client``. Additive and decoupled
from the ``nids`` package — see ``mtls/README.md``.
"""

__version__ = "0.1.0"
