"""Central configuration for the NIDS.

All tunables live here so the same code runs unchanged on this dev PC and on a
live nginx host — only the paths / reload command differ. Every value can be
overridden with an ``NIDS_*`` environment variable.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Project root = the directory that contains the ``nids`` package.
ROOT = Path(__file__).resolve().parent.parent

# Values already set in the real environment win; .env only fills gaps.
load_dotenv(ROOT / ".env")


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env(name: str, default: str) -> str:
    return os.environ.get(f"NIDS_{name}", default)


def _env_path(name: str, default: Path) -> Path:
    val = os.environ.get(f"NIDS_{name}")
    return Path(val) if val else default


# Marks "no value given": resolved against data_dir once the Config exists.
_DATA_DIR_DEFAULT = Path("<data_dir>/nids-events.json")


def _env_optional_path(name: str, default: Path) -> Path | None:
    """Like ``_env_path``, but an explicitly empty value means "off"."""
    val = os.environ.get(f"NIDS_{name}")
    if val is None:
        return default
    val = val.strip()
    return (Path(val) if Path(val).is_absolute() else ROOT / val) if val else None


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(f"NIDS_{name}", default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(f"NIDS_{name}", default))
    except (TypeError, ValueError):
        return default


@dataclass
class Config:
    # --- Data / storage locations -------------------------------------------
    data_dir: Path = field(default_factory=lambda: _env_path("DATA_DIR", ROOT / "data"))
    db_path: Path = field(default_factory=lambda: _env_path("DB_PATH", ROOT / "data" / "nids.db"))
    model_dir: Path = field(default_factory=lambda: _env_path("MODEL_DIR", ROOT / "data" / "models"))
    chroma_dir: Path = field(default_factory=lambda: _env_path("CHROMA_DIR", ROOT / "data" / "chroma"))

    # --- Default log to read -------------------------------------------------
    # Real combined-format logs already exist under XAMPP on this machine.
    default_log: Path = field(
        default_factory=lambda: _env_path(
            "DEFAULT_LOG", Path(r"C:\xampp\apache\logs\access.log")
        )
    )

    # --- nginx enforcement ---------------------------------------------------
    blocklist_path: Path = field(
        default_factory=lambda: _env_path("BLOCKLIST_PATH", ROOT / "nginx" / "blocklist.conf")
    )
    nginx_bin: str = field(default_factory=lambda: _env("NGINX_BIN", "nginx"))
    # Command run after the blocklist changes. Split on spaces for subprocess.
    reload_cmd: str = field(default_factory=lambda: _env("RELOAD_CMD", "nginx -s reload"))
    validate_cmd: str = field(default_factory=lambda: _env("VALIDATE_CMD", "nginx -t"))
    # Prefix validate/reload with `sudo` (see nids/blocker.py). Set USE_SUDO=false
    # when NIDS already runs as root (or the commands already embed their own
    # privilege escalation, e.g. a custom RELOAD_CMD).
    use_sudo: bool = field(default_factory=lambda: _env_bool("USE_SUDO", False))
    # Never block these (localhost + operator allowlist, comma-separated).
    # Entries may be single IPs ("10.10.3.85") or CIDR networks ("10.10.0.0/16").
    allowlist: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            ip.strip()
            for ip in _env("ALLOWLIST", "127.0.0.1,::1").split(",")
            if ip.strip()
        )
    )
    # Optional TTL for blocks in seconds (0 = permanent until unblocked).
    block_ttl_seconds: int = field(default_factory=lambda: _env_int("BLOCK_TTL", 0))

    # --- Detection thresholds ------------------------------------------------
    rf_threshold: float = field(default_factory=lambda: _env_float("RF_THRESHOLD", 0.6))
    iso_contamination: float = field(default_factory=lambda: _env_float("ISO_CONTAMINATION", 0.05))
    # Per-IP time-series rate detector.
    rate_window_seconds: int = field(default_factory=lambda: _env_int("RATE_WINDOW", 10))
    rate_z_threshold: float = field(default_factory=lambda: _env_float("RATE_Z", 3.0))
    # Minimum requests/window before the rate detector fires (avoids blocking on
    # a single request from a brand-new IP).
    rate_min_count: int = field(default_factory=lambda: _env_int("RATE_MIN_COUNT", 20))
    # 4xx fraction in the window above which a burst counts as an "error flood"
    # (scanning/brute-force) rather than legitimate bursty page loading.
    rate_err_frac: float = field(default_factory=lambda: _env_float("RATE_ERR_FRAC", 0.5))

    # --- Watch liveness -------------------------------------------------------
    # A blind tailer and a quiet one look identical from outside: the process is
    # up, the log is silent, nothing complains. That is how a logrotate bug went
    # unnoticed for a day. Warn when `watch` has seen no request for this long.
    # Measured against real traffic: the largest genuine gap in a full
    # production day was 1 minute, so 30 minutes is ample headroom. Set 0 to
    # disable (appropriate for a site with real overnight silence).
    stale_after_seconds: int = field(default_factory=lambda: _env_int("STALE_AFTER", 1800))
    # Minimum seconds between heartbeat writes, so a busy log does not mean a
    # database write per request.
    heartbeat_seconds: int = field(default_factory=lambda: _env_int("HEARTBEAT", 60))

    # --- Subnet (CIDR) escalation --------------------------------------------
    # Blocking single IPs does not stop a scanner that rotates addresses: the
    # 16 Aug 2026 PHP scan came from two hosts in 68.155.0.0/16, 11 hours apart.
    # When enough distinct IPs inside one subnet have been blocked, escalate to
    # a single `deny <network>;` rule covering the range.
    cidr_escalation: bool = field(default_factory=lambda: _env_bool("NIDS_CIDR_ESCALATION", True))
    # Subnet size to escalate to. /24 (256 addresses) is the conservative unit;
    # raise to 16 to cover a whole ISP allocation.
    block_cidr_prefix: int = field(default_factory=lambda: _env_int("BLOCK_CIDR_PREFIX", 24))
    block_cidr_prefix6: int = field(default_factory=lambda: _env_int("BLOCK_CIDR_PREFIX6", 64))
    # Distinct blocked IPs inside a subnet before it is escalated.
    cidr_min_ips: int = field(default_factory=lambda: _env_int("CIDR_MIN_IPS", 2))
    # Hard floor on how wide a block may ever be. A prefix shorter than this is
    # refused outright, so a mistyped config or CLI argument can never produce
    # `deny 0.0.0.0/0` and take the whole site offline.
    cidr_min_prefix: int = field(default_factory=lambda: _env_int("CIDR_MIN_PREFIX", 16))

    # --- Recon detection (long-horizon scanning) -----------------------------
    # The rate window above is 10s, which cannot express "this IP asked for 119
    # distinct paths that all 404'd". The recon window is the long horizon where
    # path-walking scans become unmistakable.
    recon_window_seconds: int = field(default_factory=lambda: _env_int("RECON_WINDOW", 3600))
    # Distinct 4xx paths within the recon window above which an IP is scanning.
    recon_min_paths: int = field(default_factory=lambda: _env_int("RECON_MIN_PATHS", 30))

    # Extensions this site legitimately serves; anything else is a
    # technology-fingerprinting probe (see signatures.is_foreign_ext). EMPTY BY
    # DEFAULT, which means "learn them from the site's own 2xx traffic at train
    # time" (models.learn_site_extensions). A hardcoded default would flag every
    # request on a site that genuinely serves those extensions. Set this
    # explicitly to override the learned set.
    site_extensions: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            e.strip().lower() for e in _env("SITE_EXTENSIONS", "").split(",") if e.strip()
        )
    )
    # An extension needs this many successful (2xx) requests to be considered
    # part of the site rather than a one-off.
    site_ext_min_count: int = field(default_factory=lambda: _env_int("SITE_EXT_MIN_COUNT", 5))

    # --- DBSCAN density detector --------------------------------------------
    # eps = 0 means auto-tune from the training data via the k-distance
    # heuristic (the `dbscan_eps_percentile`-th percentile of each point's
    # distance to its `dbscan_min_samples`-th neighbour).
    dbscan_eps: float = field(default_factory=lambda: _env_float("DBSCAN_EPS", 0.0))
    dbscan_min_samples: int = field(default_factory=lambda: _env_int("DBSCAN_MIN_SAMPLES", 5))
    dbscan_eps_percentile: float = field(
        default_factory=lambda: _env_float("DBSCAN_EPS_PERCENTILE", 95.0)
    )
    # Most rows the DBSCAN fit uses; a larger training set is sampled with a
    # fixed seed. Its cost grows with the square of the rows: 20,000 takes
    # about half a minute and little memory.
    dbscan_max_rows: int = field(default_factory=lambda: _env_int("DBSCAN_MAX_ROWS", 20000))

    # --- Behavioral sequence detector + GeoIP (observe-only) -----------------
    # Local MaxMind database (Country or City edition — both work; City is a
    # superset). Missing file/library => country "UNKNOWN".
    geoip_db_path: Path = field(
        default_factory=lambda: _env_path("GEOIP_DB", ROOT / "data" / "GeoLite2-City.mmdb")
    )
    # A per-IP session is split when the idle gap exceeds this many seconds.
    session_gap_seconds: int = field(default_factory=lambda: _env_int("SESSION_GAP", 1800))
    # Public IPs whose country differs from this are treated as "foreign".
    home_country: str = field(default_factory=lambda: _env("HOME_COUNTRY", "MX"))
    # Isolation-Forest contamination for the session behavioral model.
    behavior_contamination: float = field(
        default_factory=lambda: _env_float("BEHAVIOR_CONTAMINATION", 0.05)
    )

    # --- Agents (offline, self-hosted model) ---------------------------------
    # No log data leaves the organization: model traffic goes only to
    # agent_ollama_url, and only to a private/loopback endpoint serving a local
    # model (hosted/":cloud" models are refused). Agents are off by default and
    # never run inside `watch` or `detect`.
    agent_enabled: bool = field(default_factory=lambda: _env_bool("NIDS_AGENT_ENABLED", False))
    # Kill switch for operator-approved learned rules; on unless explicitly off.
    learned_rules_enabled: bool = field(
        default_factory=lambda: _env("LEARNED_RULES", "on").strip().lower()
        not in ("off", "0", "false", "no")
    )
    agent_ollama_url: str = field(
        default_factory=lambda: _env("AGENT_OLLAMA_URL", "http://127.0.0.1:11434")
    )
    # Must be set explicitly; empty means the agents refuse to run.
    agent_model: str = field(default_factory=lambda: _env("AGENT_MODEL", ""))
    agent_max_cases: int = field(default_factory=lambda: _env_int("AGENT_MAX_CASES", 20))
    agent_max_clusters: int = field(default_factory=lambda: _env_int("AGENT_MAX_CLUSTERS", 5))
    agent_call_timeout: int = field(default_factory=lambda: _env_int("AGENT_CALL_TIMEOUT", 180))
    agent_temperature: float = field(default_factory=lambda: _env_float("AGENT_TEMPERATURE", 0.1))
    # Context window per call. Ollama's default (4096) truncated case prompts:
    # a ~3.9k-token investigation left a thinking model no room to answer.
    agent_num_ctx: int = field(default_factory=lambda: _env_int("AGENT_NUM_CTX", 16384))
    # Model "thinking" off by default: on the CPU-only server it made a case
    # ~11x slower (323 s vs 29 s) with no better report.
    agent_think: bool = field(default_factory=lambda: _env_bool("NIDS_AGENT_THINK", False))
    # Provisional thresholds; re-measured against real traffic later.
    agent_iso_cut: float = field(default_factory=lambda: _env_float("AGENT_ISO_CUT", 0.7))
    agent_min_cluster: int = field(default_factory=lambda: _env_int("AGENT_MIN_CLUSTER", 5))
    agent_min_cluster_ips: int = field(default_factory=lambda: _env_int("AGENT_MIN_CLUSTER_IPS", 2))
    agent_coverage: float = field(default_factory=lambda: _env_float("AGENT_COVERAGE", 0.8))
    # Seconds allowed for a learned-rule reference-log check.
    agent_check_budget: float = field(default_factory=lambda: _env_float("AGENT_CHECK_BUDGET", 30))
    agent_common_pages: int = field(default_factory=lambda: _env_int("AGENT_COMMON_PAGES", 50))
    agent_memory_db: Path = field(
        default_factory=lambda: _env_path("AGENT_MEMORY_DB", ROOT / "data" / "agent_memory.db")
    )
    # Known-clean logs a proposed rule must not match. Comma-separated; relative
    # entries resolve against the project root.
    reference_logs: tuple[Path, ...] = field(
        default_factory=lambda: tuple(
            (Path(p) if Path(p).is_absolute() or Path(p).root else ROOT / p)
            for p in (
                e.strip()
                for e in _env(
                    "REFERENCE_LOG",
                    "logs/access.log-20261205,logs/access.log-20261206,logs/access.log-20261207,logs/access.log-20261208,logs/access.log-20261209,logs/access.log-20261210,logs/access.log-20261211",
                ).split(",")
            )
            if p
        )
    )
    reference_max_age_days: int = field(
        default_factory=lambda: _env_int("REFERENCE_MAX_AGE_DAYS", 30)
    )

    # --- SIEM / SOAR (Wazuh, Shuffle) ----------------------------------------
    # One JSON object per line for the Wazuh agent to read. Empty = off.
    # Unset: <data_dir>/nids-events.json (resolved in __post_init__, so a
    # Config pointed at a scratch data_dir never writes the real file).
    siem_log: Path | None = field(default_factory=lambda: _env_optional_path(
        "SIEM_LOG", _DATA_DIR_DEFAULT))
    siem_log_max_mb: float = field(default_factory=lambda: _env_float("SIEM_LOG_MAX_MB", 50))
    siem_log_keep: int = field(default_factory=lambda: _env_int("SIEM_LOG_KEEP", 5))
    # A blocked IP that keeps sending requests is reported once per window,
    # with a count, not once per request.
    siem_repeat_seconds: int = field(default_factory=lambda: _env_int("SIEM_REPEAT_SECONDS", 300))
    # Blocks requested by Shuffle expire after this long unless the request
    # gives its own TTL: an IP another source flagged is weaker evidence than
    # one the WAF caught itself. 0 = permanent.
    soar_block_ttl_seconds: int = field(default_factory=lambda: _env_int("SOAR_BLOCK_TTL", 86400))

    def is_allowlisted(self, ip: str) -> bool:
        """True if ``ip`` matches an allowlist entry (exact IP or CIDR network)."""
        nets = self._allow_networks()
        if not nets:
            return ip in self.allowlist  # fall back to literal matching
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip in self.allowlist  # not an IP literal (shouldn't happen)
        return any(addr in net for net in nets)

    def _allow_networks(self) -> tuple[ipaddress._BaseNetwork, ...]:
        """Parse (and cache) allowlist entries as networks; a bare IP is a /32."""
        cached = getattr(self, "_allow_networks_cache", None)
        if cached is not None and cached[0] == self.allowlist:
            return cached[1]
        nets = []
        for entry in self.allowlist:
            try:
                nets.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                pass  # keep going; bad entries still match literally above
        parsed = (self.allowlist, tuple(nets))
        object.__setattr__(self, "_allow_networks_cache", parsed)
        return parsed[1]

    def __post_init__(self) -> None:
        if self.siem_log is _DATA_DIR_DEFAULT:
            self.siem_log = Path(self.data_dir) / "nids-events.json"

    def ensure_dirs(self) -> None:
        """Create the runtime directories if they do not exist."""
        for p in (self.data_dir, self.model_dir, self.chroma_dir, self.blocklist_path.parent):
            p.mkdir(parents=True, exist_ok=True)


# Module-level singleton used throughout the package.
CONFIG = Config()
