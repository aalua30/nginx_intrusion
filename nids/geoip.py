"""Resolve the origin country of an IP from a local MaxMind database.

This is enrichment only: the country is recorded on detections/sessions and
summarised in the report, and feeds the behavioral model as a feature. It never
blocks by itself.

Fail-safe by design (same pattern as :meth:`Store._ensure_chroma` and
:meth:`Blocker.reload`): if the ``geoip2`` library is not installed or the
``.mmdb`` file is missing/unreadable, every public IP resolves to ``UNKNOWN``
instead of raising. Private/loopback addresses (the bulk of internal traffic)
short-circuit to ``PRIVATE`` without touching the database at all.
"""

from __future__ import annotations

import ipaddress
import logging

from .config import CONFIG, Config

log = logging.getLogger("nids.geoip")

PRIVATE = "PRIVATE"
UNKNOWN = "UNKNOWN"


class GeoIP:
    def __init__(self, config: Config | None = None):
        self.config = config or CONFIG
        self._reader = None          # geoip2 Reader once loaded
        self._reader_tried = False   # so a missing DB is only reported once
        self._cache: dict[str, str] = {}

    def _load_reader(self):
        """Open the MaxMind reader, or return ``None`` if unavailable."""
        try:
            import geoip2.database  # noqa: WPS433 (optional dependency)

            return geoip2.database.Reader(str(self.config.geoip_db_path))
        except ImportError:
            log.info("geoip2 not installed — country enrichment disabled (UNKNOWN)")
            return None
        except (OSError, ValueError) as exc:
            log.info("GeoIP database unavailable (%s) — country=UNKNOWN", exc)
            return None

    def _reader_or_none(self):
        if not self._reader_tried:
            self._reader = self._load_reader()
            self._reader_tried = True
        return self._reader

    def country(self, ip: str) -> str:
        """Return an ISO country code, ``PRIVATE``, or ``UNKNOWN``.

        Never raises: any failure to resolve degrades to ``UNKNOWN``.
        """
        cached = self._cache.get(ip)
        if cached is not None:
            return cached
        result = self._country_uncached(ip)
        self._cache[ip] = result
        return result

    def _country_uncached(self, ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return UNKNOWN
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return PRIVATE

        reader = self._reader_or_none()
        if reader is None:
            return UNKNOWN
        try:
            resp = reader.country(ip)
        except TypeError:
            # geoip2 rejects .country() against a City-edition database; City
            # data is a superset, so .city() carries the same .country field.
            try:
                resp = reader.city(ip)
            except Exception:
                return UNKNOWN
        except Exception:  # geoip2.errors.AddressNotFoundError etc. — stay safe.
            return UNKNOWN
        return resp.country.iso_code or UNKNOWN
