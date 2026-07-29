"""Tests for the GeoIP country wrapper (fail-safe, private-aware)."""

from nids.config import Config
from nids.geoip import GeoIP


def test_private_ip_is_private():
    g = GeoIP(Config(geoip_db_path="does-not-exist.mmdb"))
    assert g.country("10.10.3.25") == "PRIVATE"
    assert g.country("192.168.1.1") == "PRIVATE"
    assert g.country("127.0.0.1") == "PRIVATE"


def test_missing_db_returns_unknown_for_public():
    # No database file present -> public IPs resolve to UNKNOWN, never raise.
    g = GeoIP(Config(geoip_db_path="does-not-exist.mmdb"))
    assert g.country("187.235.29.29") == "UNKNOWN"


def test_garbage_ip_returns_unknown():
    g = GeoIP(Config(geoip_db_path="does-not-exist.mmdb"))
    assert g.country("not-an-ip") == "UNKNOWN"


def test_public_ip_resolves_via_reader(monkeypatch):
    """A working reader yields the ISO country code for a public IP."""
    g = GeoIP(Config(geoip_db_path="whatever.mmdb"))

    class _Country:
        class country:
            iso_code = "MX"

    class _FakeReader:
        def country(self, ip):
            return _Country()

    # Pretend the DB loaded successfully.
    monkeypatch.setattr(g, "_load_reader", lambda: _FakeReader())
    assert g.country("187.235.29.29") == "MX"


def test_city_database_resolves_via_city_method(monkeypatch):
    """geoip2 5.x's .country() raises TypeError against a City-edition DB —
    GeoIP must detect this and fall back to .city(), which also exposes
    .country.iso_code (City data is a superset of Country data)."""
    g = GeoIP(Config(geoip_db_path="whatever-city.mmdb"))

    class _Country:
        iso_code = "US"

    class _CityResponse:
        country = _Country()

    class _FakeCityReader:
        def country(self, ip):
            raise TypeError("The country method cannot be used with the GeoLite2-City database")

        def city(self, ip):
            return _CityResponse()

    monkeypatch.setattr(g, "_load_reader", lambda: _FakeCityReader())
    assert g.country("8.8.8.8") == "US"
