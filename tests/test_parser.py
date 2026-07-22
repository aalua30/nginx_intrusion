"""Tests for the combined-log-format parser."""

from datetime import datetime

from nids.parser import LogEntry, parse_line, parse_lines

GOOD = (
    '127.0.0.1 - - [06/Oct/2024:17:59:34 -0600] "GET /wecare/ HTTP/1.1" '
    '200 9408 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) '
    'Gecko/20100101 Firefox/131.0"'
)

WITH_QUERY = (
    '10.0.0.5 - - [06/Oct/2024:18:00:00 -0600] '
    '"GET /search.php?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1" 500 12 '
    '"-" "sqlmap/1.7"'
)


def test_parses_basic_fields():
    e = parse_line(GOOD)
    assert isinstance(e, LogEntry)
    assert e.ip == "127.0.0.1"
    assert e.method == "GET"
    assert e.path == "/wecare/"
    assert e.query == ""
    assert e.status == 200
    assert e.bytes == 9408
    assert e.referer == "-"
    assert "Firefox/131.0" in e.user_agent
    assert isinstance(e.ts, datetime)


def test_splits_path_and_query():
    e = parse_line(WITH_QUERY)
    assert e.path == "/search.php"
    # Query is URL-decoded so downstream signatures can match plain text.
    assert "OR '1'='1" in e.query
    assert e.status == 500
    assert e.user_agent == "sqlmap/1.7"


def test_dash_bytes_becomes_zero():
    line = (
        '1.2.3.4 - - [06/Oct/2024:18:00:00 -0600] "GET / HTTP/1.1" 304 - '
        '"-" "curl/8.0"'
    )
    e = parse_line(line)
    assert e.bytes == 0
    assert e.status == 304


def test_extra_trailing_fields_parse():
    # nginx `combined` + "$http_x_forwarded_for" appends an extra quoted field.
    line = (
        '10.10.3.85 - - [13/Jul/2026:16:02:48 -0600] "HEAD / HTTP/1.1" 200 0 '
        '"-" "curl/7.76.1" "-"'
    )
    e = parse_line(line)
    assert e is not None
    assert e.ip == "10.10.3.85"
    assert e.method == "HEAD"
    assert e.user_agent == "curl/7.76.1"


def test_malformed_line_returns_none():
    assert parse_line("this is not a log line") is None
    assert parse_line("") is None


def test_parse_lines_skips_bad_lines():
    entries = list(parse_lines([GOOD, "garbage", WITH_QUERY, ""]))
    assert len(entries) == 2
    assert entries[0].ip == "127.0.0.1"
    assert entries[1].ip == "10.0.0.5"
