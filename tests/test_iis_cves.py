"""Built-in signature and nginx rule file for the December 2026 IIS CVEs.

NemesIIS (CVE-2026-142748) and the short-name step of iis2bleed
(CVE-2026-145705). Both are matched on the raw request target: the attack
lives in its encoding, which the parser's decoded ``path`` loses.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from nids.detector import Detector
from nids.iis_cves import iis_cve_hit
from nids.models import RateDetector, load_models, train_models
from nids.parser import parse_line
from nids.store import Store

from tests.test_observe_only import _cfg, _entry, _traffic

NGINX_FILE = Path(__file__).resolve().parent.parent / "nginx" / "iis_cves.conf"

# Request targets as they appear in an nginx access log line. nginx writes a
# non-ASCII or backslash byte the client sent unencoded as a literal \xHH.
ATTACKS = {
    "nemesiis_unicode": [
        "/x%E2%80%9Dcode%E2%80%A8/v.aspx",
        "/x\\xE2\\x80\\xA8y.aspx",
        "/a%e2%80%a9b.aspx",
    ],
    "nemesiis_multidot": [
        "/a/.../b.aspx",
        "/a/..%20/v.aspx",
        "/a/%2e%2e%2e/b.aspx",
        "/a/...\\x5Cb.aspx",
        "/a%5c..%20%5cb.aspx",
    ],
    "nemesiis_cookieless": [
        "/(X(A))/default.aspx",
        "/app/(S(abc123xyz))/v.aspx",
        "/(F(tok))/x.aspx",
    ],
    "nemesiis_dotdot_end": [
        "/a/v.aspx/..?x=1",
        "/a/b/..",
        "/a/b/%2e%2e?y",
    ],
    "nemesiis_winsxs": [
        "/WinSxS/amd64_x/v.aspx",
        "/a/winsxs%5cb.aspx",
    ],
    "iis_short_name": [
        "/WEB~1.CON",
        "/admini~1/",
        "/App/DEFAUL~2.ASP",
    ],
}

CLEAN = [
    "/",
    "/index.aspx",
    "/App/Home.aspx?ReturnUrl=%2fApp%2fReport.aspx",
    "/img/logo.png",
    "/Telerik.Web.UI.WebResource.axd?d=abc~1&t=..?x",
    "/files/report~final.pdf",
    "/~user/",
    "/a..b/c.aspx",
    "/.well-known/acme-challenge/x",
    "/app/v1.2.3/x.js",
    "/search?q=..%20..%2f..%2f",
    "/App/Config.aspx",
    "/Pres2027/img/a.png",
    "/a/b%20c/d.aspx",
    "/curly%E2%80%9Dquote-only.aspx",
]


def _line(target: str, status: int = 404) -> str:
    return (f'203.0.113.7 - - [18/Dec/2026:10:00:00 -0600] "GET {target} HTTP/1.1" '
            f'{status} 5 "-" "Mozilla/5.0"')


@pytest.mark.parametrize("family,target",
                         [(f, t) for f, ts in ATTACKS.items() for t in ts])
def test_attack_shapes_are_recognised(family, target):
    entry = parse_line(_line(target))
    assert entry is not None
    assert iis_cve_hit(entry) == family


@pytest.mark.parametrize("target", CLEAN)
def test_normal_requests_are_not_flagged(target):
    entry = parse_line(_line(target, 200))
    assert iis_cve_hit(entry) is None


def test_entry_without_a_raw_line_falls_back_to_decoded_path():
    entry = _entry("10.9.9.9", "/a/.. /v.aspx", 0)  # raw="" in this helper
    assert iis_cve_hit(entry) == "nemesiis_multidot"
    assert iis_cve_hit(_entry("10.9.9.9", "/x\u2028y.aspx", 0)) == "nemesiis_unicode"
    assert iis_cve_hit(_entry("10.9.9.9", "/App/Home.aspx", 0)) is None


# --------------------------------------------------------------- detector
@pytest.fixture(scope="module")
def trained_models(tmp_path_factory):
    base = tmp_path_factory.mktemp("trained")
    cfg = _cfg(base)
    store = Store(cfg)
    train_models(_traffic(), cfg, store)
    return load_models(store, cfg)


@pytest.fixture
def env(tmp_path, monkeypatch, trained_models):
    monkeypatch.setattr(
        "nids.blocker.subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    cfg = _cfg(tmp_path)
    store = Store(cfg)
    monkeypatch.setattr(store, "add_fingerprint", lambda *a, **k: None)
    yield cfg, store, trained_models
    store.close()


def _probe(ip="10.9.9.9", target="/a/..%20/v.aspx"):
    e = parse_line(_line(target, 500).replace("203.0.113.7", ip))
    return replace(e, ts=_traffic()[-1].ts)


def test_batch_blocks_on_the_cve_signature_alone(env):
    cfg, store, models = env
    det = Detector(models, store, cfg, RateDetector(cfg))
    r = det.evaluate(_traffic() + [_probe()])[-1]
    assert r.verdict == 1
    assert "cve:nemesiis_multidot" in r.reason.split(",")


def test_stream_blocks_on_the_cve_signature_alone(env):
    cfg, store, models = env
    det = Detector(models, store, cfg, RateDetector(cfg))
    r = det.evaluate_stream(_probe(target="/WEB~1.CON"), [])
    assert r.verdict == 1
    assert "cve:iis_short_name" in r.reason.split(",")


def test_allowlist_still_wins(env):
    cfg, store, models = env
    det = Detector(models, store, cfg, RateDetector(cfg))
    r = det.evaluate_stream(_probe(ip="127.0.0.1"), [])
    assert (r.verdict, r.reason) == (0, "allowlisted")


def test_normal_traffic_gets_no_cve_reason(env):
    cfg, store, models = env
    det = Detector(models, store, cfg, RateDetector(cfg))
    assert not any("cve:" in r.reason for r in det.evaluate(_traffic()))


# ------------------------------------------------------------ nginx file
# The bytes nginx holds in $request_uri: encoded forms as sent, unencoded
# bytes as themselves (not the \xHH text the access log shows).
NGINX_ATTACKS = [
    b"/x%E2%80%9Dcode%E2%80%A8/v.aspx",
    b"/x\xe2\x80\xa8y.aspx",
    b"/a/.../b.aspx",
    b"/a/..%20/v.aspx",
    b"/a/%2E%2E%2E/b.aspx",
    b"/a/...\\b.aspx",
    b"/(X(A))/default.aspx",
    b"/app/(S(abc123xyz))/v.aspx",
    b"/a/v.aspx/..?x=1",
    b"/a/b/..",
    b"/WinSxS/amd64_x/v.aspx",
    b"/WEB~1.CON",
]


def _nginx_regexes() -> list[re.Pattern]:
    text = NGINX_FILE.read_text(encoding="utf-8")
    found = re.findall(r'^\s*if \(\$request_uri ~\* "([^"]+)"\) \{ return 403; \}',
                       text, re.MULTILINE)
    # nginx keeps a backslash before anything but " \ ' n r t inside quotes,
    # so the regex text reaches PCRE unchanged.
    assert not any("\\\\" in rx or '\\"' in rx for rx in found)
    return [re.compile(rx.encode("ascii"), re.IGNORECASE) for rx in found]


def test_nginx_file_has_one_rule_per_family():
    assert len(_nginx_regexes()) == len(ATTACKS)


@pytest.mark.parametrize("uri", NGINX_ATTACKS)
def test_nginx_rules_deny_attack_uris(uri):
    assert any(rx.search(uri) for rx in _nginx_regexes()), uri


@pytest.mark.parametrize("target", CLEAN)
def test_nginx_rules_pass_normal_uris(target):
    assert not any(rx.search(target.encode()) for rx in _nginx_regexes()), target
