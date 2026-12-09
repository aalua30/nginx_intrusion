from types import SimpleNamespace

import pytest

from nids.agents import checks
from nids.agents.checks import (ReferenceCorpus, ReferenceUnavailable,
                                check_label_exception, check_rule)
from nids.learned_rules import MAX_MATCH_CHARS


def _line(path, status=200, ua="Mozilla/5.0", ip="10.0.0.1"):
    return (f'{ip} - - [05/Dec/2026:10:00:00 +0000] "GET {path} HTTP/1.1" '
            f'{status} 100 "-" "{ua}"\n')


@pytest.fixture
def cfg():
    return SimpleNamespace(agent_check_budget=30.0, agent_coverage=0.8,
                           agent_common_pages=50)


@pytest.fixture
def corpus(tmp_path):
    p = tmp_path / "ref.log"
    p.write_text("".join([_line("/index.php"), _line("/about"), _line("/a?x=1"),
                          _line("/gone", 404)] * 3))
    return ReferenceCorpus.load([p])


CLUSTER = [f"/zz/probe{i}.cgi" for i in range(10)]


def test_rejects_uncompilable_and_long(corpus, cfg):
    r = check_rule("path", "(unclosed", CLUSTER, corpus, [], cfg)
    assert not r.passed and any("RE2" in x for x in r.reasons)
    r = check_rule("path", "a" * 301, CLUSTER, corpus, [], cfg)
    assert not r.passed and any("300" in x for x in r.reasons)
    r = check_rule("bogus", "probe", CLUSTER, corpus, [], cfg)
    assert not r.passed


def test_rejects_pattern_unsupported_by_re2(corpus, cfg):
    for pat in ("(a)" + chr(92) + "1", "(?=x)y"):
        r = check_rule("path", pat, CLUSTER, corpus, [], cfg)
        assert not r.passed
        assert any("not supported by RE2" in x for x in r.reasons)


def test_reference_match_fails(corpus, cfg):
    r = check_rule("path", r"about", CLUSTER + ["/about"], corpus, [], cfg)
    assert not r.passed and r.stats["reference_matches"] > 0
    assert any("reference" in x for x in r.reasons)


def test_scan_budget_exceeded_fails(corpus, cfg):
    cfg.agent_check_budget = 0.0
    r = check_rule("path", r"probe\d+\.cgi", CLUSTER, corpus, [], cfg)
    assert not r.passed and "reference scan exceeded budget" in r.reasons


def test_missing_reference_file_fails_closed(tmp_path):
    with pytest.raises(ReferenceUnavailable, match="reference log missing: .*nope.log"):
        ReferenceCorpus.load([tmp_path / "nope.log"])


def test_empty_reference_file_fails_closed(tmp_path):
    p = tmp_path / "empty.log"
    p.write_text("garbage line\n")
    with pytest.raises(ReferenceUnavailable, match="empty.log"):
        ReferenceCorpus.load([p])


def test_low_coverage_fails(corpus, cfg):
    r = check_rule("path", r"probe0\.cgi", CLUSTER, corpus, [], cfg)
    assert not r.passed and any("coverage" in x for x in r.reasons)


def test_common_page_match_fails(corpus, cfg):
    cluster = ["/x/evil.php"] * 10
    r = check_rule("path", r"\.php$", cluster, corpus, [], cfg)
    assert not r.passed
    assert any("common site page" in x for x in r.reasons)


def test_duplicate_of_builtin_signature_fails(corpus, cfg):
    cluster = ["/q?id=1' UNION SELECT 1,2,3--"] * 10
    r = check_rule("path", r"UNION\s+SELECT", cluster, corpus, [], cfg)
    assert not r.passed and any("duplicate" in x for x in r.reasons)


def test_duplicate_of_existing_rule_fails(corpus, cfg):
    r = check_rule("path", r"probe\d+", CLUSTER, corpus,
                   [("path", r"\.cgi$"), ("path", "(bad")], cfg)
    assert not r.passed and any("duplicate" in x for x in r.reasons)


def test_good_rule_passes_with_stats(corpus, cfg):
    r = check_rule("path", r"/zz/probe\d+\.cgi", CLUSTER, corpus, [], cfg)
    assert r.passed, r.reasons
    assert r.stats["reference_matches"] == 0
    assert r.stats["coverage"] == 1.0
    assert "scan_seconds" in r.stats


def test_query_field_skips_common_pages(corpus, cfg):
    r = check_rule("query", r"zz=\d+", ["zz=1"] * 5, corpus, [], cfg)
    assert r.passed and r.stats["common_pages_skipped"]


def test_corpus_helpers(corpus):
    assert corpus.common_paths(1) == ["/index.php"] or len(corpus.common_paths(1)) == 1
    assert "/gone" not in corpus.common_paths(10)
    assert corpus.newest_ts().year == 2026


def test_label_exception_must_not_match_tp_events(corpus, cfg):
    ok = check_label_exception("path", r"/zz/health", corpus, ["/zz/evil"], cfg)
    assert ok.passed, ok.reasons
    bad = check_label_exception("path", r"/zz/", corpus, ["/zz/evil"], cfg)
    assert not bad.passed
    page = check_label_exception("path", r"\.php$", corpus, [], cfg)
    assert not page.passed


@pytest.mark.parametrize("pattern", [
    "(a|aa)+$", "/q(?:(?:ab)?(?:ab)?)+z", "(a+)+b", "a*a*a*a*a*b",
])
def test_catastrophic_patterns_are_fast(corpus, cfg, pattern):
    import time
    n = MAX_MATCH_CHARS
    hostile = ["/q" + "ab" * (n // 2 - 1), "a" * n + "b", "a" * n + "!"]
    cluster = hostile * 4
    t0 = time.monotonic()
    r = check_rule("path", pattern, cluster, corpus, [("path", pattern)], cfg)
    r2 = check_label_exception("path", pattern, corpus, hostile, cfg)
    assert time.monotonic() - t0 < 2
    assert isinstance(r.passed, bool) and isinstance(r2.passed, bool)


def test_gate_truncates_like_production(corpus, cfg):
    """The gate sees exactly the window production matches: a marker inside
    MAX_MATCH_CHARS (past nginx's ~8 KiB limits) counts, one beyond it does not."""
    inside = "/" + "x" * 9000 + "TAILMARK"
    beyond = "/" + "x" * MAX_MATCH_CHARS + "TAILMARK"
    r = check_label_exception("path", "TAILMARK", corpus, [inside], cfg)
    assert not r.passed and any("true-positive" in x for x in r.reasons)
    assert check_label_exception("path", "TAILMARK", corpus, [beyond], cfg).passed


def test_load_with_no_paths_fails_closed():
    with pytest.raises(ReferenceUnavailable, match="no reference logs configured"):
        ReferenceCorpus.load([])


def test_empty_corpus_fails_check(cfg):
    empty = ReferenceCorpus([])
    r = check_rule("path", r"/zz/probe\d+\.cgi", CLUSTER, empty, [], cfg)
    assert not r.passed and "reference corpus is empty" in r.reasons
    r = check_label_exception("path", r"/zz/health", empty, [], cfg)
    assert not r.passed and "reference corpus is empty" in r.reasons
    with pytest.raises(ReferenceUnavailable):
        empty.newest_ts()


def test_mostly_unparseable_reference_fails_closed(tmp_path):
    good = tmp_path / "good.log"
    good.write_text(_line("/about") * 3)
    bad = tmp_path / "secret-name.log"
    bad.write_text(_line("/about") * 8 + "garbage line\n" * 2 + "\n\n")
    with pytest.raises(ReferenceUnavailable) as ei:
        ReferenceCorpus.load([good, bad])
    msg = str(ei.value)
    assert msg == "reference log #2 mostly unparseable (80% parsed)"
    assert "secret-name" not in msg


def test_reference_at_parse_threshold_loads(tmp_path):
    p = tmp_path / "ref.log"
    p.write_text(_line("/about") * 9 + "garbage line\n" + "\n")  # 9 of 10 non-empty
    assert not ReferenceCorpus.load([p]).is_empty()
