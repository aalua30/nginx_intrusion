import ast
import http.server
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from langchain_core.exceptions import OutputParserException
from pydantic import BaseModel, ValidationError

import nids.agents.llm as llm
from nids.agents.llm import (
    CallOutcome,
    EndpointRefused,
    ModelRefused,
    TracingRefused,
    _http_get_json,
    call_structured,
    check_endpoint,
    check_model,
    open_llm,
)
from nids.agents.schemas import CaseReport, Evidence, RuleProposal, SiteFacts
from tests.agent_fakes import FakeStructuredLLM, fake_tags


def resolver(*addrs):
    def _r(host, port, *a, **k):
        return [(socket.AF_INET6 if ":" in x else socket.AF_INET, 0, 0, "", (x, port)) for x in addrs]
    return _r


def local(name="qwen3.8:latest", **kw):
    d = {"name": name, "model": name, "capabilities": ["completion", "tools", "thinking"]}
    d.update(kw)
    return d


# ---- endpoint guard
def test_public_endpoint_refused():
    with pytest.raises(EndpointRefused, match="8.8.8.8"):
        check_endpoint("http://example.org:80", resolver("8.8.8.8"))


def test_private_endpoint_allowed():
    check_endpoint("http://192.168.13.151:80", resolver("192.168.13.151"))
    check_endpoint("http://127.0.0.1:11434", resolver("127.0.0.1"))
    check_endpoint("http://h:1", resolver("::1"))
    check_endpoint("http://h:1", resolver("fd00::5"))


@pytest.mark.parametrize("addr", ["127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.13.151",
                                  "fd00::1", "::ffff:192.168.1.1"])
def test_allowlisted_addresses_accepted(addr):
    check_endpoint("http://h:1", resolver(addr))


def test_mixed_resolution_refused():
    with pytest.raises(EndpointRefused):
        check_endpoint("http://h:80", resolver("192.168.1.2", "8.8.8.8"))


@pytest.mark.parametrize("addr", [
    "2001::808:808", "2002:808:808::1", "64:ff9b::808:808", "64:ff9b:1::808:808",
    "240.0.0.1", "198.18.0.1", "192.0.0.8", "169.254.1.1", "fe80::1", "0.0.0.0",
    "224.0.0.1", "::", "ff02::1", "100.64.0.1"])
def test_special_addresses_refused(addr):
    with pytest.raises(EndpointRefused):
        check_endpoint("http://h:80", resolver(addr))


def test_ipv4_mapped_judged_as_v4():
    check_endpoint("http://h:80", resolver("::ffff:192.168.1.5"))
    with pytest.raises(EndpointRefused):
        check_endpoint("http://h:80", resolver("::ffff:8.8.8.8"))


@pytest.mark.parametrize("url", ["ftp://127.0.0.1", "file:///etc/passwd", "http://", "", "127.0.0.1:11434"])
def test_bad_scheme_or_host_refused(url):
    with pytest.raises(EndpointRefused):
        check_endpoint(url, resolver("127.0.0.1"))


def test_empty_resolution_and_resolver_failure_refused():
    with pytest.raises(EndpointRefused):
        check_endpoint("http://h:80", lambda *a, **k: [])

    def boom(*a, **k):
        raise socket.gaierror("nope")
    with pytest.raises(EndpointRefused):
        check_endpoint("http://h:80", boom)


# ---- model guard
URL = "http://192.168.13.151:80"


def test_cloud_model_refused():
    m = local("gemma4:cloud", remote_host="https://ollama.com")
    with pytest.raises(ModelRefused):
        check_model(URL, "gemma4:cloud", fake_tags(m))


def test_remote_host_without_cloud_tag_refused():
    with pytest.raises(ModelRefused, match="remote"):
        check_model(URL, "x:1", fake_tags(local("x:1", remote_host="https://ollama.com")))


def test_cloud_suffix_refused_without_remote_host():
    with pytest.raises(ModelRefused):
        check_model(URL, "x:cloud", fake_tags(local("x:cloud")))
    with pytest.raises(ModelRefused):
        check_model(URL, "x-cloud", fake_tags(local("x-cloud")))


def test_matched_entry_name_cloud_refused():
    e = {"name": "x:cloud", "model": "alias", "capabilities": ["tools"]}
    with pytest.raises(ModelRefused):
        check_model(URL, "alias", fake_tags(e))


def test_missing_model_refused():
    with pytest.raises(ModelRefused):
        check_model(URL, "nope:1", fake_tags(local()))


def test_empty_model_refused():
    with pytest.raises(ModelRefused):
        check_model(URL, "", fake_tags(local()))


def test_model_without_tools_refused():
    e = local("deepseek-r1:14b", capabilities=["completion", "thinking"])
    with pytest.raises(ModelRefused, match="tools"):
        check_model(URL, "deepseek-r1:14b", fake_tags(e))


def test_good_model_allowed_and_latest_default():
    check_model(URL, "qwen3.8:latest", fake_tags(local()))
    check_model(URL, "qwen3.8", fake_tags(local()))
    check_model(URL, "other", fake_tags(local(), local("other:latest")))


def test_match_by_model_field():
    e = {"name": "a", "model": "b:1", "capabilities": ["tools"]}
    check_model(URL, "b:1", fake_tags(e))


@pytest.mark.parametrize("bad", [[], "x", None, {"models": "x"}, {"models": [1, "a"]}, {}])
def test_malformed_tags_fail_closed(bad):
    with pytest.raises(ModelRefused):
        check_model(URL, "qwen3.8:latest", lambda u, t: bad)


def test_check_model_fetches_api_tags_url():
    seen = {}

    def fetch(url, timeout):
        seen["url"] = url
        return {"models": [local()]}
    check_model(URL + "/", "qwen3.8:latest", fetch)
    assert seen["url"] == URL + "/api/tags"


def test_empty_remote_host_ok_and_non_empty_refused():
    check_model(URL, "qwen3.8:latest", fake_tags(local(remote_host="")))
    with pytest.raises(ModelRefused):
        check_model(URL, "qwen3.8:latest", fake_tags(local(remote_host="https://ollama.com")))


def test_any_matching_entry_cloud_refused():
    good = local()
    for bad in (local("qwen3.8:latest", remote_host="https://ollama.com"),
                local("qwen3.8:latest", remote_model="x"),
                {"name": "z:cloud", "model": "qwen3.8:latest", "capabilities": ["tools"]}):
        with pytest.raises(ModelRefused):
            check_model(URL, "qwen3.8:latest", fake_tags(good, bad))


# ---- redirect
def test_redirect_refused():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://8.8.8.8/api/tags")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(ModelRefused, match="redirect"):
            _http_get_json(f"http://127.0.0.1:{srv.server_address[1]}/api/tags", 5)
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(5)


def _serve(handler):
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t


def test_fetch_ignores_proxy_env(monkeypatch):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"models": []}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    srv, t = _serve(H)
    try:
        assert _http_get_json(f"http://127.0.0.1:{srv.server_address[1]}/api/tags", 5) == {"models": []}
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(5)


def test_fetch_oversized_body_refused():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b" " * 1_100_000
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv, t = _serve(H)
    try:
        with pytest.raises(ModelRefused, match="large"):
            _http_get_json(f"http://127.0.0.1:{srv.server_address[1]}/api/tags", 5)
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(5)


def test_fetch_http_exception_refused(monkeypatch):
    import http.client

    class Op:
        def open(self, *a, **k):
            raise http.client.BadStatusLine("junk")
    monkeypatch.setattr(llm.urllib.request, "build_opener", lambda *a: Op())
    with pytest.raises(ModelRefused):
        _http_get_json("http://127.0.0.1:1/api/tags", 1)


# ---- call_structured
class Out(BaseModel):
    x: int


def _verr():
    try:
        Out.model_validate({"x": "a"})
    except ValidationError as e:
        return e


def test_retry_once_then_invalid_output():
    fake = FakeStructuredLLM([_verr(), OutputParserException("bad json")])
    r = call_structured(fake, Out, "sys", "usr")
    assert r.status == "invalid_output" and r.value is None and r.detail
    assert len(fake.calls) == 2
    assert fake.calls[0][2] == "usr"
    assert fake.calls[1][2].startswith("usr\n\nYour previous answer was invalid: ")
    assert fake.calls[1][2].endswith(". Answer again matching the schema.")


def test_retry_message_truncates_error():
    fake = FakeStructuredLLM([OutputParserException("z" * 2000), Out(x=1)])
    call_structured(fake, Out, "s", "u")
    msg = fake.calls[1][2]
    assert msg.count("z") == 500


def test_retry_recovers():
    fake = FakeStructuredLLM([_verr(), {"x": 3}])
    r = call_structured(fake, Out, "s", "u")
    assert r.status == "ok" and r.value == Out(x=3)


def test_non_schema_result_is_invalid_not_ok():
    class Weird:
        def __init__(self):
            self.n = 0

        def invoke(self, schema, system, user):
            self.n += 1
            return None
    w = Weird()
    r = call_structured(w, Out, "s", "u")
    assert r.status == "invalid_output" and r.value is None and w.n == 2


def test_ok_first_try():
    fake = FakeStructuredLLM([Out(x=1)])
    r = call_structured(fake, Out, "s", "u")
    assert isinstance(r, CallOutcome) and r.status == "ok" and len(fake.calls) == 1


@pytest.mark.parametrize("exc", [TimeoutError("t"), socket.timeout("t"), httpx.ReadTimeout("t")])
def test_timeout_maps_to_timeout(exc):
    fake = FakeStructuredLLM([exc])
    r = call_structured(fake, Out, "s", "u")
    assert r.status == "timeout" and len(fake.calls) == 1


def test_timeout_on_retry():
    fake = FakeStructuredLLM([_verr(), TimeoutError("t")])
    assert call_structured(fake, Out, "s", "u").status == "timeout"


def test_unexpected_error_maps_to_error():
    fake = FakeStructuredLLM([RuntimeError("boom" * 300)])
    r = call_structured(fake, Out, "s", "u")
    assert r.status == "error" and r.detail.startswith("RuntimeError: boom")
    assert len(r.detail) <= len("RuntimeError: ") + 500


def test_never_raises_on_base_garbage():
    fake = FakeStructuredLLM([KeyError("k")])
    assert call_structured(fake, Out, "s", "u").status == "error"


# ---- schemas
def test_schemas_forbid_extra_fields():
    for model, data in [
        (CaseReport, dict(classification="c", summary="s", evidence=[], similar_cases=[],
                          confidence="low", suggested_followups=["none"])),
        (RuleProposal, dict(field="path", pattern="p", description="d", example_event_ids=[], rationale="r")),
        (SiteFacts, dict(facts=["a"])),
        (Evidence, dict(event_id=1, reason="r")),
    ]:
        model.model_validate(data)
        with pytest.raises(ValidationError):
            model.model_validate({**data, "extra": 1})


def test_schema_caps():
    ok = dict(classification="c", summary="s", evidence=[], similar_cases=[],
              confidence="low", suggested_followups=["none"])
    with pytest.raises(ValidationError):
        CaseReport.model_validate({**ok, "classification": "c" * 121})
    with pytest.raises(ValidationError):
        CaseReport.model_validate({**ok, "summary": "s" * 1501})
    with pytest.raises(ValidationError):
        CaseReport.model_validate({**ok, "evidence": [{"event_id": 1, "reason": "r"}] * 21})
    with pytest.raises(ValidationError):
        CaseReport.model_validate({**ok, "evidence": [{"event_id": 1, "reason": "r" * 201}]})
    with pytest.raises(ValidationError):
        CaseReport.model_validate({**ok, "confidence": "huge"})
    with pytest.raises(ValidationError):
        CaseReport.model_validate({**ok, "suggested_followups": ["delete_all"]})
    rp = dict(field="path", pattern="p", description="d", example_event_ids=[], rationale="r")
    assert RuleProposal.model_validate(rp).no_rule is False
    for k, v in [("field", "headers"), ("pattern", "p" * 301), ("description", "d" * 201),
                 ("example_event_ids", list(range(11))), ("rationale", "r" * 1001)]:
        with pytest.raises(ValidationError):
            RuleProposal.model_validate({**rp, k: v})
    with pytest.raises(ValidationError):
        SiteFacts.model_validate({"facts": ["a"] * 11})
    with pytest.raises(ValidationError):
        SiteFacts.model_validate({"facts": ["a" * 301]})


# ---- open_llm and OllamaStructuredLLM
def _cfg(model="gemma4:cloud", url=URL):
    return SimpleNamespace(agent_ollama_url=url, agent_model=model, agent_temperature=0.1,
                           agent_call_timeout=180, agent_num_ctx=16384, agent_think=False)


def _no_chat(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("ChatOllama constructed")
    monkeypatch.setattr(llm, "ChatOllama", boom)


TRACING_FLAGS = ("LANGSMITH_TRACING", "LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING",
                 "LANGCHAIN_TRACING_V2", "LANGSMITH_OTEL_ENABLED", "LANGSMITH_OTEL_ONLY")
TRACING_SET = ("LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT", "LANGSMITH_RUNS_ENDPOINTS",
               "LANGSMITH_TRACING_MODE")
TRACING_VARS = TRACING_FLAGS + TRACING_SET


def _clear_langsmith_cache():
    from langsmith import utils as ls_utils
    ls_utils.get_env_var.cache_clear()


@pytest.fixture(autouse=True)
def _no_tracing_env(monkeypatch):
    for k in TRACING_VARS:
        monkeypatch.delenv(k, raising=False)
    _clear_langsmith_cache()
    yield
    _clear_langsmith_cache()


def test_guard_lists_match_this_file():
    assert set(llm.TRACING_FLAGS) == set(TRACING_FLAGS)
    assert set(llm.TRACING_ENDPOINTS) == set(TRACING_SET)


@pytest.mark.parametrize("var", TRACING_VARS)
def test_every_tracing_variable_true_refused(monkeypatch, var):
    monkeypatch.setenv(var, "true")
    with pytest.raises(TracingRefused) as ei:
        llm.check_tracing()
    assert var in str(ei.value)


@pytest.mark.parametrize("prefix", ["LANGSMITH_", "LANGCHAIN_"])
@pytest.mark.parametrize("name", ["TRACING", "TRACING_V2"])
def test_guard_agrees_with_langsmith_own_logic(monkeypatch, prefix, name):
    """Every prefix x name langsmith itself reads turns tracing on, and the
    guard refuses each one: the lists match langsmith's logic."""
    from langsmith import utils as ls_utils
    _clear_langsmith_cache()
    assert not ls_utils.tracing_is_enabled()
    monkeypatch.setenv(prefix + name, "true")
    _clear_langsmith_cache()
    assert ls_utils.tracing_is_enabled() is True
    with pytest.raises(TracingRefused):
        llm.check_tracing()


def test_langsmith_cross_check_catches_what_env_scan_misses(monkeypatch):
    """Belt and braces: if langsmith says tracing is on, refuse even when no
    listed variable is set (e.g. a future variable name)."""
    import langsmith.utils as ls_utils
    monkeypatch.setattr(ls_utils, "tracing_is_enabled", lambda *a, **k: True)
    with pytest.raises(TracingRefused, match="langsmith"):
        llm.check_tracing()


def test_langsmith_cross_check_is_not_fooled_by_stale_cache(monkeypatch):
    from langsmith import utils as ls_utils
    _clear_langsmith_cache()
    assert not ls_utils.tracing_is_enabled()  # caches "" for TRACING_V2/TRACING
    # Set via a name the env scan does not list? There is none; prove the
    # cache is cleared by poisoning os.environ behind the scan's back:
    monkeypatch.setattr(llm, "TRACING_FLAGS", ())
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    with pytest.raises(TracingRefused, match="langsmith"):
        llm.check_tracing()


@pytest.mark.parametrize("var,value", [
    *[(v, "true") for v in TRACING_VARS],
    ("LANGCHAIN_TRACING", "1"), ("LANGSMITH_OTEL_ENABLED", "yes"),
    ("LANGSMITH_ENDPOINT", "https://api.smith.langchain.com"),
    ("LANGCHAIN_ENDPOINT", "http://10.0.0.5:1984"),
])
def test_open_llm_refuses_tracing_before_anything(monkeypatch, var, value):
    _no_chat(monkeypatch)

    def no_net(*a, **k):
        raise AssertionError("network touched")
    monkeypatch.setattr(llm, "_http_get_json", no_net)
    monkeypatch.setattr(socket, "getaddrinfo", no_net)
    monkeypatch.setenv(var, value)
    with pytest.raises(TracingRefused) as ei:
        open_llm(_cfg("qwen3.8:latest"))
    assert var in str(ei.value)


@pytest.mark.parametrize("value", ["", "false", "0", "no", "off", " False "])
def test_tracing_flags_falsy_values_allowed(monkeypatch, value):
    for k in TRACING_FLAGS:
        monkeypatch.setenv(k, value)
    llm.check_tracing()


def test_tracing_endpoint_empty_is_unset(monkeypatch):
    for k in TRACING_SET:
        monkeypatch.setenv(k, "  " if k.startswith("LANGCHAIN") else "")
    llm.check_tracing()


def test_open_llm_guards_before_any_chat(monkeypatch):
    _no_chat(monkeypatch)
    monkeypatch.setattr(llm, "_http_get_json",
                        fake_tags(local("gemma4:cloud", remote_host="https://ollama.com")))
    monkeypatch.setattr(socket, "getaddrinfo", resolver("192.168.13.151"))
    with pytest.raises(ModelRefused):
        open_llm(_cfg())


def test_open_llm_endpoint_refused_before_tags(monkeypatch):
    _no_chat(monkeypatch)

    def no_fetch(*a, **k):
        raise AssertionError("tags fetched")
    monkeypatch.setattr(llm, "_http_get_json", no_fetch)
    monkeypatch.setattr(socket, "getaddrinfo", resolver("8.8.8.8"))
    with pytest.raises(EndpointRefused):
        open_llm(_cfg("qwen3.8:latest", "http://example.org"))


def test_open_llm_builds_chatollama_after_guards(monkeypatch):
    made = {}

    class FakeChat:
        def __init__(self, **kw):
            made.update(kw)
    monkeypatch.setattr(llm, "ChatOllama", FakeChat)
    seen = {}

    def fetch(url, timeout):
        seen["t"] = timeout
        return {"models": [local()]}
    monkeypatch.setattr(llm, "_http_get_json", fetch)
    monkeypatch.setattr(socket, "getaddrinfo", resolver("192.168.13.151"))
    o = open_llm(_cfg("qwen3.8:latest"))
    assert isinstance(o, llm.OllamaStructuredLLM)
    assert made == {"base_url": URL, "model": "qwen3.8:latest", "temperature": 0.1,
                    "num_ctx": 16384, "reasoning": False,
                    "client_kwargs": {"timeout": 180, "trust_env": False,
                                      "follow_redirects": False}}
    assert seen["t"] == 30


def test_real_chatollama_ignores_proxy_and_redirects(monkeypatch):
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        monkeypatch.setenv(k, "http://10.9.9.9:3128")
    o = llm.OllamaStructuredLLM(_cfg("m", "http://127.0.0.1:11434"))
    for h in (o._chat._client._client, o._chat._async_client._client):
        assert h.trust_env is False
        assert h.follow_redirects is False
        assert not h._mounts


def test_real_chatollama_sets_context_window_and_thinking():
    """Ollama's default 4096-token window let a thinking model spend the whole
    remainder of a ~3.9k-token case prompt on thinking and return empty content
    (done_reason=length -> invalid_output). Both are set explicitly."""
    o = llm.OllamaStructuredLLM(_cfg("m", "http://127.0.0.1:11434"))
    assert o.chat_model.num_ctx == 16384
    assert o.chat_model.reasoning is False
    cfg = _cfg("m", "http://127.0.0.1:11434")
    cfg.agent_num_ctx, cfg.agent_think = 32768, True
    o = llm.OllamaStructuredLLM(cfg)
    assert o.chat_model.num_ctx == 32768
    assert o.chat_model.reasoning is True


def test_ollama_invoke_uses_json_schema_and_validates_dict(monkeypatch):
    rec = {}

    class Bound:
        def invoke(self, messages):
            rec["messages"] = messages
            return {"x": 5}

    class FakeChat:
        def __init__(self, **kw):
            pass

        def with_structured_output(self, schema, method):
            rec["schema"], rec["method"] = schema, method
            return Bound()
    monkeypatch.setattr(llm, "ChatOllama", FakeChat)
    o = llm.OllamaStructuredLLM(_cfg("m"))
    out = o.invoke(Out, "SYS", "USR")
    assert out == Out(x=5)
    assert rec["method"] == "json_schema" and rec["schema"] is Out
    assert rec["messages"] == [("system", "SYS"), ("human", "USR")]


# ---- static guard: hosted providers
def test_no_hosted_provider_imports():
    banned = {"anthropic", "openai", "langchain_anthropic", "langchain_openai"}
    root = Path(__file__).resolve().parent.parent / "nids"
    files = list(root.rglob("*.py"))
    assert files
    for f in files:
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                mods = [node.module or ""]
            for m in mods:
                assert m.split(".")[0] not in banned, f"{f} imports {m}"
