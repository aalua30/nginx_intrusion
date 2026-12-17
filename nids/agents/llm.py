"""The only gateway to the model.

Policy: no log data leaves the organization. Three guards run before any chat
object exists: LangSmith/LangChain tracing must be off (it would POST every
prompt, log excerpts included, to a tracing server), the endpoint must resolve
to loopback/private addresses only, and the configured model must be a local
one (no remote_host, no cloud tag, has the tools capability). Ollama forwards
":cloud" models to ollama.com, so the model guard matters even when the URL
is private.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Literal, Protocol

import httpx
from langchain_core.exceptions import OutputParserException
from langchain_ollama import ChatOllama
from pydantic import BaseModel, ValidationError

TAGS_TIMEOUT_CAP = 30
MAX_TAGS_BYTES = 1_000_000


class EndpointRefused(Exception):
    pass


class ModelRefused(Exception):
    pass


class TracingRefused(Exception):
    pass


# langsmith reads TRACING_V2, falling back to TRACING, under BOTH the
# LANGSMITH_ and LANGCHAIN_ prefixes (langsmith.utils.get_env_var), and
# langchain_core attaches its tracer from the same switch.
TRACING_FLAGS = ("LANGSMITH_TRACING", "LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING",
                 "LANGCHAIN_TRACING_V2", "LANGSMITH_OTEL_ENABLED", "LANGSMITH_OTEL_ONLY")
# Refused when set to any non-blank value: where and how traces would go.
TRACING_ENDPOINTS = ("LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT", "LANGSMITH_RUNS_ENDPOINTS",
                     "LANGSMITH_TRACING_MODE")
_FALSY = ("", "0", "false", "no", "off")


def check_tracing(environ=None) -> None:
    """Refuse when LangSmith/LangChain tracing could ship prompts off-site.

    Fails closed: any flag value other than an explicit false is truthy, and
    any non-blank tracing endpoint/mode setting is refused (config.load_dotenv
    imports .env into os.environ, so a stray line there counts too). Then, as
    a cross-check, langsmith's own tracing_is_enabled() must say no.
    """
    env = os.environ if environ is None else environ
    for name in TRACING_FLAGS:
        value = env.get(name)
        if value is not None and value.strip().lower() not in _FALSY:
            raise TracingRefused(
                f"{name} is set ({value.strip()[:20]!r}): LangSmith tracing would send "
                "prompts off-site; unset it to run agents")
    for name in TRACING_ENDPOINTS:
        value = env.get(name)
        if value is not None and value.strip():
            raise TracingRefused(
                f"{name} is set: a tracing setting would send prompts off-site; "
                "unset it to run agents")
    _langsmith_cross_check()


def _langsmith_cross_check() -> None:
    try:
        from langsmith import utils as ls_utils
    except ImportError:  # no langsmith, no tracer
        return
    # get_env_var is lru_cached; a value cached before .env was loaded (or
    # before the variable was set) must not hide tracing.
    clear = getattr(getattr(ls_utils, "get_env_var", None), "cache_clear", None)
    if clear is not None:
        clear()
    if ls_utils.tracing_is_enabled():
        raise TracingRefused(
            "langsmith reports tracing enabled (tracing_is_enabled()); "
            "it would send prompts off-site; disable it to run agents")


_ALLOWED_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def addr_ok(ip) -> bool:
    """Explicit allowlist: tunnel/translation ranges (Teredo, 6to4, NAT64...)
    can relay to public hosts, so a 'private' formula is not enough."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in _ALLOWED_NETS)


def check_endpoint(url: str, resolve=socket.getaddrinfo) -> None:
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError as e:
        raise EndpointRefused(f"unparseable endpoint URL: {e}") from e
    if parsed.scheme not in ("http", "https"):
        raise EndpointRefused(f"endpoint scheme must be http or https, got {parsed.scheme!r}")
    if not host:
        raise EndpointRefused("endpoint URL has no hostname")
    port = port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = resolve(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        raise EndpointRefused(f"cannot resolve {host}: {e}") from e
    if not infos:
        raise EndpointRefused(f"{host} resolved to no addresses")
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError as e:
            raise EndpointRefused(f"unparseable address {addr!r} for {host}") from e
        if not addr_ok(ip):
            raise EndpointRefused(f"{host} resolves to non-private address {addr}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ModelRefused(f"redirect ({code}) refused for model metadata request")


def _http_get_json(url: str, timeout: float) -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(urllib.request.Request(url), timeout=timeout) as resp:
            if resp.status != 200:
                raise ModelRefused(f"model metadata returned HTTP {resp.status}")
            body = resp.read(MAX_TAGS_BYTES + 1)
            if len(body) > MAX_TAGS_BYTES:
                raise ModelRefused("model metadata response too large")
    except ModelRefused:
        raise
    except urllib.error.HTTPError as e:
        raise ModelRefused(f"model metadata returned HTTP {e.code}") from e
    except (OSError, http.client.HTTPException) as e:  # URLError is an OSError
        raise ModelRefused(f"cannot fetch model metadata: {e}") from e
    try:
        return json.loads(body)
    except ValueError as e:
        raise ModelRefused("model metadata is not valid JSON") from e


def _is_cloud(name: str) -> bool:
    n = name.strip().lower()
    return n.endswith(":cloud") or n.endswith("-cloud")


def check_model(url: str, model: str, fetch_tags=_http_get_json, timeout: float = TAGS_TIMEOUT_CAP) -> None:
    if not model or not model.strip():
        raise ModelRefused("no model configured (NIDS_AGENT_MODEL is empty)")
    if _is_cloud(model):
        raise ModelRefused(f"model {model!r} is a cloud model")
    data = fetch_tags(url.rstrip("/") + "/api/tags", timeout)
    entries = data.get("models") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ModelRefused("malformed /api/tags response")
    wanted = {model}
    if ":" not in model:
        wanted.add(model + ":latest")
    matches = [
        e for e in entries
        if isinstance(e, dict) and (e.get("name") in wanted or e.get("model") in wanted)
    ]
    if not matches:
        raise ModelRefused(f"model {model!r} not found on the endpoint")
    for e in matches:
        if e.get("remote_host") or e.get("remote_model"):
            raise ModelRefused(f"model {model!r} is remote (remote_host/remote_model set)")
        for key in ("name", "model"):
            v = e.get(key)
            if isinstance(v, str) and _is_cloud(v):
                raise ModelRefused(f"model entry {v!r} is a cloud model")
    for e in matches:
        caps = e.get("capabilities")
        if not isinstance(caps, list) or "tools" not in caps:
            raise ModelRefused(f"model {model!r} lacks the 'tools' capability")


@dataclass
class CallOutcome:
    status: Literal["ok", "invalid_output", "timeout", "error"]
    value: BaseModel | None
    detail: str


class StructuredLLM(Protocol):
    def invoke(self, schema: type[BaseModel], system: str, user: str) -> BaseModel: ...


class OllamaStructuredLLM:
    def __init__(self, config):
        self._chat = ChatOllama(
            base_url=config.agent_ollama_url,
            model=config.agent_model,
            temperature=config.agent_temperature,
            num_ctx=config.agent_num_ctx,
            reasoning=config.agent_think,
            # No env/registry proxy and no redirects: log-bearing POSTs go only to
            # the vetted URL.
            client_kwargs={
                "timeout": config.agent_call_timeout,
                "trust_env": False,
                "follow_redirects": False,
            },
        )

    @property
    def chat_model(self) -> ChatOllama:
        """The single guarded client; reuse it instead of building another."""
        return self._chat

    def invoke(self, schema: type[BaseModel], system: str, user: str) -> BaseModel:
        bound = self._chat.with_structured_output(schema, method="json_schema")
        out = bound.invoke([("system", system), ("human", user)])
        if isinstance(out, dict):
            return schema.model_validate(out)
        if not isinstance(out, schema):
            raise OutputParserException(f"model returned {type(out).__name__}, not {schema.__name__}")
        return out


_TIMEOUTS = (TimeoutError, socket.timeout, httpx.TimeoutException)


def _describe(e: BaseException) -> str:
    return f"{type(e).__name__}: {str(e)[:500]}"


def call_structured(llm: StructuredLLM, schema, system: str, user: str) -> CallOutcome:
    prompt = user
    last = ""
    for _ in range(2):
        try:
            out = llm.invoke(schema, system, prompt)
            if not isinstance(out, schema):
                raise OutputParserException(f"result is {type(out).__name__}, not {schema.__name__}")
            return CallOutcome("ok", out, "")
        except (ValidationError, OutputParserException) as e:
            last = str(e)[:500]
            prompt = (
                f"{user}\n\nYour previous answer was invalid: {last}. "
                "Answer again matching the schema."
            )
        except _TIMEOUTS as e:
            return CallOutcome("timeout", None, _describe(e))
        except Exception as e:  # never raises
            return CallOutcome("error", None, _describe(e))
    return CallOutcome("invalid_output", None, last)


def open_llm(config) -> OllamaStructuredLLM:
    check_tracing()
    check_endpoint(config.agent_ollama_url)
    check_model(
        config.agent_ollama_url,
        config.agent_model,
        _http_get_json,
        min(config.agent_call_timeout, TAGS_TIMEOUT_CAP),
    )
    return OllamaStructuredLLM(config)
