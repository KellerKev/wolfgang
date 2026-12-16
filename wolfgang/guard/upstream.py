"""The customer's own model: an OpenAI-compatible /chat/completions, nothing else.

The guard never calls any other model. A hosted demo guard points `base_url` at a provider the
operator chose; a customer's guard points it at their own server.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

from .config import Upstream


class UpstreamError(RuntimeError):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


_local = threading.local()


def _session() -> requests.Session:
    # one kept-alive connection per serving thread: a fresh TLS handshake to a hosted model costs
    # a few hundred milliseconds on every check
    s = getattr(_local, "s", None)
    if s is None:
        s = _local.s = requests.Session()
    return s


def check_public(url: str) -> list[str]:
    """A customer-given URL must be https and reach only public addresses (no loopback, private,
    link-local or reserved ones): a hosted guard runs inside its operator's network. Returns the
    addresses the host name resolved to, all of them checked; the request is then sent to one of
    exactly these (`_pin`), not to whatever the name resolves to a moment later."""
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise UpstreamError("the provider URL must be https", 502)
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise UpstreamError("the provider's host name does not resolve", 503) from exc
    addresses: list[str] = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global or ip.is_multicast:
            raise UpstreamError("the provider URL points to a private or local address", 502)
        if str(ip) not in addresses:
            addresses.append(str(ip))
    if not addresses:
        raise UpstreamError("the provider's host name does not resolve", 503)
    return addresses


class _PinnedAdapter(HTTPAdapter):
    """Sends requests for one host name to one address that was checked, while TLS still names
    and verifies the host name. Without it the name would be resolved a second time when the
    connection is made, and that answer could differ from the one that was checked."""

    def __init__(self, hostname: str, ip: str):
        self.hostname, self.ip = hostname, ip
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["server_hostname"] = self.hostname      # SNI
        pool_kwargs["assert_hostname"] = self.hostname      # the certificate must be this host's
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    def send(self, request, **kwargs):
        u = urlsplit(request.url)
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        netloc = host + (f":{u.port}" if u.port else "")
        request.headers["Host"] = u.netloc
        request.url = urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment))
        return super().send(request, **kwargs)


def _pin(session: requests.Session, url: str, addresses: list[str]) -> None:
    """Make `session` reach the URL's host at one of `addresses` only."""
    u = urlsplit(url)
    prefix = f"https://{u.netloc.lower()}/"
    current = session.adapters.get(prefix)
    if isinstance(current, _PinnedAdapter) and current.ip in addresses:
        return                                               # keep the open connection
    session.mount(prefix, _PinnedAdapter(u.hostname, addresses[0]))


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


_TEXT_ROLES = ("system", "developer", "user", "assistant")


def untranslatable(body: dict) -> str | None:
    """Why an OpenAI chat `body` cannot be sent to an Anthropic upstream as text, or None when it
    can. The translation carries text turns only; tools, tool calls, tool results and images would
    be dropped and the turn answered as a different question, so such a turn is refused instead
    (OAA specs/11 §3)."""
    if not isinstance(body, dict):
        return "not a chat body"
    if body.get("tools") or body.get("functions"):
        return "the turn declares tools"
    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            return "a message is not an object"
        if m.get("role") not in _TEXT_ROLES:
            return f"a message has the role {str(m.get('role'))[:20]!r} (tool results are not translated)"
        if m.get("tool_calls") or m.get("function_call"):
            return "a message carries tool calls"
        content = m.get("content")
        if isinstance(content, list) and any(
                not isinstance(p, dict) or p.get("type") != "text" for p in content):
            return "a message carries something other than text (an image, audio or a file)"
        if content is not None and not isinstance(content, (str, list)):
            return "a message's content is neither text nor a list of parts"
    return None


def _to_anthropic(body: dict) -> dict:
    why = untranslatable(body)
    if why:
        raise UpstreamError(f"this turn cannot be sent to the guard's model as text: {why}", 400)
    system = "\n\n".join(_text(m.get("content")) for m in body.get("messages") or []
                          if isinstance(m, dict) and m.get("role") in ("system", "developer"))
    msgs = [{"role": m["role"], "content": _text(m.get("content"))}
            for m in body.get("messages") or []
            if isinstance(m, dict) and m.get("role") in ("user", "assistant")]
    out = {"model": body.get("model"), "messages": msgs,
           "max_tokens": int(body.get("max_tokens") or 1024)}
    if system:
        out["system"] = system
    if body.get("temperature") is not None:
        out["temperature"] = body["temperature"]
    return out


def _from_anthropic(data: dict) -> dict:
    """An Anthropic message as an OpenAI chat completion (what the rest of the guard reads)."""
    usage = data.get("usage") or {}
    return {"id": data.get("id") or "", "object": "chat.completion", "model": data.get("model") or "",
            "choices": [{"index": 0,
                         "finish_reason": "length" if data.get("stop_reason") == "max_tokens" else "stop",
                         "message": {"role": "assistant", "content": _text(data.get("content"))}}],
            "usage": {"prompt_tokens": int(usage.get("input_tokens") or 0),
                      "completion_tokens": int(usage.get("output_tokens") or 0)}}


def chat(up: Upstream, body: dict) -> dict:
    """Send an OpenAI chat `body` to the upstream and return an OpenAI chat completion, whichever
    API the upstream speaks."""
    session = _session()
    if up.public_only:
        _pin(session, up.base_url, check_public(up.base_url))
    headers = {"Content-Type": "application/json"}
    if up.api == "anthropic":
        url, payload = up.base_url + "/messages", _to_anthropic(body)
        headers["anthropic-version"] = "2023-06-01"
        if up.api_key:
            headers["x-api-key"] = up.api_key
    else:
        url, payload = up.base_url + "/chat/completions", body
        if up.api_key:
            headers["Authorization"] = f"Bearer {up.api_key}"
    try:
        # no redirects: a provider must not bounce the guard to another (internal) address
        r = session.post(url, json=payload, headers=headers, timeout=up.timeout_s,
                         allow_redirects=False)
    except requests.RequestException as exc:
        raise UpstreamError(f"the guard's model did not answer ({exc.__class__.__name__})", 503) from exc
    if r.status_code >= 400:
        raise UpstreamError(f"the guard's model refused the request (HTTP {r.status_code})",
                            503 if r.status_code >= 500 else 502)
    try:
        data = r.json()
    except ValueError as exc:
        raise UpstreamError("the guard's model returned something unreadable") from exc
    if not isinstance(data, dict):
        raise UpstreamError("the guard's model returned something unreadable")
    return _from_anthropic(data) if up.api == "anthropic" else data


def text_of(resp: dict) -> str:
    try:
        return str(resp["choices"][0]["message"]["content"] or "")
    except (KeyError, IndexError, TypeError):
        raise UpstreamError("the guard's model returned no message")
