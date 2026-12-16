from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import httpx

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client


def _merge_headers(base: dict[str, Any] | None, extra: dict[str, str]) -> dict[str, str] | None:
    """Merge headers, ensuring values are strings.

    `extra` headers override `base` (case-insensitive), since OAuth tokens may be refreshed
    and we want the cached token to win.
    """
    out: dict[str, str] = {}
    lower_to_key: dict[str, str] = {}

    if isinstance(base, dict):
        for k, v in base.items():
            ks = str(k).strip()
            if not ks:
                continue
            out[ks] = str(v)
            lower_to_key[ks.lower()] = ks

    for k, v in (extra or {}).items():
        ks = str(k).strip()
        vs = str(v).strip()
        if not ks or not vs:
            continue
        lk = ks.lower()
        prior = lower_to_key.get(lk)
        if prior is not None and prior != ks:
            out.pop(prior, None)
        out[ks] = vs
        lower_to_key[lk] = ks

    return out or None


def _mcp_errlog():
    """Open the wolfgang log file for appending, used to redirect MCP subprocess stderr
    away from the terminal (which would corrupt Textual's TUI display)."""
    p = Path(os.environ.get("WOLFGANG_LOG", "~/.wolfgang/wolfgang.log")).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    return open(p, "a", encoding="utf-8")


@dataclass(frozen=True)
class McpServerConfig:
    name: str
    type: str  # http|sse|stdio
    url: str | None = None
    headers: dict[str, Any] | None = None
    command: str | None = None
    args: list[str] | None = None
    env: dict[str, str] | None = None


class McpManager:
    def __init__(self, servers: dict[str, Any], *, auth_header_provider=None) -> None:
        self._servers_raw = servers or {}
        # Callable[[server_name], dict] returning extra request headers (e.g. OAuth
        # tokens). Injected by a plugin (a provider plugin can supply tokens);
        # default contributes nothing.
        self._auth = auth_header_provider or (lambda _name: {})

    def list_server_names(self) -> list[str]:
        return sorted(self._servers_raw.keys())

    async def _list_tools_async(self, server: McpServerConfig):
        if server.type == "http":
            headers = _merge_headers(server.headers, self._auth(server.name))
            async with httpx.AsyncClient(headers=headers) as hc:
                async with streamable_http_client(server.url or "", http_client=hc) as (r, w, _get_sid):
                    async with ClientSession(r, w) as sess:
                        await sess.initialize()
                        return await sess.list_tools()

        if server.type == "sse":
            async with sse_client(server.url or "", headers=server.headers) as (r, w):
                async with ClientSession(r, w) as sess:
                    await sess.initialize()
                    return await sess.list_tools()

        params = StdioServerParameters(command=server.command or "", args=server.args or [], env=server.env)
        async with stdio_client(params, errlog=_mcp_errlog()) as (r, w):
            async with ClientSession(r, w) as sess:
                await sess.initialize()
                return await sess.list_tools()

    def list_tools(self, *, server_name: str):
        server = self._parse_server(server_name)
        if server is None:
            return None

        try:
            return asyncio.run(self._list_tools_async(server))
        except RuntimeError:
            return anyio.run(lambda: self._list_tools_async(server))
        except Exception:
            return None

    def _parse_server(self, name: str) -> McpServerConfig | None:
        raw = self._servers_raw.get(name)
        if not isinstance(raw, dict):
            return None
        st = str(raw.get("type") or "").strip().lower()
        if st not in ("http", "sse", "stdio"):
            return None
        if st in ("http", "sse"):
            url = raw.get("url")
            if not isinstance(url, str) or not url:
                return None
            headers = raw.get("headers")
            return McpServerConfig(name=name, type=st, url=url, headers=headers if isinstance(headers, dict) else None)

        cmd = raw.get("command")
        if not isinstance(cmd, str) or not cmd:
            return None
        args = raw.get("args")
        env = raw.get("env")
        return McpServerConfig(
            name=name,
            type=st,
            command=cmd,
            args=[str(a) for a in args] if isinstance(args, list) else [],
            env={str(k): str(v) for k, v in env.items()} if isinstance(env, dict) else None,
        )

    async def _call_tool_async(self, server: McpServerConfig, tool_name: str, arguments: dict[str, Any]) -> str:
        if server.type == "http":
            # streamable HTTP transport with optional headers.
            headers = _merge_headers(server.headers, self._auth(server.name))
            async with httpx.AsyncClient(headers=headers) as hc:
                async with streamable_http_client(server.url or "", http_client=hc) as (r, w, _get_sid):
                    async with ClientSession(r, w) as sess:
                        await sess.initialize()
                        res = await sess.call_tool(tool_name, arguments)
                        return _format_call_result(res)

        if server.type == "sse":
            async with sse_client(server.url or "", headers=server.headers) as (r, w):
                async with ClientSession(r, w) as sess:
                    await sess.initialize()
                    res = await sess.call_tool(tool_name, arguments)
                    return _format_call_result(res)

        # stdio
        params = StdioServerParameters(command=server.command or "", args=server.args or [], env=server.env)
        async with stdio_client(params, errlog=_mcp_errlog()) as (r, w):
            async with ClientSession(r, w) as sess:
                await sess.initialize()
                res = await sess.call_tool(tool_name, arguments)
                return _format_call_result(res)

    def call_tool(self, *, server_name: str, tool_name: str, arguments: dict[str, Any]) -> str:
        server = self._parse_server(server_name)
        if server is None:
            return f"error: unknown mcp server: {server_name}"

        try:
            return asyncio.run(self._call_tool_async(server, tool_name, arguments))
        except RuntimeError:
            # If already in an event loop (unlikely for our CLI/TUI threads), fall back to anyio.
            return anyio.run(lambda: self._call_tool_async(server, tool_name, arguments))
        except Exception as e:
            return f"error: mcp call failed: {type(e).__name__}: {e}"

    # --- Shared session + resources / prompts / health (newer surface) ---

    @asynccontextmanager
    async def _open_session(self, server: McpServerConfig):
        """Open an initialized MCP ClientSession for any transport."""
        if server.type == "http":
            headers = _merge_headers(server.headers, self._auth(server.name))
            async with httpx.AsyncClient(headers=headers) as hc:
                async with streamable_http_client(server.url or "", http_client=hc) as (r, w, _g):
                    async with ClientSession(r, w) as sess:
                        await sess.initialize()
                        yield sess
        elif server.type == "sse":
            async with sse_client(server.url or "", headers=server.headers) as (r, w):
                async with ClientSession(r, w) as sess:
                    await sess.initialize()
                    yield sess
        else:
            params = StdioServerParameters(command=server.command or "", args=server.args or [], env=server.env)
            async with stdio_client(params, errlog=_mcp_errlog()) as (r, w):
                async with ClientSession(r, w) as sess:
                    await sess.initialize()
                    yield sess

    def _run_sync(self, make_coro):
        try:
            return asyncio.run(make_coro())
        except RuntimeError:
            return anyio.run(make_coro)

    def health_check(self, *, server_name: str) -> str:
        """Initialize the server and count its tools. Returns a status string."""
        server = self._parse_server(server_name)
        if server is None:
            return "unconfigured"

        async def _go():
            async with self._open_session(server) as sess:
                tools = await sess.list_tools()
                n = len(getattr(tools, "tools", []) or [])
                return f"ok ({n} tools)"

        try:
            return self._run_sync(_go)
        except Exception as e:
            return f"unreachable: {type(e).__name__}"

    def list_resources(self, *, server_name: str):
        """Return a list of {uri, name, description, mimeType}, or None on error."""
        server = self._parse_server(server_name)
        if server is None:
            return None

        async def _go():
            async with self._open_session(server) as sess:
                res = await sess.list_resources()
                out = []
                for r in (getattr(res, "resources", []) or []):
                    out.append({
                        "uri": str(getattr(r, "uri", "")),
                        "name": str(getattr(r, "name", "") or ""),
                        "description": str(getattr(r, "description", "") or ""),
                        "mimeType": str(getattr(r, "mimeType", "") or ""),
                    })
                return out

        try:
            return self._run_sync(_go)
        except Exception:
            return None

    def read_resource(self, *, server_name: str, uri: str) -> str:
        server = self._parse_server(server_name)
        if server is None:
            return f"error: unknown mcp server: {server_name}"

        async def _go():
            async with self._open_session(server) as sess:
                res = await sess.read_resource(uri)
                parts = []
                for c in (getattr(res, "contents", []) or []):
                    if hasattr(c, "text") and c.text is not None:
                        parts.append(str(c.text))
                    elif hasattr(c, "blob"):
                        parts.append(f"[binary {getattr(c, 'mimeType', '')}]")
                return "\n".join(parts).strip() or str(res)

        try:
            return self._run_sync(_go)
        except Exception as e:
            return f"error: mcp read_resource failed: {type(e).__name__}: {e}"

    def list_prompts(self, *, server_name: str):
        """Return a list of {name, description}, or None on error."""
        server = self._parse_server(server_name)
        if server is None:
            return None

        async def _go():
            async with self._open_session(server) as sess:
                res = await sess.list_prompts()
                return [{
                    "name": str(getattr(p, "name", "") or ""),
                    "description": str(getattr(p, "description", "") or ""),
                } for p in (getattr(res, "prompts", []) or [])]

        try:
            return self._run_sync(_go)
        except Exception:
            return None

    def get_prompt(self, *, server_name: str, name: str, arguments: dict[str, Any] | None = None) -> str:
        server = self._parse_server(server_name)
        if server is None:
            return f"error: unknown mcp server: {server_name}"

        async def _go():
            async with self._open_session(server) as sess:
                res = await sess.get_prompt(name, arguments or {})
                parts = []
                for m in (getattr(res, "messages", []) or []):
                    content = getattr(m, "content", None)
                    txt = getattr(content, "text", None)
                    parts.append(f"[{getattr(m, 'role', '')}] {txt if txt is not None else content}")
                return "\n".join(parts).strip() or str(res)

        try:
            return self._run_sync(_go)
        except Exception as e:
            return f"error: mcp get_prompt failed: {type(e).__name__}: {e}"


def _format_call_result(res: Any) -> str:
    """Best-effort formatting across MCP response versions."""
    # Newer MCP returns CallToolResult with .content (list of TextContent, ImageContent, etc.)
    try:
        content = getattr(res, "content", None)
        if isinstance(content, list):
            parts: list[str] = []
            for item in content:
                t = getattr(item, "type", None)
                if t == "text" and hasattr(item, "text"):
                    parts.append(str(item.text))
                else:
                    parts.append(str(item))
            return "\n".join(parts).strip() or str(res)
    except Exception:
        pass

    return str(res)
