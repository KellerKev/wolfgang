"""Optional smcp ("Secure MCP") transport for Wolfgang.

smcp (github.com/KellerKev/smcp) is a WebSocket MCP variant with its own
envelope + per-mode security. Its client API (`SMCPClient`) is unlike
`mcp.ClientSession`, so it gets its own small adapter here instead of reusing
McpManager's ClientSession paths.

Wolfgang's own client (`plugins/smcp_native`) is used unless an external smcp
checkout is named: a server's `smcp_path`, a `[smcp] path` config key, or the
`SMCP_PATH` env var. That checkout is *path-imported* and runs with the agent's
privileges; no directory is searched implicitly. Everything is guarded so the
agent runs fine when smcp is absent: each function returns an empty/clear
result rather than raising.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Optional

try:
    import anyio
except Exception:  # pragma: no cover
    anyio = None

log = logging.getLogger("wolfgang")

_CACHE: dict[str, Any] = {}  # smcp_path -> (SMCPClient, SMCPConfig) or False


def _default_paths() -> list[str]:
    out = []
    # An external SMCP client is code that runs with the agent's privileges, so it is loaded only
    # from a path somebody named: the server entry, `[smcp] path`, or SMCP_PATH. No directory is
    # searched implicitly (a `~/smcp` or `~/.wolfgang/smcp` that merely exists is not used).
    env = os.environ.get("SMCP_PATH")
    if env:
        out.append(env)
    return out


def resolve_smcp_path(server, config_path: str = "") -> str:
    """server.smcp_path -> config_path ([smcp] path) -> SMCP_PATH/defaults."""
    cand = []
    p = getattr(server, "smcp_path", None)
    if p:
        cand.append(str(p))
    if config_path:
        cand.append(str(config_path))
    cand += _default_paths()
    for c in cand:
        cp = Path(c).expanduser()
        if (cp / "smcp_client.py").is_file():
            return str(cp)
    return cand[0] if cand else ""


def _native_smcp():
    """Wolfgang's built-in canonical SMCP client (no external checkout needed)."""
    try:
        from wolfgang.plugins.smcp_native import SMCPClient, SMCPConfig, HAS_SMCP
        if HAS_SMCP:
            return (SMCPClient, SMCPConfig)
    except Exception as e:  # pragma: no cover
        log.warning("native smcp client unavailable: %s", e)
    return None


def _load_smcp(smcp_path: str):
    """Resolve (SMCPClient, SMCPConfig), or None. Never raises.

    Prefers the user's path-imported `smcp_client.py` checkout; otherwise falls
    back to Wolfgang's built-in native client so malgra's smcp works out of the box.
    """
    key = smcp_path or "<none>"
    if key in _CACHE:
        v = _CACHE[key]
        return None if v is False else v
    result = None
    try:
        if smcp_path and smcp_path not in sys.path:
            sys.path.insert(0, smcp_path)
        from smcp_client import SMCPClient  # needs websockets + smcp_core
        from smcp_config import SMCPConfig
        result = (SMCPClient, SMCPConfig)
    except Exception as e:
        log.info("external smcp client not importable from %r (%s); using native client", smcp_path, e)
        result = _native_smcp()
    _CACHE[key] = result if result is not None else False
    return result


def _build_config(SMCPConfig, server):
    cfg = SMCPConfig()
    if getattr(server, "url", None):
        cfg.server_url = server.url
    for attr in ("node_id", "api_key", "secret_key", "jwt_secret", "mode", "token", "message_ttl", "kdf_salt",
                 "server_key", "keys_url"):
        val = getattr(server, attr, None)
        if val:
            try:
                setattr(cfg, attr, val)
            except Exception:
                pass
    # XAA: an `xaa` block resolves to an IdP-issued access token presented at the SMCP auth step
    # (overrides api_key). Import-guarded; falls back to api_key on any failure.
    xaa_cfg = getattr(server, "xaa", None)
    # Inbound replay-protection TTL may also be supplied inside the xaa block
    # (an `xaa`-style config value), mirroring how the token is sourced there.
    if isinstance(xaa_cfg, dict) and xaa_cfg.get("message_ttl") is not None:
        try:
            cfg.message_ttl = int(xaa_cfg["message_ttl"])
        except (TypeError, ValueError):
            pass
    if xaa_cfg and not getattr(cfg, "token", ""):
        try:
            from wolfgang.plugins import xaa as _xaa
            cfg.token = _xaa.get_access_token(xaa_cfg)
        except Exception as e:  # pragma: no cover
            log.warning("smcp XAA token failed (%s): %s", getattr(server, "name", "?"), e)
    return cfg


def _run(make_coro):
    try:
        return asyncio.run(make_coro())
    except RuntimeError:
        if anyio is not None:
            return anyio.run(make_coro)
        raise


@contextlib.contextmanager
def _quiet():
    """Swallow the smcp client's stdout prints (they would corrupt the TUI)."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        yield


def _client(server, config_path: str = ""):
    path = resolve_smcp_path(server, config_path)
    loaded = _load_smcp(path)
    if loaded is None:
        return None, path
    SMCPClient, SMCPConfig = loaded
    return SMCPClient(_build_config(SMCPConfig, server)), path


def _format_result(res: Any) -> str:
    if res is None:
        return "(no result)"
    if isinstance(res, str):
        return res
    try:
        return json.dumps(res, indent=2, default=str)
    except Exception:
        return str(res)


def _map_capabilities(caps: Any) -> list[dict]:
    out: list[dict] = []
    if isinstance(caps, dict):
        for name, cap in caps.items():
            if isinstance(cap, dict):
                desc = cap.get("description") or ""
                params = cap.get("parameters") or cap.get("inputSchema") or cap.get("input_schema") or {}
            else:
                desc, params = "", {}
            out.append({"name": str(name), "description": str(desc),
                        "input_schema": params if isinstance(params, dict) else {}})
    elif isinstance(caps, list):
        for c in caps:
            if isinstance(c, dict) and c.get("name"):
                out.append({"name": str(c["name"]), "description": str(c.get("description") or ""),
                            "input_schema": c.get("parameters") or {}})
    return out


def list_tools(server, config_path: str = "") -> list[dict]:
    """Return [{name, description, input_schema}] for an smcp server, or []."""
    client, _path = _client(server, config_path)
    if client is None:
        return []

    async def _go():
        with _quiet():
            await client.connect()
            try:
                return getattr(client, "capabilities", {}) or {}
            finally:
                await client.disconnect()

    try:
        return _map_capabilities(_run(_go))
    except Exception as e:
        log.warning("smcp list_tools failed (%s): %s", getattr(server, "name", "?"), e)
        return []


def call_tool(server, tool_name: str, arguments: dict, config_path: str = "") -> str:
    client, path = _client(server, config_path)
    if client is None:
        return f"error: smcp not importable (set smcp_path; tried {path!r})"

    args = arguments if isinstance(arguments, dict) else {}

    async def _go():
        with _quiet():
            await client.connect()
            try:
                return await client.invoke_tool(tool_name, **args)
            finally:
                await client.disconnect()

    try:
        return _format_result(_run(_go))
    except Exception as e:
        return f"error: smcp call failed: {type(e).__name__}: {e}"


def health(server, config_path: str = "") -> str:
    path = resolve_smcp_path(server, config_path)
    if _load_smcp(path) is None:
        return "smcp not importable (set smcp_path)"
    client, _ = _client(server, config_path)
    if client is None:
        return "smcp not importable (set smcp_path)"

    async def _go():
        with _quiet():
            await client.connect()
            try:
                return len(getattr(client, "capabilities", {}) or {})
            finally:
                await client.disconnect()

    try:
        return f"ok ({_run(_go)} tools)"
    except Exception as e:
        return f"unreachable: {type(e).__name__}"
