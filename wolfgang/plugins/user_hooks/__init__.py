"""User-configurable shell hooks (config-declared, not Python).

Bridges ``[[hooks.<event>]]`` tables in ``~/.wolfgang/config.toml`` to the
plugin host's lifecycle surfaces via the engine in ``core/hooks.py``. Events:
``pre_tool`` (deny/modify gate), ``post_tool`` (observer, sees the final tool
result), ``session_start``, ``session_end``, ``user_prompt_submit`` (modify
only — blocking a human's prompt is out of scope).

Specs are cached on first use and only re-read on an explicit, human-initiated
``/hooks reload`` — so an agent editing config.toml mid-session cannot change
its own hooks (and in the podman sandbox config.toml is mounted read-only).
The first load happens no later than the first pre-tool gate, i.e. before the
agent's first tool call can have touched the config.
"""
from __future__ import annotations

import logging
import os

from wolfgang.core import hooks as hooks_mod

log = logging.getLogger("wolfgang")

RESULT_EXCERPT_CAP = 4096

_specs: dict | None = None


def _load_specs(force: bool = False) -> dict:
    global _specs
    if _specs is not None and not force:
        return _specs
    try:
        from wolfgang import app as _app
        cfg = _app.load_wolfgang_config() or {}
    except Exception:
        cfg = {}
    _specs = hooks_mod.load_hook_specs(cfg)
    return _specs


def _payload(event: str, **extra) -> dict:
    try:
        from wolfgang import app as _app
        session_id = _app.get_session_id()
    except Exception:
        session_id = ""
    try:
        from wolfgang.core.sandbox_status import get_sandbox_status
        sandbox = get_sandbox_status()
    except Exception:
        sandbox = None
    return {"event": event, "session_id": session_id, "cwd": os.getcwd(),
            "sandbox": sandbox, **extra}


def _pre_tool(local_name, args):
    """Pre-tool gate: (error_str | None, args | None). Runs before the
    permission gate; can deny or modify, never auto-approve."""
    specs = _load_specs().get("pre_tool") or []
    if not specs:
        return None, args
    tool_args = args if isinstance(args, dict) else {"args": args}
    verdict = hooks_mod.run_hooks(specs, _payload("pre_tool", tool_name=local_name, tool_args=tool_args))
    if verdict.decision == "deny":
        return f"error: {verdict.reason}", args
    if verdict.decision == "modify" and verdict.args is not None:
        return None, verdict.args
    return None, args


def _post_tool_result(local_name, args, result):
    specs = _load_specs().get("post_tool") or []
    if not specs:
        return
    excerpt = result if isinstance(result, str) else str(result)
    hooks_mod.run_hooks(specs, _payload(
        "post_tool",
        tool_name=local_name,
        tool_args=args if isinstance(args, dict) else {"args": args},
        tool_result_excerpt=excerpt[:RESULT_EXCERPT_CAP],
    ))


def _session_start():
    specs = _load_specs().get("session_start") or []
    if specs:
        hooks_mod.run_hooks(specs, _payload("session_start"))


def _session_end():
    specs = _load_specs().get("session_end") or []
    if specs:
        hooks_mod.run_hooks(specs, _payload("session_end"))


def _transform_input(text):
    if not isinstance(text, str) or text.startswith("/"):
        return text
    specs = _load_specs().get("user_prompt_submit") or []
    if not specs:
        return text
    verdict = hooks_mod.run_hooks(specs, _payload("user_prompt_submit", prompt=text))
    if verdict.decision == "modify" and verdict.prompt is not None:
        return verdict.prompt
    return text


def _cmd_hooks(args, ctx):
    sub = (args or "").strip().lower()
    if sub == "reload":
        _load_specs(force=True)
        n = sum(len(v) for v in (_specs or {}).values())
        ctx.status(f"✓ hooks reloaded from config ({n} active)", "success")
        return
    specs = _load_specs()
    lines = []
    for event in hooks_mod.HOOK_EVENTS:
        for s in specs.get(event, []):
            lines.append(f"{event:<20} {s.matcher:<24} {s.command}  (timeout {s.timeout}s)")
    if lines:
        ctx.status("\n".join(lines), "")
    else:
        ctx.status("no hooks configured — add [[hooks.<event>]] tables to config.toml "
                   "(events: " + ", ".join(hooks_mod.HOOK_EVENTS) + ")", "")


def _help_section() -> str:
    return "/hooks — list user-configured hooks; /hooks reload re-reads them from config"


def register(host=None) -> None:
    if host is None or not hasattr(host, "add_pre_tool_hook"):
        return
    host.add_pre_tool_hook(_pre_tool)
    host.add_post_tool_result_hook(_post_tool_result)
    host.add_session_start_hook(_session_start)
    host.add_shutdown_hook(_session_end)
    host.add_input_transform(_transform_input)
    if hasattr(host, "add_cli_command"):
        host.add_cli_command("hooks", _cmd_hooks, help="list user-configured hooks; /hooks reload")
    if hasattr(host, "add_help_section"):
        host.add_help_section(_help_section)
