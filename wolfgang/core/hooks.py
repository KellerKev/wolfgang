"""User-configurable shell hooks.

Users declare hooks in ``config.toml`` as ``[[hooks.<event>]]`` tables; each hook
is a shell command that receives a JSON payload on stdin and answers with its
exit code and (optionally) a JSON verdict on stdout. Events: ``pre_tool``,
``post_tool``, ``session_start``, ``session_end``, ``user_prompt_submit``.

Protocol (Claude-Code-compatible):
  exit 0   -> allow. If stdout parses as JSON, ``{"decision": "deny", "reason": …}``
              or ``{"decision": "modify", "args": {…}}`` (``"prompt"`` for
              user_prompt_submit) overrides. Non-JSON/empty stdout = plain allow.
  exit 2   -> deny; stderr becomes the deny reason surfaced to the model.
  other nonzero / timeout / spawn failure -> non-blocking error: log a warning
              and treat as allow — a broken hook must not brick the agent.

This module is app-free: no imports from ``app``.
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass

log = logging.getLogger("wolfgang")

HOOK_EVENTS = ("pre_tool", "post_tool", "session_start", "session_end", "user_prompt_submit")

DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 120


@dataclass
class HookSpec:
    event: str
    command: str
    matcher: str = "*"          # exact tool name | "*" | "re:<regex>"
    timeout: int = DEFAULT_TIMEOUT

    def matches(self, tool_name: str | None) -> bool:
        if self.event not in ("pre_tool", "post_tool"):
            return True
        if self.matcher == "*":
            return True
        if self.matcher.startswith("re:"):
            try:
                return re.search(self.matcher[3:], tool_name or "") is not None
            except re.error:
                return False
        return self.matcher == (tool_name or "")


@dataclass
class HookVerdict:
    decision: str = "allow"     # allow | deny | modify
    reason: str = ""
    args: dict | None = None    # modified tool args (pre_tool)
    prompt: str | None = None   # modified prompt (user_prompt_submit)


def load_hook_specs(cfg: dict) -> dict[str, list[HookSpec]]:
    """Parse the ``[hooks]`` config table into event -> [HookSpec].

    Malformed entries are dropped with a warning (graceful degradation, same
    idiom as plugin discovery).
    """
    out: dict[str, list[HookSpec]] = {ev: [] for ev in HOOK_EVENTS}
    hooks_cfg = cfg.get("hooks")
    if not isinstance(hooks_cfg, dict):
        return out
    for event, entries in hooks_cfg.items():
        if event not in HOOK_EVENTS:
            log.warning("hooks: unknown event %r ignored", event)
            continue
        if not isinstance(entries, list):
            log.warning("hooks: [hooks.%s] must be an array of tables; ignored", event)
            continue
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("command"), str) or not entry["command"].strip():
                log.warning("hooks: dropping malformed [[hooks.%s]] entry: %r", event, entry)
                continue
            matcher = entry.get("matcher", "*")
            if not isinstance(matcher, str) or not matcher:
                log.warning("hooks: dropping [[hooks.%s]] entry with bad matcher: %r", event, entry)
                continue
            if matcher.startswith("re:"):
                try:
                    re.compile(matcher[3:])
                except re.error as e:
                    log.warning("hooks: dropping [[hooks.%s]] entry, bad regex %r: %s", event, matcher, e)
                    continue
            try:
                timeout = int(entry.get("timeout", DEFAULT_TIMEOUT))
            except (TypeError, ValueError):
                timeout = DEFAULT_TIMEOUT
            timeout = max(1, min(timeout, MAX_TIMEOUT))
            out[event].append(HookSpec(event=event, command=entry["command"], matcher=matcher, timeout=timeout))
    return out


def _run_one(spec: HookSpec, payload: dict) -> HookVerdict:
    try:
        proc = subprocess.run(
            spec.command,
            shell=True,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=spec.timeout,
        )
    except subprocess.TimeoutExpired:
        log.warning("hooks: %r timed out after %ss; treating as allow", spec.command, spec.timeout)
        return HookVerdict()
    except Exception as e:
        log.warning("hooks: failed to spawn %r: %s; treating as allow", spec.command, e)
        return HookVerdict()

    if proc.returncode == 2:
        reason = (proc.stderr or "").strip() or "denied by hook"
        return HookVerdict(decision="deny", reason=reason)
    if proc.returncode != 0:
        log.warning("hooks: %r exited %s; treating as allow. stderr: %s",
                    spec.command, proc.returncode, (proc.stderr or "").strip()[:500])
        return HookVerdict()

    stdout = (proc.stdout or "").strip()
    if stdout:
        try:
            data = json.loads(stdout)
        except (ValueError, TypeError):
            return HookVerdict()
        if isinstance(data, dict):
            decision = data.get("decision")
            if decision == "deny":
                return HookVerdict(decision="deny", reason=str(data.get("reason") or "denied by hook"))
            if decision == "modify":
                args = data.get("args") if isinstance(data.get("args"), dict) else None
                prompt = data.get("prompt") if isinstance(data.get("prompt"), str) else None
                if args is not None or prompt is not None:
                    return HookVerdict(decision="modify", args=args, prompt=prompt)
    return HookVerdict()


def run_hooks(specs: list[HookSpec], payload: dict) -> HookVerdict:
    """Run every matching hook in order against ``payload``.

    First ``deny`` wins. ``modify`` verdicts chain: each later hook sees the
    previous hook's modified args/prompt. Returns the folded verdict — an
    ``allow`` if nothing denied, with ``args``/``prompt`` set when any hook
    modified them.
    """
    tool_name = payload.get("tool_name")
    folded = HookVerdict()
    for spec in specs:
        if not spec.matches(tool_name):
            continue
        verdict = _run_one(spec, payload)
        if verdict.decision == "deny":
            verdict.reason = f"blocked by {spec.event} hook '{spec.command}': {verdict.reason}"
            return verdict
        if verdict.decision == "modify":
            if verdict.args is not None:
                payload = {**payload, "tool_args": verdict.args}
                folded = HookVerdict(decision="modify", args=verdict.args, prompt=folded.prompt)
            if verdict.prompt is not None:
                payload = {**payload, "prompt": verdict.prompt}
                folded = HookVerdict(decision="modify", args=folded.args, prompt=verdict.prompt)
    return folded
