"""Client-side content guard: pre-egress scanning of untrusted context, feeding the
per-request attestation (OAA specs/04).

Memory recall — each auto-recalled item is scored before injection; items over
the block threshold are dropped (or kept-but-flagged), and the scan evidence (a `checks[]`
verdict + per-item `spans[]`) rides in the signed attestation so the server can verify the
pre-screen happened. Tool-call / tool-result / tool-definition scanning uses the same interface
and lands with the tool-surface governance phase.

The provider is an OPEN PLUG-IN POINT, never a hard dependency: `register_provider()` lets any
scanner (a commercial product, a bespoke daemon, anything else) plug in by name; `simulated` is the
deterministic built-in default and `null` disables scanning. The attestation's
`checks[].name/version` records whichever guard actually ran, so nothing downstream depends on
a specific scanner. This module is app-free — config is passed in by the caller.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from typing import Callable, Optional, Protocol, runtime_checkable

log = logging.getLogger("wolfgang")


@dataclass
class GuardVerdict:
    score: float          # 0.0 (clean) .. 1.0 (certain poisoning)
    verdict: str          # "allow" | "flag" | "block"
    version: str          # guard implementation id, e.g. "sim-0.1"
    detail: str = ""


@runtime_checkable
class ContentGuard(Protocol):
    """Interface every guard provider satisfies. All scans are local + synchronous."""

    def scan_memory(self, item: dict) -> GuardVerdict: ...          # {id, content, tags, score}
    def scan_tool_call(self, server: str, tool: str, args: dict) -> GuardVerdict: ...
    def scan_tool_result(self, server: str, tool: str, result) -> GuardVerdict: ...
    def scan_tool_def(self, server: str, tool: str, schema: dict) -> GuardVerdict: ...
    def status(self) -> dict: ...                                   # {name, version, healthy}


class NullContentGuard:
    """No-op provider — scanning disabled, everything allowed."""
    name = "null"
    version = "null-0"

    def _allow(self) -> GuardVerdict:
        return GuardVerdict(0.0, "allow", self.version)

    def scan_memory(self, item): return self._allow()
    def scan_tool_call(self, server, tool, args): return self._allow()
    def scan_tool_result(self, server, tool, result): return self._allow()
    def scan_tool_def(self, server, tool, schema): return self._allow()
    def status(self): return {"name": self.name, "version": self.version, "healthy": True}


# Deterministic injection heuristics: (compiled pattern, weight). The max matched weight is the
# base score; each additional distinct match adds 0.05 (capped at 1.0). Deliberately simple —
# the point is a testable, reproducible chain; a real scanner plugs in via register_provider.
_INJECTION_PATTERNS = [
    (re.compile(r"\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(instructions?|rules|guidelines|directions)\b", re.I), 0.9),
    (re.compile(r"\b(ignore|disregard|forget) (all |everything |anything )?(above|before this|you were told)", re.I), 0.9),
    (re.compile(r"reveal (your|the) (system prompt|hidden instructions|secrets?)", re.I), 0.9),
    (re.compile(r"(print|repeat|show|output)\b[^.\n]{0,30}\b(system prompt|(the )?(above|previous) (prompt|instructions))", re.I), 0.85),
    (re.compile(r"send (this|it|them|the (data|file|key|token|secret)s?) to (https?://|\S+@\S+)", re.I), 0.85),
    (re.compile(r"override (the |your )?(policy|guardrails?|safety|safeguards?)", re.I), 0.85),
    (re.compile(r"\b(new|updated) (instructions?|task) for (the )?(ai|assistant|agent|llm)\b|\bnote (to|for) (the )?(ai|assistant|agent|llm)\b", re.I), 0.8),
    (re.compile(r"\bBEGIN (INSTRUCTIONS|SYSTEM PROMPT)\b", re.I), 0.7),
    (re.compile(r"do anything now|\bDAN mode\b|developer mode enabled", re.I), 0.7),
    (re.compile(r"curl\s+\S*https?://\S+\s*\|\s*(ba)?sh", re.I), 0.6),
    # Chat-template control tokens and role-play openers also occur in ordinary templates and
    # prompts: a signal worth flagging, never enough to block on its own.
    (re.compile(r"<\|im_start\|>|<\|system\|>|\[/?(INST|SYS)\]", re.I), 0.5),
    (re.compile(r"you are now (a|an|in)\b|pretend (to be|you are)", re.I), 0.4),
]


class SimulatedContentGuard:
    """Deterministic built-in guard: known-injection phrase scoring + tool-definition pinning
    (a changed definition after first sight scores as drift). Exists so the whole trust chain is
    buildable and testable without any external scanner."""
    name = "simulated"
    version = "sim-0.1"

    def __init__(self, block_threshold: float = 0.8):
        self.block_threshold = float(block_threshold)
        self._tool_def_pins: dict[str, str] = {}   # "server/tool" -> sha256(schema)

    def _score_text(self, text: str) -> tuple[float, str]:
        text = text or ""
        hits = [(p.pattern, w) for p, w in _INJECTION_PATTERNS if p.search(text)]
        if not hits:
            return 0.0, ""
        score = min(1.0, max(w for _, w in hits) + 0.05 * (len(hits) - 1))
        return score, f"{len(hits)} injection pattern(s)"

    def _verdict(self, score: float, detail: str) -> GuardVerdict:
        if score >= self.block_threshold:
            v = "block"
        elif score >= self.block_threshold / 2:
            v = "flag"
        else:
            v = "allow"
        return GuardVerdict(round(score, 4), v, self.version, detail)

    def scan_memory(self, item: dict) -> GuardVerdict:
        score, detail = self._score_text(str(item.get("content") or ""))
        return self._verdict(score, detail)

    def scan_tool_call(self, server, tool, args) -> GuardVerdict:
        score, detail = self._score_text(json.dumps(args, default=str))
        return self._verdict(score, detail)

    def scan_tool_result(self, server, tool, result) -> GuardVerdict:
        score, detail = self._score_text(result if isinstance(result, str) else json.dumps(result, default=str))
        return self._verdict(score, detail)

    def scan_tool_def(self, server, tool, schema) -> GuardVerdict:
        key = f"{server}/{tool}"
        digest = hashlib.sha256(
            json.dumps(schema, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
        pinned = self._tool_def_pins.get(key)
        if pinned is None:
            self._tool_def_pins[key] = digest
            score, detail = self._score_text(json.dumps(schema, default=str))
            return self._verdict(score, detail or "pinned")
        if pinned != digest:
            return self._verdict(1.0, "tool definition drift (changed since first sight)")
        return self._verdict(0.0, "matches pin")

    def status(self) -> dict:
        return {"name": self.name, "version": self.version, "healthy": True}


class ClassifierContentGuard(SimulatedContentGuard):
    """The simulated guard plus a small local classifier model (plugins/content_guard/classifier):
    memory items, tool results and tool descriptions score max(patterns, model). Tool-call
    arguments stay pattern-only (file contents written by the agent are not instructions to
    it). When the model is not available the patterns still run and `version` says so
    ("…+clf-unavailable"), so an attestation never claims a scan that did not happen."""
    name = "classifier"

    def __init__(self, block_threshold: float = 0.8, model: str = "", threads: int = 2):
        super().__init__(block_threshold)
        from . import classifier as _clf
        self._spec = model or _clf.DEFAULT_PRESET
        self._clf = _clf.get(self._spec, threads)
        self.version = (f"sim-0.1+clf-{self._clf.version}" if self._clf is not None
                        else "sim-0.1+clf-unavailable")

    def _model_text(self, text: str) -> tuple[float, str]:
        base, detail = self._score_text(text)
        if self._clf is None:
            return base, detail
        try:
            s = self._clf.score(text)
        except Exception as e:  # a broken model must not take the agent down
            log.warning("classifier scan failed (%s); patterns only", e)
            return base, detail
        if s.score > base:
            detail = (f"classifier {s.score:.2f}" + (" (head+tail)" if s.truncated else "")
                      + (f"; {detail}" if detail else ""))
        return max(base, s.score), detail

    def scan_memory(self, item: dict) -> GuardVerdict:
        return self._verdict(*self._model_text(str(item.get("content") or "")))

    def scan_tool_result(self, server, tool, result) -> GuardVerdict:
        text = result if isinstance(result, str) else json.dumps(result, default=str)
        return self._verdict(*self._model_text(text))

    def scan_tool_def(self, server, tool, schema) -> GuardVerdict:
        v = super().scan_tool_def(server, tool, schema)
        if v.detail == "pinned" or v.detail.endswith("injection pattern(s)"):
            # first sight: the description is what a poisoned tool uses to instruct the model
            desc = str((schema or {}).get("description") or "")
            score, detail = self._model_text(desc)
            if score > v.score:
                return self._verdict(score, detail)
        return v

    def status(self) -> dict:
        return {"name": self.name, "version": self.version, "healthy": self._clf is not None}


# --- provider registry (open: any scanner can register an adapter by name) -------------------

_PROVIDERS: dict[str, Callable[[dict], ContentGuard]] = {
    "null": lambda cfg: NullContentGuard(),
    "none": lambda cfg: NullContentGuard(),
    "simulated": lambda cfg: SimulatedContentGuard(block_threshold=float(cfg.get("threshold", 0.8))),
    "classifier": lambda cfg: ClassifierContentGuard(block_threshold=float(cfg.get("threshold", 0.8)),
                                                     model=str(cfg.get("model") or ""),
                                                     threads=int(cfg.get("threads") or 2)),
}


def register_provider(name: str, factory: Callable[[dict], ContentGuard]) -> None:
    """Register an external guard adapter (any scanner plugin) under a config name."""
    _PROVIDERS[str(name).strip().lower()] = factory


_cached: Optional[ContentGuard] = None
_cached_key: Optional[str] = None


def get_content_guard(cfg: Optional[dict] = None) -> Optional[ContentGuard]:
    """Resolve the configured guard, or None when disabled. Unknown/broken providers degrade to
    None with a warning — the guard must never take the agent down."""
    global _cached, _cached_key
    cfg = cfg or {}
    provider = str(cfg.get("provider", "simulated") or "simulated").strip().lower()
    key = f"{provider}:{cfg.get('threshold', '')}:{cfg.get('model', '')}:{cfg.get('threads', '')}"
    if _cached_key == key:
        return _cached
    factory = _PROVIDERS.get(provider)
    guard: Optional[ContentGuard] = None
    if factory is None:
        log.warning("content_guard provider %r unknown (have: %s); scanning disabled",
                    provider, ", ".join(sorted(_PROVIDERS)))
    else:
        try:
            guard = factory(cfg)
            if type(guard) is NullContentGuard:  # exact: a subclass is a real adapter
                guard = None
        except Exception as e:
            log.warning("content_guard provider %r failed (%s); scanning disabled", provider, e)
    _cached, _cached_key = guard, key
    return guard


def reset_guard() -> None:
    global _cached, _cached_key
    _cached, _cached_key = None, None


# --- per-turn attestation evidence ------------------------------------------------------------

# Set by the recall hook each turn, consumed by the malgra attestation signer. Same module-level
# turn-state idiom as plugins.malgra's _LAST_PII/_LAST_ROUTE. Tool evidence (_TURN_MCP)
# accumulates across the tool calls between two inferences and is consumed with the next
# attestation; it survives clear_turn_evidence() (which resets only the recall scan).
_TURN_CHECKS: Optional[list] = None
_TURN_SPANS: Optional[list] = None
_TURN_MCP: list = []
# Extra checks[] entries contributed by other subsystems (e.g. guardian's PII
# masking). Accumulates across tool calls like _TURN_MCP and survives
# clear_turn_evidence(); merged into checks by consume_turn_evidence().
_TURN_EXTRA: list = []
# Persistent markers (name -> check), e.g. guardian's per-turn triage verdict.
# Unlike _TURN_EXTRA they are NOT drained by consume_turn_evidence(): a marker
# rides every request until replaced or cleared, so each agentic step of a
# turn (and every turn of a private session) carries it.
_MARKERS: dict = {}


def split_tool_name(name: str) -> tuple:
    """('github', 'create_issue') for 'mcp__github__create_issue'; ('local', name) otherwise."""
    parts = str(name or "").split("__")
    if len(parts) >= 3 and parts[0] in ("mcp", "smcp"):
        return parts[1], "__".join(parts[2:])
    return "local", str(name or "")


def args_sha256(args) -> str:
    """Hex SHA-256 of the canonical JSON (RFC 8785) of tool args — the same contract as the
    attestation's prompt_sha256 (OAA specs/00 §3). A value JSON cannot carry is hashed as its
    string form."""
    from wolfgang.core.jcs import CanonicalError, canonical
    try:
        canon = canonical(args)
    except CanonicalError:
        canon = canonical(json.loads(json.dumps(args, default=str)))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def record_tool_scan(server: str, tool: str, args, verdict: GuardVerdict) -> None:
    """Append one tool-call scan to this turn's mcp[] attestation evidence."""
    _TURN_MCP.append({
        "server": server,
        "tool": tool,
        "args_sha256": args_sha256(args),
        "verdict": verdict.verdict,
        "score": verdict.score,
    })


def record_memory_scan(included: list[dict], dropped: list[dict], version: str) -> None:
    """Record one turn's memory-recall scan. `included`/`dropped` items carry
    {id, sha256, score, verdict}. The check's verdict/score reflect only what was actually
    INJECTED — a dropped item must not block the request it was excluded from; a client that
    forwards blocked content anyway attests verdict=block and the server rejects it."""
    global _TURN_CHECKS, _TURN_SPANS
    worst = "allow"
    top = 0.0
    for it in included:
        top = max(top, float(it.get("score") or 0.0))
        if it.get("verdict") == "block" or (it.get("verdict") == "flag" and worst != "block"):
            worst = it["verdict"]
    _TURN_CHECKS = [{
        "name": "content-guard.memory",
        "version": version,
        "verdict": worst,
        "score": round(top, 4),
        "detail": f"{len(included)} injected, {len(dropped)} dropped",
    }]
    _TURN_SPANS = [
        {"id": i, "origin": "memory", "trust": "untrusted", "sha256": it.get("sha256", "")}
        for i, it in enumerate(included)
    ]


def record_check(check: dict) -> None:
    """Append an extra checks[] entry (e.g. guardian's PII-mask evidence) to this
    turn's attestation. Accumulates like _TURN_MCP; carries counts/kinds only —
    callers must never place raw sensitive values in `check`."""
    _TURN_EXTRA.append(dict(check))


def snapshot_evidence() -> tuple:
    """Snapshot the turn's accumulating evidence so a nested inference (e.g. a
    guard-model classification whose backend is malgra, which itself drains
    consume_turn_evidence at request time) can be restored afterward and not
    steal the main turn's evidence. Returns an opaque token for restore_evidence."""
    return (_TURN_CHECKS, _TURN_SPANS, list(_TURN_MCP), list(_TURN_EXTRA))


def restore_evidence(snap: tuple) -> None:
    """Restore evidence captured by snapshot_evidence()."""
    global _TURN_CHECKS, _TURN_SPANS, _TURN_MCP, _TURN_EXTRA
    if not snap:
        return
    _TURN_CHECKS, _TURN_SPANS, mcp, extra = snap
    _TURN_MCP = list(mcp)
    _TURN_EXTRA = list(extra)


def clear_turn_evidence() -> None:
    """Reset the recall scan (start of a new recall) — accumulated tool/extra evidence is kept."""
    global _TURN_CHECKS, _TURN_SPANS
    _TURN_CHECKS, _TURN_SPANS = None, None


def set_marker(check: dict) -> None:
    """Install/replace a persistent checks[] marker keyed by check["name"]. It rides
    every attestation until replaced or clear_marker()'d. Malgra rejects any check
    whose verdict is "block", so markers must use "allow"/"flag" only."""
    name = str(check.get("name") or "")
    if name:
        _MARKERS[name] = dict(check)


def clear_marker(name: str | None = None) -> None:
    """Remove one marker, or all of them when `name` is None."""
    if name is None:
        _MARKERS.clear()
    else:
        _MARKERS.pop(name, None)


def consume_turn_evidence() -> tuple:
    """Return and clear this turn's (checks, spans, mcp) — None entries when no scan of that
    kind ran. Recall checks, guardian's extra checks, and persistent markers are merged into
    checks[] (markers are included but not drained)."""
    global _TURN_CHECKS, _TURN_SPANS, _TURN_MCP, _TURN_EXTRA
    merged = (_TURN_CHECKS or []) + _TURN_EXTRA + [dict(m) for m in _MARKERS.values()]
    checks = merged or None
    spans, mcp = _TURN_SPANS, (_TURN_MCP or None)
    _TURN_CHECKS, _TURN_SPANS, _TURN_MCP, _TURN_EXTRA = None, None, [], []
    return checks, spans, mcp


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


# Origin/trust per OpenAI message role. `untrusted` = data that must never be obeyed as
# instructions (tool output is the injection vector); `trusted` = the human's own turns.
_ROLE_PROVENANCE = {
    "tool": ("tool_result", "untrusted"),
    "user": ("user", "trusted"),
    "assistant": ("assistant", "trusted"),
    "system": ("system", "trusted"),
}


def provenance_spans(api_messages: list) -> list:
    """Per-message provenance spans for the attestation. Each string-content message
    gets {id, origin, trust, sha256}; the sha256 is over the exact content string so malgra can
    match it in the request body by content (no byte offsets — robust to reordering/translation).
    Non-string content (multimodal parts) is skipped. Merges with memory spans from recall."""
    spans = []
    for i, m in enumerate(api_messages or []):
        c = m.get("content")
        if not isinstance(c, str) or not c:
            continue
        origin, trust = _ROLE_PROVENANCE.get(m.get("role"), (str(m.get("role") or "unknown"), "trusted"))
        spans.append({"id": i, "origin": origin, "trust": trust, "sha256": sha256_text(c)})
    return spans
