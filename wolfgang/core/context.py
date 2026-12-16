"""Context-window safety: measure conversation size, derive a model-aware budget,
and compact (summarize/elide) history so a request never exceeds the model's window.

Pure and dependency-free: the model call used for summarization is injected as a
callback (`summarize_fn`), so this module is fully unit-testable offline. app.py
resolves per-model numbers and wires the callback; this module only does the math
and the structural surgery on the `messages` list.

Compaction operates on whole **turn units** (a user instruction plus all the
assistant/tool back-and-forth it triggered), so it never splits a tool_use from
its matching tool_result — which would make providers reject the request.
"""
from __future__ import annotations

import json

# Tunable, deliberately conservative (we'd rather compact a little early than 400).
CHARS_PER_TOKEN = 3.5
INPUT_HEADROOM = 0.75      # fraction of the window we allow the *input* to use
BUDGET_FLOOR = 20_000      # never compact below this many chars

_ELIDED = "[earlier output elided to fit the model's context window]"
_SUMMARY_PREFIX = "[Earlier conversation summarized to fit the model's context window]\n\n"

# Substrings that identify a provider "context length exceeded" rejection.
_CTX_MARKERS = (
    "context length", "context_length_exceeded", "maximum context",
    "context window", "too many tokens", "input is too long",
    "reduce the length", "prompt is too long", "exceeds the maximum",
    "too long for the model", "request too large", " 413",
)


# Tool-output caps (chars) — bound the unbounded outputs so one tool result can't
# blow the window. Tunable; head+tail keeps the useful ends.
BASH_OUTPUT_CAP = 30_000
READ_DEFAULT_MAX_LINES = 2000
IMAGE_BYTES_CAP = 5_000_000        # ~5 MB of base64 before we refuse to inline
TOOL_RESULT_CAP = 100_000          # backstop on any single tool result


class ContextLengthError(Exception):
    """Raised/wrapped when a provider rejects a request for exceeding its window."""


def cap_head_tail(text, limit, *, label="output") -> str:
    """Truncate ``text`` to ``limit`` chars keeping the head and tail, with a
    marker noting how much was dropped. Short inputs pass through unchanged."""
    if not isinstance(text, str) or len(text) <= limit:
        return text
    dropped = len(text) - limit
    head_n = (limit * 2) // 3
    tail_n = limit - head_n
    return (text[:head_n].rstrip()
            + f"\n\n… [{label} truncated — {dropped} chars hidden; "
              f"re-run narrower or read a specific range] …\n\n"
            + text[len(text) - tail_n:].lstrip())


def is_context_length_error(text_or_exc) -> bool:
    """True when the text/exception looks like a context-length rejection."""
    if isinstance(text_or_exc, ContextLengthError):
        return True
    s = str(text_or_exc or "").lower()
    return any(m in s for m in _CTX_MARKERS)


# --- measurement -------------------------------------------------------------

def _block_chars(block) -> int:
    if not isinstance(block, dict):
        return len(str(block or ""))
    n = 0
    t = block.get("text")
    if isinstance(t, str):
        n += len(t)
    # tool_use input
    inp = block.get("input")
    if inp is not None:
        try:
            n += len(json.dumps(inp))
        except Exception:
            n += len(str(inp))
    # tool_result content (str or nested list)
    c = block.get("content")
    if isinstance(c, str):
        n += len(c)
    elif isinstance(c, list):
        n += sum(_block_chars(b) for b in c)
    # image payload
    src = block.get("source")
    if isinstance(src, dict) and isinstance(src.get("data"), str):
        n += len(src["data"])
    img = block.get("image")
    if isinstance(img, dict) and isinstance(img.get("data"), str):
        n += len(img["data"])
    # thinking
    th = block.get("thinking")
    if isinstance(th, dict) and isinstance(th.get("text"), str):
        n += len(th["text"])
    return n


def _msg_chars(msg) -> int:
    content = msg.get("content")
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        return sum(_block_chars(b) for b in content)
    return len(str(content or ""))


def measure(messages) -> int:
    """Total character count of all message contents."""
    return sum(_msg_chars(m) for m in (messages or []))


# --- budgeting ---------------------------------------------------------------

def budget_chars(context_window, max_tokens, fallback,
                 *, chars_per_token=CHARS_PER_TOKEN, headroom=INPUT_HEADROOM,
                 floor=BUDGET_FLOOR) -> int:
    """Char budget for the *input*. Model-aware when ``context_window`` (tokens) is
    known; else the fixed ``fallback`` (e.g. compaction_threshold_chars). Clamped
    to ``floor`` so a tiny/garbage window can't wedge the loop."""
    try:
        cw = int(context_window or 0)
    except Exception:
        cw = 0
    if cw > 0:
        out = int(max_tokens or 0)
        input_tokens = cw * headroom - out
        budget = int(input_tokens * chars_per_token)
    else:
        budget = int(fallback or 0)
    return max(budget, floor)


# --- turn grouping -----------------------------------------------------------

def _is_user_turn(msg) -> bool:
    """A user message that starts a new turn (a real instruction), as opposed to a
    tool_result carrier (which belongs to the preceding assistant turn)."""
    if msg.get("role") != "user":
        return False
    content = msg.get("content")
    if isinstance(content, str):
        return True
    if isinstance(content, list):
        # tool_result carriers contain tool_result blocks; instruction turns don't.
        return not any(isinstance(b, dict) and b.get("type") == "tool_result"
                       for b in content)
    return True


def group_units(messages):
    """Group messages into turn units. Each unit begins at a user instruction and
    includes the assistant/tool_result messages it triggered. Leading non-user
    messages (rare) form their own unit so nothing is dropped."""
    units = []
    cur = []
    for m in messages:
        if _is_user_turn(m) and cur:
            units.append(cur)
            cur = [m]
        else:
            cur.append(m)
    if cur:
        units.append(cur)
    return units


# --- elision (structure-preserving fallback) ---------------------------------

def _elide_tool_results_in_place(msg) -> int:
    """Replace tool_result block contents in ``msg`` with a short marker. Returns
    chars saved. Keeps tool_use/tool_result IDs intact (structure preserved)."""
    content = msg.get("content")
    if not isinstance(content, list):
        return 0
    saved = 0
    for b in content:
        if isinstance(b, dict) and b.get("type") == "tool_result":
            c = b.get("content")
            if isinstance(c, str) and c != _ELIDED and len(c) > len(_ELIDED):
                saved += len(c) - len(_ELIDED)
                b["content"] = _ELIDED
    return saved


def _render_units(units) -> str:
    """Readable transcript of units for the summarizer."""
    out = []
    for unit in units:
        for m in unit:
            role = m.get("role", "?")
            content = m.get("content")
            if isinstance(content, str):
                out.append(f"{role}: {content}")
            elif isinstance(content, list):
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    bt = b.get("type")
                    if bt == "text" and b.get("text"):
                        out.append(f"{role}: {b['text']}")
                    elif bt == "tool_use":
                        out.append(f"{role}: [tool {b.get('name')} {json.dumps(b.get('input', {}))[:400]}]")
                    elif bt == "tool_result":
                        c = b.get("content")
                        out.append(f"tool_result({b.get('name')}): {str(c)[:600]}")
    return "\n".join(out)


# --- compaction --------------------------------------------------------------

def compact(messages, budget, summarize_fn):
    """Shrink ``messages`` to <= ``budget`` chars when over. Returns a (possibly
    new) list. Strategy: keep the first task unit + a recent tail; summarize the
    middle via ``summarize_fn(transcript)->str`` (with an elide fallback); if still
    over, elide oldest tail tool_results. Never splits a tool_use/tool_result pair.
    """
    if measure(messages) <= budget:
        return messages

    units = group_units(messages)
    if len(units) <= 1:
        # One giant unit — elide its tool_results to fit.
        for m in units[0] if units else []:
            _elide_tool_results_in_place(m)
        return messages

    head = units[0]
    head_chars = sum(_msg_chars(m) for m in head)

    # Grow the recent tail from the end until adding the next unit would exceed the
    # tail budget (leave room for head + a small summary message).
    tail_budget = max(budget - head_chars - len(_SUMMARY_PREFIX) - 2000, BUDGET_FLOOR // 2)
    tail = []
    acc = 0
    for unit in reversed(units[1:]):
        u = sum(_msg_chars(m) for m in unit)
        if tail and acc + u > tail_budget:
            break
        tail.insert(0, unit)
        acc += u
    middle = units[1:len(units) - len(tail)] if tail else units[1:]

    summary_msg = None
    if middle:
        transcript = _render_units(middle)
        if len(transcript) > budget:
            transcript = transcript[:budget]
        summary = ""
        try:
            summary = (summarize_fn(transcript) or "").strip() if summarize_fn else ""
        except Exception:
            summary = ""
        if summary:
            summary_msg = {"role": "user", "content": [
                {"type": "text", "text": _SUMMARY_PREFIX + summary}]}
        else:
            # Fallback: elide bulky tool_results in the middle, keep it in place.
            for unit in middle:
                for m in unit:
                    _elide_tool_results_in_place(m)

    rebuilt = list(head)
    if summary_msg is not None:
        rebuilt.append(summary_msg)
    else:
        for unit in middle:
            rebuilt.extend(unit)
    for unit in tail:
        rebuilt.extend(unit)

    # Last resort: still over budget (huge tail) — elide oldest tail tool_results.
    if measure(rebuilt) > budget:
        for m in rebuilt[len(head):]:
            if measure(rebuilt) <= budget:
                break
            _elide_tool_results_in_place(m)

    return rebuilt
