"""PII masking: deterministic regex tier (always available) + an optional
guard-role LLM entity pass. Masks in place with stable session-local
placeholders; the raw values never leave this process.

Hard rule: the LLM tier ONLY ever uses the configured guard role's model. If no
guard role is mapped it returns nothing — content is NEVER sent to the main
(possibly hosted) model to "mask" it, which would defeat the purpose.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from typing import Callable

log = logging.getLogger("wolfgang")

VERSION = "guardian-0.1"

# --- session state (in-memory only, never persisted) -------------------------
_value_to_ph: dict[str, str] = {}      # "jane@acme.com" -> "[EMAIL_1]"
_ph_to_value: dict[str, str] = {}      # "[EMAIL_1]" -> "jane@acme.com"
_counters: dict[str, int] = {}         # kind -> next index
_session_counts: dict[str, int] = {}   # kind -> total masked (for /guard status)
_llm_warned = False                    # warn once per session if the LLM tier can't run


def reset() -> None:
    _value_to_ph.clear()
    _ph_to_value.clear()
    _counters.clear()
    _session_counts.clear()
    global _llm_warned
    _llm_warned = False


def get_mask_map() -> list[tuple[str, str]]:
    """[(placeholder, value)] for /guard pii map (local terminal only)."""
    return sorted(_ph_to_value.items())


def session_counts() -> dict[str, int]:
    return dict(_session_counts)


# --- tier 1: deterministic detectors -----------------------------------------

def _luhn_ok(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total, alt = 0, False
    for d in reversed(digits):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not (15 <= len(s) <= 34):
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(int(c, 36)) if c.isalpha() else c for c in rearranged)
    try:
        return int(digits) % 97 == 1
    except ValueError:
        return False


_DATE_LIKE = re.compile(r"^\d{4}[-./]\d{1,2}[-./]\d{1,2}|^\d{1,2}[-./]\d{1,2}[-./]\d{4}")


def _phone_ok(s: str) -> bool:
    # E.164 allows at most 15 digits; an upper bound also keeps 16-19 digit card-like runs
    # (that failed the Luhn check) from being masked as phones. Dates, timestamps, ids and port
    # lists are digit runs too: the pattern only takes international (+…), national (0…) and
    # North American shapes, and a date is never a phone number.
    digits = sum(c.isdigit() for c in s)
    return 8 <= digits <= 15 and not _DATE_LIKE.match(s.strip())


def _ip_ok(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    # loopback and the unspecified address identify nobody and are everywhere in developer text
    return not (ip.is_loopback or ip.is_unspecified)


# (kind, compiled regex, optional validator). Order matters: CARD before PHONE
# (a card is not a phone number), specific before generic.
_DETECTORS: list[tuple[str, re.Pattern, Callable[[str], bool] | None]] = [
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), None),
    ("KEY", re.compile(
        r"\b(?:sk-|sk_|pk_|rk_|ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|hf_|xox[baprs]-|AKIA|ASIA|AIza|ya29\.|eyJ)"
        r"[A-Za-z0-9_\-.]{16,}"), None),
    # run together or in the printed groups of four ("NL91 ABNA 0417 1643 00"); _iban_ok strips
    # the spaces and checks mod 97, so the looser shape does not mask random codes
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), _iban_ok),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), _luhn_ok),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), None),
    ("PHONE", re.compile(
        r"(?<![\w.+\-])(?:"
        r"\+\d{1,3}(?:[ .\-]?\(?\d{1,4}\)?){2,6}"            # international: +31 6 1234 5678
        r"|\(?0\d{1,4}\)?(?:[ .\-]?\d{2,4}){2,4}"             # national: 020 123 4567, 0612345678
        r"|0\d{8,10}"
        r"|(?:1[ .\-])?\(?\d{3}\)?[ .\-]\d{3}[ .\-]\d{4}"     # North American: (415) 555-1234
        r")(?![\w\-])"),
     _phone_ok),
    ("IP", re.compile(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b"), _ip_ok),
]

# NOTE: no generic high-entropy/hex detector on purpose — it would mask git SHAs
# and break every diff/log workflow. KEY is known-prefix only.


def _placeholder(kind: str, value: str) -> str:
    """Stable per-session placeholder for a value (same value -> same token)."""
    ph = _value_to_ph.get(value)
    if ph is not None:
        return ph
    idx = _counters.get(kind, 0) + 1
    _counters[kind] = idx
    ph = f"[{kind}_{idx}]"
    _value_to_ph[value] = ph
    _ph_to_value[ph] = value
    return ph


def _collect_spans(text: str) -> list[tuple[int, int, str, str]]:
    """(start, end, kind, value) spans from tier-1 detectors, overlaps removed
    (earliest start wins; longer wins on a tie)."""
    spans: list[tuple[int, int, str, str]] = []
    for kind, rx, validator in _DETECTORS:
        for m in rx.finditer(text):
            val = m.group(0)
            if validator is not None and not validator(val):
                continue
            spans.append((m.start(), m.end(), kind, val))
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    out: list[tuple[int, int, str, str]] = []
    last_end = -1
    for s in spans:
        if s[0] >= last_end:
            out.append(s)
            last_end = s[1]
    return out


# --- tier 2: optional guard-role LLM entity pass -----------------------------
_LLM_KINDS = {"NAME", "ADDRESS", "ORG"}
_LLM_MAX_CHARS = 16000

_LLM_PROMPT = (
    "You are a PII detector. List the personally identifying entities (person "
    "names, postal addresses, organization names) that appear VERBATIM in the "
    "text below. Respond with ONLY a JSON array, no prose, no code fences:\n"
    '[{"text": "<exact substring copied from the text>", "kind": "NAME"|"ADDRESS"|"ORG"}]\n'
    "If there are none, respond with [].\n\nTEXT:\n"
)


def _strip_fences(s: str) -> str:
    s = s.strip()
    if s.startswith("```"):
        s = s.split("\n", 1)[-1] if "\n" in s else s
        if s.endswith("```"):
            s = s[: -3]
    return s.strip()


def _llm_entities(text: str, cfg: dict) -> list[tuple[str, str]]:
    """(value, kind) NAME/ADDRESS/ORG entities from the guard model, verified to
    occur literally in `text`. [] when no guard role, on any failure, or over
    the size bound. NEVER falls back to the default model."""
    global _llm_warned
    if len(text) > _LLM_MAX_CHARS:
        return []
    try:
        from wolfgang import app
        from .triage import private_guard_model
        # Only a guard model on a private transport (local / malgra) may see the raw
        # text — a guard role mapped to a hosted model would leak the very PII we mask.
        model = private_guard_model(cfg)
        if model is None:
            if not _llm_warned:
                _llm_warned = True
                log.info("guardian PII LLM tier: no private guard model — regex-only masking")
            return []
        # Don't let a malgra-backed guard model drain the main turn's attestation.
        snap = None
        try:
            from wolfgang.plugins import content_guard as _cg
            snap = _cg.snapshot_evidence()
        except Exception:
            snap = None
        try:
            resp = app.route_inference([{"role": "user", "content": _LLM_PROMPT + text}],
                                       "", model=model)
        finally:
            if snap is not None:
                try:
                    from wolfgang.plugins import content_guard as _cg
                    _cg.restore_evidence(snap)
                except Exception:
                    pass
        raw = _strip_fences(app._response_text(resp))
        data = json.loads(raw)
        out: list[tuple[str, str]] = []
        for e in data if isinstance(data, list) else []:
            if not isinstance(e, dict):
                continue
            val = str(e.get("text") or "")
            kind = str(e.get("kind") or "").upper()
            if len(val) >= 3 and kind in _LLM_KINDS and val in text:
                out.append((val, kind))
            if len(out) >= 50:
                break
        return out
    except Exception as e:
        if not _llm_warned:
            _llm_warned = True
            log.warning("guardian PII LLM tier failed (%s) — regex-only masking", e)
        return []


# --- public entry point -------------------------------------------------------

def mask(text: str, cfg: dict) -> str:
    """Mask PII in `text`. Deterministic tier always runs; the LLM tier runs only
    when cfg['pii_llm'] and a guard role is mapped. Records counts/kinds (never
    values) as attestation evidence."""
    if not text:
        return text
    spans = _collect_spans(text)

    if cfg.get("pii_llm"):
        taken = [(s[0], s[1]) for s in spans]
        for val, kind in _llm_entities(text, cfg):
            start = 0
            while True:
                i = text.find(val, start)
                if i < 0:
                    break
                j = i + len(val)
                if not any(a < j and i < b for a, b in taken):
                    spans.append((i, j, kind, val))
                    taken.append((i, j))
                start = j

    if not spans:
        return text

    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    out: list[str] = []
    cursor = 0
    counts: dict[str, int] = {}
    for start, end, kind, val in spans:
        if start < cursor:
            continue  # overlap with an already-emitted span
        out.append(text[cursor:start])
        out.append(_placeholder(kind, val))
        counts[kind] = counts.get(kind, 0) + 1
        cursor = end
    out.append(text[cursor:])

    for kind, n in counts.items():
        _session_counts[kind] = _session_counts.get(kind, 0) + n
    _record_evidence(counts)
    return "".join(out)


def _record_evidence(counts: dict[str, int]) -> None:
    """Attestation checks[] entry: counts/kinds only, never raw values."""
    if not counts:
        return
    try:
        from wolfgang.plugins import content_guard as _cg
        detail = ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
        _cg.record_check({
            "name": "guardian.pii",
            "version": VERSION,
            "verdict": "allow",
            "score": 0.0,
            "detail": f"masked {detail}",
        })
    except Exception:
        pass
