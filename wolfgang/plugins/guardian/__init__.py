"""Guardian: an optional guard persona.

Two independent, opt-in features driven by the [guardian] config table:
- **PII masking**: replace emails/keys/cards/names/… with stable placeholders
  ([EMAIL_1]) before content reaches the main model. Deterministic regex tier
  plus an optional guard-role LLM entity pass (local model only).
- **Read-only mode**: deny mutating tools (write/edit, mutating bash/SQL,
  external tools) before the permission gate, fail closed.

Off by default; import-guarded; auto-discovered from plugins/. Guard-model calls
go through the 'guard' role and NEVER the default model.
"""
from __future__ import annotations

import logging

from . import pii, prompt_guard, readonly, triage

log = logging.getLogger("wolfgang")

VERSION = "guardian-0.1"


def _cfg() -> dict:
    try:
        from wolfgang import app
        return app.get_guardian_config()
    except Exception:
        return {}


def enabled(feature: str) -> bool:
    try:
        return bool(_cfg().get(feature))
    except Exception:
        return False


# --- PII masking surface -----------------------------------------------------

def mask_text(text: str, source: str) -> str:
    """Mask PII in `text` when [guardian] pii is on and `source` is in pii_scope.
    Identity otherwise. Never raises (callers depend on this)."""
    try:
        cfg = _cfg()
        if not cfg.get("pii"):
            return text
        scope = cfg.get("pii_scope") or []
        if source not in scope:
            return text
        return pii.mask(text, cfg)
    except Exception as e:
        # Callers depend on this never raising; an unmasked text must at least be visible in the log.
        log.warning("guardian: PII masking failed (%s); the %s text went unmasked", e, source)
        return text


# --- read-only tool gate (PreToolGate: (err|None, args)) ---------------------

def readonly_gate(local_name: str, args: dict) -> tuple[str | None, dict]:
    """Deny mutating tools when read-only mode is on. run_pre_tool swallows
    RAISING hooks, so we catch our own exceptions and fail closed while on."""
    try:
        cfg = _cfg()
        # Session read-only, or a high-risk turn triaged with on_security="readonly".
        if not cfg.get("readonly") and not (cfg.get("triage") and triage.turn_readonly()):
            return (None, args)
        return readonly.check(local_name, args if isinstance(args, dict) else {}, cfg)
    except Exception as e:
        log.warning("guardian readonly gate error (%s) — denying (fail closed)", e)
        return ("error: read-only guard failure — call denied", args)


# --- status / header / prompt fragment ---------------------------------------

def header_tag() -> str:
    cfg = _cfg()
    flags = [name for name, on in (("RO", cfg.get("readonly")), ("PII", cfg.get("pii")),
                                    ("TRIAGE", cfg.get("triage"))) if on]
    tag = f" · \U0001f6e1 {'+'.join(flags)}" if flags else ""
    if triage.active_private():
        tag += " · \U0001f512 private"
        try:
            from wolfgang.plugins import malgra
            if malgra._PRIVATE_BREACH:
                tag += " · ⚠ a gateway sent a private turn to a frontier model"
        except Exception:
            pass
    return tag


_PROMPT_FRAGMENT = (
    "\nREAD-ONLY MODE: this session denies all mutating tools (write, edit, "
    "mutating bash/SQL, external tools). Do not attempt writes or workarounds; "
    "investigate and report instead. If a change is required, tell the user to "
    "run /guard readonly off."
)


def _prompt_fragment() -> str:
    return _PROMPT_FRAGMENT if _cfg().get("readonly") else ""


def reset_guardian() -> None:
    """Clear PII map, bash verdict cache, and triage session (tests / new session)."""
    pii.reset()
    readonly.reset()
    triage.reset_session()
    prompt_guard.reset_session()
    try:
        from wolfgang.plugins import malgra
        malgra.reset_private_breach()
        malgra.reset_statements()
    except Exception:
        pass


# --- /guard command ----------------------------------------------------------

def _guard_role_model() -> str | None:
    try:
        from wolfgang import app
        return app.resolve_role_model(_cfg().get("role") or "guard")
    except Exception:
        return None


def _cmd_guard(args, ctx) -> None:
    from wolfgang import app

    parts = (args or "").split()
    sub = parts[0].lower() if parts else "status"

    if sub == "status":
        cfg = _cfg()
        model = _guard_role_model()
        role = cfg.get("role") or "guard"
        counts = pii.session_counts()
        lines = [
            "Guardian:",
            f"  PII masking : {'on' if cfg.get('pii') else 'off'}"
            f"  (LLM tier: {'on' if cfg.get('pii_llm') else 'off'}, "
            f"scope: {', '.join(cfg.get('pii_scope') or []) or 'none'})",
            f"  Read-only   : {'on' if cfg.get('readonly') else 'off'}",
            f"  Guard role  : {role} -> {model or '(unset — regex-only PII, grey-zone bash denied)'}",
            f"  Masked      : {sum(counts.values())} value(s)"
            + (f" ({', '.join(f'{n} {k}' for k, n in sorted(counts.items()))})" if counts else ""),
        ] + triage.status_lines(cfg) + prompt_guard.status_lines(cfg)
        ctx.status("\n".join(lines), "")
        return

    if sub == "prompt":
        _cmd_prompt(app, parts[1:], ctx)
        return

    if sub == "pii" and len(parts) >= 2:
        op = parts[1].lower()
        if op in ("on", "off"):
            app.set_guardian_setting("pii", op == "on")
            ctx.status(f"✓ PII masking: {op}", "success")
            _refresh(ctx)
        elif op == "llm" and len(parts) == 3 and parts[2] in ("on", "off"):
            app.set_guardian_setting("pii_llm", parts[2] == "on")
            ctx.status(f"✓ PII LLM tier: {parts[2]}"
                       + ("" if _guard_role_model() else "  (no guard role mapped — still regex-only)"),
                       "success")
        elif op == "map":
            m = pii.get_mask_map()
            if not m:
                ctx.status("no values masked this session", "")
            else:
                ctx.status("\n".join(f"  {ph} = {val}" for ph, val in m), "")
        else:
            ctx.status("usage: /guard pii on|off | /guard pii llm on|off | /guard pii map", "")
        return

    if sub == "readonly" and len(parts) >= 2 and parts[1] in ("on", "off"):
        app.set_guardian_setting("readonly", parts[1] == "on")
        detail = ""
        if parts[1] == "on" and not _guard_role_model():
            detail = "  (no guard role — grey-zone bash will be denied; map one with /role set guard <model>)"
        ctx.status(f"✓ Read-only mode: {parts[1]}{detail}", "success")
        _refresh(ctx)
        return

    if sub == "triage" and len(parts) >= 2 and parts[1] in ("on", "off"):
        app.set_guardian_setting("triage", parts[1] == "on")
        if parts[1] == "off":
            triage.reset_session()  # turning triage off ends any private session explicitly
            ctx.status("✓ Triage: off  (private session ended)", "success")
        else:
            cfg = _cfg()
            notes = []
            if cfg.get("triage_llm", True) and not triage.private_guard_model(cfg):
                notes.append("no private guard model — deterministic signals only "
                             "(/role set guard <local-model>)")
            if not triage.private_model(cfg):
                notes.append(f"no private model — remote models will be REFUSED in private "
                             f"sessions (/role set {cfg.get('private_role') or 'private'} <local-model>)")
            ctx.status("✓ Triage: on" + "".join(f"\n  ⚠ {n}" for n in notes), "success")
        _refresh(ctx)
        return

    ctx.status("usage: /guard [status | pii on|off|llm on|off|map | readonly on|off | "
               "triage on|off | prompt …]", "")


_PROMPT_USAGE = ("usage: /guard prompt on|off | action flag|block | confirm on|off | "
                 "threshold <0-1> | model <preset|dir> | models | download [preset] | "
                 "verify | test <text> | log [verify|sync]")


def _cmd_prompt(app, parts, ctx) -> None:
    """/guard prompt …: the local injection classifier (plugins/guardian/prompt_guard.py)."""
    from wolfgang.plugins.content_guard import classifier
    cfg = _cfg()
    spec = str(cfg.get("prompt_guard_model") or classifier.DEFAULT_PRESET)
    op = parts[0].lower() if parts else ""
    arg = parts[1] if len(parts) > 1 else ""

    if op in ("on", "off"):
        app.set_guardian_setting("prompt_guard", op == "on")
        if op == "off":
            prompt_guard.reset_session()
            ctx.status("✓ Prompt guard: off", "success")
        else:
            note = ""
            if spec in classifier.PRESETS and not classifier.is_downloaded(spec):
                note = (f"\n  ⚠ model {spec} is not downloaded yet (~"
                        f"{classifier.PRESETS[spec]['size_mb']} MB): /guard prompt download")
            ctx.status(f"✓ Prompt guard: on  ({spec}, on_injection: "
                       f"{cfg.get('on_injection') or 'flag'}){note}", "success")
        _refresh(ctx)
    elif op == "action" and arg in ("flag", "block"):
        app.set_guardian_setting("on_injection", arg)
        ctx.status(f"✓ On injection: {arg}" + ("  (refused turns are logged, hash only, to "
                                               f"{prompt_guard.refusal_log_path()})"
                                               if arg == "block" else "  (Malgra decides)"),
                   "success")
    elif op == "confirm" and arg in ("on", "off"):
        app.set_guardian_setting("prompt_guard_confirm", arg == "on")
        warn = ("" if arg == "off" or triage.private_guard_model(cfg) else
                "  ⚠ no private guard model — refusals stay unconfirmed "
                "(/role set guard <local-model>)")
        ctx.status(f"✓ Guard-model confirmation: {arg}{warn}", "success")
    elif op == "threshold" and arg:
        try:
            v = float(arg)
            assert 0.0 < v <= 1.0
        except (ValueError, AssertionError):
            ctx.status("threshold must be a number above 0 and at most 1", "")
            return
        app.set_guardian_setting("prompt_guard_threshold", v)
        ctx.status(f"✓ Prompt guard threshold: {v}", "success")
    elif op == "model" and arg:
        app.set_guardian_setting("prompt_guard_model", arg)
        classifier.reset()
        ctx.status(f"✓ Prompt guard model: {arg}" + (
            "" if arg not in classifier.PRESETS or classifier.is_downloaded(arg)
            else f"  (not downloaded: /guard prompt download {arg})"), "success")
    elif op == "models":
        rows = [f"  {n:18} {p['licence']:11} "
                f"{'downloaded' if classifier.is_downloaded(n) else '~' + str(p['size_mb']) + ' MB':12}"
                f" {p['about']}" + ("  (default)" if n == classifier.DEFAULT_PRESET else "")
                for n, p in classifier.PRESETS.items()]
        ctx.status("Prompt guard models:\n" + "\n".join(rows), "")
    elif op == "download":
        name = arg or spec
        if name not in classifier.PRESETS:
            ctx.status(f"unknown preset {name!r}; /guard prompt models", "")
            return
        ctx.status(f"downloading {name} (~{classifier.PRESETS[name]['size_mb']} MB)…", "")
        try:
            d = classifier.download(name)
        except Exception as e:
            ctx.status(f"✗ download failed: {e}", "error")
            return
        classifier.reset()
        ctx.status(f"✓ {name} downloaded and verified ({d})", "success")
    elif op == "verify":
        classifier.reset()
        try:
            c = classifier.Classifier(spec, verify=True)
            ctx.status(f"✓ {c.version}: every file matches its pinned SHA-256", "success")
        except Exception as e:
            ctx.status(f"✗ {e}", "error")
    elif op == "test" and len(parts) > 1:
        c = classifier.get(spec, int(cfg.get("prompt_guard_threads") or 2))
        if c is None:
            ctx.status(f"✗ {classifier.last_error(spec, int(cfg.get('prompt_guard_threads') or 2))}",
                       "error")
            return
        s = c.score(" ".join(parts[1:]))
        thr = float(cfg.get("prompt_guard_threshold") or 0.9)
        ctx.status(f"{c.version}: score {s.score:.4f} → {'HIT' if s.score >= thr else 'ok'} "
                   f"(threshold {thr})", "")
    elif op == "log":
        path = prompt_guard.refusal_log_path()
        if arg == "verify":
            key = _log_key()
            ok, n, problems = prompt_guard.verify_log(path, key=key)
            head = (f"{'✓' if ok else '✗'} {n} refusal(s) in {path}; chain "
                    + ("and signatures " if key is not None else "")
                    + ("intact" if ok else "BROKEN"))
            if key is None:
                head += "  (signatures not checked: no Malgra attestation key configured)"
            ctx.status("\n".join([head] + [f"  {p}" for p in problems[:20]]),
                       "success" if ok else "error")
        elif arg == "sync":
            before = prompt_guard.pending_refusals(path)
            sent = prompt_guard.sync_refusals(path)
            left = prompt_guard.pending_refusals(path)
            if before == 0:
                ctx.status("nothing to report: Malgra has recorded every refusal", "")
            elif prompt_guard._report_target() is None:
                ctx.status(f"{before} refusal(s) pending; no Malgra model with an attestation key "
                           f"is configured to report them to", "")
            else:
                ctx.status(f"{'✓' if not left else '⚠'} {sent} refusal(s) recorded by Malgra"
                           + (f", {left} still pending (see the log)" if left else ""),
                           "success" if not left else "error")
        else:
            ok, n, _p = prompt_guard.verify_log(path)
            pending = prompt_guard.pending_refusals(path)
            ctx.status(f"{n} refusal(s) in {path} (chain {'intact' if ok else 'BROKEN'}; "
                       f"{pending} not yet recorded by Malgra); /guard prompt log verify | sync", "")
    else:
        ctx.status(_PROMPT_USAGE, "")


def _log_key():
    """The key that verifies refusal signatures: the HS256 secret, or the public half of the
    attestation key file."""
    cm = prompt_guard._signing_config()
    if not cm:
        return None
    if cm.get("jwt_secret"):
        return cm["jwt_secret"]
    try:
        from pathlib import Path
        from cryptography.hazmat.primitives import serialization
        pem = Path(cm["jwt_key_file"]).expanduser().read_bytes()
        return serialization.load_pem_private_key(pem, password=None).public_key()
    except Exception:
        return None


def _refresh(ctx) -> None:
    try:
        ctx.refresh_header()
    except Exception:
        pass


def _help_section() -> str:
    return ("/guard — guard persona: PII masking (/guard pii on) + read-only mode "
            "(/guard readonly on) + prompt guard, a local injection classifier "
            "(/guard prompt on); guard-model role is [roles] 'guard'")


def register(host=None) -> None:
    if host is None or not hasattr(host, "add_cli_command"):
        return
    host.add_cli_command("guard", _cmd_guard, help="PII masking + read-only guard persona",
                         aliases=("guardian",))
    if hasattr(host, "add_help_section"):
        host.add_help_section(_help_section)
    if hasattr(host, "add_prompt_fragment_provider"):
        host.add_prompt_fragment_provider(_prompt_fragment)
    if hasattr(host, "add_pre_tool_hook"):
        host.add_pre_tool_hook(readonly_gate)
