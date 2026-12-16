"""/secrets slash command — thin UI over core/secrets.py.

Values are never echoed: `get` prints a masked preview only. Full values are
available exclusively through the host-side CLI (`wolfgang secrets get`).
"""
from __future__ import annotations

import logging

log = logging.getLogger("wolfgang")


def _mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:3] + "…" + value[-2:] + f" ({len(value)} chars)"


def _cmd_secrets(args, ctx):
    from wolfgang.core import secrets

    parts = (args or "").split(None, 2)
    sub = parts[0].lower() if parts else "list"

    if sub == "list":
        if not secrets.store_exists():
            ctx.status("no secret store yet — create one with: wolfgang secrets set <NAME>", "")
            return
        store = secrets._get_store()
        if store is None:
            ctx.status("secret store locked (set WOLFGANG_SECRETS_PASSPHRASE or restart to unlock)", "warning")
            return
        names = store.names()
        ctx.status("\n".join(names) if names else "secret store is empty", "")
        return

    if sub == "get" and len(parts) >= 2:
        val = secrets.resolve(parts[1])
        if val is None:
            ctx.status(f"no such secret: {parts[1]}", "error")
        else:
            ctx.status(f"{parts[1]} = {_mask(val)}", "")
        return

    if sub == "set" and len(parts) == 3:
        store = secrets._get_store(create=True)
        if store is None:
            ctx.status("secret store locked — unlock or use: wolfgang secrets set", "error")
            return
        store.set(parts[1], parts[2])
        ctx.status(f"✓ stored {parts[1]}  (tip: prefer `wolfgang secrets set` — slash-command "
                   f"values linger in the chat transcript)", "success")
        return

    if sub == "rm" and len(parts) >= 2:
        store = secrets._get_store()
        if store is None:
            ctx.status("secret store locked", "error")
            return
        ctx.status(f"✓ removed {parts[1]}" if store.remove(parts[1]) else f"no such secret: {parts[1]}",
                   "")
        return

    ctx.status("usage: /secrets [list | get NAME | set NAME VALUE | rm NAME] — "
               "reference secrets in config as ${secret:NAME}", "")


def _help_section() -> str:
    return "/secrets — manage the encrypted secret store (list/get/set/rm); use ${secret:NAME} in config"


def register(host=None) -> None:
    if host is None or not hasattr(host, "add_cli_command"):
        return
    host.add_cli_command("secrets", _cmd_secrets, help="manage the encrypted secret store")
    if hasattr(host, "add_help_section"):
        host.add_help_section(_help_section)
