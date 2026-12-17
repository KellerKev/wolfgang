"""The terminal UI's keys, and the [keys] table in the config that changes them.

    [keys]
    mode = "f2"              # one key
    model = "ctrl+t,f3"      # several keys, comma-separated
    copy = ""                # no key

The defaults avoid keys that editor terminals keep for themselves: VS Code and VSCodium take
Ctrl+P (Quick Open), Ctrl+Shift+P and F1 (Command Palette), Ctrl+E, Ctrl+J, Ctrl+Q and Ctrl+` before
the program in the terminal sees them. This module does not import Textual, so the line-mode REPL
can name the keys too.
"""

from __future__ import annotations

import os

# id -> (default keys, TUI action, what it does). The id is the name under [keys].
KEY_ACTIONS: dict[str, tuple[str, str, str]] = {
    "mode": ("shift+tab,ctrl+p", "cycle_mode", "Cycle the mode: Approve → Auto → Plan"),
    "model": ("ctrl+t", "pick_model", "Pick a model"),
    "connection": ("ctrl+y", "pick_connection", "Pick a connection"),
    "clear": ("ctrl+l", "clear_chat", "Clear the conversation"),
    "quit": ("ctrl+d", "quit", "Quit"),
    "copy": ("ctrl+alt+c", "copy_selected", "Copy the selected text or message"),
    "paste_image": ("ctrl+v", "paste_image", "Attach the image on the clipboard"),
}

_MODIFIERS = ("ctrl", "alt", "shift", "super", "meta", "hyper")
_NAMED = {
    "tab", "enter", "escape", "space", "backspace", "delete", "insert", "home", "end",
    "pageup", "pagedown", "up", "down", "left", "right",
    "minus", "plus", "equals", "comma", "full_stop", "slash", "backslash", "semicolon",
    "apostrophe", "grave_accent", "left_square_bracket", "right_square_bracket",
} | {f"f{n}" for n in range(1, 25)}

# Keys VS Code / VSCodium keep for themselves in their terminal (Linux and Windows defaults).
EDITOR_TAKEN = {
    "ctrl+p", "ctrl+shift+p", "f1", "ctrl+e", "ctrl+j", "ctrl+q", "ctrl+grave_accent",
    "ctrl+shift+grave_accent", "ctrl+shift+c", "ctrl+shift+v", "ctrl+f", "ctrl+k",
    "ctrl+pageup", "ctrl+pagedown", "ctrl+tab", "f5", "f6", "f9", "f10", "f11",
    "ctrl+1", "ctrl+2", "ctrl+3", "ctrl+equals", "ctrl+minus", "ctrl+plus",
}

_ALIASES = {"`": "grave_accent", "-": "minus", "+": "plus", "=": "equals", ",": "comma",
            ".": "full_stop", "/": "slash", "\\": "backslash", ";": "semicolon",
            "'": "apostrophe", "[": "left_square_bracket", "]": "right_square_bracket",
            "esc": "escape", "return": "enter", "pgup": "pageup", "pgdn": "pagedown",
            "del": "delete", "ins": "insert", "control": "ctrl", "option": "alt", "cmd": "super"}


def normalize_key(key: str) -> str | None:
    """'Ctrl + T' -> 'ctrl+t'; None if it is not a key the terminal UI can bind."""
    k = key.strip().lower().replace(" ", "")
    if not k:
        return None
    # A trailing '+' is the plus key ("ctrl++").
    if k.endswith("++"):
        parts = k[:-2].split("+") + ["+"]
    else:
        parts = k.split("+")
    parts = [_ALIASES.get(p, p) for p in parts]
    *mods, base = parts
    if not base or any(m not in _MODIFIERS for m in mods) or len(set(mods)) != len(mods):
        return None
    if not (base in _NAMED or (len(base) == 1 and base.isprintable())):
        return None
    mods.sort(key=_MODIFIERS.index)
    return "+".join([*mods, base])


def resolve_keys(table) -> tuple[dict[str, str], list[str]]:
    """The keys in effect ({id: "key,key"}; "" = no key) and warnings about the [keys] table."""
    keys = {kid: default for kid, (default, _a, _d) in KEY_ACTIONS.items()}
    warnings: list[str] = []
    if table is None:
        return keys, warnings
    if not isinstance(table, dict):
        return keys, ["[keys] in the config is not a table; using the default keys"]
    for kid, value in table.items():
        if kid not in KEY_ACTIONS:
            warnings.append(f"[keys] {kid}: no such key action ({', '.join(KEY_ACTIONS)})")
            continue
        if isinstance(value, list):
            value = ",".join(str(v) for v in value)
        if not isinstance(value, str):
            warnings.append(f"[keys] {kid}: give the key as text, like \"ctrl+t\"")
            continue
        if value.strip().lower() in ("", "none", "off"):
            keys[kid] = ""
            continue
        good, bad = [], []
        for part in _split_keys(value):
            n = normalize_key(part)
            (good if n else bad).append(n or part)
        if bad:
            warnings.append(f"[keys] {kid}: '{', '.join(bad)}' is not a key; "
                            f"write it like ctrl+t, alt+m, shift+tab or f2")
        if good:
            keys[kid] = ",".join(dict.fromkeys(good))
    # Two actions on one key: the first one wins in Textual; say so.
    seen: dict[str, str] = {}
    for kid, value in keys.items():
        for k in filter(None, value.split(",")):
            if k in seen and seen[k] != kid:
                warnings.append(f"[keys] {k} is set for both {seen[k]} and {kid}")
            seen.setdefault(k, kid)
    return keys, warnings


def _split_keys(value: str) -> list[str]:
    """'ctrl+t, f3' -> ['ctrl+t', 'f3']; 'ctrl+,' keeps its comma."""
    out, cur = [], ""
    for ch in value:
        if ch == "," and cur and not cur.endswith("+"):
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return [p for p in (s.strip() for s in out) if p]


def in_editor_terminal() -> bool:
    """True inside the VS Code / VSCodium integrated terminal."""
    return os.environ.get("TERM_PROGRAM", "").lower() == "vscode"


def editor_taken_warnings(keys: dict[str, str]) -> list[str]:
    """In an editor terminal: the configured keys that the editor keeps for itself."""
    if not in_editor_terminal():
        return []
    out = []
    for kid, value in keys.items():
        ks = [k for k in value.split(",") if k]
        taken = [k for k in ks if k in EDITOR_TAKEN]
        if taken and len(taken) == len(ks):
            out.append(f"[keys] {kid}: {', '.join(label(k) for k in taken)} is kept by this editor "
                       f"and never reaches Wolfgang; choose another key under [keys]")
    return out


def label(key: str) -> str:
    """'ctrl+shift+tab' -> 'Ctrl+Shift+Tab'; '' -> 'no key'."""
    if not key:
        return "no key"
    names = {"grave_accent": "`", "minus": "-", "plus": "+", "equals": "=", "comma": ",",
             "full_stop": ".", "slash": "/", "backslash": "\\", "semicolon": ";",
             "apostrophe": "'", "left_square_bracket": "[", "right_square_bracket": "]",
             "pageup": "PageUp", "pagedown": "PageDown", "escape": "Esc"}
    parts = key.split("+")
    return "+".join(names.get(p, p.upper() if len(p) <= 3 and p[0] == "f" and p[1:].isdigit()
                               else (p.upper() if len(p) == 1 else p.capitalize())) for p in parts)


def first_label(keys: dict[str, str], kid: str) -> str:
    """The label of the first key bound to an action, for hints."""
    value = keys.get(kid, "")
    return label(value.split(",")[0]) if value else "no key"


def configured_keys() -> tuple[dict[str, str], list[str]]:
    """resolve_keys() on the [keys] table of the user's config."""
    try:
        from wolfgang import app as _app
        table = _app.load_wolfgang_config().get("keys")
    except Exception:
        table = None
    return resolve_keys(table)
