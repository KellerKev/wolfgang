"""Wolfgang — Textual TUI for agentic coding."""

from __future__ import annotations

import os
import sys
import time
import json
import threading
from collections import deque
from pathlib import Path

import subprocess

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll, Horizontal, Container
from textual.css.query import NoMatches
from textual.events import MouseDown, MouseUp
from textual.widgets import Static, TextArea, Markdown, OptionList, LoadingIndicator, Input
from textual.widgets.option_list import Option
from textual.message import Message
from textual import work


# ---------------------------------------------------------------------------
# Slash completion popup
# ---------------------------------------------------------------------------

class CompletionPopup(Static):
    """A lightweight dropdown shown when typing slash commands."""

    DEFAULT_CLASSES = "completion-popup"

    def __init__(self) -> None:
        super().__init__("", id="completion-popup")
        self.styles.display = "none"
        self.can_focus = False
        self._items: list[tuple[str, str]] = []
        self._selected = 0
        self._content = ""

    @property
    def visible(self) -> bool:
        return self.styles.display != "none"

    def render(self) -> str:
        # IMPORTANT: don't call self.update() from inside rendering.
        # Textual may call render while computing layout/height.
        return self._content

    def open(self, items: list[tuple[str, str]], *, selected: int = 0) -> None:
        self._items = items
        self._selected = max(0, min(selected, max(0, len(items) - 1)))
        self._content = self._build_content()
        self.styles.display = "block"
        self.refresh(layout=True)

    def close(self) -> None:
        self._items = []
        self._selected = 0
        self._content = ""
        self.styles.display = "none"
        self.refresh(layout=True)

    def move(self, delta: int) -> None:
        if not self._items:
            return
        self._selected = (self._selected + delta) % len(self._items)
        self._content = self._build_content()
        self.refresh()

    def current(self) -> tuple[str, str] | None:
        if not self._items:
            return None
        return self._items[self._selected]

    def _build_content(self) -> str:
        if not self._items:
            return ""
        lines: list[str] = []
        for i, (cmd, desc) in enumerate(self._items[:10]):
            prefix = "→ " if i == self._selected else "  "
            lines.append(f"{prefix}{cmd}  {desc}")
        return "\n".join(lines)

# The core lives in app.py; `oc` is the app module (reads/writes hit its globals).
from wolfgang import app as oc
from wolfgang.ui import keys as _keys


# ---------------------------------------------------------------------------
# ASCII art banner
# ---------------------------------------------------------------------------

WOLF_ART = '''[bold grey78]\
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠿⠿⠿⠿⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⡿⠟⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠻⢿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⠟⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣴⡀⠈⠻⣿⣿⣿⣿⣿
⣿⣿⣿⡿⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣾⣿⣿⡇⠀⠀⠈⢿⣿⣿⣿
⣿⣿⡿⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣤⣾⣿⣿⠟⠉⠁⠀⠀⠀⠈⢿⣿⣿
⣿⣿⠁⠀⠀⠀⠀⠀⠀⠀⢀⣤⣶⠿⠟⣿⣿⣿⣿⡏⠀⠀⠀⠀⠀⠀⠀⠘⣿⣿
⣿⡟⠀⠀⠀⢀⣤⣶⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⣀⣀⣴⣧⠀⠀⠀⠀⢻⣿
⣿⡇⠀⣠⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀⢸⣿
⣿⣷⠈⠙⢛⣩⣽⣷⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀⠀⠀⣾⣿
⣿⣿⣶⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⠉⠀⠀⠀⠀⠀⠀⠀⢰⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀⠀⠀⠀⠀⠀⠀⠀⢠⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠇⠀⠀⠀⠀⠀⠀⠀⣠⣾⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡟⠀⠀⠀⠀⠀⠀⣠⣾⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣀⣀⣀⣤⣶⣿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿
[/bold grey78]
[bold grey85]W O L F G A N G[/bold grey85]
[dim]Join the wolfpack · Type /h for help[/dim]
'''



# ---------------------------------------------------------------------------
# Custom messages for async communication
# ---------------------------------------------------------------------------

class StreamDelta(Message):
    """Posted when a text delta arrives from SSE stream."""
    def __init__(self, text: str) -> None:
        super().__init__()
        self.text = text


class StreamDone(Message):
    """Posted when the SSE stream (or REST call) completes."""
    def __init__(self, response: dict) -> None:
        super().__init__()
        self.response = response


class StreamError(Message):
    """Posted when the API call fails."""
    def __init__(self, error: str) -> None:
        super().__init__()
        self.error = error


class ToolExec(Message):
    """Posted when a tool is about to be / has been executed."""
    def __init__(self, name: str, preview: str, result: str = "", is_start: bool = True) -> None:
        super().__init__()
        self.name = name
        self.preview = preview
        self.result = result
        self.is_start = is_start


# ---------------------------------------------------------------------------
# Message widgets
# ---------------------------------------------------------------------------

class UserMessageWidget(Static):
    DEFAULT_CLASSES = "user-message"
    can_focus = True

    def __init__(self, text: str) -> None:
        self.text = text
        super().__init__(text, classes="user-message-content", markup=False)

    @property
    def copy_text(self) -> str:
        return self.text

    def on_click(self, event) -> None:
        self.focus()


class AssistantMessageWidget(Static):
    """Renders assistant markdown. Can be updated live during streaming."""
    DEFAULT_CLASSES = "assistant-message"
    can_focus = True

    def __init__(self) -> None:
        super().__init__()
        self._md_widget: Markdown | None = None
        self._current_text = ""

    def compose(self) -> ComposeResult:
        self._md_widget = Markdown("")
        yield self._md_widget

    async def update_content(self, text: str) -> None:
        self._current_text = text
        if self._md_widget:
            await self._md_widget.update(text)

    @property
    def current_text(self) -> str:
        return self._current_text

    @property
    def copy_text(self) -> str:
        return self._current_text

    def on_click(self, event) -> None:
        self.focus()


class ToolCallMessage(Static):
    DEFAULT_CLASSES = "tool-call-msg"
    can_focus = True

    def __init__(self, name: str, preview: str) -> None:
        self._text = f"  \u25b6 {name} {preview}"
        super().__init__(self._text, markup=False)

    @property
    def copy_text(self) -> str:
        return self._text

    def on_click(self, event) -> None:
        self.focus()


class ToolResultMessage(Static):
    DEFAULT_CLASSES = "tool-result-msg"
    can_focus = True

    def __init__(self, summary: str) -> None:
        self._text = f"  \u23bf {summary}"
        super().__init__(self._text, markup=False)

    @property
    def copy_text(self) -> str:
        return self._text

    def on_click(self, event) -> None:
        self.focus()


class ThinkingMessage(Static):
    DEFAULT_CLASSES = "thinking-msg"
    can_focus = True

    def __init__(self, text: str) -> None:
        self._full_text = text
        lines = text.strip().split("\n")[:3]
        preview = "\n".join(lines)
        if len(text.strip().split("\n")) > 3:
            preview += "\n..."
        self._text = f"  thinking... {preview}"
        super().__init__(self._text, markup=False)

    @property
    def copy_text(self) -> str:
        return self._full_text

    def on_click(self, event) -> None:
        self.focus()


class StatusMessage(Static):
    DEFAULT_CLASSES = "status-msg"
    can_focus = True

    def __init__(self, text: str) -> None:
        self._text = text
        # Plain text: a status can quote config sections ("[keys] ...") or errors with brackets.
        super().__init__(text, markup=False)

    @property
    def copy_text(self) -> str:
        return self._text

    def on_click(self, event) -> None:
        self.focus()


class StatsMessage(Static):
    DEFAULT_CLASSES = "stats-msg"
    can_focus = True

    def __init__(self, text: str) -> None:
        self._text = text
        super().__init__(text, markup=False)

    @property
    def copy_text(self) -> str:
        return self._text

    def on_click(self, event) -> None:
        self.focus()


class LoadingWidget(Static):
    """Mistral-vibe-like loading indicator.

    Shows a braille spinner + color-wave status + elapsed seconds + esc hint.
    """

    DEFAULT_CLASSES = "loading-msg"
    can_focus = True

    _SPINNER_FRAMES = (
        "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"
    )
    _COLORS = ("#FFD800", "#FFAF00", "#FF8205", "#FA500F", "#E10500")

    def __init__(self, status: str = "Generating") -> None:
        super().__init__("", markup=True)
        self._status = status
        self._frame = 0
        self._color_offset = 0
        self._start_time = time.monotonic()
        self._timer = None
        self._stopped = False

    @property
    def copy_text(self) -> str:
        # Best-effort plain copy.
        elapsed = int(time.monotonic() - self._start_time)
        return f"{self._status} ({elapsed}s esc to interrupt)"

    def on_click(self, event) -> None:
        self.focus()

    def on_mount(self) -> None:
        self._timer = self.set_interval(0.1, self._tick)
        self._tick()

    def stop(self, success: bool = True) -> None:
        self._stopped = True
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass
            self._timer = None
        icon = "✓" if success else "✗"
        elapsed = int(time.monotonic() - self._start_time)
        self.update(f"[dim]{icon} {self._status} ({elapsed}s)[/dim]")

    def set_status(self, status: str) -> None:
        self._status = status or "Generating"
        if not self._stopped:
            self._tick()

    def _build_status_markup(self) -> str:
        parts: list[str] = []
        n = len(self._COLORS)
        for i, ch in enumerate(self._status):
            color = self._COLORS[(self._color_offset + i) % n]
            parts.append(f"[{color}]{ch}[/]")
        ellipsis_color = self._COLORS[(self._color_offset + len(self._status)) % n]
        parts.append(f"[{ellipsis_color}]…[/]")
        return "".join(parts)

    def _tick(self) -> None:
        if self._stopped:
            return
        self._frame = (self._frame + 1) % len(self._SPINNER_FRAMES)
        self._color_offset = (self._color_offset + 1) % len(self._COLORS)
        spinner = self._SPINNER_FRAMES[self._frame]
        spinner_color = self._COLORS[self._color_offset]
        elapsed = int(time.monotonic() - self._start_time)
        status = self._build_status_markup()
        hint = f"[dim]({elapsed}s esc to interrupt)[/dim]"
        self.update(f"[{spinner_color}]{spinner}[/] {status} {hint}")


class ChatInput(TextArea):
    """Custom TextArea that sends Enter as submit instead of newline.

    Enter = submit, Shift+Enter = newline.

    Also supports prompt history navigation:
    - Up: previous prompt (only when cursor is on first line)
    - Down: next prompt / restore draft (only when cursor is on last line)

    Also supports slash command completion:
    - Type `/` to open suggestions
    - Up/Down to navigate suggestions
    - Tab/Enter to accept
    - Esc to dismiss
    """

    HISTORY_FILE = oc.WOLFGANG_HOME / "tui_prompt_history.jsonl"

    # Ensure config directory exists
    oc.WOLFGANG_HOME.mkdir(parents=True, exist_ok=True)

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._history: list[str] = []
        self._history_index: int = -1
        self._draft: str = ""
        self._load_history()

    def _load_history(self) -> None:
        try:
            if not self.HISTORY_FILE.exists():
                return
            max_len = getattr(oc, "MAX_HISTORY", 1000)
            lines = self.HISTORY_FILE.read_text(encoding="utf-8").splitlines()
            for line in lines:
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                prompt = (rec.get("prompt") if isinstance(rec, dict) else "")
                if isinstance(prompt, str) and prompt.strip():
                    self._history.append(prompt.strip())
            if max_len and len(self._history) > max_len:
                self._history = self._history[-max_len:]
        except Exception:
            self._history = []

    def _save_history(self) -> None:
        try:
            max_len = getattr(oc, "MAX_HISTORY", 1000)
            trimmed = self._history[-max_len:]
            data = "".join(json.dumps({"prompt": p}, ensure_ascii=False) + "\n" for p in trimmed)
            self.HISTORY_FILE.write_text(data, encoding="utf-8")
        except Exception:
            pass

    def push_history(self, prompt: str) -> None:
        prompt = (prompt or "").strip()
        if not prompt:
            return
        if self._history and self._history[-1] == prompt:
            return
        self._history.append(prompt)
        self._history_index = -1
        self._draft = ""
        self._save_history()

    def _set_text_and_cursor_end(self, text: str) -> None:
        self.text = text
        try:
            # Move cursor to end of document.
            last_line = max(0, getattr(self.document, "line_count", 1) - 1)
            last_col = len(self.document.get_line(last_line)) if hasattr(self.document, "get_line") else len(text.splitlines()[-1] if text.splitlines() else "")
            self.move_cursor((last_line, last_col))
        except Exception:
            pass

    def _maybe_handle_history_nav(self, event) -> bool:
        key = getattr(event, "key", "")
        if key not in ("up", "down"):
            return False

        try:
            row, _col = self.cursor_location
        except Exception:
            return False

        try:
            last_row = max(0, getattr(self.document, "line_count", 1) - 1)
        except Exception:
            last_row = 0

        if key == "up":
            if row != 0 or not self._history:
                return False
            event.prevent_default()
            event.stop()
            if self._history_index == -1:
                self._draft = self.text
                self._history_index = len(self._history) - 1
            elif self._history_index > 0:
                self._history_index -= 1
            self._set_text_and_cursor_end(self._history[self._history_index])
            return True

        # down
        if row != last_row or self._history_index == -1:
            return False

        event.prevent_default()
        event.stop()
        if self._history_index < len(self._history) - 1:
            self._history_index += 1
            self._set_text_and_cursor_end(self._history[self._history_index])
        else:
            self._history_index = -1
            self._set_text_and_cursor_end(self._draft)
            self._draft = ""
        return True

    class Submitted(Message):
        """Posted when the user presses Enter to submit."""
        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    def _get_slash_filter(self) -> str | None:
        txt = self.text
        if not txt.startswith("/"):
            return None
        # Only complete the first token (command name segment).
        token = txt.split(maxsplit=1)[0]
        return token

    def _update_slash_popup(self) -> None:
        app = self.app
        try:
            popup = app.query_one("#completion-popup", CompletionPopup)
        except Exception:
            return

        token = self._get_slash_filter()
        if not token:
            popup.close()
            return

        needle = token.lower()
        items = []
        for cmd, desc in slash_commands():
            base = cmd.split()[0]
            if base.lower().startswith(needle):
                items.append((cmd, desc))

        if not items:
            popup.close()
            return

        popup.open(items)

    def _accept_slash_popup(self) -> bool:
        try:
            popup = self.app.query_one("#completion-popup", CompletionPopup)
        except Exception:
            return False

        if not popup.visible:
            return False

        cur = popup.current()
        if not cur:
            popup.close()
            return False

        cmd, _desc = cur
        # Insert full command template.
        self.text = cmd
        self._set_text_and_cursor_end(self.text)
        popup.close()
        return True

    async def _on_key(self, event) -> None:
        if self._maybe_handle_history_nav(event):
            return

        # Slash completion navigation (only when popup visible)
        try:
            popup = self.app.query_one("#completion-popup", CompletionPopup)
        except Exception:
            popup = None

        if popup is not None and popup.visible:
            if event.key == "up":
                event.prevent_default()
                event.stop()
                popup.move(-1)
                return
            if event.key == "down":
                event.prevent_default()
                event.stop()
                popup.move(1)
                return
            if event.key in ("tab", "enter"):
                event.prevent_default()
                event.stop()
                if self._accept_slash_popup():
                    return
            if event.key == "escape":
                event.prevent_default()
                event.stop()
                popup.close()
                return

        if event.key == "enter":
            event.prevent_default()
            event.stop()
            text = self.text.strip()
            if text:
                self.push_history(text)
                self.clear()
                if popup is not None:
                    popup.close()
                self.post_message(self.Submitted(text))
            return

        if event.key == "shift+enter":
            event.prevent_default()
            event.stop()
            self.insert("\n")
            return

        await super()._on_key(event)
        self._update_slash_popup()


# ---------------------------------------------------------------------------
# Picker overlay
# ---------------------------------------------------------------------------

class PickerOverlay(Container):
    """Modal overlay for selecting models or connections."""

    DEFAULT_CLASSES = ""

    def __init__(self, title: str, items: list[tuple[str, str]], current: str = "", kind: str = "") -> None:
        """items: list of (value, display_label) tuples. kind: 'model' or 'connection'."""
        super().__init__(id="overlay")
        self._title = title
        self._items = items
        self._current = current
        self._kind = kind

    def compose(self) -> ComposeResult:
        with Vertical(id="picker-panel"):
            yield Static(self._title, id="picker-title")
            options = []
            for value, label in self._items:
                prefix = "\u25cf " if value == self._current else "  "
                options.append(Option(f"{prefix}{label}", id=value))
            yield OptionList(*options, id="picker-list")
            yield Static("Enter=select  Escape=cancel", classes="picker-hint")

    def on_mount(self) -> None:
        self.add_class("visible")
        try:
            ol = self.query_one("#picker-list", OptionList)
            ol.focus()
            for i, (value, _) in enumerate(self._items):
                if value == self._current:
                    ol.highlighted = i
                    break
        except NoMatches:
            pass

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        selected_id = event.option.id
        self.remove()
        self.post_message(self.ItemSelected(selected_id, self._kind))

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.remove()
            event.prevent_default()
            event.stop()

    class ItemSelected(Message):
        def __init__(self, value: str, kind: str = "") -> None:
            super().__init__()
            self.value = value
            self.kind = kind


# ---------------------------------------------------------------------------
# Slash command registry
# ---------------------------------------------------------------------------

# Single source of truth for command discovery/autocomplete.
# Keep this list small and user-facing (things that appear in /help and popup).
SLASH_COMMANDS: list[tuple[str, str]] = [
    ("/help", "Show help"),
    ("/setup", "Configure a model (first-run wizard)"),
    ("/clear", "Clear conversation"),
    ("/init", "Generate WOLFGANG.md for this project"),
    ("/memory", "Show memory status"),
    ("/memory add <text>", "Save a durable note"),
    ("/memory search <q>", "Semantic search of memory"),
    ("/memory forget <id|text>", "Delete a memory note"),
    ("/memory reflect <topic>", "Gather what memory knows on a topic"),
    ("/memory prune [older <d>] [apply]", "Find/delete stale notes (dry run)"),
    ("/memory consolidate [apply]", "Merge near-duplicate notes via LLM (dry run)"),
    ("/memory graph [html]", "Export the memory link graph (dot|html)"),
    ("/memory stats", "Graph memory stats"),
    ("/memory backend <mode>", "auto|zettel|flat|none"),
    ("/memory auto <on|off>", "Per-turn auto-recall"),
    ("/memory show", "Print pinned memory content"),
    ("/model", "Pick model"),
    ("/plan", "Toggle plan mode"),
    ("/auto", "Toggle auto mode (a check approves safe tool calls)"),
    ("/mode <approve|auto|plan>", "Show or set the mode (the mode key cycles them)"),
    ("/keys", "Show the keys and how to change them"),
    ("/wizard", "Run script wizard (ask_user_question)"),
    ("/bypass", "Bypass safeguards (auto-approve)"),
    ("/safeguards", "Enable safeguards (prompt approvals)"),
    ("/verify", "Self-verify after edits (on|off|set <cmd>)"),
    ("/maxsteps <N>", "Set max agent steps per turn"),
    ("/undo", "Revert the agent's last file change"),
    ("/todos", "Show the current todo list"),
    ("/autoplan", "Toggle auto plan-mode (on|off)"),
    ("/clarify", "Toggle clarifying questions (on|off)"),
    ("/roles", "List model roles (role -> model)"),
    ("/role set <name> <model>", "Map a role to a model"),
    ("/role run <name> <task>", "Run a one-shot sub-agent on a role's model"),
    ("/orchestrate", "Orchestrator mode: delegate via role-tagged subagents (on|off)"),
    ("/guard", "Guard persona: PII masking, read-only mode, triage, prompt guard"),
    ("/think", "Thinking display (on|off|show|hide)"),
    ("/refresh", "Refresh models"),
    ("/conns", "List connections"),
    ("/conn <name>", "Switch connection"),
    ("/api", "Toggle API mode"),
    ("/api agent", "Force Agent API"),
    ("/api rest", "Force REST API"),
    ("/reauth", "Re-authenticate"),
    ("/relogin", "Re-authenticate (clear cache)"),
    ("/skill list", "List skills (with on/off/mandatory state)"),
    ("/skill enable <name>", "Enable a skill"),
    ("/skill disable <name>", "Disable a skill"),
    ("/skill mandatory <name>", "Make a skill always-on"),
    ("/skill knowledge <name>", "Index/list a skill's knowledge base"),
    ("/skill run <name> [task…]", "Run a skill on a task as a sub-agent (no task: show it)"),
    ("/mcp list", "List MCP servers"),
    ("/mcp tools [server]", "List MCP tools"),
    ("/mcp health", "Health-check MCP servers"),
    ("/mcp resources <server>", "List MCP resources"),
    ("/mcp prompts <server>", "List MCP prompts"),
    ("/smcp list", "List smcp (secure MCP) servers"),
    ("/smcp add <name> <ws-url> [api_key] [secret_key=…]", "Add an smcp server (secret_key= for malgra)"),
    ("/smcp health", "Health-check smcp servers"),
    ("/smcp tools [server]", "List smcp tools"),
    ("/tasks", "Show tasks"),
    ("/q", "Quit"),
]


# Commands that only mean something with a hosted-backend plugin installed (connections, API
# modes, sign-in). Without one they are not offered.
_PROVIDER_ONLY = ("/refresh", "/conns", "/conn", "/api", "/reauth", "/relogin")


def slash_commands() -> list[tuple[str, str]]:
    """The commands this installation has."""
    if oc._provider_present():
        return list(SLASH_COMMANDS)
    return [(c, d) for c, d in SLASH_COMMANDS if c.split()[0] not in _PROVIDER_ONLY]


def _keys_hint(keys: dict[str, str] | None = None) -> str:
    keys = keys if keys is not None else _keys.configured_keys()[0]
    parts = [("mode", "mode"), ("model", "model")]
    if oc._provider_present():
        parts.append(("connection", "connection"))
    parts += [("clear", "clear"), ("quit", "quit")]
    return " · ".join(f"{_keys.first_label(keys, kid)} {word}" for kid, word in parts if keys.get(kid))


def _format_keys(keys: dict[str, str]) -> str:
    """/keys: every action, its keys, and where to change them."""
    lines = ["**Keys** (change them under `[keys]` in `~/.wolfgang/config.toml`):", ""]
    for kid, (_default, action, desc) in _keys.KEY_ACTIONS.items():
        if kid == "connection" and not oc._provider_present():
            continue
        shown = " or ".join(_keys.label(k) for k in keys.get(kid, "").split(",") if k) or "no key"
        lines.append(f"- `{kid}` — {shown}: {desc}")
    lines += ["", "Esc cancels a running answer; Enter sends; Shift+Enter starts a new line.", "",
              "Example: `mode = \"f2\"`, `model = \"ctrl+t,f3\"`, `copy = \"\"` (no key). "
              "Restart Wolfgang after a change."]
    return "\n".join(lines)


def _format_slash_help() -> str:
    lines = ["**Commands:**"]
    for cmd, desc in slash_commands():
        lines.append(f"- `{cmd}` — {desc}")
    lines.append("\n**Keys:** " + _keys_hint() + " · `/keys` for all of them")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Approval overlay
# ---------------------------------------------------------------------------

class PlanOverlay(Container):
    """Modal overlay for reviewing a plan before execution."""

    def render(self) -> str:
        return ""

    def __init__(self, title: str, detail: str, request_id: str) -> None:
        super().__init__(id="overlay")
        self._title = title
        self._detail = detail
        self._request_id = request_id
        self._show_comment = False

    class Decision(Message):
        def __init__(self, request_id: str, decision: str, comment: str = "") -> None:
            super().__init__()
            self.request_id = request_id
            self.decision = decision  # execute_now|reject
            self.comment = comment

    def compose(self) -> ComposeResult:
        with Vertical(id="picker-panel"):
            yield Static(self._title, id="picker-title")
            yield Markdown(self._detail or "", id="approval-detail")
            opts = [
                Option("  Execute now", id="execute_now"),
                Option("  Reject", id="reject"),
            ]
            yield OptionList(*opts, id="picker-list")
            yield TextArea("", id="plan-comment", soft_wrap=True, show_line_numbers=False)
            yield Static("Enter=select  Esc=reject  Tab=comment", classes="picker-hint")

    def on_mount(self) -> None:
        self.add_class("visible")
        try:
            self.query_one("#plan-comment", TextArea).styles.display = "none"
            self.query_one("#picker-list", OptionList).focus()
        except NoMatches:
            pass

    def _comment_text(self) -> str:
        try:
            return str(self.query_one("#plan-comment", TextArea).text or "").strip()
        except Exception:
            return ""

    def _set_comment_visible(self, visible: bool) -> None:
        self._show_comment = bool(visible)
        try:
            ta = self.query_one("#plan-comment", TextArea)
            ta.styles.display = "block" if self._show_comment else "none"
            if self._show_comment:
                ta.focus()
            else:
                self.query_one("#picker-list", OptionList).focus()
        except Exception:
            pass

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        decision = event.option.id or "reject"
        comment = self._comment_text()
        self.remove()
        self.post_message(self.Decision(self._request_id, decision, comment))

    def on_key(self, event) -> None:
        if event.key == "tab":
            self._set_comment_visible(not self._show_comment)
            event.prevent_default()
            event.stop()
            return

        if event.key == "escape":
            comment = self._comment_text()
            self.remove()
            self.post_message(self.Decision(self._request_id, "reject", comment))
            event.prevent_default()
            event.stop()


class QuestionPanel(Container):
    """Bottom panel for ask_user_question (mistral-vibe style)."""

    def render(self) -> str:
        return ""

    def __init__(self, questions: list[dict], request_id: str) -> None:
        super().__init__(id="question-panel")
        self._questions = questions or []
        self._request_id = request_id
        self._i = 0
        self._selected: dict[int, list[str]] = {}
        self._other_text: dict[int, str] = {}
        self._answered: set[int] = set()

    class Answered(Message):
        def __init__(self, request_id: str, answers: dict[str, object], cancelled: bool = False) -> None:
            super().__init__()
            self.request_id = request_id
            self.answers = answers
            self.cancelled = cancelled

    def compose(self) -> ComposeResult:
        yield Static("", id="question-tabs")
        yield Markdown("", id="question-text")
        yield OptionList(id="question-options")
        yield Input(placeholder="Something else...", id="question-other")
        yield Static("", id="question-hint")

    def on_mount(self) -> None:
        self._render_question()
        try:
            self.query_one("#question-options", OptionList).focus()
        except Exception:
            pass

    def _q(self) -> dict:
        return self._questions[self._i] if 0 <= self._i < len(self._questions) else {}

    def _is_multi(self) -> bool:
        return bool(self._q().get("multiSelect"))

    def _hide_other(self) -> bool:
        return bool(self._q().get("hide_other"))

    def _header(self) -> str:
        return str(self._q().get("header") or f"Q{self._i+1}")

    def _question_text(self) -> str:
        return str(self._q().get("question") or "")

    def _options(self) -> list[dict]:
        opts = self._q().get("options") or []
        return [o for o in opts if isinstance(o, dict)]

    def _render_tabs(self) -> None:
        if len(self._questions) <= 1:
            self.query_one("#question-tabs", Static).update("")
            return
        parts = []
        for idx, q in enumerate(self._questions):
            hdr = str((q or {}).get("header") or f"Q{idx+1}")
            done = "✓" if idx in self._answered else ""
            if idx == self._i:
                parts.append(f"[{hdr}{done}]")
            else:
                parts.append(f" {hdr}{done} ")
        self.query_one("#question-tabs", Static).update(" ".join(parts))

    def _render_question(self) -> None:
        self._render_tabs()
        self.query_one("#question-text", Markdown).update(self._question_text())

        ol = self.query_one("#question-options", OptionList)
        ol.clear_options()

        multi = self._is_multi()
        selected = set(self._selected.get(self._i, []))

        for j, opt in enumerate(self._options()):
            label = str(opt.get("label") or "")
            desc = str(opt.get("description") or "")
            if multi:
                mark = "[x]" if label in selected else "[ ]"
                text = f"  {j+1}. {mark} {label}" + (f"  {desc}" if desc else "")
            else:
                text = f"  {j+1}. {label}" + (f"  {desc}" if desc else "")
            ol.add_option(Option(text, id=f"opt:{j}"))

        if not self._hide_other():
            other = self._other_text.get(self._i, "")
            mark = "[x]" if (multi and other.strip()) else ("[ ]" if multi else "")
            prefix = f"  {len(self._options())+1}. "
            ol.add_option(Option(f"{prefix}{mark} Something else", id="other"))

        if multi:
            ol.add_option(Option("  Done", id="done"))

        other_input = self.query_one("#question-other", Input)
        other_input.value = self._other_text.get(self._i, "")
        other_input.styles.display = "none"

        hint = "Up/Down navigate  Enter select" if not multi else "Up/Down navigate  Enter toggle  Done submit"
        if len(self._questions) > 1:
            hint += "  Left/Right tabs"
        hint += "  Esc cancel"
        self.query_one("#question-hint", Static).update(hint)

    def _toggle_label(self, label: str) -> None:
        vals = self._selected.get(self._i, [])
        if label in vals:
            vals = [v for v in vals if v != label]
        else:
            vals = vals + [label]
        self._selected[self._i] = vals

    def _finalize_current_single(self, value: object) -> None:
        self._answered.add(self._i)
        header = self._header()
        answers: dict[str, object] = {header: value}

        # if more questions remain, advance and keep going
        if self._i < len(self._questions) - 1:
            self._i += 1
            self._render_question()
            return

        # finalize all
        for idx, q in enumerate(self._questions):
            hdr = str((q or {}).get("header") or f"Q{idx+1}")
            if hdr in answers:
                continue
            if bool((q or {}).get("multiSelect")):
                v = self._selected.get(idx, [])
                other = self._other_text.get(idx, "").strip()
                answers[hdr] = v + ([other] if other else [])
            else:
                other = self._other_text.get(idx, "").strip()
                if other:
                    answers[hdr] = other
                else:
                    vals = self._selected.get(idx, [])
                    answers[hdr] = vals[-1] if vals else ""

        self.remove()
        self.post_message(self.Answered(self._request_id, answers, cancelled=False))

    def _finalize_multi(self) -> None:
        self._answered.add(self._i)
        if self._i < len(self._questions) - 1:
            self._i += 1
            self._render_question()
            return

        answers: dict[str, object] = {}
        for idx, q in enumerate(self._questions):
            hdr = str((q or {}).get("header") or f"Q{idx+1}")
            vals = list(self._selected.get(idx, [])) if bool((q or {}).get("multiSelect")) else []
            other = self._other_text.get(idx, "").strip()
            if other:
                vals.append(other)
            answers[hdr] = vals

        self.remove()
        self.post_message(self.Answered(self._request_id, answers, cancelled=False))

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        opt_id = event.option.id or ""
        multi = self._is_multi()

        if opt_id == "other":
            if self._hide_other():
                return
            other_input = self.query_one("#question-other", Input)
            other_input.styles.display = "block"
            other_input.focus()
            return

        if opt_id == "done":
            self._finalize_multi()
            return

        if opt_id.startswith("opt:"):
            try:
                j = int(opt_id.split(":", 1)[1])
            except Exception:
                return
            opts = self._options()
            if not (0 <= j < len(opts)):
                return
            label = str(opts[j].get("label") or "")
            if multi:
                self._toggle_label(label)
                self._render_question()
                return
            self._selected[self._i] = [label]
            self._finalize_current_single(label)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "question-other":
            return
        txt = (event.value or "").strip()
        self._other_text[self._i] = txt
        self._answered.add(self._i)
        if self._is_multi():
            # stay on question; user still needs Done
            self._render_question()
            try:
                self.query_one("#question-options", OptionList).focus()
            except Exception:
                pass
            return
        self._finalize_current_single(txt)

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.remove()
            self.post_message(self.Answered(self._request_id, {}, cancelled=True))
            event.prevent_default()
            event.stop()
            return

        if event.key == "left" and len(self._questions) > 1:
            self._i = (self._i - 1) % len(self._questions)
            self._render_question()
            event.prevent_default()
            event.stop()
            return

        if event.key == "right" and len(self._questions) > 1:
            self._i = (self._i + 1) % len(self._questions)
            self._render_question()
            event.prevent_default()
            event.stop()
            return


class ApprovalOverlay(Container):
    """Modal overlay for approving a tool execution."""

    def render(self) -> str:
        return ""

    def __init__(self, title: str, detail: str, request_id: str,
                 options: list[tuple[str, str]] | None = None) -> None:
        super().__init__(id="overlay")
        self._title = title
        self._detail = detail
        self._request_id = request_id
        # (label, id) pairs. Decision ids: allow_once|allow_session|allow_always|deny
        self._options = options or [
            ("Allow once", "allow_once"),
            ("Allow for this session", "allow_session"),
            ("Always allow (persists)", "allow_always"),
            ("Deny", "deny"),
        ]

    class Decision(Message):
        def __init__(self, request_id: str, decision: str) -> None:
            super().__init__()
            self.request_id = request_id
            self.decision = decision  # allow_once|allow_session|allow_always|deny

    def compose(self) -> ComposeResult:
        with Vertical(id="picker-panel"):
            yield Static(self._title, id="picker-title")
            yield Markdown(self._detail or "", id="approval-detail")
            opts = [Option(f"  {label}", id=oid) for (label, oid) in self._options]
            yield OptionList(*opts, id="picker-list")
            yield Static("↑/↓ choose · Enter approve · Esc deny", classes="picker-hint")

    def on_mount(self) -> None:
        self.add_class("visible")
        try:
            self.query_one("#picker-list", OptionList).focus()
        except NoMatches:
            pass

    def cancel(self) -> None:
        self.post_message(self.Decision(self._request_id, "deny"))

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        decision = event.option.id or "deny"
        self.remove()
        self.post_message(self.Decision(self._request_id, decision))

    def on_key(self, event) -> None:
        if event.key == "escape":
            self.cancel()
            self.remove()
            event.prevent_default()
            event.stop()


# ---------------------------------------------------------------------------
# Main App
# ---------------------------------------------------------------------------

def _bash_base_command(command: str) -> str:
    cmd = (command or "").strip()
    if not cmd:
        return ""
    return cmd.split()[0]


class WolfgangApp(App):
    """Wolfgang — agentic coding TUI."""

    CSS_PATH = "styles/wolfgang.tcss"
    TITLE = "Wolfgang"
    COMMAND_PALETTE_BINDING = "ctrl+shift+p"
    ENABLE_COMMAND_PALETTE = False

    # The keys come from wolfgang/ui/keys.py; [keys] in the config changes them (set_keymap in
    # on_mount). The mode key has priority so Shift+Tab cycles the mode instead of moving focus.
    BINDINGS = [
        Binding(_keys.KEY_ACTIONS[kid][0], _keys.KEY_ACTIONS[kid][1], kid.replace("_", " ").capitalize(),
                show=kid not in ("copy", "paste_image"), id=kid,
                priority=kid in ("mode", "connection"))
        for kid in _keys.KEY_ACTIONS
    ] + [Binding("escape", "cancel_or_close", "Cancel", show=False)]

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._messages: list[dict] = []
        self._system_prompt = ""
        self._is_generating = False
        self._cancel_flag = threading.Event()
        self._pending_user_messages: deque[str] = deque()
        self._pending_images: list[dict] = []  # neutral image blocks attached to the next message (<=10)
        self._cancel_list: list[bool] = [False]  # passed to wolfgang streaming loops
        self._current_assistant_widget: AssistantMessageWidget | None = None
        self._current_loading: LoadingWidget | None = None
        self._stream_text = ""
        self._approval_lock = threading.Lock()
        self._approval_waiting: dict[str, threading.Event] = {}
        self._approval_result: dict[str, str] = {}
        self._plan_waiting: dict[str, threading.Event] = {}
        self._plan_result: dict[str, dict] = {}
        self._ask_waiting: dict[str, threading.Event] = {}
        self._ask_result: dict[str, dict] = {}
        self._session_allow_base: set[str] = set()
        self._session_allow_invocation: set[str] = set()
        self._plan_enabled = bool(oc.get_plan_mode())   # [harness] start_mode = "plan"


    # --- Layout ---

    def compose(self) -> ComposeResult:
        # Plain text: "[AUTO]", "[PLAN MODE]" and model names with brackets are not markup.
        yield Static(self._build_header_text(), id="header-bar", markup=False)
        with VerticalScroll(id="chat-scroll"):
            yield Vertical(id="messages")
        with Vertical(id="input-area"):
            yield CompletionPopup()
            with Vertical(id="input-box"):
                yield ChatInput(id="input", language=None, soft_wrap=True, show_line_numbers=False)
        yield Static(self._build_footer_text(), id="footer-bar", markup=False)



    def _build_session_system_prompt(self) -> str:
        mem = oc.load_memory()
        return oc.build_system_prompt(
            ui_guidance=(
                "\nWhen you need to collect multiple user preferences (2+), you MUST use "
                "the ask_user_question tool instead of dumping questions in chat."
                "\nUse ask_user_question with 1-4 questions, each with 2-4 options, and "
                "multiSelect only when necessary."
            ),
            memory=f"\n\n# Memory\n{mem}" if mem else "",
        )

    def on_mount(self) -> None:
        self._system_prompt = self._build_session_system_prompt()
        self.query_one("#input", ChatInput).focus()
        self._apply_keys()
        # Fire session_start user hooks + arrange session_end on exit.
        oc.harness_run_session_start()
        # Register approval handler so wolfgang.run_tool centrally gates tools.
        oc.set_approval_handler(self._approval_handler)
        oc.set_plan_ui_handler(self._plan_ui_handler)
        oc.set_notice_handler(lambda text, level="": self._notice(text, level))
        # A persisted [harness] bypass no longer auto-engages (silently removing the
        # approval gate on startup is unsafe). Clear it and require an explicit /bypass.
        if oc.get_harness_setting("bypass"):
            oc.set_harness_setting("bypass", False)
            self._add_status(
                "⚠ A persisted 'bypass' flag was found and cleared — run /bypass to enable it this session.",
                "warning")
        # Show splash + connection status
        self._show_splash()
        _upd = oc.update_notice()
        if _upd:
            self._add_status(_upd, "warning")
        self._init_connection()

    def _apply_keys(self) -> None:
        """The [keys] table of the config: rebind, and say what could not be used."""
        keys, warnings = _keys.configured_keys()
        self._key_map = keys
        # An action with no key gets a key no terminal sends, so it is simply never triggered.
        self.set_keymap({kid: (value or f"wolfgang_unbound_{kid}") for kid, value in keys.items()})
        for w in warnings + _keys.editor_taken_warnings(keys):
            self._add_status(f"⚠ {w}", "warning")
        try:
            self.query_one("#footer-bar", Static).update(self._build_footer_text())
        except Exception:
            pass

    def _show_splash(self) -> None:
        """Show the wolfgang ASCII art banner."""
        splash = Static(WOLF_ART, classes="splash-msg", markup=True)
        self._add_to_messages(splash)

    def _init_connection(self) -> None:
        """Kick off the provider connection in background so the TUI stays responsive.

        Without this, externalbrowser auth blocks on_mount and the user
        cannot Ctrl+D/Q to quit until the browser flow completes.
        """
        if oc.needs_onboarding():
            self._add_status("Welcome to Wolfgang! No model configured yet — let's set one up.", "")
            self._run_setup_worker()
            return
        # Local / OpenAI / Anthropic models need no provider connection.
        if not oc.provider_session_active():
            self._refresh_header()
            return
        self._add_status("Connecting...", "")
        self._init_connection_worker()

    @work(thread=True)
    def _run_setup_worker(self) -> None:
        """Background worker: first-run setup (uses the question wizard)."""
        msg = oc.run_setup()
        self.call_from_thread(self._add_status, msg, "success")
        self.call_from_thread(self._refresh_header)

    @work(thread=True)
    def _init_connection_worker(self) -> None:
        """Background worker: establish the provider connection on startup."""
        _cp = oc.connection_provider()
        conn, conn_name = _cp.connect() if _cp else (None, None)
        if conn:
            self.call_from_thread(self._add_status, f"\u2713 Connected to {conn_name}", "success")
            _cp = oc.connection_provider()
            sf_ctx = _cp.session_context(oc.get_current_model()) if _cp else ""
            if sf_ctx:
                self.call_from_thread(self._add_status, sf_ctx, "")
            if oc.get_effective_api_mode() == oc.API_MODE_AGENT:
                session_token = oc.get_connector_session_token(conn)
                if session_token:
                    conn_params, _ = oc.get_connection_params()
                    if conn_params:
                        oc.save_session_token(
                            conn_params.get("account", ""),
                            conn_params.get("user", ""),
                            session_token,
                        )
                    self.call_from_thread(self._add_status, "\u2713 Agent API ready", "success")
                else:
                    token, _ = oc.get_agent_api_token()
                    if token:
                        self.call_from_thread(self._add_status, "\u2713 Agent API ready (cached)", "success")
                    else:
                        self.call_from_thread(self._add_status, "\u26a0 No session token. Try /reauth", "warning")
            else:
                token, url, token_type = oc.get_rest_token()
                if token:
                    self.call_from_thread(self._add_status, f"\u2713 REST API ready ({token_type})", "success")
                else:
                    self.call_from_thread(self._add_status, "\u2717 Could not get REST API token", "error")
        else:
            self.call_from_thread(self._add_status, "\u26a0 No connection - configure your connection", "warning")
        self.call_from_thread(self._refresh_header)

    # --- Header/Footer ---

    def _build_header_text(self) -> str:
        _, conn_name = oc.get_connection_params()
        model = oc.get_current_model()
        display = oc.get_model_display_name(model)
        api = oc.get_effective_api_mode_display(model)
        tag = f" {oc.get_model_backend_tag(model)}" if oc.is_custom_model(model) else ""
        plan_tag = " · [PLAN MODE]" if getattr(self, "_plan_enabled", False) else ""
        bypass_tag = " · [BYPASS]" if getattr(oc, "get_bypass_safeguards", lambda: False)() else ""
        if not plan_tag and not bypass_tag and oc.get_approval_mode() == "auto":
            plan_tag = " · [AUTO]"
        orch_tag = ""
        try:
            if oc.get_harness_setting("orchestrator"):
                om = oc.top_level_model_override()
                orch_tag = f" · ⚙ orchestrator[{om}]" if om and om != oc.load_wolfgang_config().get("default_model") else " · ⚙ orchestrator"
        except Exception:
            pass
        guard_tag = ""
        try:
            from wolfgang.plugins import guardian
            guard_tag = guardian.header_tag()
        except Exception:
            pass
        conn_label = conn_name or ("local" if oc.is_local_model() else "no connection")
        # malgra PII protection + route indicators from the last response (never PII values)
        pii_tag = ""
        route_tag = ""
        try:
            pii_n, _ = oc.get_pii_status()
            if pii_n > 0:
                pii_tag = f" \u00b7 \U0001f512 PII\u00d7{pii_n}"
            route = oc.get_route_status()
            if route == "local":
                route_tag = " \u00b7 \U0001f3e0 local"
            elif route == "frontier":
                route_tag = " \u00b7 \u2601 frontier"
        except Exception:
            pass
        # hosted-gateway governance badge: verified sandbox posture, profile, tenant
        gw_tag = ""
        try:
            gw = getattr(oc, "get_gateway_info", lambda: {})() or {}
            bits = []
            if gw.get("sandbox") and gw["sandbox"] != "none":
                bits.append(f"sbx:{gw['sandbox']}")
            if gw.get("profile"):
                bits.append(f"profile:{gw['profile']}")
            if gw.get("tenant"):
                bits.append(f"tenant:{gw['tenant']}")
            if bits:
                gw_tag = " \u00b7 \U0001f6e1 " + " ".join(bits) + ("\u2713" if gw.get("receipt_verified") else "")
        except Exception:
            pass
        if not oc._provider_present():
            # No hosted-backend plugin: no connection and no API mode to show.
            shown = f"{display}{tag}" if model else "no model yet \u00b7 /setup"
            return f" \U0001f43a Wolfgang \u00b7 {shown}{plan_tag}{bypass_tag}{orch_tag}{guard_tag}{pii_tag}{route_tag}{gw_tag}"
        return f" \U0001f43a Wolfgang \u00b7 {conn_label} \u00b7 {display}{tag} \u00b7 {api}{plan_tag}{bypass_tag}{orch_tag}{guard_tag}{pii_tag}{route_tag}{gw_tag}"

    def _build_footer_text(self) -> str:
        hint = _keys_hint(getattr(self, "_key_map", None))
        return f" {hint} \u00b7 Enter send \u00b7 Shift+Enter newline"

    def check_action(self, action: str, parameters) -> bool | None:
        # The connection picker exists only with a hosted-backend plugin.
        if action == "pick_connection" and not oc._provider_present():
            return False
        return True


    def _refresh_header(self) -> None:
        try:
            self.query_one("#header-bar", Static).update(self._build_header_text())
        except NoMatches:
            pass

    # --- Message helpers ---

    def _add_to_messages(self, widget: Static) -> None:
        try:
            container = self.query_one("#messages", Vertical)
            container.mount(widget)
            self._scroll_to_bottom()
        except NoMatches:
            pass

    def _scroll_to_bottom(self) -> None:
        try:
            scroll = self.query_one("#chat-scroll", VerticalScroll)
            scroll.scroll_end(animate=False)
        except NoMatches:
            pass

    def _add_status(self, text: str, kind: str = "") -> None:
        msg = StatusMessage(text)
        if kind:
            msg.add_class(kind)
        self._add_to_messages(msg)

    # --- Input handling ---

    def on_chat_input_submitted(self, event: ChatInput.Submitted) -> None:
        """Handle Enter in the chat input."""
        text = event.text
        if not text:
            return

        if text.startswith("/"):
            self._handle_slash_command(text)
            return

        # A bare image path (e.g. a file dragged into the terminal) → attach, don't send.
        _p = text.strip().strip('"').strip("'")
        if _p.lower().endswith(oc.IMAGE_EXTS) and "\n" not in _p:
            blk = oc.image_file_to_block(_p)
            if blk:
                self._attach_image_block(blk, _p.split("/")[-1])
                return

        n_imgs = len(self._pending_images)
        self._add_to_messages(UserMessageWidget(text + (f"  🖼×{n_imgs}" if n_imgs else "")))
        expanded = oc.harness_expand_input(text)
        _tri = oc.harness_triage_summary()
        if _tri:
            self._add_status(_tri, "warning" if "⚠" in _tri or "⛔" in _tri else "")
            self._refresh_header()  # private-session badge may have changed

        if self._is_generating:
            oc.note_user_message(text)
            # Option B: accept input while generation is running (images attach now).
            if self._pending_images:
                self._pending_user_messages.append(
                    list(self._pending_images) + ([{"type": "text", "text": expanded}] if expanded else []))
                self._pending_images = []
            else:
                self._pending_user_messages.append(expanded)
            self._add_status("Queued", "")
            return

        if self._pending_images:
            content = list(self._pending_images) + ([{"type": "text", "text": expanded}] if expanded else [])
            self._pending_images = []
        else:
            content = expanded
        self._messages.append({"role": "user", "content": content})
        oc.note_user_message(text)      # the user's own words (an @file stays a reference)
        self._start_generation()

    # --- Image attachments (multimodal) ---

    def _attach_image_block(self, block, label: str) -> None:
        if not block:
            self._add_status("No image found (copy an image, or use /image <path>)", "warning")
            return
        if len(self._pending_images) >= 10:
            self._add_status("Image limit reached (10). Send your message or /images clear.", "warning")
            return
        self._pending_images.append(block)
        self._add_status(f"🖼 attached {label} ({len(self._pending_images)}/10) — send a message to use it", "success")

    def action_paste_image(self) -> None:
        self._attach_image_block(oc.read_clipboard_image(), "from clipboard")

    # --- Slash commands ---

    def _show_markdown(self, text: str) -> None:
        msg = AssistantMessageWidget()
        self._add_to_messages(msg)
        self.call_later(msg.update_content, text)

    def _handle_slash_command(self, cmd: str) -> None:
        cmd_lower = cmd.lower().strip()

        if cmd_lower in ("/q", "/quit", "exit"):
            self.exit()
            return

        if cmd_lower in ("/paste", "/pasteimg"):
            self.action_paste_image()
            return

        if cmd_lower.startswith("/image "):
            path = cmd[len("/image "):].strip().strip('"').strip("'")
            self._attach_image_block(oc.image_file_to_block(path), path.split("/")[-1] or path)
            return

        if cmd_lower in ("/images", "/images clear", "/images list"):
            if cmd_lower == "/images clear":
                self._pending_images = []
                self._add_status("✓ Image attachments cleared", "success")
            else:
                n = len(self._pending_images)
                self._add_status(f"{n} image(s) attached" + (" — they go with your next message" if n else ""),
                                 "" if n else "warning")
            return

        if cmd_lower in ("/c", "/clear"):
            self._messages.clear()
            oc._guardian_session_reset()  # also ends a guardian private session
            self._refresh_header()
            try:
                container = self.query_one("#messages", Vertical)
                container.remove_children()
            except NoMatches:
                pass
            self._show_splash()
            self._add_status("\u2713 Cleared", "success")
            return

        if cmd_lower == "/keys":
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, _format_keys(getattr(self, "_key_map", None)
                                                              or _keys.configured_keys()[0]))
            return

        if cmd_lower in ("/h", "/help"):
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, _format_slash_help())
            return

        # --- Memory commands ---
        if cmd_lower == "/memory":
            status = oc.memory_status()
            text = (
                "**Memory files:**\n```\n" + status + "\n```\n\n"
                "**Commands:**\n"
                "- `/memory` — show status\n"
                "- `/memory add <text>` — add a note to auto memory\n"
                "- `/memory show` — print loaded memory content\n"
            )
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, text)
            return
        if cmd_lower.startswith("/memory add "):
            note = cmd[12:].strip()
            if note:
                result = oc.memory_add(note)
                self._add_status(f"\u2713 {result}", "success")
            else:
                self._add_status("Usage: /memory add <text>", "warning")
            return
        if cmd_lower == "/memory show":
            mem = oc.load_memory()
            if mem:
                msg = AssistantMessageWidget()
                self._add_to_messages(msg)
                self.call_later(msg.update_content, mem)
            else:
                self._add_status("No memory files found.", "")
            return
        if cmd_lower.startswith("/memory search "):
            q = cmd[len("/memory search "):].strip()
            out = oc.recall_tool({"query": q, "scope": "all", "limit": 8}) if q else "Usage: /memory search <query>"
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, f"## Memory search\n\n{out}")
            return
        if cmd_lower.startswith("/memory forget "):
            q = cmd[len("/memory forget "):].strip()
            self._add_status(f"✓ {oc.forget_tool({'query': q, 'scope': 'all'})}" if q else "Usage: /memory forget <id or text>", "success")
            return
        if cmd_lower in ("/memory stats", "/memory status"):
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, "## Memory\n\n```\n" + oc.memory_status() + "\n```")
            return
        if cmd_lower == "/memory backend" or cmd_lower.startswith("/memory backend "):
            parts = cmd.split()
            if len(parts) == 3 and parts[2] in ("auto", "zettel", "flat", "none"):
                oc.set_memory_setting("backend", parts[2])
                self._add_status(f"✓ Memory backend: {parts[2]} (active: {oc.get_memory_backend().name})", "success")
            else:
                self._add_status(f"Memory backend: {oc.get_memory_setting('backend')} (active: {oc.get_memory_backend().name})  — /memory backend auto|zettel|flat|none")
            return
        if cmd_lower == "/memory auto" or cmd_lower.startswith("/memory auto "):
            parts = cmd.split()
            if len(parts) == 3 and parts[2] in ("on", "off"):
                oc.set_memory_setting("recall_auto", parts[2] == "on")
                self._add_status(f"✓ Auto-recall: {parts[2]}", "success")
            else:
                self._add_status(f"Auto-recall: {'on' if oc.get_memory_setting('recall_auto') else 'off'}  — /memory auto on|off")
            return

        if cmd_lower.split()[:2] in (["/memory", "reflect"], ["/memory", "prune"],
                                     ["/memory", "consolidate"], ["/memory", "graph"]):
            # These read (and consolidate asks a model about) the whole memory: off the UI thread.
            self._add_status("Working on memory…", "")

            def _work(command=cmd):
                try:
                    out = oc.memory_subcommand(command)
                except Exception as e:  # shown, not swallowed
                    out = f"error: {e}"
                self.call_from_thread(self._show_markdown, out or "")

            threading.Thread(target=_work, daemon=True).start()
            return

        if cmd_lower == "/init":
            self._add_status("Initializing project...", "")
            prompt = oc.init_project()
            self._add_to_messages(UserMessageWidget(prompt[:80] + "..."))
            self._messages.append({"role": "user", "content": prompt})
            oc.note_user_message("/init: " + prompt)
            self._start_generation()
            return

        if cmd_lower in ("/m", "/model"):
            self.action_pick_model()
            return

        if cmd_lower in ("/p", "/plan"):
            self.action_toggle_plan_mode()
            return

        if cmd_lower in ("/wizard", "/w"):
            if self._is_generating:
                self._add_status("Wizard is unavailable while generating", "warning")
                return

            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, "Starting wizard…")

            payload = {
                "questions": [
                    {
                        "header": "Goal",
                        "multiSelect": False,
                        "question": "What do you want this Python script to do?",
                        "options": [
                            {"label": "ETL / transform data", "description": "Read, clean, join, and write data"},
                            {"label": "Call an API", "description": "Fetch data from HTTP APIs"},
                            {"label": "Automate a workflow", "description": "Run steps, orchestrate files/commands"},
                            {"label": "Other", "description": "Something else"},
                        ],
                        "hide_other": True,
                    },
                    {
                        "header": "I/O",
                        "multiSelect": False,
                        "question": "What are the inputs/outputs?",
                        "options": [
                            {"label": "Files → Files", "description": "e.g., CSV/JSON in, CSV/Parquet out"},
                            {"label": "DB → Files", "description": "Query DB, write files"},
                            {"label": "API → DB", "description": "Fetch API, load to database"},
                            {"label": "Other", "description": "Something else"},
                        ],
                        "hide_other": True,
                    },
                    {
                        "header": "Libs",
                        "multiSelect": True,
                        "question": "Which libraries should we assume?",
                        "options": [
                            {"label": "stdlib only", "description": "No external deps"},
                            {"label": "pandas", "description": "Dataframes + CSV/Parquet"},
                            {"label": "requests", "description": "Simple HTTP client"},
                            {"label": "sqlalchemy", "description": "SQL databases"},
                        ],
                    },
                    {
                        "header": "Runtime",
                        "multiSelect": False,
                        "question": "How will you run it?",
                        "options": [
                            {"label": "Local CLI", "description": "Run with python3 script.py"},
                            {"label": "Scheduled", "description": "Cron / task scheduler"},
                            {"label": "Container", "description": "Docker"},
                            {"label": "Other", "description": "Something else"},
                        ],
                        "hide_other": True,
                    },
                ]
            }

            def _wizard_thread() -> None:
                try:
                    raw = oc.run_tool("ask_user_question", payload)
                except Exception as e:
                    raw = f"error: {type(e).__name__}: {e}"

                def _apply() -> None:
                    if isinstance(raw, str) and raw.strip().lower().startswith("error: cancelled"):
                        self.call_later(msg.update_content, "Wizard cancelled.")
                        return

                    self.call_later(msg.update_content, f"```json\n{raw}\n```")

                    try:
                        answers = json.loads(raw) if isinstance(raw, str) else None
                    except Exception:
                        answers = None

                    if isinstance(answers, dict):
                        prompt = (
                            "Wizard intake results (JSON) are below. "
                            "Use these constraints/preferences to proceed.\n\n"
                            f"```json\n{json.dumps(answers, indent=2)}\n```"
                        )
                        self._add_to_messages(UserMessageWidget(prompt))
                        self._messages.append({"role": "user", "content": oc.harness_expand_input(prompt)})
                        oc.note_user_message(prompt)
                        self._start_generation()

                self.call_from_thread(_apply)

            threading.Thread(target=_wizard_thread, daemon=True).start()
            return

        if cmd_lower in ("/auto", "/auto on", "/auto off"):
            off = cmd_lower == "/auto off" or (cmd_lower == "/auto" and oc.current_mode() == "auto")
            self._switch_mode("approve" if off else "auto")
            return

        if cmd_lower == "/mode" or cmd_lower.startswith("/mode "):
            parts = cmd_lower.split()
            if len(parts) == 1:
                m = oc.current_mode()
                self._add_status(f"Mode: {m.capitalize()} — {oc.MODE_HELP[m]}. "
                                 f"/mode approve · /mode auto · /mode plan · "
                                 f"{_keys.first_label(getattr(self, '_key_map', {}), 'mode')} cycles", "")
                return
            if parts[1] not in oc.MODES:
                self._add_status(f"✗ unknown mode '{parts[1]}': approve, auto or plan", "warning")
                return
            self._switch_mode(parts[1])
            return

        if cmd_lower in ("/bypass", "/by") or cmd_lower.startswith("/bypass "):
            persist = cmd_lower.endswith(" always") or cmd_lower.endswith(" persist")
            oc.set_bypass_safeguards(True)
            if not oc.get_bypass_safeguards():
                # The sandbox profile pins the approval gate on (force_bypass_off).
                self._add_status("✗ Bypass refused — this sandbox profile forces the approval gate on", "warning")
                return
            if persist:
                oc.set_harness_setting("bypass", True)
            self._add_status("✓ Bypass safeguards ON" + (" (default, persisted)" if persist else ""), "success")
            self._refresh_header()
            return

        if cmd_lower in ("/safeguards", "/sg") or cmd_lower.startswith("/safeguards "):
            persist = cmd_lower.endswith(" always") or cmd_lower.endswith(" persist")
            oc.set_bypass_safeguards(False)
            if persist:
                oc.set_harness_setting("bypass", False)
            self._add_status("✓ Safeguards ON" + (" (default, persisted)" if persist else ""), "success")
            self._refresh_header()
            return

        if cmd_lower in ("/undo", "/u"):
            self._add_status(f"✓ {oc.undo_last_checkpoint()}", "success")
            return

        if cmd_lower == "/setup":
            self._add_status("Starting setup…", "")
            self._run_setup_worker()
            return

        if cmd_lower in ("/todos", "/todo"):
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, "## Todos\n\n" + oc.render_todos(oc.get_todos()))
            return

        if cmd_lower == "/autoplan" or cmd_lower.startswith("/autoplan "):
            parts = cmd.split()
            if len(parts) == 2 and parts[1] in ("on", "off"):
                oc.set_harness_setting("auto_plan", parts[1] == "on")
                self._add_status(f"✓ Auto plan-mode: {parts[1]} (applies to new sessions)", "success")
            else:
                self._add_status(f"Auto plan-mode: {'on' if oc.get_harness_setting('auto_plan') else 'off'}  (usage: /autoplan on|off)")
            return

        if cmd_lower == "/orchestrate" or cmd_lower.startswith("/orchestrate "):
            parts = cmd.split()
            if len(parts) == 2 and parts[1] in ("on", "off"):
                oc.set_harness_setting("orchestrator", parts[1] == "on")
                self._system_prompt = self._build_session_system_prompt()
                om = oc.top_level_model_override()
                detail = f"top-level model: {om}" if om else "no 'orchestrator' role mapped — default model"
                self._add_status(f"✓ Orchestrator mode: {parts[1]} ({detail})", "success")
                self._refresh_header()
            else:
                state = "on" if oc.get_harness_setting("orchestrator") else "off"
                self._add_status(f"Orchestrator mode: {state}  (usage: /orchestrate on|off)")
            return

        if cmd_lower in ("/roles", "/role") or cmd_lower.startswith("/role "):
            parts = cmd.split()
            if len(parts) >= 2 and parts[1] == "run" and len(parts) >= 4:
                role_name, task = parts[2], cmd.split(None, 3)[3]
                self._add_status(f"↳ running '{role_name}' sub-agent…")

                def _run_role() -> None:
                    try:
                        out = oc.run_subagent(task, role=role_name, label=role_name)
                    except Exception as e:
                        out = f"error: {e}"
                    msg = AssistantMessageWidget()
                    self.call_from_thread(self._add_to_messages, msg)
                    self.call_from_thread(msg.update_content, out)

                threading.Thread(target=_run_role, daemon=True).start()
                return
            handled, out = oc._role_command(cmd)
            if handled:
                msg = AssistantMessageWidget()
                self._add_to_messages(msg)
                self.call_later(msg.update_content, "```\n" + out + "\n```")
                self._system_prompt = self._build_session_system_prompt()
                return

        if cmd_lower == "/think" or cmd_lower.startswith("/think "):
            cfg = oc.load_wolfgang_config()
            sub = cmd[6:].strip().lower()
            if sub == "show":
                cfg["show_thinking"] = True; oc.save_wolfgang_config(cfg)
                self._add_status("✓ Thinking text: shown in full", "success")
            elif sub == "hide":
                cfg["show_thinking"] = False; oc.save_wolfgang_config(cfg)
                self._add_status("✓ Thinking text: hidden (summary only)", "success")
            elif sub == "on":
                cfg["thinking_enabled"] = True; oc.save_wolfgang_config(cfg)
                self._add_status("✓ Thinking mode: enabled", "success")
            elif sub == "off":
                cfg["thinking_enabled"] = False; oc.save_wolfgang_config(cfg)
                self._add_status("✓ Thinking mode: disabled", "success")
            else:
                en = "on" if cfg.get("thinking_enabled", True) else "off"
                shown = "full" if cfg.get("show_thinking") else "summary"
                self._add_status(f"Thinking: {en} · text: {shown}  (usage: /think on|off|show|hide)")
            return

        if cmd_lower == "/clarify" or cmd_lower.startswith("/clarify "):
            parts = cmd.split()
            if len(parts) == 2 and parts[1] in ("on", "off"):
                oc.set_harness_setting("clarify", parts[1] == "on")
                self._add_status(f"✓ Clarifying questions: {parts[1]} (applies to new sessions)", "success")
            else:
                self._add_status(f"Clarifying questions: {'on' if oc.get_harness_setting('clarify') else 'off'}  (usage: /clarify on|off)")
            return

        if cmd_lower == "/maxsteps" or cmd_lower.startswith("/maxsteps "):
            parts = cmd.split()
            if len(parts) == 2 and parts[1].isdigit():
                oc.set_harness_setting("max_steps", int(parts[1]))
                self._add_status(f"✓ Max steps per turn: {parts[1]}", "success")
            else:
                self._add_status(f"Max steps per turn: {oc.get_harness_setting('max_steps')}  (usage: /maxsteps <N>)")
            return

        if cmd_lower == "/verify" or cmd_lower.startswith("/verify "):
            parts = cmd.split(maxsplit=1)
            sub = parts[1].strip() if len(parts) == 2 else "status"
            if sub == "on":
                oc.set_harness_setting("verify_enabled", True)
                self._add_status(f"✓ Self-verification ON · {oc.resolve_verify_command() or '(none detected)'}", "success")
            elif sub == "off":
                oc.set_harness_setting("verify_enabled", False)
                self._add_status("✓ Self-verification OFF", "success")
            elif sub.startswith("set "):
                oc.set_harness_setting("verify_command", sub[4:].strip())
                self._add_status(f"✓ Verify command: {sub[4:].strip() or '(auto-detect)'}", "success")
            else:
                en = "on" if oc.get_harness_setting("verify_enabled") else "off"
                self._add_status(f"Self-verify: {en} · {oc.resolve_verify_command() or '(none detected)'} · usage: /verify on|off|set <cmd>")
            return

        if cmd_lower in ("/skill", "/skills"):
            msg = AssistantMessageWidget()

            self._add_to_messages(msg)
            self.call_later(msg.update_content, "Use `/skill list`, `/skill enable|disable|mandatory <name>`, `/skill run <name> [task…]`, or `/skill autoload on|off`.")
            return

        if cmd_lower == "/skill autoload" or cmd_lower.startswith("/skill autoload "):
            parts = cmd.split()
            if len(parts) == 3 and parts[2] in ("on", "off"):
                oc.set_harness_setting("skill_autoload", parts[2] == "on")
                self._add_status(f"✓ Skill auto-loading: {parts[2]}", "success")
            else:
                state = "on" if oc.get_harness_setting("skill_autoload") else "off"
                self._add_status(f"Skill auto-loading: {state}  (usage: /skill autoload on|off)")
            return

        if cmd_lower in ("/skill list", "/skills list"):
            skills = oc.list_configured_skills()
            if not skills:
                body = "No skills configured."  # keep it simple
            else:
                lines = ["| name | state | requires | description |", "|---|---|---|---|"]
                for s in skills:
                    name = str(s.get("name") or "")
                    state = str(s.get("state") or "")
                    req = ", ".join(s.get("requires") or [])
                    desc = str(s.get("description") or "").replace("\n", " ")[:120]
                    lines.append(f"| `{name}` | {state} | {req} | {desc} |")
                body = "\n".join(lines)
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, body)
            return

        if (cmd_lower.startswith("/skill enable ") or cmd_lower.startswith("/skill disable ")
                or cmd_lower.startswith("/skill mandatory ")):
            _, action, nm = cmd.split(maxsplit=2)
            state = {"enable": "enabled", "disable": "disabled", "mandatory": "mandatory"}[action.lower()]
            res = oc.set_skill_state(nm.strip(), state)
            self._add_status(f"✓ Skill '{nm.strip()}' → {res}", "success")
            return

        if cmd_lower.startswith("/skill knowledge "):
            nm = cmd[len("/skill knowledge "):].strip()
            sdef = {s.name: s for s in oc._load_skill_defs()}.get(nm)
            if sdef is None or not getattr(sdef, "has_knowledge", False):
                self._add_status(f"Skill '{nm}' has no knowledge/ directory.", "warning")
                return
            oc._indexed_skill_knowledge.pop(nm, None)
            n = oc.ensure_skill_knowledge_indexed(sdef)
            backend = oc._memory_active()
            if backend is None:
                self._add_status("Memory backend not available; cannot index knowledge.", "warning")
                return
            entries = backend.list(f"skill:{nm}", limit=30)
            lines = [f"## Knowledge: {nm} ({n} entries)"] + \
                    [f"- {e['content'].splitlines()[0][:80]}" for e in entries]
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, "\n".join(lines))
            return

        if cmd_lower.startswith("/skill run "):
            # /skill run <name> <task…>: the skill runs as a sub-agent limited to its
            # allowed-tools; /skill run <name> alone shows its instructions.
            rest = cmd[len("/skill run "):].strip().split(None, 1)
            skill_name = rest[0] if rest else ""
            task = rest[1].strip() if len(rest) > 1 else ""
            if not skill_name:
                msg = AssistantMessageWidget()
                self._add_to_messages(msg)
                self.call_later(msg.update_content, "Usage: `/skill run <name> [task…]`")
                return
            if not task:
                msg = AssistantMessageWidget()
                self._add_to_messages(msg)
                try:
                    content = oc.run_tool("skill", {"command": skill_name})
                except Exception as e:
                    content = f"error: {type(e).__name__}: {e}"
                self.call_later(msg.update_content, f"```\n{content}\n```\n\nRun it on a task: "
                                                    f"`/skill run {skill_name} <task…>`")
                return
            self._add_status(f"↳ running skill '{skill_name}' as a sub-agent…")

            def _run_skill() -> None:
                try:
                    out = oc.run_tool("skill", {"command": skill_name, "prompt": task})
                except Exception as e:
                    out = f"error: {type(e).__name__}: {e}"
                msg = AssistantMessageWidget()
                self.call_from_thread(self._add_to_messages, msg)
                self.call_from_thread(msg.update_content, out)

            threading.Thread(target=_run_skill, daemon=True).start()
            return

        if cmd_lower == "/mcp":
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, "Use `/mcp list` to list configured MCP servers.")
            return

        if cmd_lower == "/mcp list":
            servers = oc.list_configured_mcp_servers()
            if not servers:
                body = "No MCP servers configured."
            else:
                lines = ["| name | type | target |", "|---|---|---|"]
                for s in servers:
                    name = str(s.get("name") or "")
                    st = str(s.get("type") or "")
                    target = ""
                    if s.get("url"):
                        target = str(s.get("url"))
                    elif s.get("command"):
                        args = s.get("args")
                        if isinstance(args, list):
                            target = " ".join([str(s.get("command"))] + [str(a) for a in args])
                        else:
                            target = str(s.get("command"))
                    lines.append(f"| `{name}` | {st} | `{target}` |")
                body = "\n".join(lines)
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            self.call_later(msg.update_content, body)
            return

        if cmd_lower == "/mcp tools" or cmd_lower.startswith("/mcp tools "):
            server = ""
            if cmd_lower.startswith("/mcp tools "):
                server = cmd[len("/mcp tools "):].strip()
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            try:
                tools = oc.list_mcp_tools(server_name=server or None)
            except Exception as e:
                tools = []
                self.call_later(msg.update_content, f"error: {type(e).__name__}: {e}")
                return

            if not tools:
                self.call_later(msg.update_content, "No MCP tools found." if not server else f"No MCP tools found for `{server}`.")
                return

            lines = ["| server | tool | description |", "|---|---|---|"]
            for t in tools:
                srv = str(t.get("server") or "")
                name = str(t.get("tool") or "")
                desc = str(t.get("description") or "").replace("\n", " ")
                lines.append(f"| `{srv}` | `{name}` | {desc} |")
            self.call_later(msg.update_content, "\n".join(lines))
            return

        if cmd_lower == "/mcp health":
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            rows = oc.mcp_health()
            if not rows:
                self.call_later(msg.update_content, "No MCP servers configured.")
                return
            lines = ["| server | status |", "|---|---|"] + [f"| `{r['server']}` | {r['status']} |" for r in rows]
            self.call_later(msg.update_content, "\n".join(lines))
            return

        # --- smcp (managed separately from MCP) ---
        if cmd_lower in ("/smcp", "/smcp help"):
            self._add_status("Use: /smcp list | health | tools [server] | add <name> <ws-url> [api_key] [secret_key=…] | rm <name>")
            return
        if cmd_lower in ("/smcp list", "/smcp ls"):
            rows = oc.list_smcp_servers()
            msg = AssistantMessageWidget(); self._add_to_messages(msg)
            if not rows:
                self.call_later(msg.update_content, "No smcp servers configured. Add one with `/smcp add <name> <ws://url>`.")
                return
            lines = ["| name | mode | url | path |", "|---|---|---|---|"] + \
                    [f"| `{s['name']}` | {s['mode']} | {s['url']} | {s['smcp_path']} |" for s in rows]
            self.call_later(msg.update_content, "\n".join(lines))
            return
        if cmd_lower == "/smcp health":
            rows = oc.smcp_health()
            msg = AssistantMessageWidget(); self._add_to_messages(msg)
            if not rows:
                self.call_later(msg.update_content, "No smcp servers configured.")
                return
            lines = ["| server | status |", "|---|---|"] + [f"| `{r['server']}` | {r['status']} |" for r in rows]
            self.call_later(msg.update_content, "\n".join(lines))
            return
        if cmd_lower == "/smcp tools" or cmd_lower.startswith("/smcp tools "):
            srv = cmd[len("/smcp tools"):].strip() or None
            rows = oc.smcp_list_tools(srv)
            msg = AssistantMessageWidget(); self._add_to_messages(msg)
            if not rows:
                self.call_later(msg.update_content, "No smcp tools (server unreachable or none configured).")
                return
            lines = ["| tool | description |", "|---|---|"] + \
                    [f"| `smcp__{t['server']}__{t['tool']}` | {str(t['description'] or '')[:60]} |" for t in rows]
            self.call_later(msg.update_content, "\n".join(lines))
            return
        if cmd_lower.startswith("/smcp add "):
            try:
                nm, url, kw = oc.parse_smcp_add_args(cmd.split()[2:])
            except ValueError:
                self._add_status("Usage: /smcp add <name> <ws://url> [api_key] [secret_key=… mode=…]", "warning")
                return
            self._add_status(f"✓ {oc.smcp_add_server(nm, url, **kw)}", "success")
            return
        if cmd_lower.startswith("/smcp rm ") or cmd_lower.startswith("/smcp remove "):
            nm = cmd.split(maxsplit=2)[2].strip()
            removed = oc.smcp_remove_server(nm)
            self._add_status(f"✓ Removed smcp server '{nm}'" if removed else f"Not found: {nm}",
                             "success" if removed else "warning")
            return

        if cmd_lower.startswith("/mcp resources "):
            server = cmd[len("/mcp resources "):].strip()
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            rows = oc.list_mcp_resources(server)
            if not rows:
                self.call_later(msg.update_content, f"No resources for `{server}` (or unreachable).")
                return
            lines = ["| uri | name | description |", "|---|---|---|"]
            lines += [f"| `{r.get('uri')}` | {r.get('name') or ''} | {str(r.get('description') or '').replace(chr(10),' ')} |" for r in rows]
            self.call_later(msg.update_content, "\n".join(lines))
            return

        if cmd_lower.startswith("/mcp prompts "):
            server = cmd[len("/mcp prompts "):].strip()
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            rows = oc.list_mcp_prompts(server)
            if not rows:
                self.call_later(msg.update_content, f"No prompts for `{server}` (or unreachable).")
                return
            lines = ["| name | description |", "|---|---|"]
            lines += [f"| `{r.get('name')}` | {str(r.get('description') or '').replace(chr(10),' ')} |" for r in rows]
            self.call_later(msg.update_content, "\n".join(lines))
            return

        if cmd_lower == "/tasks":
            msg = AssistantMessageWidget()
            self._add_to_messages(msg)
            try:
                raw = oc.run_tool("task_list", {})
                tasks = json.loads(raw) if isinstance(raw, str) else []
            except Exception as e:
                self.call_later(msg.update_content, f"error: {type(e).__name__}: {e}")
                return

            if not isinstance(tasks, list) or not tasks:
                self.call_later(msg.update_content, "No tasks.")
                return

            lines = ["| id | subject | status | steps |", "|---|---|---|---|"]
            for t in tasks:
                if not isinstance(t, dict):
                    continue
                tid = str(t.get("id") or "")
                subj = str(t.get("subject") or "")
                status = str(t.get("status") or "")
                steps = t.get("steps")
                done = 0
                total = 0
                if isinstance(steps, list):
                    total = len(steps)
                    done = sum(1 for s in steps if isinstance(s, dict) and s.get("done"))
                lines.append(f"| `{tid}` | {subj} | {status} | {done}/{total} |")

            self.call_later(msg.update_content, "\n".join(lines))
            return

        if cmd_lower in ("/r", "/refresh"):
            self._add_status("Refreshing models...", "")
            oc.refresh_models()
            self._add_status("\u2713 Models refreshed", "success")
            return

        if cmd_lower in ("/reauth", "/re"):
            self._add_status("Re-authenticating...", "")
            conn, new_token = oc.soft_reconnect()
            if conn and new_token:
                self._add_status(f"\u2713 Re-authenticated", "success")
            elif conn:
                self._add_status("\u2713 Connected but no session token", "warning")
            else:
                self._add_status("\u2717 Re-authentication failed", "error")
            self._refresh_header()
            return

        if cmd_lower in ("/relogin", "/login"):
            self._add_status("Re-authenticating (clearing cache)...", "")
            conn, new_token = oc.force_reconnect()
            if conn and new_token:
                self._add_status(f"\u2713 Re-authenticated", "success")
            else:
                self._add_status("\u2717 Re-authentication failed", "error")
            self._refresh_header()
            return

        if cmd_lower in ("/api", "/api toggle"):
            new_mode = oc.toggle_api_mode()
            display_mode = oc.get_api_mode_display()
            self._add_status(f"\u2713 Switched to {display_mode}", "success")
            self._refresh_header()
            return

        if cmd_lower == "/api agent":
            oc._api_mode_auto_set = False
            oc.set_api_mode(oc.API_MODE_AGENT)
            self._add_status("\u2713 Switched to AGENT API", "success")
            self._refresh_header()
            return

        if cmd_lower == "/api rest":
            oc._api_mode_auto_set = False
            oc.set_api_mode(oc.API_MODE_REST)
            self._add_status("\u2713 Switched to REST API", "success")
            self._refresh_header()
            return

        if cmd_lower in ("/conns", "/connections", "/conn"):
            self.action_pick_connection()
            return

        if cmd_lower.startswith("/conn ") or cmd_lower.startswith("/c "):
            if cmd_lower.startswith("/conn "):
                conn_name = cmd[6:].strip()
            else:
                conn_name = cmd[3:].strip()
            if conn_name:
                self._switch_connection(conn_name)
            return

        # Plugin-registered slash commands (/secrets, /provider, …).
        try:
            if oc.harness_dispatch_cli_command(
                cmd, oc._CliContext(status=self._add_status, tui_active=True,
                                    refresh_header=self._refresh_header)):
                return
        except Exception:
            pass

        self._add_status(f"Unknown command: {cmd}", "warning")

    # --- Generation (agent loop) ---

    def _start_generation(self) -> None:
        if self._is_generating:
            return
        self._is_generating = True
        self._cancel_flag.clear()
        self._cancel_list[0] = False
        self._stream_text = ""

        self._current_loading = LoadingWidget("Generating")
        self._add_to_messages(self._current_loading)

        self._current_assistant_widget = AssistantMessageWidget()
        self._add_to_messages(self._current_assistant_widget)

        # Run the agent loop in a background thread (required for call_from_thread).
        threading.Thread(target=self._run_agent_loop, daemon=True).start()

    def _approval_key_candidates(self, tool_name: str, tool_args: dict) -> list[str]:
        if tool_name != "bash":
            return []
        cmd = str(tool_args.get("command") or "")
        inv = cmd.strip()
        base = _bash_base_command(inv)
        out: list[str] = []
        if inv:
            out.append(f"invocation:{inv}")
        if base:
            out.append(f"base:{base}")
        return out

    def _requires_approval(self, tool_name: str, tool_args: dict) -> bool:
        # Only gate the dangerous tool for now.
        if tool_name != "bash":
            return False

        for k in self._approval_key_candidates(tool_name, tool_args):
            if k.startswith("base:") and k[5:] in self._session_allow_base:
                return False
            if k.startswith("invocation:") and k[11:] in self._session_allow_invocation:
                return False
        return True

    def _approval_handler(self, tool_name: str, tool_args: dict, permission_keys: list[dict]) -> str:
        """Approval hook invoked by wolfgang.run_tool.

        Runs in the agent loop thread; blocks until the user decides.
        """
        return self._request_approval_from_ui(tool_name, {"permission_keys": permission_keys, **(tool_args or {})})

    def _plan_ui_handler(self, kind: str, payload: dict) -> dict:
        """UI hook used by app.py for plan review / ask_user_question.

        Runs in the agent loop thread; blocks until the user decides.
        """
        if kind == "plan_review":
            plan_raw = str(payload.get("plan") or "")
            question_raw = str(payload.get("question") or "")

            def _maybe_unescape_newlines(s: str) -> str:
                # Some model/tool outputs include literal "\\n" sequences.
                # Only unescape when the string appears to be escaped (no real newlines).
                if "\\n" in s and "\n" not in s:
                    s = s.replace("\\r\\n", "\n").replace("\\n", "\n")
                return s

            plan = _maybe_unescape_newlines(plan_raw).strip()
            question = _maybe_unescape_newlines(question_raw).strip()

            parts: list[str] = []
            if plan:
                parts.append("## Plan\n\n")
                parts.append(plan)

            if question:
                parts.append("\n\n---\n\n## Question\n\n")
                parts.append("> " + "\n> ".join(question.splitlines()))

            full_md = "".join(parts).strip()

            # For long plans, show the full text in chat, and show an excerpt in the overlay.
            is_long = (len(plan) > 1400) or (plan.count("\n") > 35)
            overlay_md = full_md
            if is_long:
                excerpt_lines = plan.splitlines()[:35]
                excerpt = "\n".join(excerpt_lines).rstrip()
                overlay_parts = ["Plan is long — full text shown in chat.\n\n", "## Plan (excerpt)\n\n", excerpt]
                if question:
                    overlay_parts.append("\n\n---\n\n## Question\n\n")
                    overlay_parts.append("> " + "\n> ".join(question.splitlines()))
                overlay_md = "".join(overlay_parts).strip()

                msg = AssistantMessageWidget()
                self.call_from_thread(self._add_to_messages, msg)
                self.call_from_thread(self.call_later, msg.update_content, full_md)

            return self._request_plan_from_ui(overlay_md)

        if kind == "ask_user_question":
            questions = payload.get("questions") or []
            return self._request_questions_from_ui(questions)

        return {"approved": False, "feedback": f"unknown ui request: {kind}"}

    def _request_plan_from_ui(self, markdown: str) -> dict:
        request_id = f"plan:{time.time_ns()}"
        ev = threading.Event()
        with self._approval_lock:
            self._plan_waiting[request_id] = ev

        overlay = PlanOverlay("Review plan", markdown, request_id)
        self.call_from_thread(self._show_overlay, overlay)

        ev.wait()
        with self._approval_lock:
            res = self._plan_result.pop(request_id, {"approved": False, "feedback": ""})
            self._plan_waiting.pop(request_id, None)
        return res

    def _request_questions_from_ui(self, questions: list[dict]) -> dict:
        request_id = f"ask:{time.time_ns()}"
        ev = threading.Event()
        with self._approval_lock:
            self._ask_waiting[request_id] = ev

        panel = QuestionPanel(list(questions or []), request_id)
        self.call_from_thread(self._show_question_panel, panel)

        ev.wait()
        with self._approval_lock:
            res = self._ask_result.pop(request_id, {"answers": {}, "cancelled": False})
            self._ask_waiting.pop(request_id, None)
        return res

    def on_question_panel_answered(self, event: QuestionPanel.Answered) -> None:
        with self._approval_lock:
            self._ask_result[event.request_id] = {
                "answers": dict(event.answers or {}),
                "cancelled": bool(event.cancelled),
            }
            ev = self._ask_waiting.get(event.request_id)
            if ev is not None:
                ev.set()

        # Restore chat input immediately.
        self._restore_chat_input()

        # On cancel, interrupt any in-flight generation.
        if event.cancelled:
            self._cancel_flag.set()
            self._cancel_list[0] = True

    def _show_question_panel(self, panel: Container) -> None:
        try:
            input_box = self.query_one("#input-box", Vertical)
            input_box.remove_children()
            input_box.mount(panel)
        except Exception:
            pass

    def _restore_chat_input(self) -> None:
        try:
            input_box = self.query_one("#input-box", Vertical)
            input_box.remove_children()
            input_box.mount(ChatInput(id="input", language=None, soft_wrap=True, show_line_numbers=False))
            self.query_one("#input", ChatInput).focus()
        except Exception:
            pass

    def on_plan_overlay_decision(self, event: PlanOverlay.Decision) -> None:
        approved = event.decision == "execute_now"
        comment = str(event.comment or "").strip()

        with self._approval_lock:
            self._plan_result[event.request_id] = {
                "approved": bool(approved),
                "comment": comment,
                "decision": str(event.decision or "reject"),
                "feedback": comment if not approved else "",
            }
            ev = self._plan_waiting.get(event.request_id)
            if ev is not None:
                ev.set()

    @staticmethod
    def _approval_dir(tool_args: dict, path: str) -> str:
        """Directory a file approval applies to — from the permission key if
        present, else the parent dir of the target path."""
        for k in (tool_args.get("permission_keys") or []):
            if isinstance(k, dict) and k.get("directory"):
                return str(k["directory"])
        if path:
            return os.path.dirname(os.path.abspath(os.path.expanduser(str(path)))) or "/"
        return os.getcwd()

    def _request_approval_from_ui(self, tool_name: str, tool_args: dict) -> str:
        request_id = f"{tool_name}:{time.time_ns()}"
        ev = threading.Event()
        with self._approval_lock:
            self._approval_waiting[request_id] = ev

        title = f"Approve tool: {tool_name}"
        options = None
        if tool_name == "bash":
            cmd = str(tool_args.get("command") or tool_args.get("cmd") or "").strip()
            if cmd:
                detail = f"**Command**\n\n```\n{cmd}\n```"
                title = f"Approve bash: {cmd[:60]}"
                base = cmd.split()[0] if cmd.split() else cmd
                from wolfgang.core.permissions import base_grant_allowed
                always = (f"Always allow `{base}` (persists)" if base_grant_allowed(cmd)
                          else "Always allow this exact command (persists)")
                options = [
                    ("Allow once", "allow_once"),
                    ("Allow for this session", "allow_session"),
                    (always, "allow_always"),
                    ("Deny", "deny"),
                ]
            else:
                # Never show a blank prompt: if the model used an unexpected arg
                # key, surface the raw args so the user can still decide.
                shown = {k: v for k, v in tool_args.items() if k != "permission_keys"}
                detail = f"**bash** _(no command field — raw args)_\n\n```json\n{json.dumps(shown, indent=2)}\n```"
        elif tool_name in ("read", "write", "edit"):
            path = tool_args.get("path") or tool_args.get("file_path") or ""
            directory = self._approval_dir(tool_args, path)
            if tool_name == "read":
                title = f"Approve read: {directory}"
                detail = f"Allow the agent to **read files** in:\n\n`{directory}`"
                verb = "reading"
            else:
                title = f"Approve {tool_name}: {path}"
                diff = oc.compute_tool_diff(tool_name, tool_args)
                if diff:
                    detail = f"**{tool_name}** `{path}` — proposed changes:\n\n```diff\n{diff}\n```"
                else:
                    detail = f"Allow the agent to **{tool_name} files** in:\n\n`{directory}`"
                verb = "writing to"
            options = [
                ("Allow once", "allow_once"),
                (f"Allow {verb} this folder for this session", "allow_session"),
                (f"Always allow {verb} this folder (persists)", "allow_always"),
                ("Deny", "deny"),
            ]
        elif tool_name == "lakesh_query":
            keys = [k for k in (tool_args.get("permission_keys") or []) if isinstance(k, dict)]
            key = keys[0] if keys else {}
            sql = str(tool_args.get("sql") or tool_args.get("query") or "").strip()
            profile = key.get("profile") or "(default)"
            title = f"Approve SQL on lakesh profile {profile}"
            detail = f"**Profile** `{profile}`\n\n```sql\n{sql}\n```"
            if key.get("reads_files"):
                detail += ("\n\nThis query **reads local files or URLs**. It is approved for this exact "
                           "query only.")
                options = [("Allow this query once", "allow_once"), ("Deny", "deny")]
            else:
                options = [
                    ("Allow once", "allow_once"),
                    (f"Allow queries on `{profile}` for this session", "allow_session"),
                    (f"Always allow queries on `{profile}` (persists)", "allow_always"),
                    ("Deny", "deny"),
                ]
        elif isinstance(tool_args.get("permission_keys"), list):
            detail = f"Allow the agent to run **{tool_name}**?"
        else:
            shown = {k: v for k, v in tool_args.items() if k != "permission_keys"}
            arg_str = ", ".join(f"{k}={v}" for k, v in shown.items())
            detail = f"Allow the agent to run **{tool_name}**" + (f" with {arg_str}?" if arg_str else "?")

        note = oc.approval_note()
        if note:
            detail = f"**{note}**\n\n{detail}"
        overlay = ApprovalOverlay(title, detail, request_id, options=options)
        self.call_from_thread(self._show_overlay, overlay)

        ev.wait()
        with self._approval_lock:
            decision = self._approval_result.pop(request_id, "deny")
            self._approval_waiting.pop(request_id, None)
        return decision

    def on_approval_overlay_decision(self, event: ApprovalOverlay.Decision) -> None:
        with self._approval_lock:
            self._approval_result[event.request_id] = event.decision
            ev = self._approval_waiting.get(event.request_id)
            if ev is not None:
                ev.set()

    def _show_overlay(self, overlay: Container) -> None:
        # Must run on main thread.
        try:
            self.mount(overlay)
        except Exception:
            pass

    def _run_agent_loop(self) -> None:
        """Run the agentic loop in a background thread."""
        t_start = time.monotonic()
        response = None

        def on_stream_delta(text: str) -> None:
            self.call_from_thread(self._update_assistant_text, text)

        _step = 0
        _max_steps = int(oc.get_harness_setting("max_steps") or 0)
        _did_edit = False
        _verify_attempts = 0
        _verify_max = int(oc.get_harness_setting("verify_max_retries") or 0)
        try:
            while not self._cancel_flag.is_set():
                # Client-side step cap (all backends).
                _step += 1
                if _max_steps and _step > _max_steps:
                    self.call_from_thread(
                        self._add_status,
                        f"⚠ Reached step limit ({_max_steps}). Stopping — send a message to continue or raise /maxsteps.",
                    )
                    break
                if self._current_loading:
                    self.call_from_thread(self._current_loading.set_status, "Generating")

                # Proactively keep the request within the model's context window.
                _saved = oc.maybe_compact(self._messages, oc.top_level_model_override())
                if _saved:
                    self.call_from_thread(
                        self._add_status,
                        f"⛬ Compacted earlier history to fit context (saved {_saved:,} chars)", "")

                def _infer():
                    return oc.route_inference(
                        self._messages,
                        oc.system_prompt_with_recall(self._system_prompt, self._messages),
                        stream_callback=on_stream_delta,
                        cancel_flag=self._cancel_list,
                        model=oc.top_level_model_override(),
                    )

                try:
                    response = _infer()
                except Exception as _e:
                    # Reactive recovery: overflow slipped through — compact hard, retry once.
                    if oc.is_context_length_error(_e) and oc.maybe_compact(self._messages, oc.top_level_model_override(), aggressive=True):
                        self.call_from_thread(
                            self._add_status, "⛬ Context exceeded — compacted, retrying", "warning")
                        response = _infer()
                    elif oc.is_context_length_error(_e):
                        self.call_from_thread(
                            self._add_status,
                            "✗ Context window exceeded — set a larger model context_window or reduce input",
                            "error")
                        break
                    else:
                        raise

                if response is None:
                    break

                content_blocks = oc.dedup_interactive_calls(response.get("content", []))
                for block in content_blocks:
                    btype = block.get("type")
                    if btype == "text" and block.get("text"):
                        if not self._stream_text:
                            self.call_from_thread(
                                self._update_assistant_text, block["text"]
                            )
                    elif btype == "thinking":
                        thinking = block.get("thinking", {})
                        txt = (
                            thinking.get("text", "")
                            if isinstance(thinking, dict)
                            else str(thinking)
                        )
                        if txt:
                            self.call_from_thread(self._add_thinking, txt)

                # Pre-execute independent read-only tools concurrently.
                _parallel_cache = {}
                if oc.get_harness_setting("parallel_tools"):
                    _tus = [
                        (b.get("id", ""), b.get("name"), b.get("input", {}))
                        for b in content_blocks
                        if b.get("type") == "tool_use" and b.get("client_side_execute", True)
                    ]
                    _parallel_cache = oc.execute_readonly_parallel(
                        _tus, int(oc.get_harness_setting("max_parallel") or 4)
                    )

                tool_results = []
                for block in content_blocks:
                    if self._cancel_flag.is_set():
                        break
                    btype = block.get("type")
                    if btype == "tool_use":
                        tool_name = block.get("name")
                        tool_args = block.get("input", {})
                        tool_id = block.get("id", "")
                        client_side = block.get("client_side_execute", True)

                        args_preview = list(tool_args.values())
                        preview = str(args_preview[0])[:60] if args_preview else ""
                        if tool_name == "subagent" and tool_args.get("role"):
                            preview = f"[{tool_args['role']}] {str(tool_args.get('prompt', ''))[:50]}"

                        self.call_from_thread(self._add_tool_call, tool_name, preview)
                        if self._current_loading and tool_name:
                            self.call_from_thread(self._current_loading.set_status, f"Running {tool_name}")

                        if not client_side:
                            result = "(executed server-side)"
                            self.call_from_thread(self._add_tool_result, "server-side")
                        else:
                            if tool_id in _parallel_cache:
                                result = _parallel_cache[tool_id]
                            else:
                                result = oc.run_tool(tool_name, tool_args)
                            if tool_name in ("write", "edit") and not result.startswith("error"):
                                _did_edit = True

                            result_lines = result.split("\n")
                            n_lines = len(result_lines)
                            if n_lines > 1:
                                summary = f"{n_lines} lines, {len(result)} chars"
                            else:
                                summary = result_lines[0][:60]
                            self.call_from_thread(self._add_tool_result, summary)

                        if self._current_loading:
                            self.call_from_thread(self._current_loading.set_status, "Generating")

                        tool_results.append({
                            "type": "tool_result",
                            "tool_use_id": tool_id,
                            "name": tool_name,
                            "content": result,
                        })

                self._messages.append({"role": "assistant", "content": content_blocks})

                if not tool_results:
                    # Self-verification & correction (bounded) before ending the turn.
                    if (_did_edit and oc.get_harness_setting("verify_enabled")
                            and _verify_attempts < _verify_max):
                        ok, vcmd, vres = oc.run_verification()
                        if vcmd and not ok:
                            _verify_attempts += 1
                            _did_edit = False
                            self.call_from_thread(
                                self._add_status,
                                f"⚠ Verification failed ({vcmd}) — fixing (attempt {_verify_attempts}/{_verify_max})",
                            )
                            self._messages.append({"role": "user", "content": [{
                                "type": "text",
                                "text": oc.verification_feedback(vcmd, vres),
                            }]})
                            self._stream_text = ""
                            new_widget = AssistantMessageWidget()
                            self.call_from_thread(self._mount_new_assistant_widget, new_widget)
                            continue
                        if vcmd and ok:
                            self.call_from_thread(self._add_status, f"✓ Verification passed ({vcmd})")
                    # If the user queued more prompts while we were generating, continue.
                    try:
                        next_user = self._pending_user_messages.popleft()
                    except IndexError:
                        break

                    self._messages.append({"role": "user", "content": next_user})
                    self._stream_text = ""
                    _step = 0  # fresh user turn — reset the step cap
                    new_widget = AssistantMessageWidget()
                    self.call_from_thread(self._mount_new_assistant_widget, new_widget)
                    continue

                self._messages.append({"role": "user", "content": tool_results})

                self._stream_text = ""
                new_widget = AssistantMessageWidget()
                self.call_from_thread(self._mount_new_assistant_widget, new_widget)

        except Exception as e:
            self.call_from_thread(self._add_status, f"\u2717 {e}", "error")
        finally:
            self._is_generating = False
            self._remove_loading()
            if response:
                elapsed = time.monotonic() - t_start
                usage = response.get("usage", {})
                in_t = usage.get("input_tokens") or usage.get("prompt_tokens", 0)
                out_t = usage.get("output_tokens") or usage.get("completion_tokens", 0)
                parts = []
                if in_t or out_t:
                    parts.append(f"{in_t}\u2192{out_t} tokens")
                parts.append(f"{elapsed:.1f}s")
                self.call_from_thread(self._add_stats, " \u00b7 ".join(parts))

    def _update_assistant_text(self, text: str) -> None:
        if self._current_assistant_widget:
            self._stream_text = text
            self.call_later(self._current_assistant_widget.update_content, text)
            self._scroll_to_bottom()

    def _mount_new_assistant_widget(self, widget: AssistantMessageWidget) -> None:
        self._current_assistant_widget = widget
        self._add_to_messages(widget)

    def _add_thinking(self, text: str) -> None:
        self._add_to_messages(ThinkingMessage(text))

    def _add_tool_call(self, name: str, preview: str) -> None:
        self._add_to_messages(ToolCallMessage(name, preview))

    def _add_tool_result(self, summary: str) -> None:
        self._add_to_messages(ToolResultMessage(summary))

    def _add_stats(self, text: str) -> None:
        self._add_to_messages(StatsMessage(text))

    def _remove_loading(self) -> None:
        if self._current_loading:
            try:
                success = not self._cancel_flag.is_set()
                self.call_from_thread(self._current_loading.stop, success)
                self.call_from_thread(self._current_loading.remove)
            except Exception:
                pass
            self._current_loading = None

    # --- Actions ---

    def action_cycle_mode(self) -> None:
        """Cycle Approve → Auto → Plan → Approve (the mode key, Shift+Tab by default). Bypass is
        never one keypress away: it is turned on only by /bypass or --bypass; the mode key while it
        is on goes back to Approve."""
        if getattr(oc, "get_bypass_safeguards", lambda: False)():
            self._switch_mode("approve")
        elif getattr(self, "_plan_enabled", False):
            self._switch_mode("approve")
        elif oc.get_approval_mode() == "auto":
            self._switch_mode("plan")
        else:
            self._switch_mode("auto")

    def _switch_mode(self, mode: str) -> None:
        """Approve, auto or plan, in the agent and on screen."""
        was_plan = bool(getattr(self, "_plan_enabled", False))
        if mode == "plan":
            oc.set_bypass_safeguards(False)
            if not was_plan:
                oc.run_tool("enter_plan_mode", {"reason": "User entered plan mode"})
            self._plan_enabled = True
        else:
            if was_plan:
                oc.run_tool("exit_plan_mode", {"plan": "", "question_to_clarify_with_user": ""})
            oc.set_mode(mode)
            self._plan_enabled = False
        self._add_status(f"✓ Mode: {mode.capitalize()} ({oc.MODE_HELP[mode]})", "success")
        self._refresh_header()

    def _notice(self, text: str, level: str = "") -> None:
        """A short status line from the harness (auto mode), from any thread."""
        try:
            if threading.current_thread() is threading.main_thread():
                self._add_status(text, level)
            else:
                self.call_from_thread(self._add_status, text, level)
        except Exception:
            pass

    def action_toggle_plan_mode(self) -> None:
        """Toggle plan mode (for /plan command)."""
        if self._plan_enabled:
            oc.run_tool("exit_plan_mode", {"plan": "", "question_to_clarify_with_user": ""})
            self._plan_enabled = False
            self._add_status("✓ Plan mode off", "success")
        else:
            oc.run_tool("enter_plan_mode", {"reason": "User entered plan mode"})
            self._plan_enabled = True
            self._add_status("✓ Plan mode on", "success")
        self._refresh_header()

    def action_copy_selected(self) -> None:
        """Copy selected text (or focused message) to clipboard."""
        widget = self.focused
        text: str = ""

        if widget is None:
            self._add_status("Nothing to copy", "warning")
            return

        selected = getattr(widget, "selected_text", "")
        if isinstance(selected, str) and selected:
            text = selected
        else:
            copy_text = getattr(widget, "copy_text", "")
            if isinstance(copy_text, str) and copy_text:
                text = copy_text
            else:
                w_text = getattr(widget, "text", "")
                if isinstance(w_text, str) and w_text:
                    text = w_text

        if not text:
            self._add_status("Nothing to copy", "warning")
            return

        try:
            # Prefer OSC52-based copy (with native clipboard tools first) so it works
            # reliably in TTY-only environments.
            self._osc52_copy(text)
            self._add_status("✓ Copied", "success")
        except Exception as e:
            self._add_status(f"✗ Copy failed: {e}", "error")

    def on_mouse_up(self, event: MouseUp) -> None:
        """Auto-copy any text selection to clipboard on left mouse button release."""
        if event.button != 1:
            return
        self._copy_selection_to_clipboard(show_toast=True)

    def _copy_selection_to_clipboard(self, show_toast: bool = True) -> None:
        """Query all widgets for selected text and copy to clipboard via /dev/tty OSC 52."""
        selected_texts = []
        for widget in self.query("*"):
            sel = getattr(widget, "text_selection", None)
            if not sel:
                continue
            try:
                result = widget.get_selection(sel)
            except Exception:
                continue
            if not result:
                continue
            text, _ = result
            if text.strip():
                selected_texts.append(text)

        if not selected_texts:
            return

        combined = "\n".join(selected_texts)
        try:
            self._osc52_copy(combined)
            if show_toast:
                preview = "⏎".join(selected_texts).replace("\n", "⏎")
                if len(preview) > 40:
                    preview = preview[:39] + "…"
                self.notify(f'"{preview}" copied to clipboard', severity="information", timeout=2)
        except Exception:
            self.notify("Failed to copy — clipboard not available", severity="warning", timeout=3)

    def _osc52_copy(self, text: str) -> None:
        """Copy text to clipboard. Uses pbcopy/xclip first, falls back to OSC 52."""
        import base64
        # Try native clipboard tool first (works in all terminals including Apple Terminal)
        try:
            if sys.platform == "darwin":
                subprocess.run(["pbcopy"], input=text, text=True, timeout=2, check=True)
                return
            else:
                for cmd in (["xclip", "-selection", "clipboard"],
                            ["xsel", "--clipboard", "--input"],
                            ["wl-copy"]):
                    try:
                        subprocess.run(cmd, input=text, text=True, timeout=2, check=True)
                        return
                    except FileNotFoundError:
                        continue
        except Exception:
            pass
        # Fallback: OSC 52 (works in iTerm2, Warp, kitty, tmux with allow-clipboard)
        encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
        seq = f"\033]52;c;{encoded}\a"
        if os.environ.get("TMUX"):
            seq = f"\033Ptmux;\033{seq}\033\\"
        with open("/dev/tty", "w") as tty:
            tty.write(seq)
            tty.flush()

    def on_mouse_down(self, event: MouseDown) -> None:
        """Right-click pastes clipboard text into the chat input."""
        if event.button != 3:
            return
        text = self._read_clipboard()
        if not text:
            return
        try:
            input_widget = self.query_one("#input", ChatInput)
        except NoMatches:
            return
        input_widget.focus()
        input_widget.insert(text)

    def _read_clipboard(self) -> str:
        """Read text from the system clipboard. Returns empty string on failure."""
        try:
            if sys.platform == "darwin":
                result = subprocess.run(
                    ["pbpaste"], capture_output=True, text=True, timeout=2
                )
                return result.stdout
            else:
                for cmd in (["xclip", "-selection", "clipboard", "-o"],
                            ["xsel", "--clipboard", "--output"]):
                    try:
                        result = subprocess.run(
                            cmd, capture_output=True, text=True, timeout=2
                        )
                        if result.returncode == 0:
                            return result.stdout
                    except FileNotFoundError:
                        continue
        except Exception:
            pass
        return ""

    def _write_clipboard(self, text: str) -> bool:
        """Write text to the system clipboard. Returns True on success."""
        try:
            if sys.platform == "darwin":
                subprocess.run(
                    ["pbcopy"], input=text, text=True, timeout=2, check=True
                )
                return True
            else:
                for cmd in (["xclip", "-selection", "clipboard"],
                            ["xsel", "--clipboard", "--input"]):
                    try:
                        subprocess.run(
                            cmd, input=text, text=True, timeout=2, check=True
                        )
                        return True
                    except FileNotFoundError:
                        continue
        except Exception:
            pass
        return False

    def _set_header_status(self, msg: str, duration: float = 2.0) -> None:
        """Briefly show a status message in the header bar, then restore it."""
        try:
            header = self.query_one("#header-bar", Static)
        except NoMatches:
            return
        original = self._build_header_text()
        header.update(f"{original}  [{msg}]")
        self.set_timer(duration, lambda: header.update(original))

    def action_clear_chat(self) -> None:
        self._messages.clear()
        oc._guardian_session_reset()  # like /clear: the conversation is gone, so is its privacy state
        self._refresh_header()
        try:
            container = self.query_one("#messages", Vertical)
            container.remove_children()
        except NoMatches:
            pass
        self._show_splash()
        self._add_status("\u2713 Cleared", "success")

    def action_pick_model(self) -> None:
        """Open model picker overlay."""
        models = oc.get_available_models()
        custom = oc.get_custom_models()
        current = oc.get_current_model()

        items: list[tuple[str, str]] = []

        for cm in custom:
            name = cm.get("name", "")
            tag = oc.get_model_backend_tag(name) or "[custom]"
            items.append((name, f"{name} {tag}"))

        agent_models = sorted([m for m in models if oc.is_agent_compatible(m)])
        for m in agent_models:
            if m not in [i[0] for i in items]:
                display = oc.get_model_display_name(m)
                label = f"{display} (agent)" if display != m else f"{m} (agent)"
                items.append((m, label))

        for m in sorted(oc.AGENT_COMPATIBLE_MODELS):
            if m != "auto" and m not in [i[0] for i in items]:
                items.append((m, f"{m} (agent)"))

        rest_models = sorted([m for m in models if not oc.is_agent_compatible(m) and m not in oc.REST_UNAVAILABLE_MODELS])
        chat_filter = list(oc.model_chat_filter_keywords())
        for m in rest_models:
            if any(x in m for x in chat_filter) and m not in [i[0] for i in items]:
                display = oc.get_model_display_name(m)
                label = f"{display} (REST)" if display != m else f"{m} (REST)"
                items.append((m, label))

        if not items:
            self._add_status("No models available. Try /r to refresh.", "warning")
            return

        picker = PickerOverlay("Select Model", items, current, kind="model")
        self.mount(picker)

    def action_pick_connection(self) -> None:
        """Open connection picker overlay."""
        if oc.connection_provider() is None:
            self._add_status("No connection provider available", "warning")
            return
        connections, default_name = oc.load_connections()
        _mgr = oc.connection_manager()
        current = (_mgr.current_conn_name if _mgr else None) or default_name

        items: list[tuple[str, str]] = []
        for name, params in connections.items():
            account = params.get("account", "?")
            user = params.get("user", "?")
            label = f"{name} ({user}@{account})"
            if name == default_name:
                label += " [default]"
            items.append((name, label))

        if not items:
            self._add_status("No connections found — configure your connection", "warning")
            return

        picker = PickerOverlay("Select Connection", items, current, kind="connection")
        self.mount(picker)

    def on_picker_overlay_item_selected(self, event: PickerOverlay.ItemSelected) -> None:
        """Handle selection from any picker overlay."""
        if event.kind == "model":
            old_api = oc.get_api_mode()
            oc.set_current_model(event.value)
            display = oc.get_model_display_name(event.value)
            new_api = oc.get_api_mode()
            self._add_status(f"\u2713 Model: {display}", "success")
            if old_api != new_api:
                self._add_status(f"  \u2194 Auto-switched to {oc.get_api_mode_display()}", "success")
        elif event.kind == "connection":
            self._switch_connection(event.value)
        self._refresh_header()

        try:
            self.query_one("#input", ChatInput).focus()
        except NoMatches:
            pass

    def _switch_connection(self, conn_name: str) -> None:
        """Switch the active connection (runs auth in background thread)."""
        _mgr = oc.connection_manager()
        if _mgr:
            _mgr.requested = conn_name
            _mgr.reset()
        oc._wolfgang_config = None

        self._add_status(f"Connecting to {conn_name}...", "")
        self._refresh_header()
        self._run_connection_worker(conn_name)

    @work(thread=True)
    def _run_connection_worker(self, conn_name: str) -> None:
        """Background worker: connect and authenticate."""
        _cp = oc.connection_provider()
        conn, name = _cp.connect() if _cp else (None, None)
        if not conn:
            # Check if this connection uses externalbrowser/OAuth — if so, auto-reauth
            conn_params, resolved = oc.get_connection_params(conn_name)
            auth = (conn_params or {}).get("authenticator", "").upper()
            if auth == "EXTERNALBROWSER":
                self.call_from_thread(self._add_status, "Opening browser for re-authentication...", "")
                conn, session_token = oc.force_reconnect(conn_name)
                if conn:
                    name = conn_name
                    # Token already saved by force_reconnect; go straight to success path
                    self.call_from_thread(self._add_status, f"✓ Connected to {name}", "success")
                    _cp = oc.connection_provider()
                    sf_ctx = _cp.session_context(oc.get_current_model()) if _cp else ""
                    if sf_ctx:
                        self.call_from_thread(self._add_status, sf_ctx, "")

                    if oc.get_effective_api_mode() == oc.API_MODE_AGENT:
                        if session_token:
                            self.call_from_thread(self._add_status, "✓ Agent API ready", "success")
                        else:
                            self.call_from_thread(self._add_status, "⚠ Connected but no session token", "warning")
                    else:
                        token, url, token_type = oc.get_rest_token()
                        if token:
                            self.call_from_thread(self._add_status, f"✓ REST API ready ({token_type})", "success")
                        else:
                            self.call_from_thread(self._add_status, "✗ Could not get REST API token", "error")

                    self.call_from_thread(self._refresh_header)
                else:
                    self.call_from_thread(self._add_status, f"✗ Re-authentication failed for {conn_name}", "error")
                    self.call_from_thread(self._refresh_header)
                return

            _mgr = oc.connection_manager()
            err = _mgr.last_connection_error if _mgr else None
            _cp = oc.connection_provider()
            pat_auths = _cp.pat_auth_types() if _cp and hasattr(_cp, "pat_auth_types") else ()
            if auth in pat_auths and err and "token" in err.lower():
                hint = (_cp.token_expired_hint(conn_name) if _cp and hasattr(_cp, "token_expired_hint")
                        else f"✗ {conn_name}: Token expired")
                self.call_from_thread(self._add_status, hint, "error")
            elif err:
                short = err.split(":")[0].strip() if ":" in err else err
                short = short[:80]
                self.call_from_thread(self._add_status, f"✗ {conn_name}: {short}", "error")
            else:
                self.call_from_thread(self._add_status, f"✗ Failed to connect to {conn_name}", "error")
            self.call_from_thread(self._refresh_header)
            return

        self.call_from_thread(self._add_status, f"✓ Connected to {name}", "success")
        _cp = oc.connection_provider()
        sf_ctx = _cp.session_context(oc.get_current_model()) if _cp else ""
        if sf_ctx:
            self.call_from_thread(self._add_status, sf_ctx, "")

        if oc.get_effective_api_mode() == oc.API_MODE_AGENT:
            _mgr = oc.connection_manager()
            is_pat = bool(_mgr and conn is _mgr.PAT_CONNECTION_SENTINEL)
            if is_pat:
                # PAT auth: session token already cached during connect
                self.call_from_thread(self._add_status, "✓ Agent API ready", "success")
            else:
                session_token = oc.get_connector_session_token(conn)
                if session_token:
                    conn_params, _ = oc.get_connection_params()
                    if conn_params:
                        oc.save_session_token(
                            conn_params.get("account", ""),
                            conn_params.get("user", ""),
                            session_token,
                        )
                    self.call_from_thread(self._add_status, "✓ Agent API ready", "success")
                else:
                    self.call_from_thread(self._add_status, "⚠ Connected but no session token", "warning")
        else:
            token, url, token_type = oc.get_rest_token()
            if token:
                self.call_from_thread(self._add_status, f"✓ REST API ready ({token_type})", "success")
            else:
                self.call_from_thread(self._add_status, "✗ Could not get REST API token", "error")

        self.call_from_thread(self._refresh_header)

    def action_cancel_or_close(self) -> None:
        """Escape: close overlay if open, or cancel generation."""
        try:
            overlay = self.query_one("#overlay")
            overlay.remove()
            try:
                self.query_one("#input", ChatInput).focus()
            except NoMatches:
                pass
            return
        except NoMatches:
            pass

        if self._is_generating:
            self._cancel_flag.set()
            self._cancel_list[0] = True
            self._add_status("Cancelled", "warning")

    def action_quit(self) -> None:
        self.exit()


# ---------------------------------------------------------------------------
# Entry point (called from app.py: `from ui.tui import run_tui`)
# ---------------------------------------------------------------------------

def run_tui():
    """Launch the Wolfgang TUI."""
    # Unlock the secret store (if any config references it) BEFORE the Textual
    # event loop starts — a getpass prompt cannot run under the TUI. After this
    # point prompts are disabled and unresolved references fail soft.
    try:
        from wolfgang.core import secrets as _secrets
        _secrets.unlock_if_referenced([
            oc.WOLFGANG_CONFIG,
            oc.WOLFGANG_HOME / "extensions" / "mcp.json",
            oc.WOLFGANG_HOME / "extensions" / "smcp.json",
        ])
        _secrets.disable_prompts()
    except Exception:
        pass
    # Clear the current line before TUI starts to erase any pixi/shell echo.
    try:
        with open("/dev/tty", "w") as tty:
            # \r = go to line start, \033[2K = erase entire line, then print loading
            tty.write("\r\033[2KLoading...\r\033[2K")
            tty.flush()
    except Exception:
        pass
    oc._tui_active = True
    app = WolfgangApp()
    app.run()
    oc._tui_active = False


if __name__ == "__main__":
    run_tui()
