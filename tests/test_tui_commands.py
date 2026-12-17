"""The terminal UI, run headless: slash commands that used to be listed in its help without a
handler now show their result."""
import asyncio

import pytest

textual = pytest.importorskip("textual")


def test_memory_subcommands_show_their_result_in_the_terminal_ui(app_mod, tmp_path, monkeypatch):
    from wolfgang.ui import tui

    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    monkeypatch.setattr(app_mod, "graph_tool", lambda args: "digraph memory { a -> b }")
    monkeypatch.setattr(app_mod, "reflect_tool", lambda args: f"reflection on {args['topic']}")
    monkeypatch.setattr(app_mod, "prune_tool", lambda args: (_ for _ in ()).throw(RuntimeError("store is locked")))

    async def run():
        ui = tui.WolfgangApp()
        async with ui.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.3)
            before = len(ui.query(tui.AssistantMessageWidget))
            ui._handle_slash_command("/memory graph")
            ui._handle_slash_command("/memory reflect the release")
            ui._handle_slash_command("/memory prune")
            for _ in range(50):
                await pilot.pause(0.1)
                widgets = list(ui.query(tui.AssistantMessageWidget))[before:]
                if len(widgets) >= 3 and all(w.current_text for w in widgets):
                    break
            return sorted(w.current_text for w in list(ui.query(tui.AssistantMessageWidget))[before:])

    texts = asyncio.run(run())
    assert texts == ["digraph memory { a -> b }", "error: store is locked", "reflection on the release"]


def test_shift_tab_cycles_modes_in_the_terminal_ui(app_mod, tmp_path, monkeypatch):
    from wolfgang.ui import tui

    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    app_mod.set_mode("approve")

    async def run():
        ui = tui.WolfgangApp()
        seen = []
        async with ui.run_test(size=(140, 40)) as pilot:
            await pilot.pause(0.3)
            for key in ("shift+tab", "ctrl+p", "shift+tab"):
                await pilot.press(key)
                await pilot.pause(0.1)
                # What the header widget shows, not only the text it was given: "[AUTO]" must not
                # be read as markup and dropped.
                seen.append((app_mod.current_mode(), str(ui.query_one("#header-bar").render())))
            app_mod.notice("auto ✓ bash pytest -q — runs the tests")
            await pilot.pause(0.2)
        return seen

    try:
        seen = asyncio.run(run())
    finally:
        app_mod.set_mode("approve")
    assert [m for m, _ in seen] == ["auto", "plan", "approve"]
    assert "[AUTO]" in seen[0][1] and "[PLAN MODE]" in seen[1][1]
    assert "[AUTO]" not in seen[2][1] and "[PLAN MODE]" not in seen[2][1]


def test_keys_table_in_the_config_rebinds_the_terminal_ui(app_mod, tmp_path, monkeypatch):
    """[keys] mode = "f2": F2 cycles the mode, Shift+Tab no longer does, the footer and /keys say F2;
    a key the editor keeps and a typo are reported."""
    from wolfgang.ui import tui

    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    monkeypatch.setenv("TERM_PROGRAM", "vscode")
    (tmp_path / "config.toml").write_text(
        '[keys]\nmode = "f2"\nmodel = "ctrl+p"\ncopy = ""\nclear = "ctl+l"\n')
    app_mod.set_mode("approve")

    async def run():
        ui = tui.WolfgangApp()
        async with ui.run_test(size=(160, 40)) as pilot:
            await pilot.pause(0.3)
            await pilot.press("shift+tab")
            await pilot.pause(0.1)
            after_shift_tab = app_mod.current_mode()
            await pilot.press("f2")
            await pilot.pause(0.1)
            after_f2 = app_mod.current_mode()
            footer = ui._build_footer_text()
            statuses = " ".join(str(w.render()) for w in ui.query(tui.StatusMessage))
            ui._handle_slash_command("/keys")
            await pilot.pause(0.3)
            keys_text = list(ui.query(tui.AssistantMessageWidget))[-1].current_text
            return after_shift_tab, after_f2, footer, statuses, keys_text, ui._key_map

    try:
        after_shift_tab, after_f2, footer, statuses, keys_text, key_map = asyncio.run(run())
    finally:
        app_mod.set_mode("approve")
    assert after_shift_tab == "approve" and after_f2 == "auto"
    assert footer.startswith(" F2 mode · Ctrl+P model")
    assert key_map["copy"] == "" and key_map["clear"] == "ctrl+l"
    assert "`mode` — F2" in keys_text and "`copy` — no key" in keys_text
    assert "model: Ctrl+P is kept by this editor" in statuses
    assert "'ctl+l' is not a key" in statuses


def test_brackets_in_messages_and_tool_lines_are_shown_as_typed(app_mod, tmp_path, monkeypatch):
    from wolfgang.ui import tui

    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))

    async def run():
        ui = tui.WolfgangApp()
        async with ui.run_test(size=(140, 40)) as pilot:
            await pilot.pause(0.3)
            ui._add_tool_call("grep", "pattern=[a-z]+ [/x]")
            ui._add_tool_result("[bold]3 matches[/bold]")
            ui._add_to_messages(tui.UserMessageWidget("why does [red]this[/] fail?"))
            await pilot.pause(0.2)
            return [str(w.render()) for w in ui.query("ToolCallMessage, ToolResultMessage, UserMessageWidget")]

    shown = " | ".join(asyncio.run(run()))
    assert "pattern=[a-z]+ [/x]" in shown
    assert "[bold]3 matches[/bold]" in shown
    assert "why does [red]this[/] fail?" in shown
