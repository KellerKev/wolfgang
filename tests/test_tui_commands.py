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


def test_ctrl_p_cycles_modes_in_the_terminal_ui(app_mod, tmp_path, monkeypatch):
    from wolfgang.ui import tui

    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    app_mod.set_mode("approve")

    async def run():
        ui = tui.WolfgangApp()
        seen = []
        async with ui.run_test(size=(140, 40)) as pilot:
            await pilot.pause(0.3)
            for _ in range(3):
                await pilot.press("ctrl+p")
                await pilot.pause(0.1)
                seen.append((app_mod.current_mode(), ui._build_header_text()))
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
