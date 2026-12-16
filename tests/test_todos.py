"""Todo list tool (cross-backend)."""


def test_todo_write_and_read(app_mod):
    out = app_mod.run_tool("todo_write", {"todos": [
        {"content": "scan code", "status": "done"},
        {"content": "write fix", "status": "in_progress"},
        {"content": "run tests", "status": "pending"},
    ]})
    assert "Todos updated" in out
    todos = app_mod.get_todos()
    assert [t["content"] for t in todos] == ["scan code", "write fix", "run tests"]
    assert [t["status"] for t in todos] == ["done", "in_progress", "pending"]


def test_todo_write_replaces_list(app_mod):
    app_mod.run_tool("todo_write", {"todos": [{"content": "a", "status": "pending"}]})
    app_mod.run_tool("todo_write", {"todos": [{"content": "b", "status": "done"}]})
    todos = app_mod.get_todos()
    assert [t["content"] for t in todos] == ["b"]


def test_todo_write_normalizes_status(app_mod):
    app_mod.run_tool("todo_write", {"todos": [
        {"content": "x", "status": "completed"},
        {"content": "y", "status": "bogus"},
    ]})
    todos = app_mod.get_todos()
    assert todos[0]["status"] == "done"      # completed -> done
    assert todos[1]["status"] == "pending"   # unknown -> pending


def test_todo_write_rejects_invalid_type(app_mod):
    # A string/dict is tolerated (coerced), but a number is not.
    assert app_mod.run_tool("todo_write", {"todos": 123}).startswith("error")


def test_todo_write_exposed_to_local_models(app_mod):
    rest = {t["tool_spec"]["name"] for t in app_mod.make_tool_schema()}
    openai = {t["function"]["name"] for t in app_mod.build_openai_schema(app_mod.REGISTRY)}
    assert "todo_write" in rest
    assert "todo_write" in openai


def test_render_todos(app_mod):
    s = app_mod.render_todos([
        {"content": "done one", "status": "done"},
        {"content": "doing", "status": "in_progress"},
        {"content": "todo", "status": "pending"},
    ])
    assert "✔ done one" in s and "▶ doing" in s and "☐ todo" in s
