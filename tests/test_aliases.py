"""Tool-argument alias normalization (tolerate local-model arg-name variances)."""


def test_write_accepts_contents_and_filepath(app_allow, tmp_path):
    f = tmp_path / "a.txt"
    out = app_allow.run_tool("write", {"file_path": str(f), "contents": "hi\n"})
    assert not out.startswith("error"), out
    assert f.read_text() == "hi\n"


def test_edit_accepts_old_str_new_str(app_allow, tmp_path):
    f = tmp_path / "b.txt"
    f.write_text("foo\n")
    app_allow.run_tool("edit", {"path": str(f), "old_str": "foo", "new_str": "bar"})
    assert f.read_text() == "bar\n"


def test_grep_accepts_regex_and_dir(app_mod, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)          # inside the project: no approval needed
    (tmp_path / "c.txt").write_text("needle here\n")
    out = app_mod.run_tool("grep", {"regex": "needle", "dir": str(tmp_path)})
    assert "needle" in out


def test_bash_accepts_command(app_allow):
    out = app_allow.run_tool("bash", {"command": "echo hey_alias"})
    assert "hey_alias" in out


def test_todo_accepts_items(app_mod):
    out = app_mod.run_tool("todo_write", {"items": [{"content": "x", "status": "pending"}]})
    assert "Todos updated" in out


def test_todo_accepts_single_dict(app_mod):
    out = app_mod.run_tool("todo_write", {"todos": {"content": "solo", "status": "done"}})
    assert "Todos updated" in out
    assert app_mod.get_todos()[0]["content"] == "solo"


def test_subagent_accepts_task_alias(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "route_inference",
                        lambda m, s, **k: {"content": [{"type": "text", "text": "sub-done"}],
                                           "stop_reason": "end_turn"})
    out = app_mod.run_tool("subagent", {"task": "do a thing"})
    assert "sub-done" in out


def test_ask_accepts_single_question_alias(app_mod):
    app_mod.set_plan_ui_handler(lambda kind, p: {"answers": {"Q1": "blue"}})
    try:
        out = app_mod.run_tool("ask_user_question", {"question": "What color?"})
    finally:
        app_mod.set_plan_ui_handler(None)
    assert "blue" in out
