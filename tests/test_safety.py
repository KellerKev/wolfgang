"""Safety UX: diff preview + checkpoint/undo."""


def test_diff_for_write_new_file(app_mod, tmp_path):
    target = tmp_path / "new.py"
    diff = app_mod.compute_tool_diff("write", {"path": str(target), "content": "a = 1\n"})
    assert diff is not None and "a = 1" in diff and "+a = 1" in diff


def test_diff_for_write_changed_file(app_mod, tmp_path):
    f = tmp_path / "x.py"
    f.write_text("old = 1\n")
    diff = app_mod.compute_tool_diff("write", {"path": str(f), "content": "new = 2\n"})
    assert "-old = 1" in diff and "+new = 2" in diff


def test_diff_none_when_unchanged(app_mod, tmp_path):
    f = tmp_path / "x.py"
    f.write_text("same\n")
    assert app_mod.compute_tool_diff("write", {"path": str(f), "content": "same\n"}) is None


def test_diff_for_edit(app_mod, tmp_path):
    f = tmp_path / "x.py"
    f.write_text("hello world\n")
    diff = app_mod.compute_tool_diff("edit", {"path": str(f), "old": "world", "new": "there"})
    assert "-hello world" in diff and "+hello there" in diff


def test_diff_accepts_agent_param_names(app_mod, tmp_path):
    f = tmp_path / "x.py"
    f.write_text("foo\n")
    diff = app_mod.compute_tool_diff(
        "edit", {"file_path": str(f), "old_string": "foo", "new_string": "bar"}
    )
    assert "-foo" in diff and "+bar" in diff


def test_undo_reverts_edit(app_allow, tmp_path, monkeypatch):
    monkeypatch.setattr(app_allow, "get_harness_setting",
                        lambda k: True if k == "checkpoints" else app_allow.HARNESS_DEFAULTS.get(k))
    f = tmp_path / "x.py"
    f.write_text("original\n")
    app_allow._checkpoint_stack.clear()
    app_allow.run_tool("write", {"path": str(f), "content": "modified\n"})
    assert f.read_text() == "modified\n"
    msg = app_allow.undo_last_checkpoint()
    assert "Reverted" in msg
    assert f.read_text() == "original\n"


def test_undo_removes_created_file(app_allow, tmp_path, monkeypatch):
    monkeypatch.setattr(app_allow, "get_harness_setting",
                        lambda k: True if k == "checkpoints" else app_allow.HARNESS_DEFAULTS.get(k))
    f = tmp_path / "created.py"
    app_allow._checkpoint_stack.clear()
    app_allow.run_tool("write", {"path": str(f), "content": "x = 1\n"})
    assert f.exists()
    app_allow.undo_last_checkpoint()
    assert not f.exists()


def test_undo_empty_stack(app_mod):
    app_mod._checkpoint_stack.clear()
    assert app_mod.undo_last_checkpoint() == "Nothing to undo."
