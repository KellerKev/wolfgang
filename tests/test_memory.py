"""wolfgang/engine/memory.py three-tier memory."""
from wolfgang.engine import memory


def test_load_combines_tiers(tmp_path, monkeypatch):
    (tmp_path / "MEMORY.md").write_text("user pref")
    (tmp_path / "memory").mkdir()
    (tmp_path / "memory" / "MEMORY.md").write_text("- learned thing")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "WOLFGANG.md").write_text("project rule")
    out = memory.load_memory(tmp_path, cwd=proj)
    assert "user pref" in out and "learned thing" in out and "project rule" in out


def test_memory_add_appends(tmp_path):
    memory.memory_add(tmp_path, "first")
    memory.memory_add(tmp_path, "second")
    text = (tmp_path / "memory" / "MEMORY.md").read_text()
    assert "- first" in text and "- second" in text


def test_app_wrapper_uses_home(app_mod, tmp_path):
    app_mod.WOLFGANG_HOME = tmp_path
    (tmp_path / "MEMORY.md").write_text("via wrapper")
    assert "via wrapper" in app_mod.load_memory()


def test_init_project_prompt(tmp_path):
    out = memory.init_project(cwd=tmp_path)
    assert "WOLFGANG.md" in out
