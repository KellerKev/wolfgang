"""Parallel read-only tool execution."""


def test_parallel_returns_correct_results(app_mod, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)          # inside the project: no approval needed
    (tmp_path / "a.py").write_text("alpha\n")
    (tmp_path / "b.py").write_text("beta\n")
    tus = [
        ("1", "glob", {"pattern": "*.py", "path": str(tmp_path)}),
        ("2", "grep", {"pattern": "beta", "path": str(tmp_path)}),
    ]
    out = app_mod.execute_readonly_parallel(tus, max_parallel=4)
    assert set(out.keys()) == {"1", "2"}
    assert "a.py" in out["1"] and "b.py" in out["1"]
    assert "beta" in out["2"]


def test_parallel_skips_when_single(app_mod, tmp_path):
    tus = [("1", "glob", {"pattern": "*", "path": str(tmp_path)})]
    assert app_mod.execute_readonly_parallel(tus) == {}


def test_parallel_excludes_approval_gated_read(app_mod, tmp_path):
    # read is approval-gated -> excluded from the parallel-safe set even with 2+.
    f1 = tmp_path / "x.txt"; f1.write_text("1\n")
    f2 = tmp_path / "y.txt"; f2.write_text("2\n")
    tus = [("1", "read", {"path": str(f1)}), ("2", "read", {"path": str(f2)})]
    assert app_mod.execute_readonly_parallel(tus) == {}


def test_parallel_safe_set(app_mod):
    assert "read" not in app_mod.PARALLEL_SAFE_TOOLS
    assert {"glob", "grep", "ls"} == app_mod.PARALLEL_SAFE_TOOLS
