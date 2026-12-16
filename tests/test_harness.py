"""Harness config + structured bash."""


def test_harness_defaults(app_mod):
    h = app_mod.get_harness_config()
    assert h["max_steps"] == 25
    assert h["verify_enabled"] is False


def test_harness_setting_persists(app_mod):
    app_mod.set_harness_setting("max_steps", 7)
    app_mod._wolfgang_config = None  # force reload from disk
    assert app_mod.get_harness_setting("max_steps") == 7
    # Other defaults still present.
    assert app_mod.get_harness_config()["retry_attempts"] == 3


def test_structured_bash_success(app_mod):
    res = app_mod.run_bash_structured("echo hello", timeout=10)
    assert res["exit_code"] == 0
    assert "hello" in res["stdout"]
    assert res["timed_out"] is False


def test_structured_bash_nonzero_and_stderr(app_mod):
    res = app_mod.run_bash_structured("echo oops 1>&2; exit 3", timeout=10)
    assert res["exit_code"] == 3
    assert "oops" in res["stderr"]


def test_bash_tool_formats_exit_trailer(app_allow):
    out = app_allow.run_tool("bash", {"cmd": "echo hi; exit 2"})
    assert "[exit: 2]" in out
    assert "hi" in out


def test_format_bash_result_labels_stderr(app_mod):
    s = app_mod.format_bash_result(
        {"exit_code": 1, "stdout": "out", "stderr": "err", "signal": None, "timed_out": False}
    )
    assert "out" in s and "[stderr]" in s and "err" in s and "[exit: 1]" in s
