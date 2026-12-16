"""Self-verification helpers (detect / resolve / run)."""
import os


def test_detect_pixi_test(app_mod, tmp_path):
    (tmp_path / "pixi.toml").write_text("[tasks]\ntest = \"pytest -q\"\n")
    assert app_mod.detect_verify_command(str(tmp_path)) == "pixi run test"


def test_detect_npm_test(app_mod, tmp_path):
    (tmp_path / "package.json").write_text('{"scripts": {"test": "jest"}}')
    assert app_mod.detect_verify_command(str(tmp_path)) == "npm test"


def test_detect_pytest_via_tests_dir(app_mod, tmp_path):
    (tmp_path / "tests").mkdir()
    assert app_mod.detect_verify_command(str(tmp_path)) == "pytest -q"


def test_detect_none(app_mod, tmp_path):
    assert app_mod.detect_verify_command(str(tmp_path)) == ""


def test_resolve_prefers_explicit_command(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "get_harness_setting",
                        lambda k: "make check" if k == "verify_command" else None)
    assert app_mod.resolve_verify_command() == "make check"


def test_run_verification_ok(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "resolve_verify_command", lambda: "true")
    monkeypatch.setattr(app_mod, "get_harness_setting", lambda k: 60 if k == "verify_timeout" else None)
    ok, cmd, res = app_mod.run_verification()
    assert ok is True and cmd == "true" and res["exit_code"] == 0


def test_run_verification_fail(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "resolve_verify_command", lambda: "exit 1")
    monkeypatch.setattr(app_mod, "get_harness_setting", lambda k: 60 if k == "verify_timeout" else None)
    ok, cmd, res = app_mod.run_verification()
    assert ok is False and res["exit_code"] == 1


def test_run_verification_none(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "resolve_verify_command", lambda: "")
    ok, cmd, res = app_mod.run_verification()
    assert ok is True and cmd == "" and res is None
