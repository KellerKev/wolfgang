"""Shared pytest fixtures for the wolfgang test suite.

All tests run fully offline — no model API calls, no provider connection.
The config is redirected to a temp dir so the developer's real ~/.wolfgang
is never touched.
"""
import os
import pathlib
import sys
import tempfile

import pytest

# Ensure the repo root is importable (the wolfgang package).
ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# No update check in tests: no network, and no notice from the developer's own ~/.wolfgang.
# tests/test_update.py switches it on where it is the subject.
os.environ["WOLFGANG_NO_UPDATE_CHECK"] = "1"
# Every test run gets its own Wolfgang home, set before any Wolfgang module reads it: modules
# that write there (receipts, logs, keys) must never touch the developer's real ~/.wolfgang.
os.environ["WOLFGANG_HOME"] = tempfile.mkdtemp(prefix="wolfgang-test-home-")
# ...and its own config folder: the secret store's default keyfile lives under it, and the
# developer's real one must never unlock a test's store.
os.environ["XDG_CONFIG_HOME"] = tempfile.mkdtemp(prefix="wolfgang-test-config-")
# ...and its own log: the log path defaults to ~/.wolfgang/wolfgang.log whatever WOLFGANG_HOME is.
os.environ["WOLFGANG_LOG"] = os.path.join(os.environ["WOLFGANG_HOME"], "wolfgang.log")


@pytest.fixture
def app_mod(tmp_path, monkeypatch):
    """Import the app module with config redirected to a temp dir."""
    from wolfgang import app

    monkeypatch.setattr(app, "WOLFGANG_HOME", tmp_path, raising=False)
    monkeypatch.setattr(app, "WOLFGANG_CONFIG", tmp_path / "config.toml", raising=False)
    monkeypatch.setattr(app, "_wolfgang_config", None, raising=False)
    monkeypatch.setattr(app, "_wolfgang_config_raw", None, raising=False)

    # Redirect the todo/task store off the real ~/.wolfgang/tasks.json.
    try:
        from wolfgang.plugins import ctx_tasks
        monkeypatch.setattr(ctx_tasks, "_TASKS_PATH", tmp_path / "tasks.json", raising=False)
    except Exception:
        pass
    return app


@pytest.fixture
def app_allow(app_mod):
    """app module with an approval handler that allows every request once.

    Lets tests exercise gated tools (read/write/edit/bash) without a TUI.
    """
    app_mod.set_approval_handler(lambda *a, **k: "allow_once")
    try:
        yield app_mod
    finally:
        app_mod.set_approval_handler(None)


@pytest.fixture
def bash_gate(app_mod, monkeypatch):
    """Isolated permission gate: a fresh empty in-memory store and a no-op
    persister, so approval-tier tests never read/write the real on-disk
    permissions file or bleed grants across tests."""
    if app_mod.PermissionsStore is None:
        pytest.skip("permissions store unavailable")
    monkeypatch.setattr(app_mod, "_cached_permissions_store",
                        app_mod.PermissionsStore({}), raising=False)
    monkeypatch.setattr(app_mod, "_persist_grant", lambda *a, **k: None)
    try:
        yield app_mod
    finally:
        app_mod.set_approval_handler(None)
