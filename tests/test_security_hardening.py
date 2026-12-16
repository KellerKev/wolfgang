"""Security hardening regressions (path denylist, SSRF guard, bash metachar grants,
MCP/SMCP gating). Offline."""
import pytest


# --- A3: sensitive-path denylist ---------------------------------------------

def test_read_refuses_ssh_key(app_mod, monkeypatch):
    monkeypatch.delenv("WOLFGANG_ALLOW_SENSITIVE_PATHS", raising=False)
    out = app_mod.read_file({"path": "~/.ssh/id_rsa"})
    assert out.startswith("error: refusing to read sensitive path")


def test_write_refuses_aws_credentials(app_mod, monkeypatch):
    monkeypatch.delenv("WOLFGANG_ALLOW_SENSITIVE_PATHS", raising=False)
    out = app_mod.write_file({"path": "~/.aws/credentials", "content": "x"})
    assert out.startswith("error: refusing to write")


def test_write_refuses_private_key_extension(app_mod, tmp_path, monkeypatch):
    monkeypatch.delenv("WOLFGANG_ALLOW_SENSITIVE_PATHS", raising=False)
    out = app_mod.write_file({"path": str(tmp_path / "server.pem"), "content": "x"})
    assert out.startswith("error: refusing to write")


def test_sensitive_override_env(app_mod, tmp_path, monkeypatch):
    monkeypatch.setenv("WOLFGANG_ALLOW_SENSITIVE_PATHS", "1")
    p = tmp_path / "server.pem"
    out = app_mod.write_file({"path": str(p), "content": "hello"})
    assert out.startswith("ok") and p.read_text() == "hello"


def test_normal_path_allowed(app_mod, tmp_path, monkeypatch):
    monkeypatch.delenv("WOLFGANG_ALLOW_SENSITIVE_PATHS", raising=False)
    p = tmp_path / "main.py"
    assert app_mod.write_file({"path": str(p), "content": "print(1)\n"}).startswith("ok")


# --- B1: SSRF guard ----------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",   # cloud metadata (link-local)
    "http://127.0.0.1:8080/",                       # loopback
    "http://localhost/admin",                       # loopback
    "http://10.0.0.5/",                              # private
    "http://192.168.1.1/",                           # private
    "ftp://example.com/x",                           # disallowed scheme
])
def test_ssrf_blocks_internal(app_mod, url):
    assert app_mod._url_fetch_blocked(url) is not None


def test_ssrf_allows_public_ip(app_mod):
    # 8.8.8.8 is a public literal (resolves locally, no network needed).
    assert app_mod._url_fetch_blocked("http://8.8.8.8/") is None


# --- A4: bash metacharacters not covered by a base-command grant -------------

def test_bash_base_grant_does_not_cover_metachars(bash_gate):
    app_mod = bash_gate
    seen = []

    def handler(name, args, keys):
        seen.append(args.get("cmd"))
        return "allow_session_base"

    app_mod.set_approval_handler(handler)
    try:
        # Plain base command: approved and the base grant is cached.
        assert app_mod.run_tool("bash", {"cmd": "echo hi"}).strip().endswith("[exit: 0]")
        seen.clear()
        # Another plain `echo` is covered by the cached base grant (no re-prompt).
        app_mod.run_tool("bash", {"cmd": "echo bye"})
        assert seen == []
        # A metacharacter command is NOT covered — it must re-prompt.
        seen.clear()
        app_mod.run_tool("bash", {"cmd": "echo hi; whoami"})
        assert seen, "metachar command should have triggered a fresh approval"
    finally:
        app_mod.set_approval_handler(None)


# --- A2: MCP/SMCP tools are permission-gated ---------------------------------

def test_mcp_tool_denied_without_approval(app_mod):
    app_mod.set_approval_handler(None)
    out = app_mod.run_tool("mcp__server__tool", {})
    assert out == "error: user denied"


def test_mcp_tool_blocked_in_plan_mode(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "_plan_mode_active", True, raising=False)
    app_mod.set_approval_handler(lambda *a, **k: "allow_once")
    try:
        out = app_mod.run_tool("smcp__server__tool", {})
        assert "blocked in plan mode" in out
    finally:
        app_mod.set_approval_handler(None)
        monkeypatch.setattr(app_mod, "_plan_mode_active", False, raising=False)
