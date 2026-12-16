"""wolfgang/update.py: the daily check, the notice, install methods, and the two checks before an
install (the SHA-256 the index lists, and PyPI's signed provenance naming Wolfgang's own publish
workflow). The provenance test uses a real provenance recorded from PyPI and verifies it offline."""

import json
import sys
import time
import urllib.error
from pathlib import Path

import pytest

from wolfgang import update

DATA = Path(__file__).resolve().parent / "data" / "update"


@pytest.fixture
def upd(tmp_path, monkeypatch):
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    monkeypatch.delenv("WOLFGANG_NO_UPDATE_CHECK", raising=False)
    monkeypatch.delenv("WOLFGANG_SANDBOX", raising=False)
    monkeypatch.delenv("WOLFGANG_UPDATE_INDEX", raising=False)
    monkeypatch.delenv("WOLFGANG_UPDATE_UNVERIFIED", raising=False)
    monkeypatch.setattr(update, "__version__", "0.1.0")
    return update


def _wheel(ver, yanked=False, sha="a" * 64):
    return {"packagetype": "bdist_wheel", "filename": f"wolfgang_agent-{ver}-py3-none-any.whl",
            "url": f"https://files.example/wolfgang_agent-{ver}-py3-none-any.whl",
            "digests": {"sha256": sha}, "yanked": yanked}


def _index(monkeypatch, releases, calls=None):
    def fake(url, accept="application/json"):
        if calls is not None:
            calls.append(url)
        if url.endswith(f"/pypi/{update.PROJECT}/json"):
            return {"releases": releases}
        raise AssertionError(url)
    monkeypatch.setattr(update, "_get_json", fake)


# --- versions and the release list ---------------------------------------------------------------

def test_versions(upd):
    assert upd.is_newer("0.1.1") and upd.is_newer("0.2.0") and not upd.is_newer("0.1.0")
    assert not upd.is_newer(None) and not upd.is_newer("garbage")
    assert upd.is_patch_of("0.1.4") and not upd.is_patch_of("0.2.0")
    assert not upd.is_patch_of("0.1.1rc1") and not upd.is_patch_of("0.1.0")


def test_latest_release_skips_yanked_prerelease_and_sdist_only(upd, monkeypatch):
    _index(monkeypatch, {
        "0.1.0": [_wheel("0.1.0")],
        "0.1.2": [_wheel("0.1.2")],
        "0.1.3": [_wheel("0.1.3", yanked=True)],
        "0.2.0rc1": [_wheel("0.2.0rc1")],
        "0.1.9": [{"packagetype": "sdist", "filename": "wolfgang_agent-0.1.9.tar.gz",
                   "url": "x", "digests": {"sha256": "b" * 64}}],
    })
    assert upd.latest_release().version == "0.1.2"
    assert upd.latest_release(include_pre=True).version == "0.2.0rc1"


# --- the daily check and the notice ----------------------------------------------------------------

def test_check_asks_once_a_day(upd, monkeypatch):
    calls = []
    _index(monkeypatch, {"0.1.1": [_wheel("0.1.1")]}, calls)
    assert upd.check()["latest"] == "0.1.1"
    upd.check()
    assert len(calls) == 1
    state = json.loads((Path(upd._home()) / "update-check.json").read_text())
    state["checked_at"] = time.time() - upd.CHECK_EVERY - 1
    (Path(upd._home()) / "update-check.json").write_text(json.dumps(state))
    upd.check()
    assert len(calls) == 2


def test_check_keeps_the_last_answer_when_offline(upd, monkeypatch):
    _index(monkeypatch, {"0.1.1": [_wheel("0.1.1")]})
    upd.check()

    def offline(url, accept=None):
        raise urllib.error.URLError("no network")
    monkeypatch.setattr(upd, "_get_json", offline)
    state = upd.check(force=True)
    assert state["latest"] == "0.1.1" and "no network" in state["error"]


def test_notice(upd, monkeypatch):
    monkeypatch.setattr(upd, "install_method", lambda: ("uv-tool", "/x"))
    assert upd.notice() is None
    upd._write_cache({"checked_at": time.time(), "latest": "0.1.1"})
    assert upd.notice() == ("Wolfgang 0.1.1 is available (you have 0.1.0). "
                            "To update, quit and run: wolfgang update")
    monkeypatch.setattr(upd, "install_method", lambda: ("conda", "/x"))
    assert upd.notice().endswith("pixi global update wolfgang-agent")
    upd._write_cache({"checked_at": time.time(), "latest": "0.1.0"})
    assert upd.notice() is None


@pytest.mark.parametrize("how", ["env", "config", "sandbox"])
def test_no_check_and_no_notice_when_switched_off(upd, monkeypatch, how):
    upd._write_cache({"checked_at": time.time(), "latest": "9.9.9"})
    if how == "env":
        monkeypatch.setenv("WOLFGANG_NO_UPDATE_CHECK", "1")
    elif how == "config":
        (Path(upd._home()) / "config.toml").write_text("[update]\ncheck = false\n")
    else:
        monkeypatch.setenv("WOLFGANG_SANDBOX", "dev")
    assert not upd.check_enabled()
    assert upd.notice() is None
    assert upd.refresh_in_background() is None


def test_settings(upd):
    assert upd.settings() == {"check": True, "auto": "off"}
    (Path(upd._home()) / "config.toml").write_text('[update]\nauto = "patch"\n')
    assert upd.settings()["auto"] == "patch"
    (Path(upd._home()) / "config.toml").write_text('[update]\nauto = "everything"\n')
    assert upd.settings()["auto"] == "off"


# --- how Wolfgang was installed ----------------------------------------------------------------------

def test_this_checkout_is_a_source_install(upd):
    assert upd.install_method()[0] == "source"
    with pytest.raises(upd.UpdateError, match="git pull"):
        upd.install_command(Path("w.whl"))


def test_install_commands(upd, monkeypatch):
    monkeypatch.setattr(upd.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(upd, "install_method", lambda: ("uv-tool", "/t"))
    cmd = upd.install_command(Path("/tmp/w.whl"))
    assert cmd[:4] == ["/bin/uv", "tool", "install", "--force"] and cmd[-1] == "/tmp/w.whl"
    monkeypatch.setattr(upd, "install_method", lambda: ("pipx", "/t"))
    assert upd.install_command(Path("/tmp/w.whl")) == ["/bin/pipx", "install", "--force", "/tmp/w.whl"]
    monkeypatch.setattr(upd, "install_method", lambda: ("venv", "/t"))
    assert upd.install_command(Path("/tmp/w.whl"))[-1] == "/tmp/w.whl"
    for kind, text in (("conda", "pixi global update"), ("system", "uv tool install")):
        monkeypatch.setattr(upd, "install_method", lambda k=kind: (k, "/t"))
        with pytest.raises(upd.UpdateError, match=text):
            upd.install_command(Path("/tmp/w.whl"))


# --- provenance (real, recorded from PyPI, verified offline) ------------------------------------------

def _recorded():
    pytest.importorskip("pypi_attestations")
    return json.loads((DATA / "provenance-pypi-attestations-0.0.32.json").read_text())


def _verify(fx, **kw):
    try:
        return update.verify_provenance(fx["provenance"], fx["filename"], fx["sha256"], offline=True, **kw)
    except update.UpdateError as e:
        if "trust" in str(e).lower() and "TUF" in str(e):
            pytest.skip(f"no Sigstore trust root offline: {e}")
        raise


def test_real_provenance_verifies_for_its_own_publisher():
    fx = _recorded()
    info = _verify(fx, publisher={"kind": "GitHub", "repository": "pypi/pypi-attestations",
                                  "workflow": "release.yml"})
    assert info["repository"] == "pypi/pypi-attestations" and info["log_indexes"]


def test_real_provenance_is_refused_for_wolfgang():
    """The same, perfectly valid provenance names another repository: not Wolfgang's build."""
    fx = _recorded()
    with pytest.raises(update.UpdateError, match="was not published by KellerKev/wolfgang"):
        _verify(fx)


def test_provenance_refused_when_the_file_differs():
    fx = _recorded()
    fx["sha256"] = "0" * 64
    with pytest.raises(update.UpdateError, match="does not verify"):
        _verify(fx, publisher={"kind": "GitHub", "repository": "pypi/pypi-attestations",
                               "workflow": "release.yml"})


def test_provenance_refused_for_another_workflow_of_the_same_repository():
    fx = _recorded()
    with pytest.raises(update.UpdateError, match="was not published by"):
        _verify(fx, publisher={"kind": "GitHub", "repository": "pypi/pypi-attestations",
                               "workflow": "other.yml"})


# --- download and install ---------------------------------------------------------------------------

REL = update.Release("0.1.1", "wolfgang_agent-0.1.1-py3-none-any.whl", "https://files.example/w.whl", "c" * 64)


def test_sha_mismatch_is_refused(upd, monkeypatch, tmp_path):
    monkeypatch.setattr(upd, "_download", lambda url, dest: "d" * 64)
    with pytest.raises(upd.UpdateError, match="does not have the SHA-256"):
        upd.fetch_verified(REL, tmp_path, say=lambda *_: None)


def test_missing_provenance_is_refused(upd, monkeypatch, tmp_path):
    monkeypatch.setattr(upd, "_download", lambda url, dest: "c" * 64)

    def no_prov(url, accept=None):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
    monkeypatch.setattr(upd, "_get_json", no_prov)
    with pytest.raises(upd.UpdateError, match="no provenance"):
        upd.fetch_verified(REL, tmp_path, say=lambda *_: None)


def test_unverified_only_with_a_test_index(upd, monkeypatch, tmp_path):
    monkeypatch.setattr(upd, "_download", lambda url, dest: "c" * 64)
    monkeypatch.setenv("WOLFGANG_UPDATE_UNVERIFIED", "1")
    asked = []
    monkeypatch.setattr(upd, "provenance", lambda rel: asked.append(rel) or {})
    with pytest.raises(upd.UpdateError):          # PyPI: the switch is ignored
        upd.fetch_verified(REL, tmp_path, say=lambda *_: None)
    assert asked
    monkeypatch.setenv("WOLFGANG_UPDATE_INDEX", "http://127.0.0.1:9999")
    said = []
    assert upd.fetch_verified(REL, tmp_path, say=said.append).name == REL.filename
    assert any("NOT checked" in s for s in said)


def test_install_runs_the_command_on_the_verified_file(upd, monkeypatch, tmp_path):
    monkeypatch.setattr(upd, "install_method", lambda: ("venv", "/t"))
    # the command itself is install_command's (tested per method); here: it is run on the file
    monkeypatch.setattr(upd, "install_command", lambda wheel: ["installer", str(wheel)])
    seen = {}
    monkeypatch.setattr(upd, "fetch_verified", lambda rel, d, say: (d / rel.filename))
    monkeypatch.setattr(upd.subprocess, "call", lambda cmd: seen.setdefault("cmd", cmd) and 0)
    assert upd.install(REL, say=lambda *_: None) == 0
    assert seen["cmd"][-1].endswith(REL.filename)
    assert upd._read_cache()["installed"] == "0.1.1"


def test_an_environment_without_pip_or_uv_says_so(upd, monkeypatch, tmp_path):
    import sys
    monkeypatch.setattr(upd, "install_method", lambda: ("venv", "/t"))
    monkeypatch.setattr(upd.shutil, "which", lambda name: None)
    monkeypatch.setitem(sys.modules, "pip", None)          # `import pip` fails
    with pytest.raises(upd.UpdateError, match="neither pip nor uv"):
        upd.install_command(tmp_path / "w.whl")


def test_update_check_flag(upd, monkeypatch, capsys):
    _index(monkeypatch, {"0.1.1": [_wheel("0.1.1")]})
    assert upd.main(["--check"]) == 0
    assert "Wolfgang 0.1.1 is available" in capsys.readouterr().out


def test_update_in_a_source_checkout_says_git_pull(upd, monkeypatch, capsys):
    _index(monkeypatch, {"0.1.1": [_wheel("0.1.1")]})
    assert upd.main(["--yes"]) == 1
    assert "git pull" in capsys.readouterr().out


def test_update_refuses_inside_a_sandbox(upd, monkeypatch, capsys):
    monkeypatch.setenv("WOLFGANG_SANDBOX", "dev")
    assert upd.main([]) == 0
    assert "on the host" in capsys.readouterr().out


# --- automatic patch releases --------------------------------------------------------------------------

@pytest.mark.parametrize("latest,expected", [("0.1.1", True), ("0.2.0", False), ("0.1.1rc1", False)])
def test_auto_installs_patch_releases_only(upd, monkeypatch, latest, expected):
    (Path(upd._home()) / "config.toml").write_text('[update]\nauto = "patch"\n')
    upd._write_cache({"checked_at": time.time(), "latest": latest})
    monkeypatch.setattr(upd, "install_method", lambda: ("uv-tool", "/t"))
    monkeypatch.setattr(upd, "latest_release",
                        lambda **k: update.Release(latest, f"w-{latest}.whl", "u", "c" * 64))
    done = []
    monkeypatch.setattr(upd, "install", lambda rel, say=print: done.append(rel.version) or 0)
    monkeypatch.setattr(upd.os, "execv", lambda *a: done.append("execv"))
    upd.auto_update_at_start(["--no-tui"])
    assert (done == ["0.1.1", "execv"]) if expected else (done == [])


def test_auto_is_off_by_default(upd, monkeypatch):
    upd._write_cache({"checked_at": time.time(), "latest": "0.1.1"})
    monkeypatch.setattr(upd, "install", lambda *a, **k: pytest.fail("must not install"))
    upd.auto_update_at_start([])


def test_cli_version(capsys):
    from wolfgang import __version__, cli
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"wolfgang {__version__}"
