"""Sandbox launcher: profile validation, podman argv composition (pure — no
podman needed), in-container status detection, voucher round-trip, and the
in-app enforcement (bypass refusal, disabled tools, evidence provider)."""
import json

import pytest

from wolfgang.sandbox import launcher as launcher_mod
from wolfgang.sandbox import profiles as profiles_mod
from wolfgang.sandbox import voucher as voucher_mod
from wolfgang.core import sandbox_status


@pytest.fixture
def sandbox_home(tmp_path, monkeypatch):
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def clean_status(monkeypatch):
    monkeypatch.setattr(sandbox_status, "_cached", None)
    monkeypatch.setattr(sandbox_status, "_resolved", False)
    monkeypatch.delenv("WOLFGANG_SANDBOX", raising=False)
    monkeypatch.delenv("WOLFGANG_SANDBOX_HASH", raising=False)
    monkeypatch.delenv("WOLFGANG_SANDBOX_MARKER", raising=False)
    monkeypatch.delenv("WOLFGANG_SANDBOX_VOUCHER", raising=False)
    yield monkeypatch
    monkeypatch.setattr(sandbox_status, "_cached", None)
    monkeypatch.setattr(sandbox_status, "_resolved", False)


def make_profile(tmp_path, **over):
    profile = json.loads(json.dumps(profiles_mod.DEFAULTS))
    profile["name"] = over.pop("name", "dev")
    profile["project"] = over.pop("project", str(tmp_path))
    for key, val in over.items():
        if isinstance(val, dict):
            profile[key].update(val)
        else:
            profile[key] = val
    return profile


# --- profiles -----------------------------------------------------------------

def test_profile_load_and_validate(sandbox_home, tmp_path):
    d = profiles_mod.sandboxes_dir()
    d.mkdir(parents=True)
    (d / "dev.toml").write_text(
        f'name = "dev"\nproject = "{tmp_path}"\n\n'
        '[network]\nmode = "none"\npublish = ["8000:8000"]\n'
    )
    profile = profiles_mod.load_profile("dev")
    assert profile["network"]["mode"] == "none"
    assert profile["limits"]["memory"] == "4g"  # defaults merged
    assert profile["tools"]["force_bypass_off"] is True


def test_profile_validation_errors(sandbox_home, tmp_path):
    bad = make_profile(tmp_path, network={"mode": "bogus", "publish": ["notaport"]})
    errors = profiles_mod.validate(bad)
    assert any("network.mode" in e for e in errors)
    assert any("publish" in e for e in errors)

    no_project = make_profile(tmp_path)
    no_project["project"] = ""
    assert any("project" in e for e in profiles_mod.validate(no_project))

    egress_without_proxy = make_profile(tmp_path, network={"egress_allow": ["x.com"]})
    assert any("egress_allow" in e for e in profiles_mod.validate(egress_without_proxy))


def test_template_instantiation(sandbox_home, tmp_path):
    template = make_profile(tmp_path, template=True)
    template["project"] = ""
    concrete = profiles_mod.instantiate(template, str(tmp_path))
    assert concrete["template"] is False
    assert concrete["project"] == str(tmp_path.resolve())
    # instantiating a non-template raises
    with pytest.raises(profiles_mod.ProfileError):
        profiles_mod.instantiate(concrete, str(tmp_path))


def test_profile_hash_stable_and_sensitive(tmp_path):
    p1 = make_profile(tmp_path)
    p2 = make_profile(tmp_path)
    assert profiles_mod.profile_sha256(p1) == profiles_mod.profile_sha256(p2)
    p2["network"]["mode"] = "open"
    assert profiles_mod.profile_sha256(p1) != profiles_mod.profile_sha256(p2)


def test_save_and_list_profiles(sandbox_home, tmp_path):
    profiles_mod.save_profile(make_profile(tmp_path, name="alpha"))
    profiles_mod.save_profile(make_profile(tmp_path, name="tmpl", template=True, project=""))
    entries = profiles_mod.list_profiles()
    names = {e["name"]: e for e in entries}
    assert names["alpha"]["valid"] and not names["alpha"]["template"]
    assert names["tmpl"]["valid"] and names["tmpl"]["template"]


# --- podman argv composition (pure) ---------------------------------------------

def test_compose_argv_lockdown_flags(sandbox_home, tmp_path):
    profile = make_profile(tmp_path, secrets={"inject": []})
    argv = launcher_mod.compose_podman_argv(
        profile, state_dir="/state", marker_path="/meta/sandbox.json",
        host_home=str(sandbox_home), container_name="t")
    joined = " ".join(argv)
    assert argv[:4] == ["podman", "run", "--rm", "--init"]
    assert "--read-only" in argv
    assert "--network none" in joined
    assert "--cap-drop ALL" in argv[argv.index("--cap-drop"):argv.index("--cap-drop") + 2] or "ALL" in argv
    assert "no-new-privileges" in joined
    assert f"/meta/sandbox.json:{launcher_mod.MARKER_MOUNT}:ro" in joined
    assert f"{tmp_path}:/work:rw" in joined
    assert "WOLFGANG_FORCE_NO_BYPASS=1" in joined
    assert "WOLFGANG_SANDBOX=dev" in joined
    assert f"WOLFGANG_SANDBOX_HASH={profiles_mod.profile_sha256(profile)}" in joined


def test_compose_argv_ro_config_overlays(sandbox_home, tmp_path):
    (sandbox_home / "config.toml").write_text("x = 1\n")
    (sandbox_home / "hooks").mkdir()
    profile = make_profile(tmp_path)
    argv = launcher_mod.compose_podman_argv(
        profile, state_dir="/state", marker_path="/m", host_home=str(sandbox_home))
    joined = " ".join(argv)
    assert f"{sandbox_home}/config.toml:{launcher_mod.CONTAINER_WOLFGANG_HOME}/config.toml:ro" in joined
    assert f"{sandbox_home}/hooks:{launcher_mod.CONTAINER_WOLFGANG_HOME}/hooks:ro" in joined
    # extensions/system_prompt.md absent on host -> not mounted
    assert "/extensions:ro" not in joined


def test_compose_argv_network_modes(sandbox_home, tmp_path):
    open_profile = make_profile(tmp_path, network={"mode": "open", "publish": ["8000:8000"]})
    argv = launcher_mod.compose_podman_argv(
        open_profile, state_dir="/s", marker_path="/m", host_home=str(sandbox_home))
    joined = " ".join(argv)
    assert "--network none" not in joined
    assert "-p 8000:8000" in joined

    proxy_profile = make_profile(tmp_path, network={"mode": "proxy", "egress_allow": ["api.x.com"]})
    argv = launcher_mod.compose_podman_argv(
        proxy_profile, state_dir="/s", marker_path="/m", host_home=str(sandbox_home),
        proxy_network="airgap-net")
    joined = " ".join(argv)
    assert "--network airgap-net" in joined
    assert "HTTP_PROXY=http://wolfgang-proxy-dev:3128" in joined


def test_compose_argv_disabled_tools_and_limits(sandbox_home, tmp_path):
    profile = make_profile(tmp_path,
                           tools={"disabled": ["web_search", "bash"]},
                           limits={"memory": "2g", "cpus": 1.5, "pids": 64})
    argv = launcher_mod.compose_podman_argv(
        profile, state_dir="/s", marker_path="/m", host_home=str(sandbox_home))
    joined = " ".join(argv)
    assert "WOLFGANG_DISABLED_TOOLS=web_search,bash" in joined
    assert "--memory 2g" in joined and "--cpus 1.5" in joined and "--pids-limit 64" in joined


def test_compose_argv_voucher_and_secrets(sandbox_home, tmp_path):
    profile = make_profile(tmp_path)
    argv = launcher_mod.compose_podman_argv(
        profile, state_dir="/s", marker_path="/m", host_home=str(sandbox_home),
        voucher_path="/meta/voucher",
        secret_flags=["--secret", "wolfgang_API_KEY,type=env,target=API_KEY"])
    joined = " ".join(argv)
    assert f"/meta/voucher:{launcher_mod.VOUCHER_MOUNT}:ro" in joined
    assert f"WOLFGANG_SANDBOX_VOUCHER={launcher_mod.VOUCHER_MOUNT}" in joined
    assert "--secret wolfgang_API_KEY,type=env,target=API_KEY" in joined


# --- in-container status ---------------------------------------------------------

def test_status_none_when_not_sandboxed(clean_status):
    assert sandbox_status.get_sandbox_status() is None


def test_status_env_only(clean_status):
    clean_status.setenv("WOLFGANG_SANDBOX", "dev")
    clean_status.setenv("WOLFGANG_SANDBOX_HASH", "abc")
    status = sandbox_status.get_sandbox_status()
    assert status["profile"] == "dev"
    assert status["profile_sha256"] == "abc"
    assert status["marker_verified"] is False


def test_status_marker_wins(clean_status, tmp_path):
    marker = tmp_path / "sandbox.json"
    marker.write_text(json.dumps({"profile": "marker-dev", "network_mode": "none",
                                  "profile_sha256": "fromfile", "read_only": True,
                                  "started_at": 1}))
    clean_status.setenv("WOLFGANG_SANDBOX", "env-says-other")
    clean_status.setenv("WOLFGANG_SANDBOX_MARKER", str(marker))
    status = sandbox_status.get_sandbox_status()
    assert status["profile"] == "marker-dev"
    assert status["network_mode"] == "none"
    assert status["marker_verified"] is True
    assert status["read_only"] is True


def test_status_cached(clean_status):
    clean_status.setenv("WOLFGANG_SANDBOX", "dev")
    first = sandbox_status.get_sandbox_status()
    clean_status.setenv("WOLFGANG_SANDBOX", "changed")
    assert sandbox_status.get_sandbox_status() is first


# --- voucher ---------------------------------------------------------------------

def test_voucher_round_trip(sandbox_home, tmp_path):
    profile = make_profile(tmp_path, network={"mode": "proxy", "egress_allow": ["b.com", "a.com"],
                                              "publish": ["8000:80"]})
    phash = profiles_mod.profile_sha256(profile)
    token = voucher_mod.mint_voucher(profile, phash, agent="wolfgang", launcher_id="host-1")
    assert token.startswith("sbx1.")
    body = voucher_mod.verify_voucher(token, voucher_mod.public_key_hex())
    assert body is not None
    assert body["profile"] == "dev" and body["agent"] == "wolfgang"
    assert body["egress"] == ["a.com", "b.com"]  # sorted
    assert body["ingress"] == [8000]             # host port
    assert body["config_hash"] == phash
    assert body["readonly"] is True


def test_voucher_tampered_and_expired(sandbox_home, tmp_path):
    profile = make_profile(tmp_path)
    phash = profiles_mod.profile_sha256(profile)
    pub = voucher_mod.public_key_hex()

    token = voucher_mod.mint_voucher(profile, phash)
    prefix, b64, sig = token.split(".")
    assert voucher_mod.verify_voucher(f"{prefix}.{b64}x.{sig}", pub) is None  # tampered body
    assert voucher_mod.verify_voucher(token, "00" * 32) is None               # wrong key

    import time
    old = voucher_mod.mint_voucher(profile, phash, now=int(time.time()) - 200000)
    assert voucher_mod.verify_voucher(old, pub) is None                       # expired


def test_voucher_key_is_private(sandbox_home, tmp_path):
    profile = make_profile(tmp_path)
    voucher_mod.mint_voucher(profile, "h")
    key_path = voucher_mod.launcher_key_path()
    assert key_path.is_file()
    assert (key_path.stat().st_mode & 0o777) == 0o600


# --- in-app enforcement ------------------------------------------------------------

def test_force_no_bypass(app_mod, monkeypatch):
    monkeypatch.setenv("WOLFGANG_FORCE_NO_BYPASS", "1")
    app_mod.set_bypass_safeguards(False)
    app_mod.set_bypass_safeguards(True)
    assert app_mod.get_bypass_safeguards() is False
    monkeypatch.delenv("WOLFGANG_FORCE_NO_BYPASS")
    app_mod.set_bypass_safeguards(True)
    assert app_mod.get_bypass_safeguards() is True
    app_mod.set_bypass_safeguards(False)


def test_sandbox_disabled_tools_enforced(app_mod, monkeypatch):
    monkeypatch.setenv("WOLFGANG_DISABLED_TOOLS", "web_search,bash")
    result = app_mod.run_tool("bash", {"cmd": "echo hi"})
    assert "disabled by sandbox profile" in result
    # also hidden from schemas
    assert "bash" in app_mod._disabled_tools()
    assert "web_search" in app_mod._disabled_tools()


def test_sandbox_evidence_provider(app_mod, clean_status, tmp_path):
    clean_status.setenv("WOLFGANG_SANDBOX", "dev")
    clean_status.setenv("WOLFGANG_SANDBOX_HASH", "abc123")
    evidence = app_mod.harness_sandbox_evidence()
    assert evidence["sandbox"]["present"] is True
    assert evidence["sandbox"]["profile"] == "dev"
    assert evidence["sandbox"]["config_hash"] == "abc123"


def _mount_voucher(clean_status, tmp_path, token):
    path = tmp_path / "sandbox-voucher"
    path.write_text(token + "\n")
    clean_status.setenv("WOLFGANG_SANDBOX", "dev")
    clean_status.setenv("WOLFGANG_SANDBOX_VOUCHER", str(path))


def test_valid_voucher_is_sent(app_mod, clean_status, sandbox_home, tmp_path):
    token = voucher_mod.mint_voucher(make_profile(tmp_path), "h", ttl_secs=600)
    _mount_voucher(clean_status, tmp_path, token)
    assert not sandbox_status.voucher_expired(token)
    assert app_mod.harness_sandbox_evidence()["sandbox"]["voucher"] == token


def test_expired_voucher_is_left_out_with_the_whole_sandbox_claim(app_mod, clean_status, sandbox_home, tmp_path):
    """OAA specs/05 §3: an agent holding only an expired voucher attests without `env.sandbox`."""
    import time
    now = int(time.time())
    token = voucher_mod.mint_voucher(make_profile(tmp_path), "h", ttl_secs=300, now=now - 301)
    _mount_voucher(clean_status, tmp_path, token)
    assert sandbox_status.read_voucher() == token and sandbox_status.voucher_expired(token)
    assert app_mod.harness_sandbox_evidence() == {}
    # no leeway: `now` must be before `exp` (05 §2 step 4), so a voucher at its exp is expired
    body = voucher_mod.verify_voucher(token, voucher_mod.public_key_hex(), now=now - 10)
    assert sandbox_status.voucher_expired(token, now=body["exp"])
    assert not sandbox_status.voucher_expired(token, now=body["exp"] - 1)


def test_voucher_without_exp_is_treated_as_expired(app_mod, clean_status, tmp_path):
    """`exp` is required (05 §1) and a voucher without one never verifies: it is not sent."""
    import base64
    def tok(body):
        return "sbx1." + base64.urlsafe_b64encode(json.dumps(body).encode()).decode().rstrip("=") + "." + "ab" * 64
    for body in ({"v": 1, "iat": 1}, {"v": 1, "exp": "2099"}, {"v": 1, "exp": True}):
        assert sandbox_status.voucher_expired(tok(body)), body
    assert sandbox_status.voucher_expired("not a voucher")
    _mount_voucher(clean_status, tmp_path, tok({"v": 1, "iat": 1}))
    assert app_mod.harness_sandbox_evidence() == {}


def test_expired_voucher_means_no_sandbox_in_the_attestation(app_mod, clean_status, sandbox_home, tmp_path):
    import jwt as pyjwt
    from wolfgang.plugins import malgra
    token = voucher_mod.mint_voucher(make_profile(tmp_path), "h", ttl_secs=300, now=1)
    _mount_voucher(clean_status, tmp_path, token)
    sandbox = (app_mod.harness_sandbox_evidence() or {}).get("sandbox")
    att = malgra.sign_attestation({"jwt_secret": "s" * 32, "endpoint": "https://gw.example"},
                                 {"messages": []}, sandbox=sandbox)
    assert pyjwt.decode(att, options={"verify_signature": False})["env"] == {}


def test_sandbox_evidence_empty_when_unsandboxed(app_mod, clean_status):
    assert app_mod.harness_sandbox_evidence() == {}


def test_compose_argv_non_interactive(sandbox_home, tmp_path):
    profile = make_profile(tmp_path, secrets={"inject": []})
    kw = dict(state_dir="/state", marker_path="/meta/sandbox.json", host_home=str(sandbox_home), container_name="t")
    tty = launcher_mod.compose_podman_argv(profile, **kw)
    piped = launcher_mod.compose_podman_argv(profile, interactive=False, **kw)
    assert "-it" in tty and "-i" not in tty
    assert "-i" in piped and "-it" not in piped


def test_agent_for_run_follows_model_jwt_sub(sandbox_home, monkeypatch):
    import argparse
    from wolfgang.sandbox import __main__ as cli
    (sandbox_home / "config.toml").write_text(
        '[[custom_models]]\nname = "gw-coder"\njwt_sub = "agent-42"\n')
    ns = argparse.Namespace(agent=None, wolfgang_args=["--no-tui", "-m", "gw-coder"])
    assert cli.agent_for_run(ns) == "agent-42"
    ns = argparse.Namespace(agent=None, wolfgang_args=["--model=GW-CODER"])
    assert cli.agent_for_run(ns) == "agent-42"
    ns = argparse.Namespace(agent="explicit", wolfgang_args=["-m", "gw-coder"])
    assert cli.agent_for_run(ns) == "explicit"
    ns = argparse.Namespace(agent=None, wolfgang_args=[])
    assert cli.agent_for_run(ns) == "wolfgang"


# --- sandbox key, proof and image (OAA specs/05 §3) ------------------------------

OAA_DIR = __import__("pathlib").Path(__file__).parent / "data" / "oaa"


@pytest.fixture
def no_key(monkeypatch):
    """A process that has not looked for a sandbox key yet, and is not made non-dumpable."""
    monkeypatch.setattr(sandbox_status, "_sandbox_key", None)
    monkeypatch.setattr(sandbox_status, "_key_resolved", False)
    monkeypatch.setattr(sandbox_status, "_not_dumpable", lambda: None)
    monkeypatch.delenv("WOLFGANG_SANDBOX_KEY", raising=False)
    monkeypatch.delenv("WOLFGANG_SANDBOX_RUN", raising=False)
    yield monkeypatch
    monkeypatch.setattr(sandbox_status, "_sandbox_key", None)
    monkeypatch.setattr(sandbox_status, "_key_resolved", False)


def test_voucher_names_sandbox_key_and_image(sandbox_home, tmp_path):
    profile = make_profile(tmp_path)
    seed, pub = voucher_mod.new_sandbox_key()
    image = "sha256:" + "ab" * 32
    token = voucher_mod.mint_voucher(profile, "cafebabe", cnf=pub, image=image)
    body = voucher_mod.verify_voucher(token, voucher_mod.public_key_hex())
    assert body["cnf"] == pub and body["image"] == image
    # Without them the body has neither field: such a voucher is what it always was.
    plain = voucher_mod.verify_voucher(voucher_mod.mint_voucher(profile, "cafebabe"), voucher_mod.public_key_hex())
    assert "cnf" not in plain and "image" not in plain
    # Every container gets its own key.
    assert voucher_mod.new_sandbox_key()[1] != pub


def test_sandbox_proof_reproduces_the_oaa_vector():
    v = json.loads((OAA_DIR / "sandbox-voucher-bound.json").read_text())
    body = voucher_mod.verify_voucher(v["voucher"], v["launcher_pubkey"], now=v["verify_at"])
    assert body is not None and body["cnf"] and body["image"].startswith("sha256:")
    assert len(v["proofs"]) == 2
    for p in v["proofs"]:
        assert voucher_mod.sandbox_proof_message(p["jti"], p["prompt_sha256"], p["mcp"]).decode() == p["message"]
        # ed25519 is deterministic: the same key and message give the vector's proof.
        assert voucher_mod.sign_sandbox_proof(v["sandbox_seed_TEST_ONLY"], p["jti"], p["prompt_sha256"], p["mcp"]) == p["proof"]
        claims = {"jti": p["jti"], "prompt_sha256": p["prompt_sha256"], "mcp": p["mcp"],
                  "env": {"sandbox": {"voucher": v["voucher"], "proof": p["proof"]}}}
        assert voucher_mod.verify_sandbox_proof(body, claims) is True
        # The proof belongs to one attestation: another id, body or tool call breaks it.
        for change in ({"jti": "another"}, {"prompt_sha256": "00" * 32}, {"mcp": p["mcp"] + [{"tool": "x"}]}):
            with pytest.raises(ValueError):
                voucher_mod.verify_sandbox_proof(body, {**claims, **change})
        with pytest.raises(ValueError):
            voucher_mod.verify_sandbox_proof(body, {**claims, "env": {"sandbox": {"voucher": v["voucher"]}}})
    # A voucher without a sandbox key asks for no proof.
    assert voucher_mod.verify_sandbox_proof({k: x for k, x in body.items() if k != "cnf"}, {}) is False


def test_stage_evidence_is_per_run_and_key_is_withdrawn(sandbox_home, tmp_path):
    import os
    import stat
    import time

    profile = make_profile(tmp_path)
    image = "sha256:" + "cd" * 32
    a = launcher_mod.stage_evidence(profile, "cafebabe", image=image)
    b = launcher_mod.stage_evidence(profile, "cafebabe", image=image)
    assert a.run_dir != b.run_dir and a.key != b.key and a.voucher != b.voucher
    assert stat.S_IMODE(os.stat(a.key).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(a.run_dir).st_mode) == 0o700
    body = voucher_mod.verify_voucher(a.voucher.read_text(), voucher_mod.public_key_hex())
    assert body["image"] == image
    seed = a.key.read_text().strip()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    assert voucher_mod.public_key_hex(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))) == body["cnf"]
    other = voucher_mod.verify_voucher(b.voucher.read_text(), voucher_mod.public_key_hex())
    assert other["cnf"] != body["cnf"], "two runs never share a sandbox key"

    # The launcher empties the key file once the agent of THIS run says it holds the key.
    state = tmp_path / "state"
    state.mkdir()
    (state / launcher_mod.KEY_LOADED_MARKER).write_text("stale-run\n")
    w = launcher_mod.KeyWithdrawal(a, state, poll_secs=0.02)
    assert not (state / launcher_mod.KEY_LOADED_MARKER).exists(), "a marker from an earlier run is removed"
    w.start()
    (state / launcher_mod.KEY_LOADED_MARKER).write_text(b.run_id + "\n")      # another run's id
    time.sleep(0.15)
    assert a.key.read_text().strip() == seed and not w.withdrawn
    (state / launcher_mod.KEY_LOADED_MARKER).write_text(a.run_id + "\n")
    w.join(timeout=3)
    assert w.withdrawn and a.key.read_text() == ""
    assert b.key.read_text().strip(), "the other run's key is untouched"

    launcher_mod.discard_evidence(a)
    launcher_mod.discard_evidence(b)
    assert not a.run_dir.exists() and not b.run_dir.exists()


def test_compose_argv_mounts_sandbox_key(sandbox_home, tmp_path):
    profile = make_profile(tmp_path)
    argv = launcher_mod.compose_podman_argv(
        profile, image="0" * 64, state_dir="/s", marker_path="/m", host_home=str(sandbox_home),
        voucher_path="/meta/runs/r1/sandbox-voucher", sandbox_key_path="/meta/runs/r1/sandbox-key", run_id="r1")
    joined = " ".join(argv)
    assert f"/meta/runs/r1/sandbox-key:{launcher_mod.SANDBOX_KEY_MOUNT}:ro" in joined
    assert f"WOLFGANG_SANDBOX_KEY={launcher_mod.SANDBOX_KEY_MOUNT}" in joined
    assert "WOLFGANG_SANDBOX_RUN=r1" in joined
    assert "0" * 64 in argv, "the container is started from the image id the voucher's digest was read from"
    assert launcher_mod.SANDBOX_KEY_MOUNT == sandbox_status.DEFAULT_KEY_PATH
    assert launcher_mod.KEY_LOADED_MARKER == sandbox_status.KEY_LOADED_MARKER
    # Without a key nothing about it is mounted or announced.
    plain = " ".join(launcher_mod.compose_podman_argv(profile, state_dir="/s", marker_path="/m", host_home=str(sandbox_home)))
    assert "sandbox-key" not in plain and "WOLFGANG_SANDBOX_RUN" not in plain


def test_image_identity(monkeypatch):
    import subprocess

    def fake(out, rc=0):
        return lambda *a, **k: subprocess.CompletedProcess(a, rc, stdout=out, stderr="")

    image_id, digest = "a1" * 32, "sha256:" + "b2" * 32
    monkeypatch.setattr(subprocess, "run", fake(f"{image_id} {digest}\n"))
    assert launcher_mod.image_identity("x") == (image_id, digest)
    # No manifest digest (some local builds): the image id stands in.
    monkeypatch.setattr(subprocess, "run", fake(f"sha256:{image_id} <none>\n"))
    assert launcher_mod.image_identity("x") == (image_id, f"sha256:{image_id}")
    monkeypatch.setattr(subprocess, "run", fake("", rc=125))
    assert launcher_mod.image_identity("x") == (None, None)
    monkeypatch.setattr(subprocess, "run", fake("not-an-id\n"))
    assert launcher_mod.image_identity("x") == (None, None)


def test_agent_loads_key_once_and_proves_each_attestation(no_key, tmp_path):
    import jwt as pyjwt
    from wolfgang.plugins import malgra

    seed, pub = voucher_mod.new_sandbox_key()
    key_file = tmp_path / "sandbox-key"
    key_file.write_text(seed + "\n")
    home = tmp_path / "home"
    home.mkdir()
    no_key.setenv("WOLFGANG_SANDBOX_KEY", str(key_file))
    no_key.setenv("WOLFGANG_SANDBOX_RUN", "run-42")
    no_key.setenv("WOLFGANG_HOME", str(home))

    assert sandbox_status.load_sandbox_key() is True
    assert (home / sandbox_status.KEY_LOADED_MARKER).read_text().strip() == "run-42"
    # The launcher now empties the file; the agent goes on from memory.
    key_file.write_text("")
    assert sandbox_status.load_sandbox_key() is True

    cm = {"jwt_secret": "topsecret", "endpoint": "https://malgra.test", "jwt_sub": "wolfgang"}
    sandbox = {"present": True, "profile": "dev", "voucher": "sbx1.opaque.00"}
    mcp = [{"server": "files", "tool": "read_file", "args_sha256": "ab" * 32, "verdict": "allow"}]
    seen = set()
    for payload, calls in (({"model": "m", "temperature": 1.0, "messages": []}, None), ({"a": 1}, mcp)):
        token = malgra.sign_attestation(cm, payload, sandbox=sandbox, mcp=calls)
        claims = pyjwt.decode(token, "topsecret", algorithms=["HS256"], audience="malgra.test")
        assert {k: v for k, v in claims["env"]["sandbox"].items() if k != "proof"} == sandbox
        assert voucher_mod.verify_sandbox_proof({"cnf": pub}, claims) is True
        seen.add(claims["env"]["sandbox"]["proof"])
        # Under another attestation id the same proof is worthless.
        with pytest.raises(ValueError):
            voucher_mod.verify_sandbox_proof({"cnf": pub}, {**claims, "jti": "replayed"})
    assert len(seen) == 2, "one proof per attestation"
    # Outside a sandbox there is no env claim to carry a proof.
    plain = pyjwt.decode(malgra.sign_attestation(cm, {"a": 1}), "topsecret", algorithms=["HS256"], audience="malgra.test")
    assert plain["env"] == {}


def test_no_sandbox_key_means_no_proof(no_key, tmp_path):
    import jwt as pyjwt
    from wolfgang.plugins import malgra

    no_key.setenv("WOLFGANG_SANDBOX_KEY", str(tmp_path / "absent"))
    assert sandbox_status.load_sandbox_key() is False
    assert sandbox_status.sandbox_proof("jti", "ab", []) is None
    cm = {"jwt_secret": "topsecret", "endpoint": "https://malgra.test", "jwt_sub": "wolfgang"}
    sandbox = {"present": True, "profile": "dev", "voucher": "sbx1.opaque.00"}
    claims = pyjwt.decode(malgra.sign_attestation(cm, {"a": 1}, sandbox=sandbox), "topsecret",
                          algorithms=["HS256"], audience="malgra.test")
    assert claims["env"]["sandbox"] == sandbox


def test_file_tools_refuse_the_sandbox_key(app_mod, tmp_path):
    assert app_mod._sensitive_target("/etc/wolfgang/sandbox-key") == "sandbox-key"
    staged = tmp_path / "runs" / "abc" / "sandbox-key"
    staged.parent.mkdir(parents=True)
    staged.write_text("00" * 32)
    assert app_mod._sensitive_target(staged) == "sandbox-key"
    assert "00" * 32 not in str(app_mod.run_tool("read_file", {"path": str(staged)}))


def test_run_gives_the_container_its_key_and_takes_it_back(sandbox_home, tmp_path, no_key, monkeypatch, capsys):
    """`sandbox run` from start to end with podman replaced by a stand-in that behaves as the
    agent in the container does: it reads the mounted key, says so, and goes on from memory."""
    import argparse
    import subprocess
    import time
    from wolfgang.sandbox import __main__ as cli

    profiles_mod.save_profile(make_profile(tmp_path, name="alpha", secrets={"inject": []}))
    image_id, digest = "a1" * 32, "sha256:" + "b2" * 32
    monkeypatch.setattr(cli, "_preflight", lambda: None)
    monkeypatch.setattr(launcher_mod, "image_exists", lambda image=None: True)
    monkeypatch.setattr(launcher_mod, "image_identity", lambda image=None: (image_id, digest))
    seen = {}

    def container(argv):
        mounts = {a.split(":")[1]: a.split(":")[0] for a in argv if a.count(":") == 2 and a.startswith("/")}
        env = dict(a.split("=", 1) for a in argv if a.startswith("WOLFGANG_"))
        key_file = mounts[launcher_mod.SANDBOX_KEY_MOUNT]
        state = mounts[launcher_mod.CONTAINER_WOLFGANG_HOME]
        seen["image"] = image_id in argv
        seen["voucher"] = voucher_mod.verify_voucher(open(mounts[launcher_mod.VOUCHER_MOUNT]).read(),
                                                     voucher_mod.public_key_hex())
        # the agent in the container: load the key, tell the launcher, keep working from memory
        monkeypatch.setenv("WOLFGANG_SANDBOX_KEY", key_file)
        monkeypatch.setenv("WOLFGANG_SANDBOX_RUN", env["WOLFGANG_SANDBOX_RUN"])
        monkeypatch.setenv("WOLFGANG_HOME", state)
        assert sandbox_status.load_sandbox_key() is True
        deadline = time.time() + 5
        while open(key_file).read() and time.time() < deadline:
            time.sleep(0.02)
        seen["emptied_while_running"] = open(key_file).read() == ""
        seen["proof"] = sandbox_status.sandbox_proof("jti-1", "ab" * 32, [])
        seen["run_dir"] = __import__("pathlib").Path(key_file).parent
        return 0

    monkeypatch.setattr(subprocess, "call", container)
    ns = argparse.Namespace(profile="alpha", project=None, image=None, agent=None,
                            no_interactive=True, wolfgang_args=["--no-tui"])
    assert cli.cmd_run(ns) == 0
    assert digest in capsys.readouterr().out
    body = seen["voucher"]
    assert seen["image"] and body["image"] == digest and len(body["cnf"]) == 64
    assert seen["emptied_while_running"], "the key file is emptied once the agent holds the key"
    claims = {"jti": "jti-1", "prompt_sha256": "ab" * 32, "mcp": [], "env": {"sandbox": {"proof": seen["proof"]}}}
    assert voucher_mod.verify_sandbox_proof(body, claims) is True
    assert not seen["run_dir"].exists(), "the launcher keeps no copy after the container ends"


@pytest.mark.parametrize("argv,want", [
    (["run", "dev", "--no-interactive", "--", "--no-tui", "-m", "x"], ("dev", True, ["--no-tui", "-m", "x"])),
    (["run", "dev", "--", "--no-tui"], ("dev", False, ["--no-tui"])),
    (["run", "--", "--no-tui", "--yolo"], ("default", False, ["--no-tui", "--yolo"])),
    (["run", "dev", "--no-interactive", "--", "-m", "x", "--", "y"], ("dev", True, ["-m", "x", "--", "y"])),
])
def test_run_passes_everything_after_the_double_dash_to_wolfgang(argv, want, monkeypatch):
    """Found running the sandbox on real podman: with the host's Python 3.12.3, argparse refused
    `run dev --no-interactive -- --no-tui …` as "unrecognized arguments"."""
    import wolfgang.sandbox.__main__ as cli
    seen = {}
    monkeypatch.setattr(cli, "cmd_run", lambda a: seen.update(a=a) or 0)
    parser_fn = cli.main
    assert parser_fn(argv) == 0
    a = seen["a"]
    assert (a.profile, a.no_interactive, a.wolfgang_args) == want
