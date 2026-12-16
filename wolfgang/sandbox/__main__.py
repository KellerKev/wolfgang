"""wolfgang sandbox launcher CLI (preview) — host-side, never imports app.

  wolfgang sandbox run [PROFILE] [--project PATH] [--image IMG] [-- ARGS...]
  wolfgang sandbox init                 # interactive wizard
  wolfgang sandbox build [--image IMG]
  wolfgang sandbox list
  wolfgang sandbox show PROFILE
  wolfgang sandbox keygen               # print the launcher public key, for an OAA gateway
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from wolfgang.sandbox import launcher as launcher_mod
from wolfgang.sandbox import profiles as profiles_mod

def _fail(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 1


def _preflight() -> str | None:
    version = launcher_mod.podman_available()
    if version is None:
        return ("podman not found. Install it first:\n"
                "  macOS:  brew install podman && podman machine init && podman machine start\n"
                "  Linux:  see https://podman.io/docs/installation")
    if not launcher_mod.machine_ready():
        return ("no running podman machine (macOS runs containers in a Linux VM):\n"
                "  podman machine init   # first time only\n"
                "  podman machine start")
    return None


def agent_for_run(args: argparse.Namespace) -> str:
    """The agent id the voucher is issued for. The gateway checks that the
    voucher's agent equals the attestation's `sub`, so it must be the
    `jwt_sub` of the model wolfgang will actually sign with: `--agent`, else
    the custom model named by `-m` in the wolfgang args (read from the host
    config.toml), else "wolfgang"."""
    if getattr(args, "agent", None):
        return args.agent
    wargs = list(getattr(args, "wolfgang_args", None) or [])
    model = None
    for i, a in enumerate(wargs):
        if a in ("-m", "--model") and i + 1 < len(wargs):
            model = wargs[i + 1]
        elif a.startswith("--model="):
            model = a.split("=", 1)[1]
    if model:
        try:
            import tomllib
            cfg = launcher_mod.wolfgang_home() / "config.toml"
            with open(cfg, "rb") as f:
                data = tomllib.load(f)
            for cm in data.get("custom_models", []) or []:
                if str(cm.get("name", "")).lower() == model.lower():
                    return str(cm.get("jwt_sub") or cm.get("agent_id") or "wolfgang")
        except Exception:
            pass
    return "wolfgang"


def cmd_run(args: argparse.Namespace) -> int:
    err = _preflight()
    if err:
        return _fail(err)

    try:
        profile = profiles_mod.load_profile(args.profile)
        if profile.get("template"):
            if not args.project:
                return _fail(f"profile {args.profile!r} is a template — pass --project PATH")
            profile = profiles_mod.instantiate(profile, args.project)
        elif args.project:
            profile = profiles_mod.instantiate({**profile, "template": True}, args.project)
    except profiles_mod.ProfileError as e:
        return _fail(str(e))

    image = args.image or launcher_mod.DEFAULT_IMAGE
    if not launcher_mod.image_exists(image):
        print(f"image {image} not found — building it (one-time, takes a few minutes)…")
        rc = launcher_mod.build_image(image)
        if rc != 0:
            return _fail("image build failed")

    profile_hash = profiles_mod.profile_sha256(profile)
    sdir = launcher_mod.state_dir(profile["name"])
    sdir.mkdir(parents=True, exist_ok=True)
    marker = launcher_mod.write_marker(profile, profile_hash)
    agent = agent_for_run(args)
    # The voucher states the image by digest, and the container is started from exactly that
    # image (by id), not from whatever the tag points to a moment later.
    image_id, image_digest = launcher_mod.image_identity(image)
    evidence = launcher_mod.stage_evidence(profile, profile_hash, agent=agent, image=image_digest)

    secret_names = [str(n) for n in profile.get("secrets", {}).get("inject", [])]
    secret_flags: list[str] = []
    created: list[str] = []
    if secret_names:
        try:
            from wolfgang.core import secrets as secrets_mod
            secret_flags, created = launcher_mod.create_podman_secrets(
                secret_names, secrets_mod.resolve)
        except launcher_mod.LauncherError as e:
            launcher_mod.discard_evidence(evidence)
            return _fail(str(e))

    proxy_network = None
    proxy_container = None
    proxy_host = None
    if profile["network"]["mode"] == "proxy":
        try:
            from wolfgang.sandbox import proxy as proxy_mod
            proxy_network, proxy_container, proxy_host = proxy_mod.start_proxy(profile, image)
        except Exception as e:
            launcher_mod.remove_podman_secrets(created)
            launcher_mod.discard_evidence(evidence)
            return _fail(f"could not start egress proxy: {e}")

    argv = launcher_mod.compose_podman_argv(
        profile,
        image=image_id or image,
        state_dir=str(sdir),
        marker_path=str(marker),
        voucher_path=str(evidence.voucher) if evidence.voucher else None,
        sandbox_key_path=str(evidence.key) if evidence.key else None,
        run_id=evidence.run_id,
        empty_dir=str(launcher_mod.empty_placeholders(profile["name"])),
        secret_flags=secret_flags,
        proxy_network=proxy_network,
        proxy_host=proxy_host,
        wolfgang_args=args.wolfgang_args or [],
        interactive=not args.no_interactive and sys.stdin.isatty(),
    )

    print(f"⧉ launching wolfgang in sandbox '{profile['name']}' "
          f"(network: {profile['network']['mode']}, project: {profile['project']})")
    if image_digest:
        print(f"  image {image_digest}")
    # Once the agent holds the sandbox key, its file is emptied: from then on the key is only
    # in the agent's memory, out of reach of anything the agent runs.
    withdrawal = launcher_mod.KeyWithdrawal(evidence, sdir)
    withdrawal.start()
    # The voucher lives minutes (OAA specs/05 §3): it is issued anew while the container runs, and
    # no more once it has ended.
    refresh = launcher_mod.VoucherRefresh(evidence, profile)
    refresh.start()
    try:
        return subprocess.call(argv)
    finally:
        refresh.stop()
        withdrawal.stop()
        launcher_mod.discard_evidence(evidence)
        launcher_mod.remove_podman_secrets(created)
        if proxy_container:
            from wolfgang.sandbox import proxy as proxy_mod
            proxy_mod.stop_proxy(proxy_container, proxy_network)


def cmd_build(args: argparse.Namespace) -> int:
    err = _preflight()
    if err:
        return _fail(err)
    return launcher_mod.build_image(args.image or launcher_mod.DEFAULT_IMAGE)


def cmd_list(_args: argparse.Namespace) -> int:
    entries = profiles_mod.list_profiles()
    if not entries:
        print(f"no sandbox profiles in {profiles_mod.sandboxes_dir()} — create one with: "
              f"wolfgang sandbox init")
        return 0
    for e in entries:
        kind = "template" if e["template"] else "profile "
        flag = "" if e["valid"] else f"  ✗ INVALID: {e['error']}"
        net = e.get("network_mode") or "?"
        print(f"  {e['name']:<20} {kind}  net={net:<6}{flag}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    try:
        profile = profiles_mod.load_profile(args.profile)
    except profiles_mod.ProfileError as e:
        return _fail(str(e))
    import json
    print(json.dumps(profile, indent=2))
    print(f"\nprofile_sha256: {profiles_mod.profile_sha256(profile)}")
    return 0


def cmd_init(_args: argparse.Namespace) -> int:
    from wolfgang.sandbox import wizard
    return wizard.run_wizard()


def cmd_keygen(_args: argparse.Namespace) -> int:
    from wolfgang.sandbox import voucher as voucher_mod
    pub = voucher_mod.public_key_hex()
    print(f"launcher key: {voucher_mod.launcher_key_path()}")
    print(f"public key (hex): {pub}")
    print("\nRegister this public key with your OAA gateway under the launcher id \"default\"\n"
          "(every voucher from this launcher names that id). In a gateway configured in TOML:\n"
          "  [policy.sandbox.launchers.default]\n"
          f"  public_key = \"{pub}\"")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wolfgang sandbox",
                                     description="run wolfgang in a podman sandbox (preview: the "
                                                 "sandbox and its vouchers may still change)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="launch a sandboxed wolfgang session")
    p_run.add_argument("profile", nargs="?", default="default")
    p_run.add_argument("--project", help="project dir (required for templates)")
    p_run.add_argument("--image", help=f"container image (default {launcher_mod.DEFAULT_IMAGE})")
    p_run.add_argument("--agent", help="agent id the sandbox voucher is issued for "
                                       "(default: the jwt_sub of the model given with -m, else 'wolfgang')")
    p_run.add_argument("--no-interactive", action="store_true",
                       help="no TTY: stdin is piped through (implied when stdin is not a terminal)")
    p_run.add_argument("wolfgang_args", nargs="*", help="args passed to wolfgang (e.g. --no-tui)")
    p_run.set_defaults(fn=cmd_run)

    p_build = sub.add_parser("build", help="build the wolfgang container image")
    p_build.add_argument("--image")
    p_build.set_defaults(fn=cmd_build)

    sub.add_parser("list", help="list sandbox profiles").set_defaults(fn=cmd_list)

    p_show = sub.add_parser("show", help="print a profile (validated, with hash)")
    p_show.add_argument("profile")
    p_show.set_defaults(fn=cmd_show)

    sub.add_parser("init", help="interactive profile wizard").set_defaults(fn=cmd_init)
    sub.add_parser("keygen", help="print the launcher public key (for an OAA gateway)").set_defaults(fn=cmd_keygen)

    # Everything after the first `--` goes to wolfgang unparsed. Split here rather than leave it to
    # argparse: before Python 3.12.7 argparse refuses `run dev --no-interactive -- --no-tui` (the
    # optional positional is filled before the `--`, and the rest is "unrecognized").
    argv = list(sys.argv[1:] if argv is None else argv)
    passthrough: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, passthrough = argv[:cut], argv[cut + 1:]
    args = parser.parse_args(argv)
    if passthrough:
        if not hasattr(args, "wolfgang_args"):
            parser.error("arguments after -- are passed to wolfgang by `run` only")
        args.wolfgang_args = list(args.wolfgang_args or []) + passthrough
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
