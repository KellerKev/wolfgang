"""Podman invocation builder + runtime helpers.

``compose_podman_argv`` is a pure function (unit-testable without podman).
Runtime pieces (probes, secret lifecycle, marker/voucher writing, exec) are
thin wrappers around the podman CLI.

Self-protection contract inside the container:
  --read-only rootfs (+ tmpfs /tmp, /run); wolfgang source baked into the
  image (immutable); config.toml / extensions / hooks / system_prompt.md
  mounted :ro on top of the rw state dir; marker + voucher under
  /etc/wolfgang/ :ro from a host dir that is NOT otherwise mounted.

Sandbox key (OAA specs/05 §3): every run gets its own evidence directory with
a voucher that names a fresh sandbox key (`cnf`) and the digest of the image
that is started (`image`). The private half is mounted read-only at
/etc/wolfgang/sandbox-key. The agent loads it once at start and says so; the
launcher then empties the file, so from that moment the key exists only in the
agent's memory and no tool the agent starts can read it from disk.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from wolfgang import __version__
from wolfgang.sandbox import profiles as profiles_mod

log = logging.getLogger("wolfgang.sandbox")

# One image per Wolfgang version: after an update the next sandbox run builds the new one.
DEFAULT_IMAGE = f"localhost/wolfgang:{__version__}"
CONTAINER_HOME = "/home/wolf"
CONTAINER_WOLFGANG_HOME = f"{CONTAINER_HOME}/.wolfgang"
MARKER_MOUNT = "/etc/wolfgang/sandbox.json"
VOUCHER_MOUNT = "/etc/wolfgang/sandbox-voucher"
SANDBOX_KEY_MOUNT = "/etc/wolfgang/sandbox-key"
# Written by the agent into its state dir once it holds the sandbox key (see core/sandbox_status.py).
KEY_LOADED_MARKER = ".sandbox-key-loaded"
PROXY_PORT = 3128


class LauncherError(Exception):
    pass


def wolfgang_home() -> Path:
    return Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()


def state_dir(profile_name: str) -> Path:
    return wolfgang_home() / "sandbox-state" / profile_name


def meta_dir(profile_name: str) -> Path:
    """Host dir for the marker + voucher. Deliberately separate from the rw
    state dir so the container can never rewrite its own sandbox evidence."""
    return wolfgang_home() / "sandbox-state" / f"{profile_name}.meta"


READONLY_NAMES = ("config.toml", "extensions", "hooks", "system_prompt.md")


def empty_placeholders(profile_name: str) -> Path:
    """Empty stand-ins for the read-only config paths, next to the sandbox evidence and outside
    the writable state dir. Returns the directory that holds them."""
    d = meta_dir(profile_name) / "empty"
    for name in READONLY_NAMES:
        p = d / name
        if "." in name:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch(exist_ok=True)
        else:
            p.mkdir(parents=True, exist_ok=True)
    return d


def compose_podman_argv(
    profile: dict,
    *,
    image: str = DEFAULT_IMAGE,
    state_dir: str,
    marker_path: str,
    voucher_path: str | None = None,
    sandbox_key_path: str | None = None,
    run_id: str | None = None,
    secret_flags: list[str] | None = None,
    proxy_network: str | None = None,
    proxy_host: str | None = None,
    container_name: str | None = None,
    wolfgang_args: list[str] | None = None,
    host_home: str | None = None,
    empty_dir: str | None = None,
    interactive: bool = True,
) -> list[str]:
    """Build the full `podman run` argv for a validated concrete profile."""
    name = profile["name"]
    net = profile.get("network", {})
    fs = profile.get("filesystem", {})
    tools = profile.get("tools", {})
    limits = profile.get("limits", {})
    home = Path(host_home) if host_home else wolfgang_home()
    profile_hash = profiles_mod.profile_sha256(profile)

    # --init: a small init (catatonit) is PID 1 and passes SIGTERM on, so
    # `podman stop` ends the agent at once instead of killing it after 10 s.
    argv = ["podman", "run", "--rm", "--init"]
    # -it for a terminal session; -i alone when stdin is piped (a scripted
    # run) — podman refuses -t without a TTY.
    argv.append("-it" if interactive else "-i")
    argv += ["--name", container_name or f"wolfgang-{name}-{int(time.time())}"]

    # Read-only self-protection.
    argv += [
        "--read-only",
        "--tmpfs", "/tmp",
        "--tmpfs", "/run",
        f"--tmpfs={CONTAINER_HOME}/.cache",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--userns=keep-id",
    ]

    # Resource limits.
    argv += ["--memory", str(limits.get("memory", "4g")),
             "--cpus", str(limits.get("cpus", 2.0)),
             "--pids-limit", str(int(limits.get("pids", 512)))]

    # Network.
    mode = net.get("mode", "none")
    if mode == "none":
        argv += ["--network", "none"]
    elif mode == "proxy":
        argv += ["--network", proxy_network or f"wolfgang-airgap-{name}"]
    # mode == "open": podman default network.
    for spec in net.get("publish", []):
        argv += ["-p", str(spec)]

    # Project + state mounts (rw), then ro overlays on top.
    workdir = fs.get("workdir", "/work")
    argv += ["-v", f"{profile['project']}:{workdir}:rw", "-w", workdir]
    argv += ["-v", f"{state_dir}:{CONTAINER_WOLFGANG_HOME}:rw"]
    for host_path, mount_name in (
        ("config.toml", "config.toml"),
        ("extensions", "extensions"),
        ("hooks", "hooks"),
        ("system_prompt.md", "system_prompt.md"),
    ):
        p = home / host_path
        if not p.exists():
            # Nothing on the host yet: mount an empty read-only placeholder (made by
            # `empty_placeholders`, outside the writable state dir), so the agent cannot create
            # its own config, hooks, permission grants or system prompt where the next run
            # would read them.
            if not empty_dir:
                continue
            p = Path(empty_dir) / mount_name
        argv += ["-v", f"{p}:{CONTAINER_WOLFGANG_HOME}/{mount_name}:ro"]
    for m in fs.get("mounts_ro", []):
        mp = Path(str(m)).expanduser()
        argv += ["-v", f"{mp}:{mp}:ro"]
    for m in fs.get("mounts_rw", []):
        mp = Path(str(m)).expanduser()
        argv += ["-v", f"{mp}:{mp}:rw"]

    # Sandbox evidence (marker + voucher), read-only, outside the state dir.
    argv += ["-v", f"{marker_path}:{MARKER_MOUNT}:ro"]
    if voucher_path:
        argv += ["-v", f"{voucher_path}:{VOUCHER_MOUNT}:ro",
                 "-e", f"WOLFGANG_SANDBOX_VOUCHER={VOUCHER_MOUNT}"]
    if sandbox_key_path:
        argv += ["-v", f"{sandbox_key_path}:{SANDBOX_KEY_MOUNT}:ro",
                 "-e", f"WOLFGANG_SANDBOX_KEY={SANDBOX_KEY_MOUNT}"]
    if run_id:
        argv += ["-e", f"WOLFGANG_SANDBOX_RUN={run_id}"]

    # Secrets (podman secret flags, prebuilt by create_podman_secrets).
    argv += list(secret_flags or [])

    # Environment: detection contract + in-app enforcement + cache redirects
    # (transformers/HF write caches at import; --read-only would break them).
    argv += [
        "-e", f"WOLFGANG_SANDBOX={name}",
        "-e", f"WOLFGANG_SANDBOX_HASH={profile_hash}",
        "-e", f"WOLFGANG_HOME={CONTAINER_WOLFGANG_HOME}",
        "-e", f"HOME={CONTAINER_HOME}",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", f"XDG_CACHE_HOME={CONTAINER_HOME}/.cache",
        "-e", f"HF_HOME={CONTAINER_HOME}/.cache/huggingface",
    ]
    if tools.get("force_bypass_off", True):
        argv += ["-e", "WOLFGANG_FORCE_NO_BYPASS=1"]
    disabled = tools.get("disabled", [])
    if disabled:
        argv += ["-e", "WOLFGANG_DISABLED_TOOLS=" + ",".join(str(t) for t in disabled)]
    if mode == "proxy":
        # Address the proxy by IP: the airgap network has DNS disabled (so the proxy can
        # resolve upstream domains via the default net), which means its container name
        # isn't resolvable from wolfgang. proxy_host is the IP from start_proxy.
        proxy_url = f"http://{proxy_host or f'wolfgang-proxy-{name}'}:{PROXY_PORT}"
        argv += ["-e", f"HTTP_PROXY={proxy_url}", "-e", f"HTTPS_PROXY={proxy_url}",
                 "-e", f"http_proxy={proxy_url}", "-e", f"https_proxy={proxy_url}"]

    argv.append(image)
    argv += list(wolfgang_args or [])
    return argv


# --- runtime helpers ---------------------------------------------------------


def podman_available() -> str | None:
    """Podman version string, or None."""
    if shutil.which("podman") is None:
        return None
    try:
        out = subprocess.run(["podman", "--version"], capture_output=True, text=True, timeout=15)
        return out.stdout.strip() or None
    except Exception:
        return None


def podman_version_tuple() -> tuple[int, int] | None:
    v = podman_available()
    if not v:
        return None
    try:
        parts = v.split()[-1].split(".")
        return int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        return None


def machine_ready() -> bool:
    """On macOS podman needs a running Linux VM (podman machine)."""
    import sys
    if sys.platform != "darwin":
        return True
    try:
        out = subprocess.run(["podman", "machine", "list", "--format", "json"],
                             capture_output=True, text=True, timeout=15)
        machines = json.loads(out.stdout or "[]")
        return any(m.get("Running") for m in machines)
    except Exception:
        return False


def secret_flag_supported() -> bool:
    """`--secret ...,type=env` needs podman >= 4.5."""
    v = podman_version_tuple()
    return v is not None and v >= (4, 5)


def create_podman_secrets(names: list[str], resolver) -> tuple[list[str], list[str]]:
    """Create/replace podman secrets from the wolfgang secret store.

    Values travel via stdin — never argv, never the image, never mounted
    config. Returns (podman run flags, created secret names for cleanup).
    Raises LauncherError if a declared secret can't be resolved (fail closed:
    launching without a declared secret would just break the session later).
    """
    flags: list[str] = []
    created: list[str] = []
    use_secret = secret_flag_supported()
    for name in names:
        value = resolver(name)
        if value is None:
            raise LauncherError(f"secret {name!r} not found in the wolfgang secret store "
                                f"(add it with: wolfgang secrets set {name})")
        if use_secret:
            podman_name = f"wolfgang_{name}"
            # Remove any stale copy first: `secret create --replace` errors on
            # some podman 4.x builds when there is nothing to replace.
            subprocess.run(["podman", "secret", "rm", podman_name], capture_output=True)
            proc = subprocess.run(["podman", "secret", "create", podman_name, "-"],
                                  input=value, text=True, capture_output=True)
            if proc.returncode != 0:
                raise LauncherError(f"podman secret create failed for {name}: {proc.stderr.strip()}")
            created.append(podman_name)
            flags += ["--secret", f"{podman_name},type=env,target={name}"]
        else:
            # Documented weaker fallback for old podman: value visible in
            # `podman inspect` of this container.
            flags += ["-e", f"{name}={value}"]
    return flags, created


def remove_podman_secrets(created: list[str]) -> None:
    for name in created:
        subprocess.run(["podman", "secret", "rm", name], capture_output=True)


def write_marker(profile: dict, profile_hash: str) -> Path:
    d = meta_dir(profile["name"])
    d.mkdir(parents=True, exist_ok=True)
    marker = d / "sandbox.json"
    marker.write_text(json.dumps({
        "profile": profile["name"],
        "network_mode": profile.get("network", {}).get("mode", "none"),
        "profile_sha256": profile_hash,
        "read_only": True,
        "started_at": int(time.time()),
    }, indent=2))
    return marker


@dataclass
class Evidence:
    """What one run's container is given to show for itself."""
    run_id: str
    run_dir: Path
    voucher: Path | None = None
    key: Path | None = None
    image: str | None = None
    cnf: str | None = None              # the public half of this run's sandbox key
    agent: str = "wolfgang"
    launcher_id: str = "default"


def stage_evidence(profile: dict, profile_hash: str, *, agent: str = "wolfgang",
                   launcher_id: str = "default", image: str | None = None) -> Evidence:
    """Mint this run's voucher, bound to a fresh sandbox key and to the image digest, and stage
    both in a directory of their own. A run never shares its voucher or key file with another
    run of the same profile: the files are bind-mounted, and a later run rewriting them would
    change them under the first container. No voucher when cryptography is missing."""
    run_id = secrets.token_hex(8)
    run_dir = meta_dir(profile["name"]) / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_dir, stat.S_IRWXU)
    ev = Evidence(run_id=run_id, run_dir=run_dir, image=image, agent=agent, launcher_id=launcher_id)
    try:
        from wolfgang.sandbox import voucher as voucher_mod
        seed_hex, pub_hex = voucher_mod.new_sandbox_key()
        token = voucher_mod.mint_voucher(profile, agent=agent, launcher_id=launcher_id,
                                         cnf=pub_hex, image=image)
    except ImportError:
        return ev
    ev.cnf = pub_hex
    ev.voucher = run_dir / "sandbox-voucher"
    ev.voucher.write_text(token + "\n")
    ev.key = run_dir / "sandbox-key"
    fd = os.open(ev.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w") as f:
        f.write(seed_hex + "\n")
    return ev


def refresh_voucher(ev: Evidence, profile: dict, now: int | None = None) -> str | None:
    """Issue this run's voucher anew (same agent, sandbox key and image, a new validity window) and
    write it over the old one in place. The container sees the file through a read-only bind mount
    of that very file, so it is rewritten, not replaced: a new file would not reach the container.
    The token has the same length each time (only the times change), so one write replaces it whole.
    Returns the new token, or None when this run has no voucher."""
    if ev.voucher is None:
        return None
    from wolfgang.sandbox import voucher as voucher_mod
    token = voucher_mod.mint_voucher(profile, agent=ev.agent, launcher_id=ev.launcher_id,
                                     cnf=ev.cnf, image=ev.image, now=now)
    data = (token + "\n").encode("ascii")
    with open(ev.voucher, "r+b") as f:
        f.write(data)
        f.truncate(len(data))
        f.flush()
        os.fsync(f.fileno())
    return token


class VoucherRefresh(threading.Thread):
    """While the container runs, issues its voucher anew every `every` seconds, well before the
    one it holds expires (OAA specs/05 §3: vouchers live minutes, not hours). Stopped when the
    container ends: from then on the launcher vouches for it no more."""

    def __init__(self, ev: Evidence, profile: dict, every: float | None = None):
        super().__init__(daemon=True)
        from wolfgang.sandbox import voucher as voucher_mod
        self.ev, self.profile = ev, profile
        self.every = float(every if every is not None else voucher_mod.REFRESH_SECS)
        self._stop_event = threading.Event()
        self.refreshed = 0

    def run(self) -> None:
        while not self._stop_event.wait(self.every):
            try:
                if refresh_voucher(self.ev, self.profile) is not None:
                    self.refreshed += 1
            except Exception as e:  # noqa: BLE001 — the next round tries again; the voucher still holds
                log.warning("sandbox: the voucher could not be issued anew (%s)", e)

    def stop(self) -> None:
        self._stop_event.set()


def withdraw_key(ev: Evidence) -> None:
    """Empty the sandbox key file. The container's read-only mount is the same file, so the key
    can no longer be read there; an agent that already loaded it keeps it in memory."""
    if ev.key is None:
        return
    try:
        with open(ev.key, "r+") as f:
            size = f.seek(0, os.SEEK_END)
            f.seek(0)
            f.write("0" * size)          # overwrite before truncating
            f.flush()
            os.fsync(f.fileno())
            f.truncate(0)
    except OSError:
        pass


def discard_evidence(ev: Evidence) -> None:
    """End of the run: the launcher keeps no copy of the sandbox key or the voucher."""
    withdraw_key(ev)
    shutil.rmtree(ev.run_dir, ignore_errors=True)


class KeyWithdrawal(threading.Thread):
    """Waits for the agent to say it holds the sandbox key (it writes this run's id into
    KEY_LOADED_MARKER in its state dir), then empties the key file on the host."""

    def __init__(self, ev: Evidence, state_dir: Path, poll_secs: float = 0.25):
        super().__init__(daemon=True)
        self.ev, self.marker, self.poll_secs = ev, Path(state_dir) / KEY_LOADED_MARKER, poll_secs
        self._stop_event = threading.Event()
        self.withdrawn = False
        try:
            self.marker.unlink()         # a marker left by an earlier run says nothing about this one
        except OSError:
            pass

    def run(self) -> None:
        if self.ev.key is None:
            return
        while not self._stop_event.is_set():
            try:
                if self.marker.read_text(encoding="utf-8").strip() == self.ev.run_id:
                    withdraw_key(self.ev)
                    self.withdrawn = True
                    return
            except OSError:
                pass
            self._stop_event.wait(self.poll_secs)

    def stop(self) -> None:
        self._stop_event.set()


def image_identity(image: str = DEFAULT_IMAGE) -> tuple[str | None, str | None]:
    """(image id, digest) of a local image: the id to start exactly that image, and the digest
    (`sha256:<64 hex>`) the voucher states. The digest is the image's manifest digest, or the
    image id where podman reports none. (None, None) when the image cannot be inspected."""
    try:
        proc = subprocess.run(["podman", "image", "inspect", "--format", "{{.Id}} {{.Digest}}", image],
                              capture_output=True, text=True, timeout=30)
    except Exception:
        return None, None
    if proc.returncode != 0:
        return None, None
    parts = proc.stdout.split()
    image_id = parts[0].removeprefix("sha256:") if parts else ""
    if len(image_id) != 64 or any(c not in "0123456789abcdef" for c in image_id):
        return None, None
    digest = parts[1] if len(parts) > 1 else ""
    hexpart = digest.removeprefix("sha256:")
    if not (digest.startswith("sha256:") and len(hexpart) == 64 and all(c in "0123456789abcdef" for c in hexpart)):
        digest = f"sha256:{image_id}"
    return image_id, digest


def image_exists(image: str = DEFAULT_IMAGE) -> bool:
    proc = subprocess.run(["podman", "image", "exists", image], capture_output=True)
    return proc.returncode == 0


CONTAINERFILE = Path(__file__).resolve().parent / "Containerfile"
PACKAGE_DIR = Path(__file__).resolve().parent.parent      # the installed or checked-out wolfgang/
_CONTEXT_FILES = ("pixi.toml", "pixi.lock", "LICENSE")


def build_context(stage: Path) -> Path:
    """The folder `podman build` reads: the repository root for a source checkout; for an
    installed Wolfgang, ``stage`` filled with the locked environment files the package carries
    (wolfgang/_container/) and a copy of the package itself."""
    root = PACKAGE_DIR.parent
    if all((root / f).is_file() for f in _CONTEXT_FILES):
        return root
    carried = PACKAGE_DIR / "_container"
    missing = [f for f in _CONTEXT_FILES if not (carried / f).is_file()]
    if missing:
        raise FileNotFoundError(f"cannot build the sandbox image: {', '.join(missing)} not found "
                                f"in {root} or {carried}")
    for f in _CONTEXT_FILES:
        shutil.copyfile(carried / f, stage / f)
    shutil.copytree(PACKAGE_DIR, stage / "wolfgang",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "_container"))
    return stage


def build_image(image: str = DEFAULT_IMAGE) -> int:
    with tempfile.TemporaryDirectory(prefix="wolfgang-image-") as tmp:
        context = build_context(Path(tmp))
        return subprocess.call(["podman", "build", "-t", image, "-f", str(CONTAINERFILE),
                                str(context)])
